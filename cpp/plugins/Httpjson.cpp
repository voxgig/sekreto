#include "Httpjson.hpp"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>

#include "Providers.hpp"
#include "Tls.hpp"

namespace sekreto {

const int TIMEOUT = 10;
const size_t MAXBODY = 8 * 1024 * 1024;
const char* const CABUNDLE = "SEKRETO_CA_BUNDLE";

std::string bareurl(const std::string& url) {
  size_t at = url.find('?');
  return (std::string::npos == at) ? url : url.substr(0, at);
}

namespace {

SekretoError unreachable(const std::string& url, const std::string& why) {
  return SekretoError("sekreto: cannot reach " + bareurl(url) + ": " + why);
}

std::string oserror() {
  if (EAGAIN == errno || EWOULDBLOCK == errno) return "timed out";
  return strerror(errno);
}

/// Stop a write to a closed peer from killing the process.
///
/// A vault that closes the connection while the request is still being
/// written raises SIGPIPE, whose default disposition TERMINATES - so an
/// application would die rather than see an error from `get()`. The
/// disposition is only changed if it is still the default, so an
/// application that has made its own arrangements keeps them.
void hushsigpipe() {
  static bool done = false;
  if (done) return;
  done = true;

  struct sigaction current;
  if (0 != sigaction(SIGPIPE, nullptr, &current)) return;
  if (SIG_DFL != current.sa_handler) return;

  struct sigaction ignore;
  memset(&ignore, 0, sizeof(ignore));
  ignore.sa_handler = SIG_IGN;
  sigaction(SIGPIPE, &ignore, nullptr);
}

/// A url split into the parts a request needs.
struct Target {
  /// The BARE host: what is connected to, and what the certificate is
  /// checked against. An IPv6 literal appears here without brackets.
  std::string host;
  /// The authority as it goes in `Host:`. An IPv6 literal KEEPS its
  /// brackets, because `Host: 2001:db8::1:8200` is not a valid authority
  /// and an intermediary may reject or misroute it.
  std::string authority;
  int port = 0;
  int defaultport = 0;
  std::string path;
  bool tls = false;
};

Target split(const std::string& url) {
  Target out;

  std::pair<std::string, int> place = splitaddr(bareurl(url));

  out.tls = 0 == url.compare(0, 8, "https://");
  out.defaultport = out.tls ? 443 : 80;
  out.port = place.second;

  size_t from = out.tls ? 8 : 7;
  std::string rest = url.substr(from, url.find('#') - from);
  size_t at = rest.find_first_of("/?");
  out.path = (std::string::npos == at) ? "" : rest.substr(at);
  if (out.path.empty() || '/' != out.path[0]) out.path = "/" + out.path;

  std::string bare = place.first;
  if (!bare.empty() && '[' == bare[0]) bare = bare.substr(1);
  if (!bare.empty() && ']' == bare[bare.size() - 1]) bare = bare.substr(0, bare.size() - 1);

  out.host = bare;
  // Re-bracketed only if it really is an IPv6 literal.
  out.authority = (std::string::npos != bare.find(':')) ? "[" + bare + "]" : bare;

  return out;
}

/// The MONOTONIC clock, for deadlines - distinct from `nowms`, which is
/// wall-clock and answers when a logged-in token expires. A deadline read
/// off the wall clock moves when the system time does.
long steadyms() {
  return static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now().time_since_epoch())
                               .count());
}

/// Connect, under ONE deadline across every resolved address.
///
/// A name commonly resolves to several - a dual-stack host answers with
/// both an A and an AAAA - and giving each the full ten seconds would make
/// the real bound ten seconds times however many addresses the name cares
/// to return, which is not a bound at all when the name is the attacker's.
/// Each attempt gets what is left of the one deadline.
///
/// A blocking `connect` has no bound of its own: against an address that
/// swallows SYNs the kernel retries for a little over two minutes on
/// Linux. So the socket is made non-blocking and `poll` carries the
/// deadline.
int connectto(const Target& target, const std::string& url) {
  addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  char service[16];
  snprintf(service, sizeof(service), "%d", target.port);

  addrinfo* found = nullptr;
  int code = getaddrinfo(target.host.c_str(), service, &hints, &found);

  if (0 != code || nullptr == found) {
    throw unreachable(url, gai_strerror(code));
  }

  long deadline = steadyms() + TIMEOUT * 1000;
  std::string last = "no address";

  for (addrinfo* step = found; nullptr != step; step = step->ai_next) {
    long left = deadline - steadyms();
    if (0 >= left) {
      last = "timed out";
      break;
    }

    int fd = socket(step->ai_family, step->ai_socktype, step->ai_protocol);
    if (0 > fd) {
      last = oserror();
      continue;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    bool ok = false;

    if (0 == connect(fd, step->ai_addr, step->ai_addrlen)) {
      ok = true;
    } else if (EINPROGRESS == errno) {
      pollfd waiting;
      waiting.fd = fd;
      waiting.events = POLLOUT;
      waiting.revents = 0;

      int ready = poll(&waiting, 1, static_cast<int>(left));

      if (0 < ready) {
        int problem = 0;
        socklen_t size = sizeof(problem);
        if (0 == getsockopt(fd, SOL_SOCKET, SO_ERROR, &problem, &size) && 0 == problem) {
          ok = true;
        } else {
          errno = problem;
          last = 0 == problem ? "connection failed" : oserror();
        }
      } else if (0 == ready) {
        last = "timed out";
      } else {
        last = oserror();
      }
    } else {
      last = oserror();
    }

    if (ok) {
      fcntl(fd, F_SETFL, flags);

      // A write blocks too, once the peer's receive window fills and it
      // stops reading, so both directions are bounded.
      timeval bound;
      bound.tv_sec = TIMEOUT;
      bound.tv_usec = 0;
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &bound, sizeof(bound));
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &bound, sizeof(bound));

      freeaddrinfo(found);
      return fd;
    }

    ::close(fd);
  }

  freeaddrinfo(found);
  throw unreachable(url, last);
}

class Plainstream : public Stream {
 public:
  Plainstream(int fd, const std::string& url) : fd_(fd), url_(url) {}

  ~Plainstream() override {
    if (0 <= fd_) ::close(fd_);
  }

  Plainstream(const Plainstream&) = delete;
  Plainstream& operator=(const Plainstream&) = delete;

  size_t readsome(char* buf, size_t len) override {
    while (true) {
      ssize_t got = ::read(fd_, buf, len);

      if (0 <= got) return static_cast<size_t>(got);
      if (EINTR == errno) continue;

      throw unreachable(url_, oserror());
    }
  }

  void writeall(const char* buf, size_t len) override {
    size_t sent = 0;

    while (sent < len) {
      ssize_t put = ::send(fd_, buf + sent, len - sent, MSG_NOSIGNAL);

      if (0 > put) {
        if (EINTR == errno) continue;
        throw unreachable(url_, oserror());
      }

      sent += static_cast<size_t>(put);
    }
  }

 private:
  int fd_;
  std::string url_;
};

/// Join a chunked body back together.
///
/// Each chunk is a hex length (any `;`-separated extensions ignored), a
/// CRLF, that many BYTES, and a CRLF. A zero length ends the body and any
/// trailer is ignored.
///
/// Bytes, not characters: a chunk length counts bytes and a boundary may
/// fall inside a multibyte character, so a secret with any non-ASCII
/// character in it would otherwise come back mangled.
bool dechunk(const std::string& raw, std::string& out) {
  size_t pos = 0;

  while (true) {
    size_t at = raw.find("\r\n", pos);
    if (std::string::npos == at) return false;

    std::string header = raw.substr(pos, at - pos);
    size_t semi = header.find(';');
    if (std::string::npos != semi) header = header.substr(0, semi);

    // Hex digits and nothing else: strtoul also takes a sign and a 0x, and
    // answers 0 for a length that is no number.
    size_t first = header.find_first_not_of(" \t");
    if (std::string::npos == first) return false;
    std::string digits = header.substr(first, header.find_last_not_of(" \t") + 1 - first);
    if (std::string::npos != digits.find_first_not_of("0123456789abcdefABCDEF")) return false;

    unsigned long size = std::strtoul(digits.c_str(), nullptr, 16);
    size_t body = at + 2;

    if (0 == size) return true;

    if (raw.size() - body < size) return false;

    out += raw.substr(body, size);

    pos = body + size + 2;
    if (raw.size() < pos) return false;
  }
}

/// The status of "HTTP/1.1 200 OK", or -1 where the line is none: atoi
/// alone would take a sign, and stop at the first byte that is no digit.
int statusof(const std::string& line) {
  std::string version = line.substr(0, 9);
  std::string code = line.substr(version.size(), 3);
  std::string next = line.substr(version.size() + code.size(), 1);

  if (("HTTP/1.1 " != version && "HTTP/1.0 " != version) || 3 != code.size() ||
      std::string::npos != code.find_first_not_of("0123456789") ||
      ("" != next && " " != next)) {
    return -1;
  }

  return std::atoi(code.c_str());
}

/// A header's value as it is sent, without the blanks at its ends. Refused
/// where it is not printable ASCII.
std::string headervalue(const std::string& name, const std::string& value, const std::string& url) {
  const char* blanks = "\t\n\r ";
  size_t first = value.find_first_not_of(blanks);
  if (std::string::npos == first) return "";

  std::string sent = value.substr(first, value.find_last_not_of(blanks) + 1 - first);
  for (char ch : sent) {
    if ('\t' != ch && (' ' > ch || '~' < ch)) {
      throw SekretoError("sekreto: cannot send the " + name + " header to " + bareurl(url) +
                         ": it holds a character that no header can carry");
    }
  }
  return sent;
}

/// Cut a body to the length its head gives, or answer false where that is not
/// digits alone, or is more than has come.
bool cutbody(std::string& body, const std::string& length) {
  size_t first = length.find_first_not_of(" \t");
  if (std::string::npos == first) return false;
  std::string digits = length.substr(first, length.find_last_not_of(" \t") + 1 - first);
  if (std::string::npos != digits.find_first_not_of("0123456789")) return false;

  // strtoull answers its largest number where the text is past it.
  unsigned long long size = std::strtoull(digits.c_str(), nullptr, 10);
  if (body.size() < size) return false;

  body.resize(size);
  return true;
}

}  // namespace

std::vector<std::string> pemcerts(const std::string& text) {
  static const std::string OPEN = "-----BEGIN CERTIFICATE-----";
  static const std::string CLOSE = "-----END CERTIFICATE-----";

  std::vector<std::string> out;
  size_t pos = 0;

  while (true) {
    size_t start = text.find(OPEN, pos);
    if (std::string::npos == start) break;

    size_t from = start + OPEN.size();
    size_t stop = text.find(CLOSE, from);
    if (std::string::npos == stop) break;

    std::string der;
    if (unbase64(text.substr(from, stop - from), der)) out.push_back(der);

    pos = stop + CLOSE.size();
  }

  return out;
}

Response httprequest(const std::string& method, const std::string& url,
                     const Ordered& headers, const std::optional<std::string>& body) {
  hushsigpipe();

  Target target = split(url);

  std::string lines;
  for (const auto& entry : headers.pairs) {
    lines += entry.first + ": " + headervalue(entry.first, entry.second, url) + "\r\n";
  }

  int fd = connectto(target, url);

  std::unique_ptr<Stream> stream;

  if (target.tls) {
    // Ownership of the socket passes to the TLS stream, which closes it.
    stream = tlsstream(fd, target.host, url);
  } else {
    stream.reset(new Plainstream(fd, url));
  }

  // A default port stays implicit in `Host:`, the way a URL normalises it:
  // a SigV4 signature covers `host`, and `Host: x:443` is not what was
  // signed.
  std::string hostheader = target.authority;
  if (target.port != target.defaultport) {
    hostheader += ":" + std::to_string(target.port);
  }

  std::string request = method + " " + target.path + " HTTP/1.1\r\n";
  request += "Host: " + hostheader + "\r\n";
  request += "Accept: application/json\r\n";
  request += "Connection: close\r\n";

  request += lines;

  if (body.has_value()) {
    request += "Content-Length: " + std::to_string(body.value().size()) + "\r\n";
  }

  request += "\r\n";

  if (body.has_value()) request += body.value();

  stream->writeall(request.data(), request.size());

  // Bounded, never read-to-end: an endless body would otherwise be
  // accumulated in memory until the read timeout, which on a loopback or
  // datacentre link is gigabytes. One byte over the bound is enough to
  // know it was exceeded.
  std::string raw;
  char buf[16384];

  while (raw.size() <= MAXBODY) {
    size_t got = stream->readsome(buf, sizeof(buf));
    if (0 == got) break;
    raw.append(buf, got);
  }

  // An endless body is a store that could not answer, so this is an error
  // and never a miss - the latter would fall through to a weaker store on
  // an attacker's cue.
  if (MAXBODY < raw.size()) {
    throw SekretoError("sekreto: oversized response from " + bareurl(url));
  }

  size_t split_at = raw.find("\r\n\r\n");
  if (std::string::npos == split_at) {
    throw SekretoError("sekreto: malformed response from " + bareurl(url));
  }

  // Headers are ASCII; the body is not necessarily, so it stays bytes
  // until every length-counted slice has been taken.
  std::string head = raw.substr(0, split_at);
  std::string rawbody = raw.substr(split_at + 4);

  size_t endline = head.find("\r\n");

  Response out;
  out.status = statusof(head.substr(0, endline));

  if (0 > out.status) {
    throw SekretoError("sekreto: malformed response from " + bareurl(url));
  }

  // A server that does not know the body length up front sends it in
  // chunks - which is what a vault answering from a store usually does.
  bool chunked = false;
  bool encoded = false;
  std::vector<std::string> lengths;
  size_t pos = (std::string::npos == endline) ? head.size() : endline + 2;

  while (pos < head.size()) {
    size_t stop = head.find("\r\n", pos);
    std::string line =
        (std::string::npos == stop) ? head.substr(pos) : head.substr(pos, stop - pos);

    size_t colon = line.find(':');
    if (std::string::npos != colon) {
      std::string name = asciilower(line.substr(0, colon));
      std::string value = asciilower(line.substr(colon + 1));
      if ("transfer-encoding" == name) {
        encoded = true;
        chunked = chunked || std::string::npos != value.find("chunked");
      }
      if ("content-length" == name) lengths.push_back(value);
    }

    if (std::string::npos == stop) break;
    pos = stop + 2;
  }

  if (!lengths.empty() && (encoded || 1 != lengths.size() || !cutbody(rawbody, lengths[0]))) {
    throw SekretoError("sekreto: malformed response from " + bareurl(url));
  }

  if (chunked) {
    std::string joined;
    if (!dechunk(rawbody, joined)) {
      throw SekretoError("sekreto: malformed response from " + bareurl(url));
    }
    out.body = joined;
  } else {
    out.body = rawbody;
  }

  return out;
}


// ------------------------------------------------------------- url codecs

std::string uriescape(const std::string& text) {
  std::string out;

  for (unsigned char byte : text) {
    bool unreserved = ('A' <= byte && 'Z' >= byte) || ('a' <= byte && 'z' >= byte) ||
                      ('0' <= byte && '9' >= byte) || '-' == byte || '_' == byte ||
                      '.' == byte || '~' == byte;

    if (unreserved) {
      out.push_back(static_cast<char>(byte));
    } else {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "%%%02X", byte);
      out += buf;
    }
  }

  return out;
}

namespace {

int hexdigit(char ch) {
  if ('0' <= ch && '9' >= ch) return ch - '0';
  if ('a' <= ch && 'f' >= ch) return ch - 'a' + 10;
  if ('A' <= ch && 'F' >= ch) return ch - 'A' + 10;
  return -1;
}

bool isutf8(const std::string& text) {
  size_t index = 0;

  while (index < text.size()) {
    unsigned char head = static_cast<unsigned char>(text[index++]);
    unsigned char low = 0xE0 == head ? 0xA0 : 0xF0 == head ? 0x90 : 0x80;
    unsigned char high = 0xED == head ? 0x9F : 0xF4 == head ? 0x8F : 0xBF;
    int more = 0;

    if (0xC2 <= head && 0xF4 >= head) {
      more = 0xE0 > head ? 1 : 0xF0 > head ? 2 : 3;
    } else if (0x80 <= head) {
      return false;
    }

    for (; 0 < more; more--) {
      unsigned char next = index < text.size() ? static_cast<unsigned char>(text[index++]) : 0;
      if (low > next || high < next) return false;
      low = 0x80;
      high = 0xBF;
    }
  }

  return true;
}

}  // namespace

std::string uridecode(const std::string& text) {
  std::string out;
  bool good = true;

  for (size_t index = 0; good && index < text.size(); index++) {
    if ('%' != text[index]) {
      out.push_back(text[index]);
      continue;
    }

    int high = index + 2 < text.size() ? hexdigit(text[index + 1]) : -1;
    int low = index + 2 < text.size() ? hexdigit(text[index + 2]) : -1;
    good = 0 <= high && 0 <= low;
    if (good) out.push_back(static_cast<char>((high << 4) | low));
    index += 2;
  }

  if (!good || !isutf8(out)) {
    throw SekretoError("sekreto: sigv4: malformed escape in the query");
  }

  return out;
}

// ----------------------------------------------------------------- base64


namespace {

bool b64value(char ch, uint32_t& out) {
  if ('A' <= ch && 'Z' >= ch) {
    out = static_cast<uint32_t>(ch - 'A');
  } else if ('a' <= ch && 'z' >= ch) {
    out = static_cast<uint32_t>(ch - 'a' + 26);
  } else if ('0' <= ch && '9' >= ch) {
    out = static_cast<uint32_t>(ch - '0' + 52);
  } else if ('+' == ch) {
    out = 62;
  } else if ('/' == ch) {
    out = 63;
  } else {
    return false;
  }

  return true;
}

}  // namespace

bool unbase64(const std::string& text, std::string& out) {
  std::string clean;
  clean.reserve(text.size());

  for (char ch : text) {
    if (' ' == ch || '\n' == ch || '\r' == ch || '\t' == ch) continue;
    clean.push_back(ch);
  }

  if (0 != clean.size() % 4) return false;

  size_t body = clean.size();
  int padding = 0;

  while (0 < body && '=' == clean[body - 1]) {
    padding++;
    body--;
    if (2 < padding) return false;
  }

  uint32_t accumulator = 0;
  int bits = 0;
  std::string decoded;

  for (size_t index = 0; index < body; index++) {
    uint32_t sextet = 0;
    if (!b64value(clean[index], sextet)) return false;

    accumulator = (accumulator << 6) | sextet;
    bits += 6;

    if (8 <= bits) {
      bits -= 8;
      decoded.push_back(static_cast<char>((accumulator >> bits) & 0xff));
    }
  }

  out = decoded;
  return true;
}


// ----------------------------------------------------------------- json

Answer fetchjson(const std::string& method, const std::string& url,
                 const Ordered& headers, const std::optional<std::string>& body,
                 const Refuse& refuse) {
  if (refuse) {
    std::exception_ptr refused = refuse(method, url);
    if (refused) std::rethrow_exception(refused);
  }

  Response res = httprequest(method, url, headers, body);

  Answer out;
  out.status = res.status;

  bool parsed = Json::parse(res.body, out.body);

  // A success status promised JSON; a body that does not parse means the
  // store could not answer coherently, and treating it as a miss would
  // fall through to a weaker store. Error statuses may carry any body -
  // they are decided on status alone.
  if (200 == res.status && !parsed) {
    throw SekretoError("sekreto: malformed response from " + bareurl(url));
  }

  return out;
}

std::optional<std::string> textof(const Json& val) {
  std::string out;
  if (!val.text(out)) return std::nullopt;
  return out;
}

// ------------------------------------------------------------ token clocks

const double NEVER = std::numeric_limits<double>::max();

double nowms() {
  return static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count());
}

const char* pastspace(const char* text) {
  const unsigned char* at = reinterpret_cast<const unsigned char*>(text);

  for (;;) {
    if (' ' == at[0] || ('\t' <= at[0] && at[0] <= '\r')) {
      at += 1;
    } else if (0xC2 == at[0] && 0xA0 == at[1]) {
      at += 2;
    } else if ((0xE1 == at[0] && 0x9A == at[1] && 0x80 == at[2]) ||
               (0xE2 == at[0] && 0x80 == at[1] &&
                ((0x80 <= at[2] && at[2] <= 0x8A) || 0xA8 == at[2] || 0xA9 == at[2] ||
                 0xAF == at[2])) ||
               (0xE2 == at[0] && 0x81 == at[1] && 0x9F == at[2]) ||
               (0xE3 == at[0] && 0x80 == at[1] && 0x80 == at[2]) ||
               (0xEF == at[0] && 0xBB == at[1] && 0xBF == at[2])) {
      at += 3;
    } else {
      return reinterpret_cast<const char*>(at);
    }
  }
}

namespace {

int digitof(char ch) {
  if ('0' <= ch && ch <= '9') return ch - '0';
  if ('a' <= ch && ch <= 'f') return ch - 'a' + 10;
  return 'A' <= ch && ch <= 'F' ? ch - 'A' + 10 : 16;
}

// The bits in one digit of a literal that starts 0x, 0o or 0b.
int bitsof(char kind) {
  switch (kind) {
    case 'x':
    case 'X': return 4;
    case 'o':
    case 'O': return 3;
    case 'b':
    case 'B': return 1;
    default: return 0;
  }
}

// Rounded once: the leading bits an integer holds, with one more that says
// whether any bit after them was set, times a power of two.
double radixed(const char* digits, int bits, const char** stop) {
  unsigned long long kept = 0;
  unsigned long long sticky = 0;
  size_t dropped = 0;

  for (; digitof(*digits) < 1 << bits; digits++) {
    for (int bit = bits - 1; 0 <= bit; bit--) {
      unsigned long long set = (digitof(*digits) >> bit) & 1;
      if (0 == kept >> 63) {
        kept = (kept << 1) | set;
      } else {
        dropped++;
        sticky |= set;
      }
    }
  }

  *stop = digits;

  // A power this large is past a double whatever it multiplies.
  int power = static_cast<int>(std::min<size_t>(dropped, 4096));
  return std::ldexp(static_cast<double>(kept | sticky), power);
}

}  // namespace

double textnumber(const std::string& text) {
  const double none = std::numeric_limits<double>::quiet_NaN();
  const char* const end = text.c_str() + text.size();
  const char* at = pastspace(text.c_str());

  if (end == at) return 0;

  const char* from = at;
  double sign = 1;
  double value = 0;

  if ('0' == at[0] && 0 < bitsof(at[1])) {
    from = at + 2;
    value = radixed(from, bitsof(at[1]), &at);
  } else {
    if ('-' == *at || '+' == *at) {
      sign = '-' == *at ? -1 : 1;
      at++;
    }

    from = at;
    if (0 == std::strncmp(at, "Infinity", 8)) {
      value = std::numeric_limits<double>::infinity();
      at += 8;
    } else if ('.' == *at || 10 > digitof(*at)) {
      char* stop = nullptr;
      value = Json::numread(at, &stop);
      at = stop;
    }
  }

  return at != from && end == pastspace(at) ? sign * value : none;
}

double renewtime(const Json& expires) {
  double seconds = 0;
  std::string text;

  if (expires.asnum(seconds)) {
    // Taken as it stands.
  } else if (expires.asstr(text)) {
    seconds = textnumber(text);
  }

  if (!(0 < seconds)) return NEVER;

  double lead = seconds - 60;
  if (1 > lead) lead = 1;

  return nowms() + lead * 1000;
}

}  // namespace sekreto
