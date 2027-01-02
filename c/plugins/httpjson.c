/* Just enough HTTP to ask a vault for a secret: the shared HTTP-JSON
 * helper every store above it is written against.
 *
 * It lives under `plugins/` with the stores that use it, because a chain
 * of the four built-in kinds must never link a socket. `sek_fetch` is
 * published from here rather than from the core for the same reason: the
 * CLI needs an HTTP client to call the API it just fetched a token for,
 * and every other port reaches for its platform's.
 *
 * C has no HTTP client, so this speaks HTTP/1.1 over a POSIX socket
 * directly: a GET or POST with headers and an optional body, a status
 * line, and a response body delimited by Content-Length, by chunks, or by
 * the connection closing. https hands the connected socket to tls.c and
 * then speaks exactly the same framing over it.
 *
 * The framing is hand-rolled and stays hand-rolled: the dependency
 * exception covers cryptographic transport, and HTTP is not that. This is
 * also why the binding is OpenSSL rather than libcurl - libcurl is an
 * HTTP client, and taking it would carry the framing across the line the
 * rule draws.
 *
 * It is not a general-purpose client, deliberately:
 *
 *   NO REDIRECTS. A followed redirect carries X-Vault-Token to a host
 *   checkaddr never saw, and can downgrade https to http.
 *
 *   NO PROXIES. http_proxy in an environment has sent a Vault token in
 *   the clear before, and the GCP and Azure metadata endpoints are not
 *   loopback, so a blanket proxy would capture them too.
 *
 *   NO KEEP-ALIVE, no client certificates, no cookies.
 *
 * A port of rust/src/http.rs.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "support.h"

/* A url split into the parts a request needs. */
typedef struct {
  char *host;      /* bare: what is connected to and what the certificate
                    * is checked against; an IPv6 literal without its
                    * brackets. */
  char *authority; /* as it goes in `Host:`; an IPv6 literal keeps its
                    * brackets, because `Host: 2001:db8::1:8200` is not a
                    * valid authority. */
  int port;
  char *path;
  int tls;
} target;

static sek_err split(sek_pool *pool, const char *url, target *out) {
  const char *path;
  char *authority;
  sek_err err = sek_splitaddr(pool, sek_bareurl(pool, url), &authority, &out->port);

  if (NULL != err) {
    return err;
  }

  out->tls = sek_has_prefix(url, "https://");

  path = url + (out->tls ? 8 : 7);
  path += strcspn(path, "/?#");
  out->path = sek_fmt(pool, "%s%.*s", '/' == path[0] ? "" : "/", (int)strcspn(path, "#"), path);

  {
    size_t len = strlen(authority);
    if (2 <= len && '[' == authority[0] && ']' == authority[len - 1]) {
      out->host = sek_strndup(pool, authority + 1, len - 2);
      out->authority = authority;
    } else {
      out->host = authority;
      /* Re-bracketed only if it really is an IPv6 literal. */
      out->authority = NULL != strchr(authority, ':') ? sek_fmt(pool, "[%s]", authority)
                                                      : authority;
    }
  }

  return NULL;
}

/* Connect within one shared deadline.
 *
 * The bound is on the WHOLE attempt, not on each address. A name commonly
 * resolves to several - a dual-stack host answers with both an A and an
 * AAAA - and giving each the full ten seconds makes the real bound ten
 * seconds times however many addresses the name cares to return, which is
 * not a bound at all when the name is the attacker's.
 *
 * A blocking connect() has no bound of its own: against an address that
 * swallows SYNs it blocks for however long the kernel retries, which on
 * Linux is a little over two minutes. So the socket is put in
 * non-blocking mode, connect() is started, and poll() carries what is
 * left of the deadline. */
static sek_err dial(sek_pool *pool, const target *to, const char *url, long long deadline,
                    int *out) {
  struct addrinfo hints;
  struct addrinfo *found = NULL;
  struct addrinfo *at;
  char service[16];
  int code;
  const char *last = "no address";

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  snprintf(service, sizeof(service), "%d", to->port);

  code = getaddrinfo(to->host, service, &hints, &found);
  if (0 != code) {
    return sek_fmt(pool, "sekreto: cannot reach %s: %s", sek_bareurl(pool, url),
                   gai_strerror(code));
  }

  for (at = found; NULL != at; at = at->ai_next) {
    int fd;
    long long left = deadline - sek_nowms();
    int flags;

    if (0 >= left) {
      last = "timed out";
      break;
    }

    fd = socket(at->ai_family, at->ai_socktype, at->ai_protocol);
    if (0 > fd) {
      last = strerror(errno);
      continue;
    }

    flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    if (0 == connect(fd, at->ai_addr, at->ai_addrlen)) {
      fcntl(fd, F_SETFL, flags);
      freeaddrinfo(found);
      *out = fd;
      return NULL;
    }

    if (EINPROGRESS == errno) {
      struct pollfd waiting;
      int ready;

      waiting.fd = fd;
      waiting.events = POLLOUT;
      waiting.revents = 0;

      ready = poll(&waiting, 1, (int)left);

      if (0 < ready) {
        int problem = 0;
        socklen_t size = sizeof(problem);

        if (0 == getsockopt(fd, SOL_SOCKET, SO_ERROR, &problem, &size) && 0 == problem) {
          fcntl(fd, F_SETFL, flags);
          freeaddrinfo(found);
          *out = fd;
          return NULL;
        }

        last = 0 == problem ? "connection failed" : strerror(problem);
      } else if (0 == ready) {
        last = "timed out";
      } else {
        last = strerror(errno);
      }
    } else {
      last = strerror(errno);
    }

    close(fd);
  }

  freeaddrinfo(found);

  return sek_fmt(pool, "sekreto: cannot reach %s: %s", sek_bareurl(pool, url), last);
}

/* Both transports behind one pair of calls, so the framing below is
 * written once. */
typedef struct {
  int fd;
  sek_tls_conn *tls;
} channel;

static sek_err sendall(channel *ch, const char *data, size_t len) {
  size_t at = 0;

  while (at < len) {
    long wrote;

    if (NULL != ch->tls) {
      sek_err err = NULL;
      wrote = sek_tls_write(ch->tls, data + at, len - at, &err);
      if (0 > wrote) {
        return NULL == err ? "write failed" : err;
      }
    } else {
      ssize_t got = send(ch->fd, data + at, len - at, 0);
      if (0 > got) {
        if (EINTR == errno) {
          continue;
        }
        return strerror(errno);
      }
      wrote = (long)got;
    }

    at += (size_t)wrote;
  }

  return NULL;
}

static long receive(channel *ch, char *data, size_t len, sek_err *err) {
  if (NULL != ch->tls) {
    return sek_tls_read(ch->tls, data, len, err);
  }

  for (;;) {
    ssize_t got = recv(ch->fd, data, len, 0);

    if (0 <= got) {
      return (long)got;
    }
    if (EINTR == errno) {
      continue;
    }

    *err = strerror(errno);
    return -1;
  }
}

static const char *findbytes(const char *hay, size_t haylen, const char *needle, size_t len) {
  size_t index;

  if (haylen < len) {
    return NULL;
  }

  for (index = 0; index + len <= haylen; index++) {
    if (0 == memcmp(hay + index, needle, len)) {
      return hay + index;
    }
  }

  return NULL;
}

/* Join a chunked body back together: a hex length (any `;`-separated
 * extension dropped), CRLF, that many BYTES, CRLF; a zero length ends the
 * body and any trailer is ignored.
 *
 * Bytes, not characters. A chunk length counts bytes and a boundary may
 * fall inside a multibyte character, so a secret with any non-ASCII
 * character in it would otherwise come back mangled or take the process
 * down. */
static int dechunk(sek_pool *pool, const char *raw, size_t len, sek_buf *out) {
  const char *rest = raw;
  size_t left = len;

  sek_buf_init(out, pool);

  for (;;) {
    const char *crlf = findbytes(rest, left, "\r\n", 2);
    char *header;
    unsigned long size;
    size_t headlen;
    size_t digits;

    if (NULL == crlf) {
      return 0;
    }

    headlen = (size_t)(crlf - rest);
    header = sek_strndup(pool, rest, headlen);
    {
      char *semi = strchr(header, ';');
      if (NULL != semi) {
        *semi = '\0';
      }
    }

    /* strtoul also takes a sign and a 0x, and stops at the first byte that
     * is no digit. */
    header += strspn(header, " \t");
    digits = strspn(header, "0123456789abcdefABCDEF");
    if (0 == digits || '\0' != header[digits + strspn(header + digits, " \t")]) {
      return 0;
    }
    size = strtoul(header, NULL, 16);

    left -= headlen + 2;
    rest = crlf + 2;

    if (0 == size) {
      return 1;
    }

    if (left < size) {
      return 0;
    }

    sek_buf_addn(out, rest, size);

    if (left < size + 2) {
      return 0;
    }

    rest += size + 2;
    left -= size + 2;
  }
}

/* The status of "HTTP/1.1 200 OK", or -1 where the line is none: atoi
 * alone would take a sign, and stop at the first byte that is no digit. */
static int statusof(const char *line) {
  const char *code = line + strlen("HTTP/1.1 ");

  if ((!sek_has_prefix(line, "HTTP/1.1 ") && !sek_has_prefix(line, "HTTP/1.0 ")) ||
      3 != strspn(code, "0123456789") ||
      (' ' != code[3] && !sek_has_prefix(code + 3, "\r\n"))) {
    return -1;
  }

  return atoi(code);
}

/* Cut a body to the length that its head, in lower case, names. 0 where the
 * head names two, or one beside a transfer-encoding, or one that is not
 * digits alone, or more than has come. */
static int cutbody(const char *head, size_t *len) {
  static const char NAME[] = "\ncontent-length:";
  const char *value = strstr(head, NAME);
  const char *stop;
  unsigned long size;

  if (NULL == value) {
    return 1;
  }

  value += strlen(NAME);
  value += strspn(value, " \t");
  stop = value + strspn(value, "0123456789");

  /* strtoul answers its largest number where the text is past it. */
  size = strtoul(value, NULL, 10);

  if (stop == value || *len < size || NULL != strstr(stop, NAME) ||
      NULL != strstr(head, "\ntransfer-encoding:")) {
    return 0;
  }

  stop += strspn(stop, " \t");
  *len = size;
  return '\0' == *stop || sek_has_prefix(stop, "\r\n");
}

/* A header's value as it is sent, without the blanks at its ends, or NULL
 * where it is not printable ASCII. */
static const char *headervalue(sek_pool *pool, const char *value) {
  static const char BLANKS[] = "\t\n\r ";
  size_t len;
  size_t at;

  value += strspn(value, BLANKS);
  len = strlen(value);
  while (0 < len && NULL != strchr(BLANKS, value[len - 1])) len--;

  for (at = 0; at < len; at++) {
    if ('\t' != value[at] && (' ' > value[at] || '~' < value[at])) {
      return NULL;
    }
  }

  return sek_strndup(pool, value, len);
}

sek_err sek_http(sek_pool *pool, const char *method, const char *url, const sek_map *headers,
                 const char *body, sek_response *out) {
  target to;
  sek_err err;
  channel ch;
  int fd = -1;
  long long deadline = sek_nowms() + SEK_TIMEOUT_MS;
  sek_buf request;
  sek_buf raw;
  const char *split_at;
  char *head;
  size_t index;
  int chunked = 0;
  const char *bare = sek_bareurl(pool, url);
  sek_buf lines;

  memset(&to, 0, sizeof(to));
  memset(&ch, 0, sizeof(ch));
  out->status = 0;
  out->body = NULL;
  out->bodylen = 0;

  err = split(pool, url, &to);
  if (NULL != err) {
    return err;
  }

  sek_buf_init(&lines, pool);
  for (index = 0; NULL != headers && index < headers->len; index++) {
    const char *value = headervalue(pool, headers->vals[index]);
    if (NULL == value) {
      return sek_fmt(pool,
                     "sekreto: cannot send the %s header to %s: "
                     "it holds a character that no header can carry",
                     headers->keys[index], bare);
    }
    sek_buf_addfmt(&lines, "%s: %s\r\n", headers->keys[index], value);
  }

  err = dial(pool, &to, url, deadline, &fd);
  if (NULL != err) {
    return err;
  }

  /* The read and write halves are both bounded. Only bounding the read
   * leaves a write blocked forever once the peer's receive window fills
   * and it stops reading. */
  {
    struct timeval bound;
    bound.tv_sec = SEK_TIMEOUT_MS / 1000;
    bound.tv_usec = (SEK_TIMEOUT_MS % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &bound, sizeof(bound));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &bound, sizeof(bound));
  }

  ch.fd = fd;

  if (to.tls) {
    if (!sek_tls_available()) {
      close(fd);
      return sek_fmt(pool, "sekreto: cannot reach %s: this build has no TLS backend", bare);
    }

    err = sek_tls_open(pool, fd, to.host, &ch.tls);
    if (NULL != err) {
      close(fd);
      /* A handshake failure is a refusal to TRUST the server, so it
       * surfaces as an error and never as a missing secret. */
      return sek_fmt(pool, "sekreto: cannot reach %s: %s", bare, err);
    }
  }

  /* A default port stays implicit in the Host header, the way a URL
   * normalises it: a SigV4 signature covers `host`, and `Host: x:443` is
   * not what was signed. */
  sek_buf_init(&request, pool);
  sek_buf_addfmt(&request, "%s %s HTTP/1.1\r\n", method, to.path);
  if ((to.tls && 443 == to.port) || (!to.tls && 80 == to.port)) {
    sek_buf_addfmt(&request, "Host: %s\r\n", to.authority);
  } else {
    sek_buf_addfmt(&request, "Host: %s:%d\r\n", to.authority, to.port);
  }
  sek_buf_add(&request, "Accept: application/json\r\n");
  sek_buf_add(&request, "Connection: close\r\n");

  if (0 < lines.len) {
    sek_buf_addn(&request, lines.data, lines.len);
  }

  if (NULL != body) {
    sek_buf_addfmt(&request, "Content-Length: %lu\r\n", (unsigned long)strlen(body));
  }

  sek_buf_add(&request, "\r\n");

  if (NULL != body) {
    sek_buf_add(&request, body);
  }

  err = sendall(&ch, request.data, request.len);
  if (NULL != err) {
    sek_tls_close(ch.tls);
    close(fd);
    return sek_fmt(pool, "sekreto: cannot reach %s: %s", bare, err);
  }

  /* Bounded, not read-to-end: an endless body would otherwise be
   * accumulated in memory until the deadline, which on a loopback or
   * datacentre link is gigabytes. One byte over the bound is enough to
   * know it was exceeded, and an endless body is a store that could not
   * answer - so this is an error, never a miss. */
  sek_buf_init(&raw, pool);
  for (;;) {
    char chunk[16384];
    sek_err why = NULL;
    long got;

    if (sek_nowms() > deadline) {
      sek_tls_close(ch.tls);
      close(fd);
      return sek_fmt(pool, "sekreto: cannot reach %s: timed out", bare);
    }

    got = receive(&ch, chunk, sizeof(chunk), &why);

    if (0 > got) {
      sek_tls_close(ch.tls);
      close(fd);
      return sek_fmt(pool, "sekreto: cannot reach %s: %s", bare, NULL == why ? "read failed" : why);
    }

    if (0 == got) {
      break;
    }

    sek_buf_addn(&raw, chunk, (size_t)got);

    if (SEK_MAXBODY < raw.len) {
      sek_tls_close(ch.tls);
      close(fd);
      return sek_fmt(pool, "sekreto: oversized response from %s", bare);
    }
  }

  sek_tls_close(ch.tls);
  close(fd);

  split_at = findbytes(raw.data, raw.len, "\r\n\r\n", 4);
  if (NULL == split_at) {
    return sek_fmt(pool, "sekreto: malformed response from %s", bare);
  }

  /* Headers are ASCII; the body is not necessarily, so it stays bytes
   * until every length-counted slice has been taken. */
  head = sek_lowercase(pool, sek_strndup(pool, raw.data, (size_t)(split_at - raw.data)));

  /* A NUL would hide the headers behind it. */
  out->status = statusof(raw.data);
  if (0 > out->status || raw.data + strlen(head) != split_at) {
    return sek_fmt(pool, "sekreto: malformed response from %s", bare);
  }

  {
    /* transfer-encoding, matched case-insensitively on both halves: a
     * vault answering from a store usually chunks. */
    char *line = strstr(head, "\ntransfer-encoding:");
    if (NULL != line && NULL != strstr(line, "chunked")) {
      const char *stop = strchr(line + 1, '\n');
      char *value = NULL == stop ? sek_strdup(pool, line + 1)
                                 : sek_strndup(pool, line + 1, (size_t)(stop - line - 1));
      chunked = sek_contains(value, "chunked");
    }
  }

  {
    const char *rawbody = split_at + 4;
    size_t bodylen = raw.len - (size_t)(rawbody - raw.data);

    if (!cutbody(head, &bodylen)) {
      return sek_fmt(pool, "sekreto: malformed response from %s", bare);
    }

    if (chunked) {
      sek_buf joined;
      if (!dechunk(pool, rawbody, bodylen, &joined)) {
        return sek_fmt(pool, "sekreto: malformed response from %s", bare);
      }
      out->body = joined.data;
      out->bodylen = joined.len;
    } else {
      out->body = sek_strndup(pool, rawbody, bodylen);
      out->bodylen = bodylen;
    }
  }

  return NULL;
}

sek_err sek_fetchjson(sek_pool *pool, const char *method, const char *url, const sek_map *headers,
                      const char *body, const sek_refuse *refuse, sek_answer *out) {
  sek_response res;
  sek_err err;

  out->status = 0;
  out->body = NULL;

  if (NULL != refuse && NULL != refuse->fn) {
    err = refuse->fn(refuse->ctx, pool, method, url);
    if (NULL != err) {
      return err;
    }
  }

  err = sek_http(pool, method, url, headers, body, &res);
  if (NULL != err) {
    return err;
  }

  out->status = res.status;
  /* No JSON holds a byte 00, and the reader sees nothing behind one. */
  out->body = res.bodylen == strlen(res.body) ? sek_json_parse(pool, res.body) : NULL;

  /* A success status promised JSON. A body that does not parse means the
   * store could not answer coherently, and treating that as a miss would
   * fall through to a weaker store. Error statuses may carry any body -
   * they are decided on status alone. */
  if (200 == res.status && NULL == out->body) {
    return sek_fmt(pool, "sekreto: malformed response from %s", sek_bareurl(pool, url));
  }

  return NULL;
}

/* The published round-trip. Thin on purpose: a consumer gets the status
 * and the body and decides for itself, exactly as the providers do. */
sek_err sek_fetch(sek_pool *pool, const char *method, const char *url, const sek_map *headers,
                  const char *body, int *status, char **out) {
  sek_response res;
  sek_err err = sek_http(pool, method, url, headers, body, &res);

  *status = 0;
  *out = NULL;

  if (NULL != err) {
    return err;
  }

  *status = res.status;
  *out = res.body;

  return NULL;
}
