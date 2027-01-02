#include "Json.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string_view>

namespace sekreto {

namespace {

// A response body arrives before anything has been trusted, so `[[[[...`
// must not walk the stack off the end.
const int MAXDEPTH = 128;

// Past every double in either direction, and small enough to add to.
const long long EXPONENT_MAX = 100000000;

size_t digitrun(const char* text) {
  size_t len = 0;
  while ('0' <= text[len] && '9' >= text[len]) len++;
  return len;
}

// mant * 10^scale: text with no decimal point, as numread makes.
double scaled(unsigned long long mant, int scale) {
  return std::strtod((std::to_string(mant) + "e" + std::to_string(scale)).c_str(), nullptr);
}

// The fewest digits that read back as val, laid out as JavaScript's
// String(val) lays them out, with '.' for the point whatever the locale.
std::string shortest(double val) {
  double mag = std::fabs(val);
  unsigned long long mant = 0;
  int scale = 0;

  for (int prec = 0; prec < 17; prec++) {
    char text[48];
    std::snprintf(text, sizeof(text), "%.*e", prec, mag);

    const char* at = text;
    mant = 0;
    for (; 'e' != *at; at++) {
      if ('0' <= *at && '9' >= *at) {
        mant = mant * 10 + static_cast<unsigned long long>(*at - '0');
      }
    }
    scale = std::atoi(at + 1) - prec;

    double read = scaled(mant, scale);
    if (read == mag) break;

    // The nearest text of this length is not always one that reads back:
    // the doubles below a power of two lie closer than those above it, so
    // the text one step the other way may, where the nearest does not.
    unsigned long long near = read < mag ? mant + 1 : mant - 1;
    if (scaled(near, scale) == mag) {
      mant = near;
      break;
    }
  }

  std::string digits = std::to_string(mant);
  int point = scale + static_cast<int>(digits.size());
  while (1 < digits.size() && '0' == digits.back()) digits.pop_back();
  int ndigits = static_cast<int>(digits.size());

  std::string out = val < 0 ? "-" : "";

  if (ndigits <= point && 21 >= point) {
    out += digits + std::string(static_cast<size_t>(point - ndigits), '0');
  } else if (0 < point && 21 >= point) {
    out += digits.substr(0, static_cast<size_t>(point)) + "." +
           digits.substr(static_cast<size_t>(point));
  } else if (-6 < point && 0 >= point) {
    out += "0." + std::string(static_cast<size_t>(-point), '0') + digits;
  } else {
    out += digits.substr(0, 1);
    if (1 < ndigits) out += "." + digits.substr(1);
    out += (1 > point ? "e-" : "e+") + std::to_string(std::abs(point - 1));
  }

  return out;
}

// A name given twice keeps its first place and takes its last value.
void settle(std::vector<std::pair<std::string, Json>>& entries) {
  std::map<std::string_view, size_t> last;
  for (size_t at = 0; at < entries.size(); at++) last[entries[at].first] = at;
  if (last.size() == entries.size()) return;

  std::vector<std::pair<std::string, Json>> kept;
  for (const auto& entry : entries) {
    auto found = last.find(entry.first);
    if (last.end() == found) continue;
    kept.emplace_back(entry.first, entries[found->second].second);
    last.erase(found);
  }
  entries = std::move(kept);
}

struct Reader {
  const std::string& text;
  size_t pos = 0;
  int depth = 0;
  bool ok = true;

  explicit Reader(const std::string& src) : text(src) {}

  void skipws() {
    while (pos < text.size()) {
      char ch = text[pos];
      if (' ' == ch || '\t' == ch || '\n' == ch || '\r' == ch) {
        pos++;
      } else {
        break;
      }
    }
  }

  bool word(const std::string& want) {
    // Matched WHOLE, never by first letter: `nul` and `truthy` are not
    // JSON, and a first-letter dispatch would accept both.
    if (text.compare(pos, want.size(), want)) {
      return false;
    }
    pos += want.size();
    return true;
  }

  Json value() {
    skipws();

    if (pos >= text.size() || MAXDEPTH < depth) {
      ok = false;
      return Json();
    }

    char ch = text[pos];

    if ('{' == ch) return object();
    if ('[' == ch) return array();
    if ('"' == ch) {
      std::string out;
      if (!string(out)) return Json();
      return Json::str(out);
    }
    if ('t' == ch) {
      if (word("true")) return Json::boolean(true);
      ok = false;
      return Json();
    }
    if ('f' == ch) {
      if (word("false")) return Json::boolean(false);
      ok = false;
      return Json();
    }
    if ('n' == ch) {
      if (word("null")) return Json::null();
      ok = false;
      return Json();
    }

    return number();
  }

  Json object() {
    pos++;
    depth++;

    std::vector<std::pair<std::string, Json>> entries;

    skipws();
    if (pos < text.size() && '}' == text[pos]) {
      pos++;
      depth--;
      return Json::obj(entries);
    }

    while (ok) {
      skipws();

      std::string key;
      if (!string(key)) return Json();

      skipws();
      if (pos >= text.size() || ':' != text[pos]) {
        ok = false;
        return Json();
      }
      pos++;

      Json val = value();
      if (!ok) return Json();

      entries.emplace_back(key, val);

      skipws();
      if (pos >= text.size()) {
        ok = false;
        return Json();
      }
      if (',' == text[pos]) {
        pos++;
        continue;
      }
      if ('}' == text[pos]) {
        pos++;
        depth--;
        settle(entries);
        return Json::obj(entries);
      }

      ok = false;
      return Json();
    }

    return Json();
  }

  Json array() {
    pos++;
    depth++;

    std::vector<Json> entries;

    skipws();
    if (pos < text.size() && ']' == text[pos]) {
      pos++;
      depth--;
      return Json::arr(entries);
    }

    while (ok) {
      Json val = value();
      if (!ok) return Json();

      entries.push_back(val);

      skipws();
      if (pos >= text.size()) {
        ok = false;
        return Json();
      }
      if (',' == text[pos]) {
        pos++;
        continue;
      }
      if (']' == text[pos]) {
        pos++;
        depth--;
        return Json::arr(entries);
      }

      ok = false;
      return Json();
    }

    return Json();
  }

  // A code point, appended as UTF-8.
  void utf8(unsigned int code, std::string& out) {
    if (0x80 > code) {
      out.push_back(static_cast<char>(code));
    } else if (0x800 > code) {
      out.push_back(static_cast<char>(0xc0 | (code >> 6)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3f)));
    } else if (0x10000 > code) {
      out.push_back(static_cast<char>(0xe0 | (code >> 12)));
      out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3f)));
    } else {
      out.push_back(static_cast<char>(0xf0 | (code >> 18)));
      out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3f)));
    }
  }

  // Four hex digits as one UTF-16 code unit.
  bool hexunit(size_t from, unsigned int& code) const {
    if (from + 4 > text.size()) return false;

    code = 0;
    for (size_t step = 0; step < 4; step++) {
      char digit = text[from + step];
      unsigned int val = 0;
      if ('0' <= digit && '9' >= digit) {
        val = static_cast<unsigned int>(digit - '0');
      } else if ('a' <= digit && 'f' >= digit) {
        val = static_cast<unsigned int>(digit - 'a' + 10);
      } else if ('A' <= digit && 'F' >= digit) {
        val = static_cast<unsigned int>(digit - 'A' + 10);
      } else {
        return false;
      }
      code = (code << 4) | val;
    }
    return true;
  }

  // The rest of a \u escape as one code point. A high surrogate joins the
  // low one escaped after it; a half on its own is U+FFFD.
  bool unicode(unsigned int& code) {
    if (!hexunit(pos, code)) return false;
    pos += 4;

    if (0xd800 > code || 0xdfff < code) return true;

    unsigned int low = 0;
    if (0xdbff >= code && 0 == text.compare(pos, 2, "\\u") && hexunit(pos + 2, low) &&
        0xdc00 <= low && 0xdfff >= low) {
      pos += 6;
      code = 0x10000 + (code - 0xd800) * 0x400 + (low - 0xdc00);
    } else {
      code = 0xfffd;
    }
    return true;
  }

  bool string(std::string& out) {
    if (pos >= text.size() || '"' != text[pos]) {
      ok = false;
      return false;
    }
    pos++;

    out.clear();

    while (pos < text.size()) {
      char ch = text[pos];

      if ('"' == ch) {
        pos++;
        return true;
      }

      if (0x20 > static_cast<unsigned char>(ch)) break;

      if ('\\' != ch) {
        out.push_back(ch);
        pos++;
        continue;
      }

      pos++;
      if (pos >= text.size()) break;

      char esc = text[pos];
      pos++;

      switch (esc) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          unsigned int code = 0;
          if (!unicode(code)) {
            ok = false;
            return false;
          }
          utf8(code, out);
          break;
        }
        default:
          ok = false;
          return false;
      }
    }

    ok = false;
    return false;
  }

  bool nextis(char ch) const { return pos < text.size() && ch == text[pos]; }

  size_t skipdigits() {
    size_t start = pos;
    while (pos < text.size() && '0' <= text[pos] && '9' >= text[pos]) pos++;
    return pos - start;
  }

  Json bad() {
    ok = false;
    return Json();
  }

  // JSON's grammar and nothing wider: numread would also take `+1`, `01`,
  // `1.` and `.5`. What is left of such a text fails its caller.
  Json number() {
    size_t start = pos;

    if (nextis('-')) pos++;

    if (nextis('0')) {
      pos++;
    } else if (0 == skipdigits()) {
      return bad();
    }

    if (nextis('.')) {
      pos++;
      if (0 == skipdigits()) return bad();
    }

    if (nextis('e') || nextis('E')) {
      pos++;
      if (nextis('+') || nextis('-')) pos++;
      if (0 == skipdigits()) return bad();
    }

    double val = Json::numread(text.substr(start, pos - start).c_str(), nullptr);

    // 1e999 parses to infinity - which JSON has no literal for and which
    // would blow up a token-expiry computation later.
    if (!std::isfinite(val)) return bad();

    return Json::num(val);
  }
};

}  // namespace

Json Json::null() { return Json(); }

Json Json::boolean(bool val) {
  Json out;
  out.type = Type::Bool;
  out.boolval = val;
  return out;
}

Json Json::num(double val) {
  Json out;
  out.type = Type::Num;
  out.numval = val;
  return out;
}

Json Json::str(const std::string& val) {
  Json out;
  out.type = Type::Str;
  out.strval = val;
  return out;
}

Json Json::arr(std::vector<Json> entries) {
  Json out;
  out.type = Type::Arr;
  out.arrval = std::move(entries);
  return out;
}

Json Json::obj(std::vector<std::pair<std::string, Json>> entries) {
  Json out;
  out.type = Type::Obj;
  out.objval = std::move(entries);
  return out;
}

Json Json::get(const std::string& key) const {
  if (Type::Obj != type) return Json();

  for (const auto& entry : objval) {
    if (key == entry.first) return entry.second;
  }

  return Json();
}

bool Json::asstr(std::string& out) const {
  if (Type::Str != type) return false;
  out = strval;
  return true;
}

bool Json::asnum(double& out) const {
  if (Type::Num != type) return false;
  out = numval;
  return true;
}

bool Json::text(std::string& out) const {
  switch (type) {
    case Type::Str:
      out = strval;
      return true;
    case Type::Num:
      out = numstr(numval);
      return true;
    case Type::Bool:
      out = boolval ? "true" : "false";
      return true;
    default:
      // Null, and both containers: nothing printable, so a null field
      // reads as a miss.
      return false;
  }
}

bool Json::parse(const std::string& text, Json& out) {
  if (text.empty()) return false;

  Reader reader(text);
  Json val = reader.value();

  if (!reader.ok) return false;

  reader.skipws();

  // Trailing content after the top-level value is not one JSON document.
  if (reader.pos != text.size()) return false;

  out = val;
  return true;
}

std::string Json::quote(const std::string& text) {
  std::string out = "\"";

  for (unsigned char ch : text) {
    switch (ch) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (0x20 > ch) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
          out += buf;
        } else {
          // `/` is accepted on input and never escaped on output, and
          // non-ASCII passes through as the UTF-8 it already is.
          out.push_back(static_cast<char>(ch));
        }
    }
  }

  out += "\"";
  return out;
}

// strtod takes the decimal point from the process's locale, so it is given
// the digits with no point and an exponent that makes up for it.
double Json::numread(const char* text, char** stop) {
  if (nullptr != stop) *stop = const_cast<char*>(text);

  const char* at = text;
  while (' ' == *at || ('\t' <= *at && '\r' >= *at)) at++;

  bool minus = '-' == *at;
  if (minus || '+' == *at) at++;

  const char* whole = at;
  size_t nwhole = digitrun(whole);
  const char* part = '.' == whole[nwhole] ? whole + nwhole + 1 : nullptr;
  size_t npart = nullptr == part ? 0 : digitrun(part);

  if (0 == nwhole + npart) return 0;

  at = nullptr == part ? whole + nwhole : part + npart;

  long long exp = 0;
  if ('e' == *at || 'E' == *at) {
    const char* power = at + 1;
    bool less = '-' == *power;
    if (less || '+' == *power) power++;

    if (0 < digitrun(power)) {
      for (; '0' <= *power && '9' >= *power; power++) {
        if (EXPONENT_MAX > exp) exp = exp * 10 + (*power - '0');
      }
      exp = less ? -exp : exp;
      at = power;
    }
  }

  std::string digits = minus ? "-" : "";
  digits.append(whole, nwhole);
  if (0 < npart) digits.append(part, npart);
  digits += "e" + std::to_string(exp - static_cast<long long>(npart));

  if (nullptr != stop) *stop = const_cast<char*>(at);

  return std::strtod(digits.c_str(), nullptr);
}

std::string Json::numstr(double val) {
  if (!std::isfinite(val)) return "null";

  // A minus zero is still zero.
  if (0 == val) return "0";

  if (val == std::floor(val) && 9007199254740992.0 > std::fabs(val)) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.0f", val);
    return buf;
  }

  return shortest(val);
}

std::string Json::stringify(const Json& val) {
  switch (val.type) {
    case Type::Null: return "null";
    case Type::Bool: return val.boolval ? "true" : "false";
    case Type::Num: return numstr(val.numval);
    case Type::Str: return quote(val.strval);
    case Type::Arr: {
      std::string out = "[";
      for (size_t index = 0; index < val.arrval.size(); index++) {
        if (0 < index) out += ",";
        out += stringify(val.arrval[index]);
      }
      return out + "]";
    }
    case Type::Obj: {
      std::string out = "{";
      for (size_t index = 0; index < val.objval.size(); index++) {
        if (0 < index) out += ",";
        out += quote(val.objval[index].first);
        out += ":";
        out += stringify(val.objval[index].second);
      }
      return out + "}";
    }
  }

  return "null";
}

}  // namespace sekreto
