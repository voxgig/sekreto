/* sekreto's own JSON.
 *
 * There is no JSON in the C standard library and there is no third-party
 * dependency to reach for, so this is the whole of it: a six-case value
 * model, a recursive-descent parser, and a compact writer.
 *
 * Two properties are load-bearing and neither is incidental.
 *
 * A PARSE FAILURE IS NOT `null`. sek_json_parse answers NULL for text
 * that is not JSON and a SEK_JSON_NULL node for the literal `null`;
 * fetchjson needs exactly that difference, because only the first means
 * the store could not answer coherently.
 *
 * OBJECTS ARE INSERTION-ORDERED. A payload's field order is signed by
 * SigV4, and the shared spec compares whole maps, so a re-ordering
 * container would fail both.
 *
 * A port of typescript/src/Json.ts, which is canonical.
 */

#define _POSIX_C_SOURCE 200809L

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"

/* A response body arrives before any trust check has been made, so
 * `[[[[[...` must not be able to overflow the stack. */
#define MAXDEPTH 128

sek_json *sek_json_null(sek_pool *pool) {
  sek_json *val = (sek_json *)sek_alloc(pool, sizeof(sek_json));
  val->type = SEK_JSON_NULL;
  return val;
}

sek_json *sek_json_bool(sek_pool *pool, int flag) {
  sek_json *val = (sek_json *)sek_alloc(pool, sizeof(sek_json));
  val->type = SEK_JSON_BOOL;
  val->boolval = 0 != flag;
  return val;
}

sek_json *sek_json_num(sek_pool *pool, double num) {
  sek_json *val = (sek_json *)sek_alloc(pool, sizeof(sek_json));
  val->type = SEK_JSON_NUM;
  val->numval = num;
  return val;
}

sek_json *sek_json_str(sek_pool *pool, const char *text) {
  sek_json *val = (sek_json *)sek_alloc(pool, sizeof(sek_json));
  val->type = SEK_JSON_STR;
  val->strval = sek_strdup(pool, NULL == text ? "" : text);
  return val;
}

sek_json *sek_json_arr(sek_pool *pool) {
  sek_json *val = (sek_json *)sek_alloc(pool, sizeof(sek_json));
  val->type = SEK_JSON_ARR;
  val->itemcap = 8;
  val->items = (sek_json **)sek_alloc(pool, val->itemcap * sizeof(sek_json *));
  return val;
}

sek_json *sek_json_obj(sek_pool *pool) {
  sek_json *val = (sek_json *)sek_alloc(pool, sizeof(sek_json));
  val->type = SEK_JSON_OBJ;
  val->mapcap = 8;
  val->keys = (char **)sek_alloc(pool, val->mapcap * sizeof(char *));
  val->vals = (sek_json **)sek_alloc(pool, val->mapcap * sizeof(sek_json *));
  return val;
}

/* The pool a node was made from is not recorded on the node, so growth
 * needs one handed in; every call site has it. */
static void pushitem(sek_pool *pool, sek_json *arr, sek_json *item) {
  if (arr->itemlen == arr->itemcap) {
    size_t cap = arr->itemcap * 2;
    sek_json **items = (sek_json **)sek_alloc(pool, cap * sizeof(sek_json *));
    memcpy(items, arr->items, arr->itemlen * sizeof(sek_json *));
    arr->items = items;
    arr->itemcap = cap;
  }
  arr->items[arr->itemlen] = item;
  arr->itemlen++;
}

static void putkey(sek_pool *pool, sek_json *obj, const char *key, sek_json *val) {
  size_t index;

  for (index = 0; index < obj->maplen; index++) {
    if (0 == strcmp(obj->keys[index], key)) {
      obj->vals[index] = val;
      return;
    }
  }

  if (obj->maplen == obj->mapcap) {
    size_t cap = obj->mapcap * 2;
    char **keys = (char **)sek_alloc(pool, cap * sizeof(char *));
    sek_json **vals = (sek_json **)sek_alloc(pool, cap * sizeof(sek_json *));
    memcpy(keys, obj->keys, obj->maplen * sizeof(char *));
    memcpy(vals, obj->vals, obj->maplen * sizeof(sek_json *));
    obj->keys = keys;
    obj->vals = vals;
    obj->mapcap = cap;
  }

  obj->keys[obj->maplen] = sek_strdup(pool, key);
  obj->vals[obj->maplen] = val;
  obj->maplen++;
}

/* The pool is passed rather than stored on every node: a node is 100-odd
 * bytes and there are a lot of them in a Doppler config download, and a
 * hidden global would make two Sekretos in two threads share a pool they
 * never agreed to share. */
void sek_json_push(sek_pool *pool, sek_json *arr, sek_json *item) {
  pushitem(pool, arr, item);
}

void sek_json_set(sek_pool *pool, sek_json *obj, const char *key, sek_json *val) {
  putkey(pool, obj, key, val);
}

/* ---- reads --------------------------------------------------------- */

const char *sek_json_asstr(const sek_json *val) {
  if (NULL == val || SEK_JSON_STR != val->type) {
    return NULL;
  }
  return val->strval;
}

const sek_json *sek_json_asarr(const sek_json *val) {
  if (NULL == val || SEK_JSON_ARR != val->type) {
    return NULL;
  }
  return val;
}

const sek_json *sek_json_asobj(const sek_json *val) {
  if (NULL == val || SEK_JSON_OBJ != val->type) {
    return NULL;
  }
  return val;
}

static sek_json *getkey(const sek_json *obj, const char *key) {
  size_t index;

  if (NULL == obj || SEK_JSON_OBJ != obj->type) {
    return NULL;
  }

  for (index = 0; index < obj->maplen; index++) {
    if (0 == strcmp(obj->keys[index], key)) {
      return obj->vals[index];
    }
  }

  return NULL;
}

sek_json *sek_json_dig(sek_json *val, ...) {
  va_list keys;
  sek_json *at = val;

  va_start(keys, val);

  for (;;) {
    const char *key = va_arg(keys, const char *);
    if (NULL == key) {
      break;
    }
    at = getkey(at, key);
    if (NULL == at) {
      break;
    }
  }

  va_end(keys);

  return at;
}

const char *sek_json_text(sek_pool *pool, const sek_json *val) {
  if (NULL == val) {
    return NULL;
  }

  switch (val->type) {
  case SEK_JSON_STR:
    return val->strval;
  case SEK_JSON_NUM:
    return sek_numstr(pool, val->numval);
  case SEK_JSON_BOOL:
    return val->boolval ? "true" : "false";
  /* A JSON null is the absence of a value, so it must not become the
   * string "null" - a null field in a vault response is a MISS. */
  case SEK_JSON_NULL:
  default:
    return NULL;
  }
}

/* ---- numbers ------------------------------------------------------- */

/* Past every double in either direction, and small enough to add to. */
#define EXPONENT_MAX 100000000

static size_t digitrun(const char *text) {
  size_t len = 0;

  while ('0' <= text[len] && '9' >= text[len]) {
    len++;
  }

  return len;
}

/* strtod takes the decimal point from the process's locale, so it is given
 * the digits with no point and an exponent that makes up for it. */
double sek_numread(const char *text, char **stop) {
  const char *at = text;
  const char *whole;
  const char *part;
  size_t nwhole;
  size_t npart;
  size_t len;
  size_t size;
  long long exp = 0;
  char fixed[64];
  char *digits = fixed;
  double val;
  int minus;

  if (NULL != stop) {
    *stop = (char *)text;
  }

  while (' ' == *at || ('\t' <= *at && '\r' >= *at)) {
    at++;
  }

  minus = '-' == *at;
  if (minus || '+' == *at) {
    at++;
  }

  whole = at;
  nwhole = digitrun(whole);
  part = '.' == whole[nwhole] ? whole + nwhole + 1 : NULL;
  npart = NULL == part ? 0 : digitrun(part);

  if (0 == nwhole + npart) {
    return 0;
  }

  at = NULL == part ? whole + nwhole : part + npart;

  if ('e' == *at || 'E' == *at) {
    const char *power = at + 1;
    int less = '-' == *power;

    if (less || '+' == *power) {
      power++;
    }

    if (0 < digitrun(power)) {
      for (; '0' <= *power && '9' >= *power; power++) {
        if (EXPONENT_MAX > exp) {
          exp = exp * 10 + (*power - '0');
        }
      }

      exp = less ? -exp : exp;
      at = power;
    }
  }

  size = nwhole + npart + 32;
  if (sizeof(fixed) < size) {
    digits = (char *)malloc(size);
    if (NULL == digits) {
      return 0;
    }
  }

  len = 0;
  if (minus) {
    digits[len++] = '-';
  }
  memcpy(digits + len, whole, nwhole);
  len += nwhole;
  if (0 < npart) {
    memcpy(digits + len, part, npart);
    len += npart;
  }
  snprintf(digits + len, size - len, "e%lld", exp - (long long)npart);

  val = strtod(digits, NULL);

  if (digits != fixed) {
    free(digits);
  }

  if (NULL != stop) {
    *stop = (char *)at;
  }

  return val;
}

/* mant * 10^scale: text with no decimal point, as sek_numread makes. */
static double scaled(unsigned long long mant, int scale) {
  char text[48];

  snprintf(text, sizeof(text), "%llue%d", mant, scale);
  return strtod(text, NULL);
}

/* The fewest digits that read back as val, laid out as JavaScript's
 * String(val) lays them out, with '.' for the point whatever the locale. */
static void shortest(char *out, size_t size, double val) {
  double mag = fabs(val);
  char text[48];
  char digits[24];
  unsigned long long mant = 0;
  const char *at;
  int scale = 0;
  int ndigits;
  int prec;
  int point;
  int len = 0;
  int index;

  for (prec = 0; prec < 17; prec++) {
    double read;

    snprintf(text, sizeof(text), "%.*e", prec, mag);
    mant = 0;
    for (at = text; 'e' != *at; at++) {
      if ('0' <= *at && '9' >= *at) {
        mant = mant * 10 + (unsigned long long)(*at - '0');
      }
    }
    scale = atoi(at + 1) - prec;

    read = scaled(mant, scale);
    if (read == mag) {
      break;
    }
    /* The nearest text of this length is not always one that reads back:
     * the doubles below a power of two lie closer than those above it, so
     * the text one step the other way may, where the nearest does not. */
    if (scaled(read < mag ? mant + 1 : mant - 1, scale) == mag) {
      mant = read < mag ? mant + 1 : mant - 1;
      break;
    }
  }

  ndigits = snprintf(digits, sizeof(digits), "%llu", mant);
  point = scale + ndigits;
  while (1 < ndigits && '0' == digits[ndigits - 1]) {
    ndigits--;
  }

  if (val < 0) {
    out[len++] = '-';
  }

  if (ndigits <= point && 21 >= point) {
    for (index = 0; index < point; index++) {
      out[len++] = index < ndigits ? digits[index] : '0';
    }
  } else if (0 < point && 21 >= point) {
    for (index = 0; index < ndigits; index++) {
      if (index == point) {
        out[len++] = '.';
      }
      out[len++] = digits[index];
    }
  } else if (-6 < point && 0 >= point) {
    out[len++] = '0';
    out[len++] = '.';
    for (index = point; index < 0; index++) {
      out[len++] = '0';
    }
    for (index = 0; index < ndigits; index++) {
      out[len++] = digits[index];
    }
  } else {
    out[len++] = digits[0];
    if (1 < ndigits) {
      out[len++] = '.';
      for (index = 1; index < ndigits; index++) {
        out[len++] = digits[index];
      }
    }
    len += snprintf(out + len, size - (size_t)len, "e%c%d", 1 > point ? '-' : '+',
                    abs(point - 1));
  }

  out[len] = '\0';
}

char *sek_numstr(sek_pool *pool, double val) {
  char buf[64];

  /* JSON has no infinity and no NaN; a non-finite value can only have
   * come from arithmetic this library should not have done. */
  if (isnan(val) || isinf(val)) {
    return sek_strdup(pool, "null");
  }

  /* An integral value prints as an integer, so a JSON `1` round-trips as
   * `1` rather than `1.0` - the CLI's output line and the spec's map
   * comparisons both depend on it. */
  if (9007199254740992.0 > fabs(val) && val == (double)(long long)val) {
    snprintf(buf, sizeof(buf), "%lld", (long long)val);
    return sek_strdup(pool, buf);
  }

  shortest(buf, sizeof(buf), val);
  return sek_strdup(pool, buf);
}

/* ---- writer -------------------------------------------------------- */

char *sek_json_quote(sek_pool *pool, const char *text) {
  sek_buf out;
  size_t index;

  sek_buf_init(&out, pool);
  sek_buf_addch(&out, '"');

  for (index = 0; NULL != text && '\0' != text[index]; index++) {
    unsigned char ch = (unsigned char)text[index];

    switch (ch) {
    case '"':
      sek_buf_add(&out, "\\\"");
      break;
    case '\\':
      sek_buf_add(&out, "\\\\");
      break;
    case '\n':
      sek_buf_add(&out, "\\n");
      break;
    case '\r':
      sek_buf_add(&out, "\\r");
      break;
    case '\t':
      sek_buf_add(&out, "\\t");
      break;
    default:
      if (0x20 > ch) {
        sek_buf_addfmt(&out, "\\u%04x", (unsigned)ch);
      } else {
        /* Non-ASCII is not escaped: the bytes are already UTF-8. */
        sek_buf_addch(&out, (char)ch);
      }
      break;
    }
  }

  sek_buf_addch(&out, '"');

  return out.data;
}

static void writeval(sek_buf *out, const sek_json *val) {
  size_t index;

  if (NULL == val) {
    sek_buf_add(out, "null");
    return;
  }

  switch (val->type) {
  case SEK_JSON_NULL:
    sek_buf_add(out, "null");
    break;
  case SEK_JSON_BOOL:
    sek_buf_add(out, val->boolval ? "true" : "false");
    break;
  case SEK_JSON_NUM:
    sek_buf_add(out, sek_numstr(out->pool, val->numval));
    break;
  case SEK_JSON_STR:
    sek_buf_add(out, sek_json_quote(out->pool, val->strval));
    break;
  case SEK_JSON_ARR:
    sek_buf_addch(out, '[');
    for (index = 0; index < val->itemlen; index++) {
      if (0 < index) {
        sek_buf_addch(out, ',');
      }
      writeval(out, val->items[index]);
    }
    sek_buf_addch(out, ']');
    break;
  case SEK_JSON_OBJ:
    sek_buf_addch(out, '{');
    for (index = 0; index < val->maplen; index++) {
      if (0 < index) {
        sek_buf_addch(out, ',');
      }
      sek_buf_add(out, sek_json_quote(out->pool, val->keys[index]));
      sek_buf_addch(out, ':');
      writeval(out, val->vals[index]);
    }
    sek_buf_addch(out, '}');
    break;
  default:
    sek_buf_add(out, "null");
    break;
  }
}

char *sek_json_stringify(sek_pool *pool, const sek_json *val) {
  sek_buf out;
  sek_buf_init(&out, pool);
  writeval(&out, val);
  return out.data;
}

/* ---- parser -------------------------------------------------------- */

typedef struct {
  sek_pool *pool;
  const char *text;
  size_t len;
  size_t at;
  int bad;
  int nul; /* a text or a name holds \u0000 */
  int depth;
} reader;

static sek_json *readvalue(reader *rd);

static void skipspace(reader *rd) {
  while (rd->at < rd->len) {
    char ch = rd->text[rd->at];
    if (' ' == ch || '\t' == ch || '\n' == ch || '\r' == ch) {
      rd->at++;
    } else {
      break;
    }
  }
}

/* A word matched WHOLE, not by its first letter: `nullish` is not null. */
static int readword(reader *rd, const char *word) {
  size_t len = strlen(word);

  if (rd->len - rd->at < len) {
    return 0;
  }
  if (0 != strncmp(rd->text + rd->at, word, len)) {
    return 0;
  }

  rd->at += len;
  return 1;
}

/* One code point as UTF-8. */
static void addutf8(sek_buf *out, unsigned code) {
  if (0x80 > code) {
    sek_buf_addch(out, (char)code);
  } else if (0x800 > code) {
    sek_buf_addch(out, (char)(0xC0 | (code >> 6)));
    sek_buf_addch(out, (char)(0x80 | (code & 0x3F)));
  } else if (0x10000 > code) {
    sek_buf_addch(out, (char)(0xE0 | (code >> 12)));
    sek_buf_addch(out, (char)(0x80 | ((code >> 6) & 0x3F)));
    sek_buf_addch(out, (char)(0x80 | (code & 0x3F)));
  } else {
    sek_buf_addch(out, (char)(0xF0 | (code >> 18)));
    sek_buf_addch(out, (char)(0x80 | ((code >> 12) & 0x3F)));
    sek_buf_addch(out, (char)(0x80 | ((code >> 6) & 0x3F)));
    sek_buf_addch(out, (char)(0x80 | (code & 0x3F)));
  }
}

static int hexdigit(char ch) {
  if ('0' <= ch && '9' >= ch) {
    return ch - '0';
  }
  if ('a' <= ch && 'f' >= ch) {
    return ch - 'a' + 10;
  }
  if ('A' <= ch && 'F' >= ch) {
    return ch - 'A' + 10;
  }
  return -1;
}

/* Four hex digits as one UTF-16 code unit, or -1. */
static int hexunit(const reader *rd, size_t at) {
  int code = 0;
  size_t step;

  if (rd->len < at + 4) {
    return -1;
  }
  for (step = 0; step < 4; step++) {
    int digit = hexdigit(rd->text[at + step]);
    if (0 > digit) {
      return -1;
    }
    code = code * 16 + digit;
  }
  return code;
}

/* The rest of a \u escape as one code point, or -1. A high surrogate joins
 * the low one escaped after it; a half on its own is U+FFFD. */
static int readunicode(reader *rd) {
  int code = hexunit(rd, rd->at);

  if (0 > code) {
    return -1;
  }
  rd->at += 4;

  if (0xD800 <= code && 0xDBFF >= code && 0 == strncmp(rd->text + rd->at, "\\u", 2)) {
    int low = hexunit(rd, rd->at + 2);
    if (0xDC00 <= low && 0xDFFF >= low) {
      rd->at += 6;
      return 0x10000 + (code - 0xD800) * 0x400 + (low - 0xDC00);
    }
  }

  return 0xD800 <= code && 0xDFFF >= code ? 0xFFFD : code;
}

static char *readstring(reader *rd) {
  sek_buf out;

  if (rd->at >= rd->len || '"' != rd->text[rd->at]) {
    rd->bad = 1;
    return NULL;
  }
  rd->at++;

  sek_buf_init(&out, rd->pool);

  while (rd->at < rd->len) {
    char ch = rd->text[rd->at];

    if ('"' == ch) {
      rd->at++;
      return out.data;
    }

    if ('\\' == ch) {
      rd->at++;
      if (rd->at >= rd->len) {
        break;
      }
      ch = rd->text[rd->at];
      rd->at++;

      switch (ch) {
      case '"':
        sek_buf_addch(&out, '"');
        break;
      case '\\':
        sek_buf_addch(&out, '\\');
        break;
      case '/':
        sek_buf_addch(&out, '/');
        break;
      case 'b':
        sek_buf_addch(&out, '\b');
        break;
      case 'f':
        sek_buf_addch(&out, '\f');
        break;
      case 'n':
        sek_buf_addch(&out, '\n');
        break;
      case 'r':
        sek_buf_addch(&out, '\r');
        break;
      case 't':
        sek_buf_addch(&out, '\t');
        break;
      case 'u': {
        int code = readunicode(rd);
        if (0 > code) {
          rd->bad = 1;
          return NULL;
        }
        if (0 == code) {
          rd->nul = 1;
        }
        addutf8(&out, (unsigned)code);
        break;
      }
      default:
        rd->bad = 1;
        return NULL;
      }

      continue;
    }

    if (0x20 > (unsigned char)ch) {
      break;
    }

    sek_buf_addch(&out, ch);
    rd->at++;
  }

  rd->bad = 1;
  return NULL;
}

static int nextis(const reader *rd, char ch) {
  return rd->at < rd->len && ch == rd->text[rd->at];
}

static size_t skipdigits(reader *rd) {
  size_t start = rd->at;

  while (rd->at < rd->len && '0' <= rd->text[rd->at] && '9' >= rd->text[rd->at]) {
    rd->at++;
  }

  return rd->at - start;
}

/* JSON's grammar and nothing wider: sek_numread would also take `+1`,
 * `01`, `1.` and `.5`. What is left of such a text fails its caller. */
static sek_json *readnumber(reader *rd) {
  size_t start = rd->at;
  double num;

  if (nextis(rd, '-')) {
    rd->at++;
  }

  if (nextis(rd, '0')) {
    rd->at++;
  } else if (0 == skipdigits(rd)) {
    rd->bad = 1;
    return NULL;
  }

  if (nextis(rd, '.')) {
    rd->at++;
    if (0 == skipdigits(rd)) {
      rd->bad = 1;
      return NULL;
    }
  }

  if (nextis(rd, 'e') || nextis(rd, 'E')) {
    rd->at++;
    if (nextis(rd, '+') || nextis(rd, '-')) {
      rd->at++;
    }
    if (0 == skipdigits(rd)) {
      rd->bad = 1;
      return NULL;
    }
  }

  num = sek_numread(sek_strndup(rd->pool, rd->text + start, rd->at - start), NULL);

  /* `1e999` parses to infinity, which JSON cannot express and which would
   * later blow up a token-expiry computation. */
  if (isnan(num) || isinf(num)) {
    rd->bad = 1;
    return NULL;
  }

  return sek_json_num(rd->pool, num);
}

static sek_json *readarray(reader *rd) {
  sek_json *out = sek_json_arr(rd->pool);

  rd->at++; /* [ */
  skipspace(rd);

  if (rd->at < rd->len && ']' == rd->text[rd->at]) {
    rd->at++;
    return out;
  }

  for (;;) {
    sek_json *item = readvalue(rd);
    if (rd->bad) {
      return NULL;
    }

    pushitem(rd->pool, out, item);
    skipspace(rd);

    if (rd->at >= rd->len) {
      rd->bad = 1;
      return NULL;
    }

    if (',' == rd->text[rd->at]) {
      rd->at++;
      continue;
    }

    if (']' == rd->text[rd->at]) {
      rd->at++;
      return out;
    }

    rd->bad = 1;
    return NULL;
  }
}

static sek_json *readobject(reader *rd) {
  sek_json *out = sek_json_obj(rd->pool);

  rd->at++; /* { */
  skipspace(rd);

  if (rd->at < rd->len && '}' == rd->text[rd->at]) {
    rd->at++;
    return out;
  }

  for (;;) {
    char *key;
    sek_json *val;

    skipspace(rd);
    key = readstring(rd);
    if (rd->bad) {
      return NULL;
    }

    skipspace(rd);
    if (rd->at >= rd->len || ':' != rd->text[rd->at]) {
      rd->bad = 1;
      return NULL;
    }
    rd->at++;

    val = readvalue(rd);
    if (rd->bad) {
      return NULL;
    }

    putkey(rd->pool, out, key, val);
    skipspace(rd);

    if (rd->at >= rd->len) {
      rd->bad = 1;
      return NULL;
    }

    if (',' == rd->text[rd->at]) {
      rd->at++;
      continue;
    }

    if ('}' == rd->text[rd->at]) {
      rd->at++;
      return out;
    }

    rd->bad = 1;
    return NULL;
  }
}

static sek_json *readvalue(reader *rd) {
  char head;

  if (MAXDEPTH < rd->depth) {
    rd->bad = 1;
    return NULL;
  }

  skipspace(rd);

  if (rd->at >= rd->len) {
    rd->bad = 1;
    return NULL;
  }

  head = rd->text[rd->at];

  if ('{' == head || '[' == head) {
    sek_json *out;
    rd->depth++;
    out = '{' == head ? readobject(rd) : readarray(rd);
    rd->depth--;
    return out;
  }

  if ('"' == head) {
    char *text = readstring(rd);
    if (rd->bad) {
      return NULL;
    }
    return sek_json_str(rd->pool, text);
  }

  if ('t' == head) {
    if (readword(rd, "true")) {
      return sek_json_bool(rd->pool, 1);
    }
    rd->bad = 1;
    return NULL;
  }

  if ('f' == head) {
    if (readword(rd, "false")) {
      return sek_json_bool(rd->pool, 0);
    }
    rd->bad = 1;
    return NULL;
  }

  if ('n' == head) {
    if (readword(rd, "null")) {
      return sek_json_null(rd->pool);
    }
    rd->bad = 1;
    return NULL;
  }

  return readnumber(rd);
}

sek_json *sek_json_read(sek_pool *pool, const char *text, int *nul) {
  reader rd;
  sek_json *out;

  *nul = 0;

  if (NULL == text) {
    return NULL;
  }

  rd.pool = pool;
  rd.text = text;
  rd.len = strlen(text);
  rd.at = 0;
  rd.bad = 0;
  rd.nul = 0;
  rd.depth = 0;

  out = readvalue(&rd);

  if (rd.bad) {
    return NULL;
  }

  /* Trailing content after the top-level value is not JSON. */
  skipspace(&rd);
  if (rd.at != rd.len) {
    return NULL;
  }

  *nul = rd.nul;
  return out;
}

sek_json *sek_json_parse(sek_pool *pool, const char *text) {
  int nul;
  sek_json *out = sek_json_read(pool, text, &nul);

  return nul ? NULL : out;
}
