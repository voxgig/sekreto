/* The clock the vault clients share: when a leased token must be renewed,
 * and the timestamp SigV4 signs.
 *
 * Its own translation unit because `sek_nowms` is the transport's
 * deadline clock as well, and the transport must not drag a child-process
 * launcher into a link that has no CLI store in it.
 */

#define _POSIX_C_SOURCE 200809L

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "support.h"

/* MONOTONIC, not wall time: every deadline in this library is a duration
 * from now, and a clock the operator can step backwards would turn a
 * ten-second timeout into a hang. */
long long sek_nowms(void) {
  struct timespec now;

  clock_gettime(CLOCK_MONOTONIC, &now);

  return (long long)now.tv_sec * 1000ll + now.tv_nsec / 1000000ll;
}

const char *sek_pastspace(const char *text) {
  const unsigned char *at = (const unsigned char *)text;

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
      return (const char *)at;
    }
  }
}

static int digitof(char ch) {
  if ('0' <= ch && ch <= '9') {
    return ch - '0';
  }
  if ('a' <= ch && ch <= 'f') {
    return ch - 'a' + 10;
  }

  return 'A' <= ch && ch <= 'F' ? ch - 'A' + 10 : 16;
}

/* Rounded once: the leading bits an integer holds, with one more that says
 * whether any bit after them was set, times a power of two. */
static double radixed(const char *digits, int bits, const char **stop) {
  unsigned long long kept = 0;
  size_t dropped = 0;
  unsigned long long sticky = 0;
  double value;

  for (; digitof(*digits) < 1 << bits; digits++) {
    int bit;
    for (bit = bits - 1; 0 <= bit; bit--) {
      unsigned long long set = (digitof(*digits) >> bit) & 1;
      if (0 == kept >> 63) {
        kept = (kept << 1) | set;
      } else {
        dropped++;
        sticky |= set;
      }
    }
  }

  for (value = (double)(kept | sticky); 0 < dropped && value < HUGE_VAL; dropped--) {
    value *= 2;
  }

  *stop = digits;

  return value;
}

static int bitsof(char kind) {
  switch (kind) {
  case 'x':
  case 'X':
    return 4;
  case 'o':
  case 'O':
    return 3;
  case 'b':
  case 'B':
    return 1;
  default:
    return 0;
  }
}

double sek_textnumber(const char *text) {
  const char *at = sek_pastspace(text);
  const char *from;
  double sign = 1;
  double value;

  if ('\0' == *at) {
    return 0;
  }

  if ('0' == at[0] && 0 < bitsof(at[1])) {
    from = at + 2;
    value = radixed(from, bitsof(at[1]), &at);
  } else {
    if ('-' == *at || '+' == *at) {
      sign = '-' == *at ? -1 : 1;
      at++;
    }

    from = at;
    if (0 == strncmp(at, "Infinity", 8)) {
      value = HUGE_VAL;
      at += 8;
    } else if ('.' == *at || digitof(*at) < 10) {
      char *stop = NULL;
      value = sek_numread(at, &stop);
      at = stop;
    } else {
      return NAN;
    }
  }

  return at != from && '\0' == *sek_pastspace(at) ? sign * value : NAN;
}

/* now + max(seconds - 60, 1), so a token is renewed shortly before its
 * lease runs out rather than after a vault has already expired it. A
 * missing or zero expiry means never renew, which is what a configured
 * token gets, and so does a time past the clock. */
long long sek_renewtime(const sek_json *expires) {
  double seconds = 0;
  long long now = sek_nowms();
  double wait;

  if (NULL == expires) {
    return SEK_NEVER;
  }

  if (SEK_JSON_NUM == expires->type) {
    seconds = expires->numval;
  } else if (SEK_JSON_STR == expires->type) {
    seconds = sek_textnumber(expires->strval);
  }

  if (!(0 < seconds)) {
    return SEK_NEVER;
  }

  wait = 1000 * (1 < seconds - 60 ? seconds - 60 : 1);

  return wait < (double)(SEK_NEVER - now) ? now + (long long)wait : SEK_NEVER;
}

char *sek_awsnow(sek_pool *pool) {
  time_t now = time(NULL);
  struct tm parts;
  char buf[32];

  gmtime_r(&now, &parts);
  strftime(buf, sizeof(buf), "%Y%m%dT%H%M%SZ", &parts);

  return sek_strdup(pool, buf);
}
