// One JSON round-trip, shared by every plugin that speaks HTTP - and by
// nothing in the core. A chain of built-ins never links this file, which
// is the whole point of the split: an app configured from a `.env` and
// the environment carries no HTTP client at all.
//
// A port of typescript/plugins/httpjson.ts.

package com.voxgig.sekreto.plugins;

import com.voxgig.sekreto.Addr;
import com.voxgig.sekreto.Json;
import com.voxgig.sekreto.Refuse;
import com.voxgig.sekreto.Sekreto.SekretoError;
import com.voxgig.sekreto.Support;
import java.io.IOException;
import java.math.BigInteger;
import java.net.SocketException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.net.ssl.SSLException;

public final class Httpjson {

  private Httpjson() {}

  /**
   * How much of a response body will be read before the store is treated as
   * having answered incoherently. Ports carry the same bound.
   *
   * <p>Far above anything real - the largest legitimate payload this library
   * fetches is Doppler's whole-config download, measured in kilobytes. A
   * bound is needed because the TIMEOUT is not one: ten seconds on a loopback
   * or datacentre link is gigabytes, and the body is accumulated in memory
   * before it is parsed. This runs on an application's startup path, so the
   * failure is the application never starting.
   */
  private static final int MAXBODY = 8 * 1024 * 1024;

  // HTTP/1.1, explicitly.
  //
  // java.net.http defaults to HTTP_2, and over cleartext that means an h2c
  // upgrade: the first request goes out with `Upgrade: h2c`, the declared
  // Content-Length, and NO BODY, and the body follows only after the server
  // declines. A server that checks the two against each other - Fastify
  // does, and Infisical is Fastify - rejects that request outright with
  // "Request body size did not match Content-Length", so every POST this
  // port makes to such a server fails before it is even read.
  //
  // The mocks in test/ are Node's own http module, which does not object,
  // which is why this survived until the same code met a real Infisical.
  // No vault API this library speaks needs HTTP/2.
  private static final HttpClient CLIENT = HttpClient.newBuilder()
      .version(HttpClient.Version.HTTP_1_1)
      .connectTimeout(Duration.ofSeconds(10))
      .build();

  /** One JSON round-trip's result: the status, and the parsed body. */
  public static final class Answer {
    final int status;
    final Object body;

    Answer(int status, Object body) {
      this.status = status;
      this.body = body;
    }
  }

  /**
   * One JSON round-trip. Network failure is always an error - an
   * unreachable store is a store that could not answer.
   */
  public static Answer fetchjson(String method, String url, Map<String, String> headers, String body) {
    return fetchjson(method, url, headers, body, null);
  }

  /** The same, asking `refuse` first: its exception is thrown as it is, before anything opens. */
  public static Answer fetchjson(
      String method, String url, Map<String, String> headers, String body, Refuse refuse) {
    if (null != refuse) {
      RuntimeException refused = refuse.refuse(method, url);
      if (null != refused) {
        throw refused;
      }
    }

    Addr.splitaddr(url.split("\\?")[0]);

    HttpRequest.Builder builder;
    try {
      builder = HttpRequest.newBuilder(URI.create(url));
    } catch (IllegalArgumentException err) {
      throw new SekretoError("sekreto: not a valid http(s) address: " + url.split("\\?")[0]);
    }

    builder.timeout(Duration.ofSeconds(10))
        .method(method, null == body
            ? HttpRequest.BodyPublishers.noBody()
            : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));

    if (null != headers) {
      for (Map.Entry<String, String> entry : headers.entrySet()) {
        builder.header(entry.getKey(), headervalue(entry.getKey(), entry.getValue(), url));
      }
    }

    // ofInputStream, not ofString: ofString buffers whatever arrives, so an
    // endless body would be accumulated in memory until the deadline - which
    // on a loopback or datacentre link is gigabytes.
    HttpResponse<java.io.InputStream> response;
    try {
      response = CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
    } catch (IOException | RuntimeException err) {
      throw new SekretoError("sekreto: cannot reach " + url.split("\\?")[0] + ": " + why(err));
    } catch (InterruptedException err) {
      Thread.currentThread().interrupt();
      throw new SekretoError("sekreto: cannot reach " + url.split("\\?")[0] + ": interrupted");
    }

    String text;
    try (java.io.InputStream stream = response.body()) {
      if (!framed(response.headers())) {
        throw new SekretoError("sekreto: malformed response from " + url.split("\\?")[0]);
      }

      // One byte over the bound is enough to know it was exceeded. An
      // endless body is a store that could not answer, so this raises
      // rather than returning a miss - the latter would fall through to a
      // weaker store on an attacker's cue.
      byte[] raw = stream.readNBytes(MAXBODY + 1);
      if (MAXBODY < raw.length) {
        throw new SekretoError("sekreto: oversized response from " + url.split("\\?")[0]);
      }
      text = new String(raw, StandardCharsets.UTF_8);
    } catch (IOException err) {
      throw new SekretoError("sekreto: cannot reach " + url.split("\\?")[0] + ": " + why(err));
    }

    // A success status promised JSON; a body that does not parse means
    // the store could not answer coherently, and treating it as a miss
    // would fall through to a weaker store. Error statuses may carry
    // any body - they are decided on status alone. (Json.parse answers
    // null for anything unreadable, and only a literal `null` body is a
    // genuine JSON null.)
    Object parsed = Json.parse(text);
    if (200 == response.statusCode() && null == parsed && !"null".equals(text.trim())) {
      throw new SekretoError("sekreto: malformed response from " + url.split("\\?")[0]);
    }

    return new Answer(response.statusCode(), parsed);
  }

  /**
   * A header's value as it is sent, without the blanks at its ends. Refused
   * where it is not printable ASCII: the client sends past it as `?`, and its
   * own refusal quotes the value.
   *
   * <p>Internal: the port's own tool sends its token so.
   */
  public static String headervalue(String name, String value, String url) {
    String blanks = "\t\n\r ";
    int from = 0;
    int upto = value.length();
    while (from < upto && 0 <= blanks.indexOf(value.charAt(from))) {
      from++;
    }
    while (from < upto && 0 <= blanks.indexOf(value.charAt(upto - 1))) {
      upto--;
    }

    String sent = value.substring(from, upto);
    if (!sent.chars().allMatch(ch -> '\t' == ch || (' ' <= ch && ch <= '~'))) {
      throw new SekretoError("sekreto: cannot send the " + name + " header to "
          + url.split("\\?")[0] + ": it holds a character that no header can carry");
    }

    return sent;
  }

  /**
   * One length of digits alone, and none beside a transfer-encoding. The
   * client takes a sign, and the first of two.
   */
  private static boolean framed(HttpHeaders headers) {
    List<String> lengths = headers.allValues("content-length");
    return lengths.isEmpty()
        || (1 == lengths.size() && lengths.get(0).matches("[0-9]+")
            && headers.allValues("transfer-encoding").isEmpty());
  }

  /**
   * The client's words where no answer had begun. Behind that they repeat
   * the answer, so the error is named alone.
   */
  private static String why(Exception err) {
    boolean before = err instanceof SocketException || err instanceof HttpTimeoutException
        || err instanceof SSLException;
    return before && null != err.getMessage() ? err.getMessage() : err.getClass().getName();
  }

  /** A one-pair header map, the shape most requests here need. */
  public static Map<String, String> headers(String... pairs) {
    Map<String, String> out = new LinkedHashMap<>();
    for (int index = 0; index + 1 < pairs.length; index += 2) {
      out.put(pairs[index], pairs[index + 1]);
    }
    return out;
  }

  /** Walk nested JSON maps; null the moment a step is not there. */
  @SuppressWarnings("unchecked")
  public static Object dig(Object value, String... keys) {
    for (String key : keys) {
      if (!(value instanceof Map)) {
        return null;
      }
      value = ((Map<String, Object>) value).get(key);
    }
    return value;
  }

  /** The first value that is set and non-empty, or empty. */
  public static String first(String... candidates) {
    for (String candidate : candidates) {
      if (null != candidate && !candidate.isEmpty()) {
        return candidate;
      }
    }
    return "";
  }

  /**
   * Internal: JavaScript's white space, which Number() trims. U+FEFF is in
   * it, and U+0085 is not. The port's own tool reads VAULT_KV with it.
   */
  public static boolean jsspace(char ch) {
    return (0x09 <= ch && ch <= 0x0D) || (0x2000 <= ch && ch <= 0x200A)
        || 0x20 == ch || 0xA0 == ch || 0x1680 == ch || 0x2028 == ch || 0x2029 == ch
        || 0x202F == ch || 0x205F == ch || 0x3000 == ch || 0xFEFF == ch;
  }

  private static int digitrun(String text, int from) {
    int at = from;
    while (at < text.length() && '0' <= text.charAt(at) && text.charAt(at) <= '9') {
      at++;
    }
    return at;
  }

  private static boolean decimal(String literal) {
    int at = digitrun(literal, 0);
    int digits = at;

    if (at < literal.length() && '.' == literal.charAt(at)) {
      int end = digitrun(literal, at + 1);
      digits += end - (at + 1);
      at = end;
    }

    if (0 == digits) {
      return false;
    }

    if (at < literal.length() && ('e' == literal.charAt(at) || 'E' == literal.charAt(at))) {
      int from = at + 1;
      if (from < literal.length() && ('+' == literal.charAt(from) || '-' == literal.charAt(from))) {
        from++;
      }

      at = digitrun(literal, from);
      if (at == from) {
        return false;
      }
    }

    return at == literal.length();
  }

  private static double radixed(String digits, int radix) {
    int from = 0;
    for (int at = 0; at < digits.length(); at++) {
      if (radix <= Support.hexdigit(digits.charAt(at))) {
        return Double.NaN;
      }
      if (from == at && '0' == digits.charAt(at)) {
        from++;
      }
    }

    String kept = digits.substring(from);
    if (kept.isEmpty()) {
      return 0;
    }

    // A run this long is past a double in any radix.
    if (1100 < kept.length()) {
      return Double.POSITIVE_INFINITY;
    }

    return new BigInteger(kept, radix).doubleValue();
  }

  private static int radixof(char kind) {
    switch (kind) {
      case 'x':
      case 'X':
        return 16;
      case 'o':
      case 'O':
        return 8;
      case 'b':
      case 'B':
        return 2;
      default:
        return 0;
    }
  }

  /** Text as the canonical's Number() reads it: NaN where it is no number there. */
  public static double textnumber(String text) {
    int from = 0;
    int upto = text.length();
    while (from < upto && jsspace(text.charAt(from))) {
      from++;
    }
    while (from < upto && jsspace(text.charAt(upto - 1))) {
      upto--;
    }

    String literal = text.substring(from, upto);
    if (literal.isEmpty()) {
      return 0;
    }

    if (2 < literal.length() && '0' == literal.charAt(0) && 0 != radixof(literal.charAt(1))) {
      return radixed(literal.substring(2), radixof(literal.charAt(1)));
    }

    double sign = '-' == literal.charAt(0) ? -1 : 1;
    if ('-' == literal.charAt(0) || '+' == literal.charAt(0)) {
      literal = literal.substring(1);
    }

    if ("Infinity".equals(literal)) {
      return sign * Double.POSITIVE_INFINITY;
    }

    return decimal(literal) ? sign * Double.parseDouble(literal) : Double.NaN;
  }

  /**
   * When a logged-in token must be renewed, from its expiry in seconds
   * (a JSON number, or a string as Azure IMDS sends it, read as the
   * canonical's Number() reads it): now + max(seconds - 60, 1). A missing
   * or zero expiry means never renew, and so does a time past the clock.
   */
  public static long renewtime(Object expires) {
    double seconds = 0;
    if (expires instanceof Number) {
      seconds = ((Number) expires).doubleValue();
    } else if (expires instanceof String) {
      seconds = textnumber((String) expires);
    }

    if (!(0 < seconds)) {
      return Long.MAX_VALUE;
    }

    // The cast holds a wait past a long at the largest long.
    long now = System.currentTimeMillis();
    long wait = (long) (Math.max(seconds - 60, 1) * 1000);

    return Long.MAX_VALUE - now < wait ? Long.MAX_VALUE : now + wait;
  }

  /** An address with any trailing slash removed. */
  public static String trimslash(String text) {
    return text.endsWith("/") ? text.substring(0, text.length() - 1) : text;
  }
}
