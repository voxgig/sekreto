// Minimal JSON support for sekreto.
//
// sekreto adds no third-party dependencies, so it carries just enough JSON
// to read a vault's answer and write the CLI's own line of output. It is
// deliberately not a general-purpose library.
//
// Parses into plain Java values:
//   object  -> LinkedHashMap<String,Object> (insertion ordered)
//   array   -> ArrayList<Object>
//   string  -> String
//   number  -> Double
//   boolean -> Boolean
//   null    -> null

package com.voxgig.sekreto;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

public final class Json {

  private Json() {}

  // JSON's own grammar for a number. Double.valueOf reads more: "+1", "01",
  // "1.", ".5", "NaN" and "1d".
  private static final Pattern NUMBER = Pattern.compile("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?");

  private static final Pattern NULL = Pattern.compile("[ \t\n\r]*null[ \t\n\r]*");

  // How many lists and objects may stand one in another. A store's answer
  // arrives before any trust check, and one without end overflows the stack.
  private static final int MAXDEPTH = 128;

  // Each step throws where the text is not JSON, and reading past its end
  // throws as well.
  private static final class Reader {
    private final String text;
    private int at;

    Reader(String text) {
      this.text = text;
    }

    void skip() {
      while (at < text.length() && 0 <= " \t\n\r".indexOf(text.charAt(at))) {
        at++;
      }
    }

    char peek() {
      return text.charAt(at);
    }

    void take(char want) {
      if (want != text.charAt(at)) {
        throw new IllegalArgumentException("not JSON");
      }
      at++;
    }

    boolean done() {
      return at >= text.length();
    }

    Object value(int depth) {
      skip();
      char head = peek();

      if (MAXDEPTH == depth && ('{' == head || '[' == head)) {
        throw new IllegalArgumentException("too deep");
      }
      if ('{' == head) {
        return object(depth + 1);
      }
      if ('[' == head) {
        return array(depth + 1);
      }
      if ('"' == head) {
        return string();
      }
      if (text.startsWith("true", at)) {
        at += 4;
        return Boolean.TRUE;
      }
      if (text.startsWith("false", at)) {
        at += 5;
        return Boolean.FALSE;
      }
      if (text.startsWith("null", at)) {
        at += 4;
        return null;
      }

      return number();
    }

    Map<String, Object> object(int depth) {
      Map<String, Object> out = new LinkedHashMap<>();
      at++; // {
      skip();

      if ('}' == peek()) {
        at++;
        return out;
      }

      while (true) {
        skip();
        String key = string();
        skip();
        take(':');
        out.put(key, value(depth));
        skip();

        if (',' == peek()) {
          at++;
          continue;
        }

        take('}');
        return out;
      }
    }

    List<Object> array(int depth) {
      List<Object> out = new ArrayList<>();
      at++; // [
      skip();

      if (']' == peek()) {
        at++;
        return out;
      }

      while (true) {
        out.add(value(depth));
        skip();

        if (',' == peek()) {
          at++;
          continue;
        }

        take(']');
        return out;
      }
    }

    // Four hex digits and nothing else: Integer.parseInt takes a sign, and
    // the digits of every script.
    int hex4() {
      int value = 0;
      for (int step = 0; step < 4; step++) {
        int digit = Support.hexdigit(text.charAt(at + step));
        if (16 == digit) {
          throw new NumberFormatException("escape");
        }
        value = value * 16 + digit;
      }

      return value;
    }

    String string() {
      StringBuilder out = new StringBuilder();
      take('"');

      while (true) {
        char head = text.charAt(at++);

        if ('"' == head) {
          return out.toString();
        }

        if (0x20 > head) {
          throw new IllegalArgumentException("control character");
        }

        if ('\\' != head) {
          out.append(head);
          continue;
        }

        char next = text.charAt(at++);
        switch (next) {
          case '"':
          case '\\':
          case '/':
            out.append(next);
            break;
          case 'n':
            out.append('\n');
            break;
          case 'r':
            out.append('\r');
            break;
          case 't':
            out.append('\t');
            break;
          case 'b':
            out.append('\b');
            break;
          case 'f':
            out.append('\f');
            break;
          case 'u':
            out.append((char) hex4());
            at += 4;
            break;
          default:
            throw new IllegalArgumentException("escape");
        }
      }
    }

    Double number() {
      int start = at;

      while (at < text.length() && 0 > "]},\n\r\t ".indexOf(text.charAt(at))) {
        at++;
      }

      String span = text.substring(start, at);

      if (!NUMBER.matcher(span).matches()) {
        throw new NumberFormatException(span);
      }

      return Double.valueOf(span);
    }
  }

  /** Parse JSON text, answering null for anything unreadable. */
  public static Object parse(String text) {
    if (null == text || text.isEmpty()) {
      return null;
    }

    try {
      Reader reader = new Reader(text);
      Object value = reader.value(0);
      reader.skip();
      return reader.done() ? value : null;
    } catch (RuntimeException err) {
      return null;
    }
  }

  /**
   * Whether a text is the JSON null, which {@link #parse} answers as it
   * does text that is not JSON.
   */
  public static boolean isnull(String text) {
    return NULL.matcher(text).matches();
  }

  /** Render a value as compact JSON. */
  public static String stringify(Object value) {
    StringBuilder out = new StringBuilder();
    write(value, out);
    return out.toString();
  }

  private static void write(Object value, StringBuilder out) {
    if (null == value) {
      out.append("null");
      return;
    }

    if (value instanceof String) {
      quote((String) value, out);
      return;
    }

    if (value instanceof Boolean || value instanceof Number) {
      out.append(String.valueOf(value));
      return;
    }

    if (value instanceof Map) {
      out.append('{');
      boolean first = true;
      for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
        if (!first) {
          out.append(',');
        }
        first = false;
        quote(String.valueOf(entry.getKey()), out);
        out.append(':');
        write(entry.getValue(), out);
      }
      out.append('}');
      return;
    }

    if (value instanceof List) {
      out.append('[');
      boolean first = true;
      for (Object item : (List<?>) value) {
        if (!first) {
          out.append(',');
        }
        first = false;
        write(item, out);
      }
      out.append(']');
      return;
    }

    quote(String.valueOf(value), out);
  }

  private static void quote(String text, StringBuilder out) {
    out.append('"');

    for (int index = 0; index < text.length(); index++) {
      char head = text.charAt(index);
      switch (head) {
        case '"':
          out.append("\\\"");
          break;
        case '\\':
          out.append("\\\\");
          break;
        case '\n':
          out.append("\\n");
          break;
        case '\r':
          out.append("\\r");
          break;
        case '\t':
          out.append("\\t");
          break;
        default:
          if (0x20 > head) {
            out.append(String.format("\\u%04x", (int) head));
          } else {
            out.append(head);
          }
      }
    }

    out.append('"');
  }
}
