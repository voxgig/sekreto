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

  private static final class Reader {
    private final String text;
    private int at;

    Reader(String text) {
      this.text = text;
    }

    void skip() {
      while (at < text.length() && Character.isWhitespace(text.charAt(at))) {
        at++;
      }
    }

    char peek() {
      return at < text.length() ? text.charAt(at) : '\0';
    }

    boolean done() {
      return at >= text.length();
    }

    Object value() {
      skip();

      if (done()) {
        return null;
      }

      char head = peek();

      if ('{' == head) {
        return object();
      }
      if ('[' == head) {
        return array();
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

    Map<String, Object> object() {
      Map<String, Object> out = new LinkedHashMap<>();
      at++; // {
      skip();

      if ('}' == peek()) {
        at++;
        return out;
      }

      while (!done()) {
        skip();
        String key = string();
        skip();
        at++; // :
        out.put(key, value());
        skip();

        if (',' == peek()) {
          at++;
          continue;
        }

        at++; // }
        break;
      }

      return out;
    }

    List<Object> array() {
      List<Object> out = new ArrayList<>();
      at++; // [
      skip();

      if (']' == peek()) {
        at++;
        return out;
      }

      while (!done()) {
        out.add(value());
        skip();

        if (',' == peek()) {
          at++;
          continue;
        }

        at++; // ]
        break;
      }

      return out;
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
      at++; // opening quote

      while (at < text.length()) {
        char head = text.charAt(at++);

        if ('"' == head) {
          break;
        }

        if ('\\' != head) {
          out.append(head);
          continue;
        }

        char next = text.charAt(at++);
        switch (next) {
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
            out.append(next);
        }
      }

      return out.toString();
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
      return new Reader(text).value();
    } catch (RuntimeException err) {
      return null;
    }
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
