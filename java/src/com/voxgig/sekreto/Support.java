// How a provider kind becomes a voxgig/plugin definition, and the few
// helpers both halves of the split need.
//
// This is the whole bridge between the two libraries. A definition's
// `name` is the `kind` a spec names; its `define` reads the spec as
// `inst.options()`, builds the provider, and exports it under
// PROVIDER_EXPORT. Every built-in and every plugin is made this way, so
// a custom provider kind is one call.
//
// A port of typescript/src/provider/support.ts, which is canonical.

package com.voxgig.sekreto;

import com.voxgig.sekreto.Sekreto.SekretoError;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;
import java.util.Map;
import java.util.TreeMap;
import voxgig.plugin.Definition;
import voxgig.plugin.PluginException;

public final class Support {

  private Support() {}

  /**
   * The export key under which a provider definition publishes the
   * provider it built. `Sekreto` reads `<ref>/provider` off the host.
   */
  public static final String PROVIDER_EXPORT = "provider";

  /**
   * The voxgig/plugin error code a SekretoError travels under when it is
   * raised inside a definition's `define`.
   *
   * <p>plugin wraps a code-less error raised by a callback as
   * `plugin_define_failed`, and keeps one that already carries a code. A
   * provider that refuses its own configuration - `kv: 3`, a missing
   * project - raises a SekretoError, and the spec pins that message byte
   * for byte, so it must come back out of the host exactly as it went in.
   * `providerplugin` gives it this code on the way in; `Sekreto` turns it
   * back into a SekretoError on the way out. Nowhere else catches and
   * rewraps.
   */
  public static final String ERROR_CODE = "sekreto_error";

  /** Builds one provider from its declarative spec. */
  public interface Make {
    Provider make(Map<String, Object> spec);
  }

  /**
   * A provider kind, as a voxgig/plugin definition.
   *
   * <p>Nothing runs at `activate`: a provider opens nothing until its
   * first lookup, so there is nothing to capture - one that does hold a
   * resource acquires it there and lets the instance scope unwind it.
   *
   * <pre>
   *   Definition mystore = Support.providerplugin(
   *       "mystore", spec -&gt; new MyStore(Support.text(spec.get("addr"))));
   * </pre>
   */
  public static Definition providerplugin(String kind, Make make) {
    Definition definition = new Definition(kind);

    definition.define = inst -> {
      Map<String, Object> spec = map(inst.options());
      Provider provider;
      try {
        provider = make.make(null == spec ? new TreeMap<>() : spec);
      } catch (SekretoError err) {
        Map<String, Object> details = new TreeMap<>();
        details.put("ref", inst.ref);
        details.put("cause", err.getMessage());
        throw new PluginException(ERROR_CODE, err.getMessage(), details);
      }
      inst.export(PROVIDER_EXPORT, provider);
    };

    return definition;
  }

  /** A spec field as text, or null when it is not there. */
  /** A spec's `refuse`, or null when it holds none. */
  public static Refuse refuse(Object value) {
    return value instanceof Refuse ? (Refuse) value : null;
  }

  /** Internal: the value of a hex digit, or 16 for a character that is none. */
  public static int hexdigit(char ch) {
    if ('0' <= ch && ch <= '9') {
      return ch - '0';
    }
    if ('a' <= ch && ch <= 'f') {
      return ch - 'a' + 10;
    }
    if ('A' <= ch && ch <= 'F') {
      return ch - 'A' + 10;
    }
    return 16;
  }

  public static String text(Object value) {
    return null == value ? null : String.valueOf(value);
  }

  /** A spec field as text, or the fallback when it is not there. */
  public static String textor(Object value, String fallback) {
    return null == value ? fallback : String.valueOf(value);
  }

  /** A spec field as a map, or null when it is not one. */
  @SuppressWarnings("unchecked")
  public static Map<String, Object> map(Object value) {
    return value instanceof Map ? (Map<String, Object>) value : null;
  }

  /**
   * An environment variable as UTF-8 text, or null when it is not set.
   * Internal: the kinds and this port's own tool read the environment
   * through it, and it is no part of the API.
   *
   * <p>The JVM decodes the environment by the locale, and with none it
   * loses every character past ASCII. Where it did not decode by UTF-8,
   * the bytes come from the record the system keeps of the environment
   * the process began with, which Linux has. That record stands for the
   * JVM's own reading only where the two agree, and any doubt leaves the
   * JVM's answer as it is.
   */
  public static String envtext(String name) {
    String held = System.getenv(name);

    try {
      String jnu = System.getProperty("sun.jnu.encoding");
      if (null == jnu || "UTF-8".equalsIgnoreCase(jnu) || "UTF8".equalsIgnoreCase(jnu)) {
        return held;
      }

      byte[] want = name.getBytes(StandardCharsets.UTF_8);
      if (!name.equals(new String(want, StandardCharsets.UTF_8))) {
        return held;
      }

      byte[] value = envvalue(Files.readAllBytes(Paths.get("/proc/self/environ")), want);
      if (null == value) {
        return held;
      }

      Charset read = Charset.forName(jnu);
      String asname = new String(want, read);
      String asvalue = new String(value, read);
      for (Map.Entry<String, String> entry : System.getenv().entrySet()) {
        if (asname.equals(entry.getKey()) && asvalue.equals(entry.getValue())) {
          return new String(value, StandardCharsets.UTF_8);
        }
      }

      return held;
    } catch (IOException | RuntimeException err) {
      return held;
    }
  }

  /** The bytes of the first variable of this name, or null for none. */
  private static byte[] envvalue(byte[] began, byte[] want) {
    int at = 0;
    while (at < began.length) {
      int end = at;
      while (end < began.length && 0 != began[end]) {
        end++;
      }

      int eq = at;
      while (eq < end && '=' != began[eq]) {
        eq++;
      }

      if (eq < end && eq - at == want.length
          && Arrays.equals(Arrays.copyOfRange(began, at, eq), want)) {
        return Arrays.copyOfRange(began, eq + 1, end);
      }

      at = end + 1;
    }

    return null;
  }

  /**
   * The path of the file that `text` names, with `suffix` on its last name.
   * Internal, as `envtext` is.
   *
   * <p>A name is UTF-8 whatever the locale. The JVM writes one by the
   * locale, and so misses the file or refuses the name. Only a URI gives it
   * the bytes of a name.
   */
  public static Path pathof(String text, String suffix) {
    return ownname(text) ? Paths.get(text + suffix) : rawpath(text + suffix);
  }

  public static Path pathof(String text) {
    return pathof(text, "");
  }

  /**
   * Is a name to be written as the JVM writes it? It is where that is UTF-8
   * too, and where the file of that name is there and the UTF-8 one is not.
   */
  public static boolean ownname(String text) {
    byte[] raw = text.getBytes(StandardCharsets.UTF_8);
    if (StandardCharsets.UTF_8.equals(written())
        || raw.length == text.length()
        || !text.equals(new String(raw, StandardCharsets.UTF_8))) {
      return true;
    }

    try {
      Path own = Paths.get(text);
      return missing(rawpath(text)) && !missing(own);
    } catch (InvalidPathException err) {
      return false;
    }
  }

  /**
   * The encoding in which the JVM writes a name for the system. UTF-8 stands
   * for a system whose names are no bytes as well.
   */
  public static Charset written() {
    if ('/' != java.io.File.separatorChar) {
      return StandardCharsets.UTF_8;
    }
    try {
      return Charset.forName(System.getProperty("sun.jnu.encoding"));
    } catch (IllegalArgumentException err) {
      return StandardCharsets.UTF_8;
    }
  }

  private static Path rawpath(String text) {
    boolean rooted = text.startsWith("/");
    StringBuilder uri = new StringBuilder(rooted ? "file://" : "file:///");
    for (byte one : text.getBytes(StandardCharsets.UTF_8)) {
      uri.append('/' == one ? "/" : String.format("%%%02X", one));
    }
    Path path = Paths.get(URI.create(uri.toString()));

    return rooted ? path : path.subpath(0, path.getNameCount());
  }

  private static boolean missing(Path path) {
    try {
      Files.readAttributes(path, BasicFileAttributes.class);
      return false;
    } catch (NoSuchFileException err) {
      return true;
    } catch (IOException err) {
      return Builtins.absent(path);
    }
  }
}
