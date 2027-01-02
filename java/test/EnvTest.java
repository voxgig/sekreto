// RUN: java -cp build/plugin:build/core:build/plugins:build/test EnvTest
//
// The environment is read as UTF-8 whatever the locale, and a path and a
// child's text are handed over as UTF-8.
//
// A JVM's environment is fixed when it starts, so each setting is a child
// JVM, started through `sh` with variables given as bytes, in a folder that
// test/paths.sh made. The child asks a store for each row and prints what
// came back as code points, and the ones this file expects are written out
// in it.
//
// Run with: make test

import com.voxgig.sekreto.Sekreto;
import com.voxgig.sekreto.Support;
import com.voxgig.sekreto.plugins.Minivault;
import com.voxgig.sekreto.plugins.Plugins;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

public final class EnvTest {

  private EnvTest() {}

  // The child's variables in order, a byte to a character: name, value.
  // A name another begins with comes after it, where a loose match shows.
  static final String[][] ENTRIES = {
    {"API_TOKEN_2", "second"},
    {"API_TOKEN", "tok-\u00c3\u00a9\u00e2\u0098\u0083\u00f0\u009f\u0098\u0080"},
    {"API", "short"},
    {"EQ_TOKEN", "a=b=="},
    {"EMPTY_TOKEN", ""},
    {"\u00c3\u0089_API_TOKEN", "named-\u00c3\u00a9"},
    {"BAD_FF", "tok-\u00ff"},
    {"BAD_CUT", "a\u00e2\u0098"},
  };

  // A label, the store's prefix, the secret's name, and the answer's code
  // points in hex, or `miss`. They are the canonical's in every setting.
  static final String[][] ROWS = {
    {"value", "", "api.token", "74 6F 6B 2D E9 2603 1F600"},
    {"longer", "", "api.token.2", "73 65 63 6F 6E 64"},
    {"shorter", "", "api", "73 68 6F 72 74"},
    {"equals", "", "eq.token", "61 3D 62 3D 3D"},
    {"empty", "", "empty.token", ""},
    {"name", "\u00c9_", "api.token", "6E 61 6D 65 64 2D E9"},
    {"unset", "", "api.toke", "miss"},
    {"badff", "", "bad.ff", "74 6F 6B 2D FFFD"},
    {"badcut", "", "bad.cut", "61 FFFD"},
  };

  // BIG_TOKEN is this many of `x` and then U+00E9. Linux takes no
  // variable of a megabyte, so the largest size that starts is the one
  // read, and the test says which.
  static final int[] BIGSIZES = {1048576, 100000};

  static final String[][] SETTINGS = {
    {"no locale", ""},
    {"LC_ALL=C", "LC_ALL=C"},
    {"LC_ALL=POSIX", "LC_ALL=POSIX"},
    {"LC_ALL=C.UTF-8", "LC_ALL=C.UTF-8"},
    {"LANG=C.UTF-8", "LANG=C.UTF-8"},
  };

  // A locale that is neither C nor UTF-8, where the machine has one.
  static final String[] OTHERS = {
    "en_US.ISO-8859-1", "de_DE.ISO-8859-1", "en_US.iso88591", "fr_FR.ISO-8859-1",
  };

  static int passcount = 0;
  static int failcount = 0;

  static String codepoints(String text) {
    if (null == text) {
      return "miss";
    }
    StringBuilder out = new StringBuilder();
    text.codePoints().forEach(point ->
        out.append(0 == out.length() ? "" : " ").append(Integer.toHexString(point).toUpperCase()));
    return out.toString();
  }

  static String ask(String prefix, String name) {
    Map<String, Object> spec = new LinkedHashMap<>();
    spec.put("kind", "env");
    if (!prefix.isEmpty()) {
      spec.put("prefix", prefix);
    }
    List<Object> chain = new ArrayList<>();
    chain.add(spec);
    return new Sekreto(new Sekreto.Options().providers(chain)).tryget(name);
  }

  // Names no variable has. The reader answers them as the JVM does.
  static final String[] ODD = {
    "", "EQ_TOKEN=a", "API_TOKEN=", "API_TOKEN\u0000", "API_TOKEN\ud800", "=", "API_TOKE",
  };

  // The folder's name, and what each store there answers in every setting.
  // The folder in `both` is there by its UTF-8 and by its Latin-1 name, and
  // the one in `latin1` by the latter alone, as a JVM writes it there.
  static final String NAME = "\u00e9\u2603";
  static final String[][] PATHS = {
    {"dotenv", "from-dotenv"},
    {"relative", "from-dotenv"},
    {"file", "from-file"},
    {"prefix", "from-prefix"},
    {"absent", "weaker"},
    {"both", "from-utf8"},
    {"latin1", "weaker"},
    {"jwt", "read"},
    {"vault", "fixture-token"},
    {"made", "from-made"},
    {"boru", NAME + ":api.token|" + NAME + "|" + NAME},
    {"secretspec", NAME + "|API_TOKEN|" + NAME},
  };

  // With a JVM that reads by ASCII there is no way to give a child more.
  static final String REFUSED = "sekreto: cannot run <dir>/" + NAME + "/%s: the JVM hands over"
      + " no text past ASCII in this locale (use a UTF-8 one)";

  // A weaker store is behind the one under test, so that a file taken for an
  // absent one shows.
  static String answer(Object... pairs) {
    Map<String, Object> spec = new LinkedHashMap<>();
    for (int at = 0; at < pairs.length; at += 2) {
      spec.put((String) pairs[at], pairs[at + 1]);
    }
    Map<String, Object> weaker = Map.of(
        "kind", "memory", "name", "weaker", "values", Map.of("API_TOKEN", "weaker"));
    return new Sekreto(new Sekreto.Options()
        .plugins(Plugins.ALL).providers(List.of(spec, weaker))).get("api.token");
  }

  static String path(String row, String dir) {
    String there = dir + "/" + NAME;
    switch (row) {
      case "dotenv":
        return answer("kind", "dotenv", "file", there + "/.env");
      case "relative":
        return answer("kind", "dotenv", "file", NAME + "/.env");
      case "file":
        return answer("kind", "file", "dir", there);
      case "prefix":
        return answer("kind", "file", "dir", dir + "/plain", "prefix", NAME + "_");
      case "absent":
        return answer("kind", "file", "dir", there + "/none");
      case "both":
        return answer("kind", "dotenv", "file", dir + "/\u00e9/.env");
      case "latin1":
        return answer("kind", "dotenv", "file", dir + "/\u00e8/.env");
      case "jwt":
        try {
          return answer("kind", "hashicorp", "addr", "http://127.0.0.1:1", "auth",
              Map.of("method", "kubernetes", "role", "r", "jwtfile", there + "/jwt"));
        } catch (Sekreto.SekretoError err) {
          // The file was read, and nothing listens there.
          return err.getMessage().startsWith("sekreto: cannot reach ") ? "read" : err.getMessage();
        }
      case "vault":
        return answer("kind", "minivault", "file", there + "/vault.skmv",
            "passphrase", "fixture-master");
      case "made":
        String file = there + "/" + NAME + ".skmv";
        Minivault.createvault(new Minivault.Options()
            .file(file).passphrase("made").iterations(1000)).set("api.token", "from-made");
        return answer("kind", "minivault", "file", file, "passphrase", "made");
      case "boru":
        return answer("kind", "boru", "command", there + "/boru", "namespace", NAME, "home", there);
      case "secretspec":
        return answer("kind", "secretspec", "command", there + "/secretspec", "file", there,
            "profile", NAME);
      default:
        throw new AssertionError(row);
    }
  }

  // What a child prints: the encoding the JVM took, a line a row, the big
  // value by its counts, and how many odd names the reader answers apart.
  static void child(String dir) {
    StringBuilder out = new StringBuilder();
    out.append("encoding\t").append(System.getProperty("sun.jnu.encoding")).append('\n');

    for (String[] row : ROWS) {
      String got;
      try {
        got = codepoints(ask(row[1], row[2]));
      } catch (RuntimeException err) {
        got = "raised " + err.getClass().getName();
      }
      out.append(row[0]).append('\t').append(got).append('\n');
    }

    String big = ask("", "big.token");
    if (null == big) {
      out.append("big\tmiss\n");
    } else {
      long count = big.codePoints().count();
      long plain = big.codePoints().filter(point -> 'x' == point).count();
      int last = big.isEmpty() ? -1 : big.codePointBefore(big.length());
      out.append("big\tn=").append(count).append(" x=").append(plain)
          .append(" last=").append(Integer.toHexString(last).toUpperCase()).append('\n');
    }

    int apart = 0;
    for (String odd : ODD) {
      apart += Objects.equals(Support.envtext(odd), System.getenv(odd)) ? 0 : 1;
    }
    out.append("odd\t").append(apart).append('\n');

    for (String[] row : PATHS) {
      String got;
      try {
        got = path(row[0], dir);
      } catch (RuntimeException err) {
        got = String.valueOf(err.getMessage()).replace(dir, "<dir>");
      }
      out.append(row[0]).append('\t').append(codepoints(got)).append('\n');
    }

    System.out.write(out.toString().getBytes(StandardCharsets.US_ASCII), 0, out.length());
    System.out.flush();
  }

  static String octal(String bytes) {
    StringBuilder out = new StringBuilder();
    for (int at = 0; at < bytes.length(); at++) {
      String digits = Integer.toOctalString(bytes.charAt(at));
      out.append('\\').append("000".substring(digits.length())).append(digits);
    }
    return out.toString();
  }

  // The script is ASCII: `printf` makes each variable's bytes, so nothing
  // here passes through the parent's own encoding.
  static String script(String setting) {
    StringBuilder out = new StringBuilder("dir=$(mktemp -d) && sh \"$4\" make \"$dir\" && ");
    out.append("cd \"$dir\" && env -i \"PATH=$PATH\"");
    out.append(" ${LOCPATH:+\"LOCPATH=$LOCPATH\"}");
    if (!setting.isEmpty()) {
      out.append(' ').append(setting);
    }
    for (String[] entry : ENTRIES) {
      out.append(" \"$(printf '").append(octal(entry[0])).append('=')
          .append(octal(entry[1])).append("')\"");
    }
    out.append(" \"BIG_TOKEN=$(head -c \"$3\" /dev/zero | tr '\\0' x)$(printf '\\303\\251')\"");
    out.append(" \"$1\" -cp \"$2\" EnvTest child \"$dir\"; ended=$?");
    out.append("; sh \"$4\" look \"$dir\"; rm -rf \"$dir\"; exit $ended");
    return out.toString();
  }

  static byte[] drain(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] chunk = new byte[8192];
    for (int got = in.read(chunk); 0 <= got; got = in.read(chunk)) {
      out.write(chunk, 0, got);
    }
    return out.toByteArray();
  }

  /** A child's lines by label, or null where the system would not start it. */
  static Map<String, String> run(String setting, int bigsize) throws Exception {
    String java = System.getProperty("java.home") + "/bin/java";
    String classes = Arrays.stream(System.getProperty("java.class.path").split(File.pathSeparator))
        .map(one -> new File(one).getAbsolutePath()).collect(Collectors.joining(File.pathSeparator));
    Process child = new ProcessBuilder("sh", "-c", script(setting), "sh", java, classes,
        String.valueOf(bigsize), new File("../test/paths.sh").getAbsolutePath())
        .redirectErrorStream(true).start();
    child.getOutputStream().close();

    byte[] said;
    try {
      said = drain(child.getInputStream());
      if (!child.waitFor(120, TimeUnit.SECONDS)) {
        throw new AssertionError("the child did not end");
      }
    } finally {
      child.destroyForcibly();
    }

    String text = new String(said, StandardCharsets.UTF_8);
    if (126 == child.exitValue() && text.contains("too long")) {
      return null;
    }
    if (0 != child.exitValue()) {
      throw new AssertionError("the child ended with " + child.exitValue() + ": " + text);
    }

    Map<String, String> lines = new LinkedHashMap<>();
    for (String line : text.split("\n")) {
      int tab = line.indexOf('\t');
      if (0 < tab) {
        lines.put(line.substring(0, tab), line.substring(tab + 1));
      }
    }
    return lines;
  }

  static void same(String label, String got, String want) {
    if (!want.equals(got)) {
      throw new AssertionError(label + ": got " + got + ", want " + want);
    }
  }

  static int bigsize = 0;

  /** One setting: every row, whatever encoding the JVM took there. */
  static String check(String setting) throws Exception {
    Map<String, String> lines = null;
    for (int at = 0 == bigsize ? 0 : BIGSIZES.length; at < BIGSIZES.length && null == lines; at++) {
      lines = run(setting, BIGSIZES[at]);
      if (null == lines) {
        System.out.println("skip - a value of " + BIGSIZES[at]
            + " bytes: the system starts no process with a variable that long");
      } else {
        bigsize = BIGSIZES[at];
      }
    }
    if (null == lines) {
      lines = run(setting, bigsize);
    }
    if (null == lines) {
      throw new AssertionError("the system starts no child with a value of " + bigsize);
    }

    for (String[] row : ROWS) {
      same(row[0], lines.get(row[0]), row[3]);
    }
    same("big", lines.get("big"), "n=" + (bigsize + 1) + " x=" + bigsize + " last=E9");
    same("odd", lines.get("odd"), "0");

    String encoding = String.valueOf(lines.get("encoding"));
    for (String[] row : PATHS) {
      String want = row[1];
      if (ascii(encoding) && ("boru".equals(row[0]) || "secretspec".equals(row[0]))) {
        want = String.format(REFUSED, row[0]);
      }
      if (!ascii(encoding) && !utf8(encoding) && "latin1".equals(row[0])
          && lines.containsKey("latin1 there")) {
        want = "from-latin1";
      }
      same(row[0], lines.get(row[0]), codepoints(want));
    }
    same("the name of the vault made", lines.get("named"), "yes");

    return encoding;
  }

  static boolean utf8(String encoding) {
    return "UTF-8".equalsIgnoreCase(encoding) || "UTF8".equalsIgnoreCase(encoding);
  }

  static boolean ascii(String encoding) {
    return "ANSI_X3.4-1968".equals(encoding) || "US-ASCII".equalsIgnoreCase(encoding);
  }

  static void testcase(String name, String setting) {
    try {
      String encoding = check(setting);
      passcount++;
      System.out.println("ok   - " + name + " (the JVM read by " + encoding + ")");
      if (setting.contains("UTF-8") && !utf8(encoding)) {
        System.out.println("note - " + name
            + ": this machine has no such locale, so no JVM here read by UTF-8 for it");
      }
    } catch (Throwable err) {
      failcount++;
      System.out.println("FAIL - " + name);
      System.out.println("  " + err);
    }
  }

  public static void main(String[] args) throws Exception {
    if (0 < args.length && "child".equals(args[0])) {
      child(args[1]);
      return;
    }

    if (!new java.io.File("/bin/sh").exists()) {
      System.out.println("skip - the environment by locale: no sh here to start a child with");
      return;
    }

    for (String[] setting : SETTINGS) {
      testcase(setting[0], setting[1]);
    }

    // The first of these the machine has, by trying each.
    String had = null;
    for (int at = 0; at < OTHERS.length && null == had; at++) {
      String encoding;
      try {
        encoding = check("LC_ALL=" + OTHERS[at]);
      } catch (Throwable err) {
        failcount++;
        System.out.println("FAIL - LC_ALL=" + OTHERS[at]);
        System.out.println("  " + err);
        continue;
      }
      if (!utf8(encoding) && !ascii(encoding)) {
        had = OTHERS[at];
        passcount++;
        System.out.println("ok   - LC_ALL=" + had + " (the JVM read by " + encoding + ")");
      }
    }
    if (null == had) {
      System.out.println("skip - a locale that is neither C nor UTF-8: this machine has none of "
          + String.join(", ", OTHERS));
    }

    System.out.println();
    System.out.println(passcount + " passed, " + failcount + " failed");
    if (0 < failcount) {
      System.exit(1);
    }
  }
}
