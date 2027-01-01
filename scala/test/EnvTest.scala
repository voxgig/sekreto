// The environment is read as UTF-8 whatever the locale.
//
// A JVM's environment is fixed when it starts, so each setting is a child
// JVM, started through `sh` with variables given as bytes. The child asks
// an `env` store for each row and prints what came back as code points,
// and the ones this file expects are written out in it.
//
// Run with: make test

import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

import com.voxgig.sekreto.ProviderSpec
import com.voxgig.sekreto.Providers
import com.voxgig.sekreto.sekreto

object EnvTest:

  // The child's variables in order, a byte to a character: name, value.
  // A name another begins with comes after it, where a loose match shows.
  private val ENTRIES = List(
    "API_TOKEN_2" -> "second",
    "API_TOKEN" -> "tok-\u00c3\u00a9\u00e2\u0098\u0083\u00f0\u009f\u0098\u0080",
    "API" -> "short",
    "EQ_TOKEN" -> "a=b==",
    "EMPTY_TOKEN" -> "",
    "\u00c3\u0089_API_TOKEN" -> "named-\u00c3\u00a9",
    "BAD_FF" -> "tok-\u00ff",
    "BAD_CUT" -> "a\u00e2\u0098",
  )

  private case class Row(label: String, prefix: String, name: String, want: String)

  // The answer's code points in hex, or `miss`. They are the canonical's in
  // every setting.
  private val ROWS = List(
    Row("value", "", "api.token", "74 6F 6B 2D E9 2603 1F600"),
    Row("longer", "", "api.token.2", "73 65 63 6F 6E 64"),
    Row("shorter", "", "api", "73 68 6F 72 74"),
    Row("equals", "", "eq.token", "61 3D 62 3D 3D"),
    Row("empty", "", "empty.token", ""),
    Row("name", "\u00c9_", "api.token", "6E 61 6D 65 64 2D E9"),
    Row("unset", "", "api.toke", "miss"),
    Row("badff", "", "bad.ff", "74 6F 6B 2D FFFD"),
    Row("badcut", "", "bad.cut", "61 FFFD"),
  )

  // Names no variable has. The reader answers them as the JVM does.
  private val ODD = List(
    "", "EQ_TOKEN=a", "API_TOKEN=", "API_TOKEN\u0000", "API_TOKEN\ud800", "=", "API_TOKE",
  )

  // BIG_TOKEN is this many of `x` and then U+00E9. Linux takes no variable
  // of a megabyte, so the largest size that starts is the one read, and the
  // test says which.
  private val BIGSIZES = List(1048576, 100000)

  private val SETTINGS = List(
    "no locale" -> "",
    "LC_ALL=C" -> "LC_ALL=C",
    "LC_ALL=POSIX" -> "LC_ALL=POSIX",
    "LC_ALL=C.UTF-8" -> "LC_ALL=C.UTF-8",
    "LANG=C.UTF-8" -> "LANG=C.UTF-8",
  )

  // A locale that is neither C nor UTF-8, where the machine has one.
  private val OTHERS = List(
    "en_US.ISO-8859-1", "de_DE.ISO-8859-1", "en_US.iso88591", "fr_FR.ISO-8859-1",
  )

  private var passcount = 0
  private var failcount = 0
  private var bigsize = 0

  private class Failed(message: String) extends RuntimeException(message)

  private def codepoints(text: Option[String]): String = text match
    case None => "miss"
    case Some(held) =>
      held.codePoints().toArray.map(point => Integer.toHexString(point).toUpperCase).mkString(" ")

  private def ask(prefix: String, name: String): Option[String] =
    sekreto(List(ProviderSpec(kind = "env", prefix = Some(prefix).filter(_.nonEmpty))))
      .tryget(name)

  // What a child prints: the encoding the JVM took, a line a row, the big
  // value by its counts, and how many odd names the reader answers apart.
  private def child(): Unit =
    val out = StringBuilder()
    out.append("encoding\t").append(System.getProperty("sun.jnu.encoding")).append('\n')

    for row <- ROWS do
      val got =
        try codepoints(ask(row.prefix, row.name))
        catch case err: RuntimeException => "raised " + err.getClass.getName
      out.append(row.label).append('\t').append(got).append('\n')

    ask("", "big.token") match
      case None => out.append("big\tmiss\n")
      case Some(big) =>
        val count = big.codePointCount(0, big.length)
        val plain = big.count('x' == _)
        val last = if big.isEmpty then -1 else big.codePointBefore(big.length)
        out.append(s"big\tn=$count x=$plain last=${Integer.toHexString(last).toUpperCase}\n")

    val apart = ODD.count(odd => Providers.getenv(odd) != Option(System.getenv(odd)))
    out.append(s"odd\t$apart\n")

    System.out.write(out.toString.getBytes(StandardCharsets.US_ASCII))
    System.out.flush()

  private def octal(bytes: String): String =
    bytes.map(byte => "\\" + ("000" + Integer.toOctalString(byte.toInt)).takeRight(3)).mkString

  // The script is ASCII: `printf` makes each variable's bytes, so nothing
  // here passes through the parent's own encoding.
  private def script(setting: String): String =
    val out = StringBuilder("exec env -i \"PATH=$PATH\" ${LOCPATH:+\"LOCPATH=$LOCPATH\"}")
    if setting.nonEmpty then out.append(' ').append(setting)
    for (name, value) <- ENTRIES do
      out.append(" \"$(printf '" + octal(name) + "=" + octal(value) + "')\"")
    out.append(" \"BIG_TOKEN=$(head -c \"$3\" /dev/zero | tr '\\0' x)$(printf '\\303\\251')\"")
    out.append(" \"$1\" -cp \"$2\" EnvTest child")
    out.toString

  /** A child's lines by label, or None where the system would not start it. */
  private def run(setting: String, size: Int): Option[Map[String, String]] =
    val java = System.getProperty("java.home") + "/bin/java"
    val child = ProcessBuilder(
      "sh", "-c", script(setting), "sh", java, System.getProperty("java.class.path"),
      size.toString,
    ).redirectErrorStream(true).start()
    child.getOutputStream.close()

    val text =
      try
        val said = String(child.getInputStream.readAllBytes(), StandardCharsets.UTF_8)
        if !child.waitFor(120, TimeUnit.SECONDS) then throw Failed("the child did not end")
        said
      finally child.destroyForcibly()

    if 126 == child.exitValue() && text.contains("too long") then None
    else if 0 != child.exitValue() then
      throw Failed(s"the child ended with ${child.exitValue()}: $text")
    else
      Some(
        text.split("\n").toList
          .map(line => (line, line.indexOf('\t')))
          .collect:
            case (line, tab) if 0 < tab => line.substring(0, tab) -> line.substring(tab + 1)
          .toMap
      )

  private def same(label: String, got: Option[String], want: String): Unit =
    if !got.contains(want) then throw Failed(s"$label: got ${got.getOrElse("no line")}, want $want")

  /** One setting: every row, whatever encoding the JVM took there. */
  private def check(setting: String): String =
    var lines: Option[Map[String, String]] = None
    if 0 == bigsize then
      for size <- BIGSIZES if lines.isEmpty do
        lines = run(setting, size)
        if lines.isEmpty then
          println(
            s"skip - a value of $size bytes: " +
              "the system starts no process with a variable that long"
          )
        else bigsize = size
    else lines = run(setting, bigsize)

    val said = lines.getOrElse(throw Failed(s"the system starts no child with a value of $bigsize"))

    for row <- ROWS do same(row.label, said.get(row.label), row.want)
    same("big", said.get("big"), s"n=${bigsize + 1} x=$bigsize last=E9")
    same("odd", said.get("odd"), "0")

    said.getOrElse("encoding", "null")

  private def utf8(encoding: String): Boolean =
    encoding.equalsIgnoreCase("UTF-8") || encoding.equalsIgnoreCase("UTF8")

  private def ascii(encoding: String): Boolean =
    "ANSI_X3.4-1968" == encoding || encoding.equalsIgnoreCase("US-ASCII")

  private def testcase(name: String, setting: String): Unit =
    try
      val encoding = check(setting)
      passcount += 1
      println(s"ok   - $name (the JVM read by $encoding)")
      if setting.contains("UTF-8") && !utf8(encoding) then
        println(
          s"note - $name: this machine has no such locale, " +
            "so no JVM here read by UTF-8 for it"
        )
    catch
      case err: Throwable =>
        failcount += 1
        println(s"FAIL - $name")
        println("       " + Option(err.getMessage).getOrElse(err.toString))

  def main(args: Array[String]): Unit =
    if args.nonEmpty && "child" == args(0) then child()
    else if !File("/bin/sh").exists() then
      println("skip - the environment by locale: no sh here to start a child with")
    else
      for (name, setting) <- SETTINGS do testcase(name, setting)

      // The first of these the machine has, by trying each.
      var had: Option[String] = None
      for other <- OTHERS if had.isEmpty do
        try
          val encoding = check(s"LC_ALL=$other")
          if !utf8(encoding) && !ascii(encoding) then
            had = Some(other)
            passcount += 1
            println(s"ok   - LC_ALL=$other (the JVM read by $encoding)")
        catch
          case err: Throwable =>
            failcount += 1
            println(s"FAIL - LC_ALL=$other")
            println("       " + Option(err.getMessage).getOrElse(err.toString))

      if had.isEmpty then
        println(
          "skip - a locale that is neither C nor UTF-8: this machine has none of " +
            OTHERS.mkString(", ")
        )

      println()
      println(s"$passcount passed, $failcount failed")
      if 0 < failcount then sys.exit(1)
