// The environment is read as UTF-8 whatever the locale.
//
// A JVM's environment is fixed when it starts, so each setting is a child
// JVM, started through `sh` with variables given as bytes. The child asks
// an `env` store for each row and prints what came back as code points,
// and the ones this file expects are written out in it.
//
// Run with: make test

@file:JvmName("EnvTest")

import com.voxgig.sekreto.ProviderSpec
import com.voxgig.sekreto.Providers
import com.voxgig.sekreto.sekreto
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

// The child's variables in order, a byte to a character: name, value.
// A name another begins with comes after it, where a loose match shows.
private val ENTRIES = listOf(
    "API_TOKEN_2" to "second",
    "API_TOKEN" to "tok-\u00c3\u00a9\u00e2\u0098\u0083\u00f0\u009f\u0098\u0080",
    "API" to "short",
    "EQ_TOKEN" to "a=b==",
    "EMPTY_TOKEN" to "",
    "\u00c3\u0089_API_TOKEN" to "named-\u00c3\u00a9",
    "BAD_FF" to "tok-\u00ff",
    "BAD_CUT" to "a\u00e2\u0098",
)

private class Row(val label: String, val prefix: String, val name: String, val want: String)

// The answer's code points in hex, or `miss`. They are the canonical's in
// every setting.
private val ROWS = listOf(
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
private val ODD = listOf(
    "", "EQ_TOKEN=a", "API_TOKEN=", "API_TOKEN\u0000", "API_TOKEN\ud800", "=", "API_TOKE",
)

// BIG_TOKEN is this many of `x` and then U+00E9. Linux takes no variable
// of a megabyte, so the largest size that starts is the one read, and the
// test says which.
private val BIGSIZES = listOf(1048576, 100000)

private val SETTINGS = listOf(
    "no locale" to "",
    "LC_ALL=C" to "LC_ALL=C",
    "LC_ALL=POSIX" to "LC_ALL=POSIX",
    "LC_ALL=C.UTF-8" to "LC_ALL=C.UTF-8",
    "LANG=C.UTF-8" to "LANG=C.UTF-8",
)

// A locale that is neither C nor UTF-8, where the machine has one.
private val OTHERS = listOf(
    "en_US.ISO-8859-1", "de_DE.ISO-8859-1", "en_US.iso88591", "fr_FR.ISO-8859-1",
)

private var passcount = 0
private var failcount = 0
private var bigsize = 0

private class Failed(message: String) : RuntimeException(message)

private fun codepoints(text: String?): String {
    if (null == text) {
        return "miss"
    }
    val out = ArrayList<String>()
    var at = 0
    while (at < text.length) {
        val point = text.codePointAt(at)
        out.add(Integer.toHexString(point).uppercase())
        at += Character.charCount(point)
    }
    return out.joinToString(" ")
}

private fun ask(prefix: String, name: String): String? {
    val spec = ProviderSpec(kind = "env", prefix = if (prefix.isEmpty()) null else prefix)
    return sekreto(listOf(spec)).tryget(name)
}

// What a child prints: the encoding the JVM took, a line a row, the big
// value by its counts, and how many odd names the reader answers apart.
private fun child() {
    val out = StringBuilder()
    out.append("encoding\t").append(System.getProperty("sun.jnu.encoding")).append('\n')

    for (row in ROWS) {
        val got = try {
            codepoints(ask(row.prefix, row.name))
        } catch (err: RuntimeException) {
            "raised " + err.javaClass.name
        }
        out.append(row.label).append('\t').append(got).append('\n')
    }

    val big = ask("", "big.token")
    if (null == big) {
        out.append("big\tmiss\n")
    } else {
        val count = big.codePointCount(0, big.length)
        val plain = big.count { 'x' == it }
        val last = if (big.isEmpty()) -1 else big.codePointBefore(big.length)
        out.append("big\tn=$count x=$plain last=" + Integer.toHexString(last).uppercase() + "\n")
    }

    val apart = ODD.count { Providers.envtext(it) != System.getenv(it) }
    out.append("odd\t$apart\n")

    System.out.write(out.toString().toByteArray(StandardCharsets.US_ASCII))
    System.out.flush()
}

private fun octal(bytes: String): String =
    bytes.map { "\\" + Integer.toOctalString(it.code).padStart(3, '0') }.joinToString("")

// The script is ASCII: `printf` makes each variable's bytes, so nothing
// here passes through the parent's own encoding.
private fun script(setting: String): String {
    val out = StringBuilder("exec env -i \"PATH=\$PATH\" \${LOCPATH:+\"LOCPATH=\$LOCPATH\"}")
    if (setting.isNotEmpty()) {
        out.append(' ').append(setting)
    }
    for ((name, value) in ENTRIES) {
        out.append(" \"\$(printf '" + octal(name) + "=" + octal(value) + "')\"")
    }
    out.append(" \"BIG_TOKEN=\$(head -c \"\$3\" /dev/zero | tr '\\0' x)\$(printf '\\303\\251')\"")
    out.append(" \"\$1\" -cp \"\$2\" EnvTest child")
    return out.toString()
}

/** A child's lines by label, or null where the system would not start it. */
private fun run(setting: String, size: Int): Map<String, String>? {
    val java = System.getProperty("java.home") + "/bin/java"
    val child = ProcessBuilder(
        "sh", "-c", script(setting), "sh", java, System.getProperty("java.class.path"),
        size.toString(),
    ).redirectErrorStream(true).start()
    child.outputStream.close()

    val text: String
    try {
        text = String(child.inputStream.readBytes(), StandardCharsets.UTF_8)
        if (!child.waitFor(120, TimeUnit.SECONDS)) {
            throw Failed("the child did not end")
        }
    } finally {
        child.destroyForcibly()
    }

    if (126 == child.exitValue() && text.contains("too long")) {
        return null
    }
    if (0 != child.exitValue()) {
        throw Failed("the child ended with ${child.exitValue()}: $text")
    }

    val lines = LinkedHashMap<String, String>()
    for (line in text.split("\n")) {
        val tab = line.indexOf('\t')
        if (0 < tab) {
            lines[line.substring(0, tab)] = line.substring(tab + 1)
        }
    }
    return lines
}

private fun same(label: String, got: String?, want: String) {
    if (want != got) {
        throw Failed("$label: got $got, want $want")
    }
}

/** One setting: every row, whatever encoding the JVM took there. */
private fun check(setting: String): String {
    var lines: Map<String, String>? = null
    if (0 == bigsize) {
        for (size in BIGSIZES) {
            lines = run(setting, size)
            if (null != lines) {
                bigsize = size
                break
            }
            println(
                "skip - a value of $size bytes: " +
                    "the system starts no process with a variable that long",
            )
        }
    } else {
        lines = run(setting, bigsize)
    }
    if (null == lines) {
        throw Failed("the system starts no child with a value of $bigsize")
    }

    for (row in ROWS) {
        same(row.label, lines[row.label], row.want)
    }
    same("big", lines["big"], "n=${bigsize + 1} x=$bigsize last=E9")
    same("odd", lines["odd"], "0")

    return lines["encoding"].toString()
}

private fun utf8(encoding: String): Boolean =
    encoding.equals("UTF-8", true) || encoding.equals("UTF8", true)

private fun ascii(encoding: String): Boolean =
    "ANSI_X3.4-1968" == encoding || encoding.equals("US-ASCII", true)

private fun testcase(name: String, setting: String) {
    try {
        val encoding = check(setting)
        passcount++
        println("ok   - $name (the JVM read by $encoding)")
        if (setting.contains("UTF-8") && !utf8(encoding)) {
            println(
                "note - $name: this machine has no such locale, " +
                    "so no JVM here read by UTF-8 for it",
            )
        }
    } catch (err: Throwable) {
        failcount++
        println("FAIL - $name")
        println("       " + (err.message ?: err.toString()))
    }
}

fun main(args: Array<String>) {
    if (args.isNotEmpty() && "child" == args[0]) {
        child()
        return
    }

    if (!File("/bin/sh").exists()) {
        println("skip - the environment by locale: no sh here to start a child with")
        return
    }

    for ((name, setting) in SETTINGS) {
        testcase(name, setting)
    }

    // The first of these the machine has, by trying each.
    var had: String? = null
    for (other in OTHERS) {
        val encoding = try {
            check("LC_ALL=$other")
        } catch (err: Throwable) {
            failcount++
            println("FAIL - LC_ALL=$other")
            println("       " + (err.message ?: err.toString()))
            continue
        }
        if (!utf8(encoding) && !ascii(encoding)) {
            had = other
            passcount++
            println("ok   - LC_ALL=$other (the JVM read by $encoding)")
            break
        }
    }
    if (null == had) {
        println(
            "skip - a locale that is neither C nor UTF-8: this machine has none of " +
                OTHERS.joinToString(", "),
        )
    }

    println()
    println("$passcount passed, $failcount failed")
    if (0 < failcount) {
        exitProcess(1)
    }
}
