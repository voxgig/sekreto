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

@file:JvmName("EnvTest")

import com.voxgig.sekreto.AuthSpec
import com.voxgig.sekreto.ProviderSpec
import com.voxgig.sekreto.Providers
import com.voxgig.sekreto.SekretoError
import com.voxgig.sekreto.plugins.Plugins
import com.voxgig.sekreto.plugins.VaultOptions
import com.voxgig.sekreto.plugins.createvault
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

// The folder's name, and what each store there answers in every setting.
// The folder in `both` is there by its UTF-8 and by its Latin-1 name, and the
// one in `latin1` by the latter alone, as a JVM writes it there.
private const val NAME = "\u00e9\u2603"
private val PATHS = listOf(
    "dotenv" to "from-dotenv",
    "relative" to "from-dotenv",
    "file" to "from-file",
    "prefix" to "from-prefix",
    "absent" to "weaker",
    "both" to "from-utf8",
    "latin1" to "weaker",
    "jwt" to "read",
    "vault" to "fixture-token",
    "made" to "from-made",
    "boru" to "$NAME:api.token|$NAME|$NAME",
    "secretspec" to "$NAME|API_TOKEN|$NAME",
)

// With a JVM that reads by ASCII there is no way to give a child more.
private fun refused(tool: String): String =
    "sekreto: cannot run <dir>/$NAME/$tool: the JVM hands over no text past ASCII" +
        " in this locale (use a UTF-8 one)"

// A weaker store is behind the one under test, so that a file taken for an
// absent one shows.
private fun answer(spec: ProviderSpec): String {
    val weaker = ProviderSpec(
        kind = "memory", name = "weaker", values = mapOf("API_TOKEN" to "weaker"),
    )
    return sekreto(listOf(spec, weaker), Plugins.ALL).get("api.token")
}

private fun path(row: String, dir: String): String {
    val there = "$dir/$NAME"
    return when (row) {
        "dotenv" -> answer(ProviderSpec(kind = "dotenv", file = "$there/.env"))
        "relative" -> answer(ProviderSpec(kind = "dotenv", file = "$NAME/.env"))
        "file" -> answer(ProviderSpec(kind = "file", dir = there))
        "prefix" -> answer(ProviderSpec(kind = "file", dir = "$dir/plain", prefix = "${NAME}_"))
        "absent" -> answer(ProviderSpec(kind = "file", dir = "$there/none"))
        "both" -> answer(ProviderSpec(kind = "dotenv", file = "$dir/\u00e9/.env"))
        "latin1" -> answer(ProviderSpec(kind = "dotenv", file = "$dir/\u00e8/.env"))
        "jwt" -> try {
            answer(
                ProviderSpec(
                    kind = "hashicorp", addr = "http://127.0.0.1:1",
                    auth = AuthSpec(method = "kubernetes", role = "r", jwtfile = "$there/jwt"),
                ),
            )
        } catch (err: SekretoError) {
            // The file was read, and nothing listens there.
            val said = err.message.toString()
            if (said.startsWith("sekreto: cannot reach ")) "read" else said
        }
        "vault" -> answer(
            ProviderSpec(
                kind = "minivault", file = "$there/vault.skmv", passphrase = "fixture-master",
            ),
        )
        "made" -> {
            val file = "$there/$NAME.skmv"
            createvault(VaultOptions(file, "made", iterations = 1000)).set("api.token", "from-made")
            answer(ProviderSpec(kind = "minivault", file = file, passphrase = "made"))
        }
        "boru" -> answer(
            ProviderSpec(kind = "boru", command = "$there/boru", namespace = NAME, home = there),
        )
        else -> answer(
            ProviderSpec(
                kind = "secretspec", command = "$there/secretspec", file = there, profile = NAME,
            ),
        )
    }
}

// What a child prints: the encoding the JVM took, a line a row, the big
// value by its counts, and how many odd names the reader answers apart.
private fun child(dir: String) {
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

    for ((row, _) in PATHS) {
        val got = try {
            path(row, dir)
        } catch (err: RuntimeException) {
            err.message.toString().replace(dir, "<dir>")
        }
        out.append(row).append('\t').append(codepoints(got)).append('\n')
    }

    System.out.write(out.toString().toByteArray(StandardCharsets.US_ASCII))
    System.out.flush()
}

private fun octal(bytes: String): String =
    bytes.map { "\\" + Integer.toOctalString(it.code).padStart(3, '0') }.joinToString("")

// The script is ASCII: `printf` makes each variable's bytes, so nothing
// here passes through the parent's own encoding.
private fun script(setting: String): String {
    val out = StringBuilder("dir=\$(mktemp -d) && sh \"\$4\" make \"\$dir\" && cd \"\$dir\" && ")
    out.append("env -i \"PATH=\$PATH\" \${LOCPATH:+\"LOCPATH=\$LOCPATH\"}")
    if (setting.isNotEmpty()) {
        out.append(' ').append(setting)
    }
    for ((name, value) in ENTRIES) {
        out.append(" \"\$(printf '" + octal(name) + "=" + octal(value) + "')\"")
    }
    out.append(" \"BIG_TOKEN=\$(head -c \"\$3\" /dev/zero | tr '\\0' x)\$(printf '\\303\\251')\"")
    out.append(" \"\$1\" -cp \"\$2\" EnvTest child \"\$dir\"; ended=\$?")
    out.append("; sh \"\$4\" look \"\$dir\"; rm -rf \"\$dir\"; exit \$ended")
    return out.toString()
}

/** A child's lines by label, or null where the system would not start it. */
private fun run(setting: String, size: Int): Map<String, String>? {
    val java = System.getProperty("java.home") + "/bin/java"
    val classes = System.getProperty("java.class.path").split(File.pathSeparator)
        .joinToString(File.pathSeparator) { File(it).absolutePath }
    val child = ProcessBuilder(
        "sh", "-c", script(setting), "sh", java, classes, size.toString(),
        File("../test/paths.sh").absolutePath,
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

    val encoding = lines["encoding"].toString()
    for ((row, want) in PATHS) {
        val expected = when {
            ascii(encoding) && ("boru" == row || "secretspec" == row) -> refused(row)
            !ascii(encoding) && !utf8(encoding) && "latin1" == row &&
                lines.containsKey("latin1 there") -> "from-latin1"
            else -> want
        }
        same(row, lines[row], codepoints(expected))
    }
    same("the name of the vault made", lines["named"], "yes")

    return encoding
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
        child(args[1])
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
