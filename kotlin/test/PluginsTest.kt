// RUN: make seam
// RUN-SOME: java -cp build/seam:... PluginsTest "one plugin is enough..."
//
// THE PLUGIN SEAM, from both sides.
//
// Moving the provider kinds that open sockets and spawn processes out of
// the core made a consumer's PLUGIN LIST load-bearing: a kind nobody
// passed in is not in the catalog, and a chain naming it is refused. That
// is the intended behaviour, and it means a consumer can be broken
// without a single conformance test noticing - the conformance suite
// passes every plugin to every chain it builds, so it can never see a
// missing one. So the full set is pinned here: it holds every kind, every
// kind builds, and the CLI passes it.
//
// The kotlin half of the seam is a LINKING one, so the boundary tests
// below work on the compiled jars rather than on the source: a class
// loader over the core jar alone, and the constant pools of the classes
// in it. `make check-core` runs test/CoreOnly.kt against the same
// classpath as a whole program; this file is the assertions.
//
// A translation of python/tests/test_plugins.py, which is the model.

@file:JvmName("PluginsTest")

import com.voxgig.sekreto.AuthSpec
import com.voxgig.sekreto.BUILTINS
import com.voxgig.sekreto.Json
import com.voxgig.sekreto.KINDS
import com.voxgig.sekreto.Provider
import com.voxgig.sekreto.ProviderSpec
import com.voxgig.sekreto.Refuse
import com.voxgig.sekreto.Sekreto
import com.voxgig.sekreto.SekretoError
import com.voxgig.sekreto.optionsof
import com.voxgig.sekreto.providerplugin
import com.voxgig.sekreto.specof
import com.voxgig.sekreto.plugins.Plugins
import com.voxgig.sekreto.plugins.hashicorp
import java.io.File
import java.net.URL
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipFile
import kotlin.system.exitProcess
import voxgig.plugin.PluginError

private val PLUGINS = listOf(
    "awsparams", "awssecrets", "azuresecrets", "boru", "doppler", "gcpsecrets",
    "hashicorp", "infisical", "minivault", "onepassword", "secretspec",
)

private val EVERY = (listOf("dotenv", "env", "file", "memory") + PLUGINS).sorted()

// --------------------------------------------------------- the harness

private var only: String? = null
private var passcount = 0
private var failcount = 0

private class Failed(message: String) : RuntimeException(message)

// An expiry is read as the canonical's Number() reads it. Each row is a
// text and the seconds from now to its renew time there: never, a count,
// or 1e30 for a time past any process, which a clock of whole milliseconds
// holds as never.
private val EXPIRIES = listOf(
    Triple("plain", "3600", "3540"),
    Triple("spaces", " 3600 ", "3540"),
    Triple("tabnl", "\t3600\n", "3540"),
    Triple("lead-nbsp", "\u00a03600", "3540"),
    Triple("trail-ideosp", "3600\u3000", "3540"),
    Triple("lead-feff", "\ufeff3600", "3540"),
    Triple("lead-ls", "\u20283600", "3540"),
    Triple("lead-nel", "\u00853600", "never"),
    Triple("trail-nel", "3600\u0085", "never"),
    Triple("lead-zwsp", "\u200b3600", "never"),
    Triple("hex", "0x10", "1"),
    Triple("hex-upper", "0X1F4", "440"),
    Triple("hex-spaces", " 0x1F4 ", "440"),
    Triple("octal", "0o1750", "940"),
    Triple("binary", "0b1111101000", "940"),
    Triple("hex-neg", "-0x10", "never"),
    Triple("hex-plus", "+0x10", "never"),
    Triple("hex-empty", "0x", "never"),
    Triple("hex-float", "0x1p10", "never"),
    Triple("octal-bad", "0o8", "never"),
    Triple("binary-bad", "0b2", "never"),
    Triple("exp", "1e3", "940"),
    Triple("exp-upper", "1E3", "940"),
    Triple("exp-plus", "1e+3", "940"),
    Triple("exp-neg", "1e-3", "1"),
    Triple("exp-empty", "1e", "never"),
    Triple("exp-only", "e3", "never"),
    Triple("point-lead", ".5e4", "4940"),
    Triple("point-trail", "5000.", "4940"),
    Triple("point-trail-exp", "5.e3", "4940"),
    Triple("point-only", ".", "never"),
    Triple("half", "0.5", "1"),
    Triple("plus", "+3600", "3540"),
    Triple("minus", "-3600", "never"),
    Triple("plus-only", "+", "never"),
    Triple("plus-space", "+ 3600", "never"),
    Triple("two-signs", "--3600", "never"),
    Triple("infinity", "Infinity", "never"),
    Triple("plus-infinity", "+Infinity", "never"),
    Triple("minus-infinity", "-Infinity", "never"),
    Triple("infinity-lower", "infinity", "never"),
    Triple("inf", "inf", "never"),
    Triple("nan-lower", "nan", "never"),
    Triple("nan", "NaN", "never"),
    Triple("underscore", "1_000", "never"),
    Triple("suffix-d", "1000d", "never"),
    Triple("suffix-f", "1000f", "never"),
    Triple("suffix-n", "1000n", "never"),
    Triple("suffix-l", "1000L", "never"),
    Triple("arabic-digits", "\u0661\u0660\u0660\u0660", "never"),
    Triple("fullwidth-digits", "\uff11\uff10\uff10\uff10", "never"),
    Triple("empty", "", "never"),
    Triple("blank", "   ", "never"),
    Triple("comma-group", "1,000", "never"),
    Triple("comma-point", "1000,5", "never"),
    Triple("trailing-text", "3600abc", "never"),
    Triple("inner-space", "36 00", "never"),
    Triple("huge-exp", "1e400", "never"),
    Triple("big", "1e30", "1e30"),
    Triple("big-digits", "1000000000000000000000000000000", "1e30"),
    Triple("lead-zeros", "00500", "440"),
    Triple("zero", "0", "never"),
    Triple("neg-zero", "-0", "never"),
    Triple("true-text", "true", "never"),
    Triple("null-text", "null", "never"),
)

// The reader is internal to the plugins, which are another module here.
private val RENEWTIME = Class.forName("com.voxgig.sekreto.plugins.HttpjsonKt")
    .getMethod("renewtime", Json::class.java)

private fun leadof(value: Json): String {
    val at = RENEWTIME.invoke(null, value) as Long
    if (Long.MAX_VALUE == at) {
        return "never"
    }

    val ahead = (at.toDouble() - System.currentTimeMillis().toDouble()) / 1000.0
    if (!(0 < ahead)) {
        return "past"
    }

    return if (1e9 <= ahead) "1e30" else Math.round(ahead).toString()
}

private fun agrees(wanted: String, got: String): Boolean =
    wanted == got || ("1e30" == wanted && "never" == got)

private fun testcase(name: String, body: () -> Unit) {
    val filter = only
    if (null != filter && name != filter) {
        return
    }

    try {
        body()
        passcount++
        println("ok   - $name")
    } catch (err: Throwable) {
        failcount++
        println("FAIL - $name")
        println("       " + (err.message ?: err.toString()).replace("\n", "\n       "))
    }
}

private fun <T> eq(want: T, got: T, what: String = "") {
    if (want != got) {
        throw Failed("$what\n  want: $want\n  got:  $got")
    }
}

private fun ok(what: String, condition: Boolean) {
    if (!condition) {
        throw Failed(what)
    }
}

/** The message of the SekretoError `body` must raise. */
private fun refusal(body: () -> Unit): String {
    try {
        body()
    } catch (err: SekretoError) {
        return err.message ?: ""
    }

    throw Failed("no SekretoError was raised")
}

// ------------------------------------------------------- the classpath
//
// The jars this run was given, which is how the boundary tests reach the
// artifacts rather than the source. `make seam` puts the core jar, the
// plugins jar, voxgig/plugin and the kotlin stdlib on it.

private val CLASSPATH: List<String> =
    System.getProperty("java.class.path").split(File.pathSeparator)

private fun jar(name: String): String =
    CLASSPATH.find { it.endsWith(name) }
        ?: throw Failed("$name is not on the classpath: $CLASSPATH")

/** A class loader over exactly these jars - the PLATFORM loader as its
 * parent, so nothing on this run's own classpath leaks into it. */
private fun loaderover(paths: List<String>): URLClassLoader =
    URLClassLoader(
        paths.map { File(it).toURI().toURL() }.toTypedArray<URL>(),
        ClassLoader.getPlatformClassLoader(),
    )

/** A loader that records every plugin class asked of it. */
private class Recorder(paths: List<String>) : URLClassLoader(
    paths.map { File(it).toURI().toURL() }.toTypedArray<URL>(),
    ClassLoader.getPlatformClassLoader(),
) {
    val asked = mutableListOf<String>()

    override fun loadClass(name: String, resolve: Boolean): Class<*> {
        if (name.startsWith("com.voxgig.sekreto.plugins.") && !asked.contains(name)) {
            asked.add(name)
        }
        return super.loadClass(name, resolve)
    }

    /** The plugin KINDS whose file class was loaded, by their file name. */
    fun kinds(): List<String> = asked
        .filter { it.endsWith("Kt") }
        .map { it.removePrefix("com.voxgig.sekreto.plugins.").removeSuffix("Kt").lowercase() }
        .sorted()
}

fun main(args: Array<String>) {
    if (args.isNotEmpty()) {
        only = args[0]
    }

    // ------------------------------------------------- the full set

    testcase("the full set holds every kind") {
        eq(PLUGINS, Plugins.ALL.map { it["name"] as String }.sorted(), "Plugins.ALL")
        eq(KINDS.builtin, BUILTINS.map { it["name"] as String }, "BUILTINS")
        eq(PLUGINS, KINDS.plugin.sorted(), "KINDS.plugin")
        eq(11, Plugins.ALL.size, "eleven plugins")
    }

    // Naming a kind is not enough: a kind can be in the catalog and still
    // fail to build. Construction is what the CLI does before any network.
    testcase("every kind builds from a spec") {
        // One spec that satisfies every kind's configuration check. The
        // vault's file is not opened here: its handle is lazy, and nothing
        // reaches a store until a lookup.
        val chain = EVERY.map { kind ->
            ProviderSpec(
                kind = kind,
                addr = "http://127.0.0.1:8200",
                token = "t",
                dir = "/tmp",
                file = "/tmp/.env",
                values = emptyMap(),
                passphrase = "p",
            )
        }

        val secrets = Sekreto(providers = chain, plugins = Plugins.ALL)

        eq(EVERY, secrets.stores(), "stores")
        eq(EVERY, secrets.host.list().keys.toList().sorted(), "host.list")
        eq(setOf<Any?>("live"), secrets.host.list().values.toSet(), "every instance live")
        secrets.close()
    }

    testcase("the CLI passes the full set") {
        val src = File("cli/Cli.kt").readText()
        ok("Cli.kt imports the full set", src.contains("import com.voxgig.sekreto.plugins.Plugins"))
        ok("Cli.kt passes the full set", src.contains("Plugins.ALL"))
    }

    // ------------------------------------------- what a consumer sees

    testcase("one plugin is enough for a chain that names only it") {
        val secrets = Sekreto(
            providers = listOf(
                ProviderSpec(kind = "memory", values = mapOf("API_TOKEN" to "tok01")),
                ProviderSpec(
                    kind = "hashicorp", name = "prod",
                    addr = "https://vault.example.com", token = "t",
                ),
            ),
            plugins = listOf(hashicorp),
        )

        eq(listOf("memory", "prod"), secrets.stores(), "stores")
        eq(
            listOf("memory", "hashicorp:https://vault.example.com/secret"),
            secrets.sources(), "sources",
        )
        eq("tok01", secrets.get("api.token"), "the chain answers")

        // The plugin host is what the chain is made of, and it reads like
        // the chain: the kind, or kind$store for a named store.
        eq(
            mapOf<String, Any?>("hashicorp\$prod" to "live", "memory" to "live"),
            secrets.host.list().toMap(), "host.list",
        )
        eq(
            listOf("dotenv", "env", "file", "hashicorp", "memory"),
            secrets.catalog.names(), "catalog",
        )
        secrets.close()
    }

    testcase("a kind that was not passed in is refused, naming the fix") {
        eq(
            "sekreto: unknown provider kind: doppler" +
                " (available: dotenv, env, file, hashicorp, memory)" +
                " - doppler is a sekreto plugin, not built in: pass it in the plugins option",
            refusal {
                Sekreto(
                    providers = listOf(ProviderSpec(kind = "doppler", token = "t")),
                    plugins = listOf(hashicorp),
                )
            },
            "a plugin that was not passed",
        )

        // A kind nobody ships is a typo, and gets no such hint.
        eq(
            "sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)",
            refusal { Sekreto(providers = listOf(ProviderSpec(kind = "vualt"))) },
            "a typo",
        )
    }

    // Two providers MAY share a store name - a directed read walks both,
    // and the spec pins it - but an instance ref may not, so the second
    // gets a numbered tag from the host and keeps its store name.
    testcase("a repeated store name keeps the store and numbers the instance") {
        val secrets = Sekreto(
            providers = listOf(
                ProviderSpec(kind = "memory", values = emptyMap()),
                ProviderSpec(kind = "memory", values = mapOf("API_TOKEN" to "second")),
                ProviderSpec(kind = "memory", name = "pair", values = emptyMap()),
                ProviderSpec(kind = "memory", name = "pair", values = mapOf("API_TOKEN" to "pair2")),
            ),
        )

        eq(listOf("memory", "pair"), secrets.stores(), "stores")
        eq(
            listOf("memory", "memory\$1", "memory\$2", "memory\$pair"),
            secrets.host.list().keys.toList(), "host.list",
        )
        eq("second", secrets.getfrom("memory", "api.token"), "the second memory answers")
        eq("pair2", secrets.getfrom("pair", "api.token"), "the second pair answers")
        secrets.close()
    }

    testcase("a store name must be a valid tag") {
        eq(
            "sekreto: invalid store name: my store",
            refusal {
                Sekreto(
                    providers = listOf(
                        ProviderSpec(kind = "memory", name = "my store", values = emptyMap()),
                    ),
                )
            },
        )
    }

    // A provider that refuses its own configuration raises a SekretoError
    // from inside the plugin's `define`. The spec pins that message byte
    // for byte, so it must come back out of the host as itself - not
    // wrapped as plugin_define_failed, and not as a PluginError.
    testcase("a SekretoError raised in define comes back out as itself") {
        eq(
            "sekreto: hashicorp: unsupported kv version: 3",
            refusal {
                Sekreto(
                    providers = listOf(
                        ProviderSpec(
                            kind = "hashicorp", addr = "http://127.0.0.1:1",
                            token = "t", kv = 3,
                        ),
                    ),
                    plugins = listOf(hashicorp),
                )
            },
        )
    }

    // A document's `iterations` is none given, a count a stretch runs, or
    // -1, which the vault refuses.
    testcase("a document's round count is a count or none") {
        val cases = listOf(
            "null" to null, "0" to null, "\"\"" to null, "false" to null,
            "1" to 1, "1000" to 1000, "1000.0" to 1000, "2147483647" to 2147483647,
            "1.5" to -1, "\"5\"" to -1, "\"five\"" to -1, "true" to -1, "[1000]" to -1,
            "{\"a\":1}" to -1, "-1" to -1, "2147483648" to -1, "4294967297" to -1, "1e21" to -1,
        )

        @Suppress("UNCHECKED_CAST")
        val bare = voxgig.plugin.Json.parse("{\"kind\":\"minivault\"}") as Map<String, Any?>
        eq(null, specof(bare).iterations, "absent")

        for ((written, want) in cases) {
            @Suppress("UNCHECKED_CAST")
            val document = voxgig.plugin.Json.parse(
                "{\"kind\":\"minivault\",\"iterations\":$written}",
            ) as Map<String, Any?>
            eq(want, specof(document).iterations, written)
        }
    }

    // A document's kv reaches the store's check as it was written, by
    // `specof` and by `kvjson` alike. Read as an Int on the way, "two"
    // passed for none given and 1.5 for version 1.
    testcase("a document's kv is judged as written") {
        val cases = listOf(
            "1" to "",
            "2" to "",
            "1.0" to "",
            "null" to "",
            "0" to "",
            "\"\"" to "",
            "false" to "",
            "3" to "3",
            "1.5" to "1.5",
            "\"two\"" to "two",
            "\"1\"" to "1",
            "true" to "true",
            "-1" to "-1",
            "4294967297" to "4294967297",
            "[1]" to "[1]",
            "{\"a\":1}" to "{\"a\":1}",
        )

        for ((written, refused) in cases) {
            @Suppress("UNCHECKED_CAST")
            val document = voxgig.plugin.Json.parse(
                "{\"kind\":\"hashicorp\",\"addr\":\"http://127.0.0.1:1\",\"token\":\"t\",\"kv\":$written}",
            ) as Map<String, Any?>
            val read = specof(document)
            val set = ProviderSpec(
                kind = "hashicorp", addr = "http://127.0.0.1:1", token = "t", kvjson = written,
            )

            for (spec in listOf(read, set)) {
                val got = try {
                    refusal { Sekreto(providers = listOf(spec), plugins = listOf(hashicorp)) }
                } catch (err: Failed) {
                    ""
                }

                eq(
                    if (refused.isEmpty()) "" else "sekreto: hashicorp: unsupported kv version: $refused",
                    got,
                )
            }
        }
    }

    // Options can hold a number that JSON has no text for. An infinite kv
    // is no version, and NaN is none given, as the address asked shows.
    testcase("an infinite kv is no version") {
        val cases = listOf(
            Double.POSITIVE_INFINITY to "sekreto: hashicorp: unsupported kv version: Infinity",
            Double.NEGATIVE_INFINITY to "sekreto: hashicorp: unsupported kv version: -Infinity",
            Double.NaN to "asked http://127.0.0.1:1/v1/secret/data/api",
        )
        val base = ProviderSpec(kind = "hashicorp", addr = "http://127.0.0.1:1", token = "t")

        for ((held, want) in cases) {
            val read = specof(optionsof(base) + ("kv" to held))

            eq(
                want,
                refusal {
                    Sekreto(
                        providers = listOf(read),
                        plugins = listOf(hashicorp),
                        refuse = Refuse { _, url -> SekretoError("asked $url") },
                    ).get("api.token")
                },
            )
        }
    }

    // ...and any other error is not sekreto's to rewrite: it surfaces as
    // the host reports it, naming the instance and the cause.
    testcase("any other error raised in define is the host's report of it") {
        val broken = providerplugin("broken") { throw IllegalStateException("boom") }

        val err = try {
            Sekreto(providers = listOf(ProviderSpec(kind = "broken")), plugins = listOf(broken))
            throw Failed("no error was raised")
        } catch (caught: PluginError) {
            caught
        }

        eq("plugin_define_failed", err.code, "code")
        ok("names the cause: ${err.message}", (err.message ?: "").contains("boom"))
        ok("names the instance: ${err.message}", (err.message ?: "").contains("broken"))
    }

    testcase("a custom kind is one providerplugin call") {
        class Shouty(private val values: Map<String, String>) : Provider {
            override fun lookup(name: String): String? = values[name.uppercase()]
            override fun describe(): String = "shouty"
        }

        val shouty = providerplugin("shouty") { spec -> Shouty(spec.values ?: emptyMap()) }

        val secrets = Sekreto(
            providers = listOf(ProviderSpec(kind = "shouty", values = mapOf("API.TOKEN" to "loud"))),
            plugins = listOf(shouty),
        )

        eq("loud", secrets.get("api.token"), "the custom kind answers")
        eq(mapOf<String, Any?>("shouty" to "live"), secrets.host.list().toMap(), "host.list")
        secrets.close()
    }

    // A plugin that names a built-in kind replaces it: that is how a host
    // substitutes an implementation, and never an accident, because the
    // four names are documented.
    testcase("a plugin may replace a built-in kind") {
        class Replaced : Provider {
            override fun lookup(name: String): String = "replaced"
            override fun describe(): String = "memory"
        }

        val secrets = Sekreto(
            providers = listOf(
                ProviderSpec(kind = "memory", values = mapOf("API_TOKEN" to "original")),
            ),
            plugins = listOf(providerplugin("memory") { Replaced() }),
        )

        eq("replaced", secrets.get("api.token"))
        eq(4, secrets.catalog.names().size, "still four kinds")
        secrets.close()
    }

    testcase("close tears the chain down and keeps redaction") {
        val secrets = Sekreto(
            providers = listOf(ProviderSpec(kind = "memory", values = mapOf("API_TOKEN" to "tok01"))),
        )
        eq("tok01", secrets.get("api.token"))

        secrets.close()

        eq(0, secrets.host.list().size, "the host is empty")
        eq(emptyList(), secrets.stores(), "no stores")
        eq(null, secrets.tryget("api.token"), "nothing answers")
        eq("token=[redacted]", secrets.redact("token=tok01"), "redaction survives")
    }

    // A definition that is not a `providerplugin` - one whose `define`
    // exports no provider - is refused by name. plugin runs a `define`
    // that is not a function SILENTLY (its `run` returns when the callback
    // is not a Function1), so without this check the chain would carry a
    // hole and the first lookup would blame the wrong thing. This is
    // kotlin's shape of python's "a module passed as a plugin is refused":
    // the mistake a static type system still lets through.
    testcase("a definition that exports no provider is refused") {
        eq(
            "sekreto: plugin shouty exported no provider",
            refusal {
                Sekreto(
                    providers = listOf(ProviderSpec(kind = "shouty")),
                    plugins = listOf(mapOf("name" to "shouty")),
                )
            },
        )
    }

    // The spec crosses the boundary as plugin's own value model - a map of
    // strings to null, Double, String and Map - and comes back typed. A
    // field added to `optionsof` and forgotten in `specof` would be lost
    // in silence, and only for the kinds no conformance case exercises.
    testcase("a provider spec survives the plugin boundary") {
        val full = ProviderSpec(
            kind = "hashicorp", name = "prod", prefix = "P_", file = "f", dir = "d",
            values = mapOf("A" to "1"), addr = "https://a", token = "t", mount = "m",
            kv = 1, vaultnamespace = "ns",
            auth = AuthSpec(
                method = "approle", mount = "am", role = "r", jwt = "j",
                jwtfile = "jf", roleid = "ri", secretid = "si",
            ),
            command = "c", profile = "pr", backend = "b", reason = "re",
            namespace = "n", home = "h", region = "eu", keyid = "k", secret = "s",
            session = "se", project = "pj", vault = "v", tenant = "tn",
            clientid = "ci", clientsecret = "cs", loginaddr = "la", imdsaddr = "ia",
            metadataaddr = "ma", apiversion = "7.4", config = "cf",
            environment = "dev", path = "/p", refuse = Refuse { _, _ -> null },
        )

        eq(full, specof(optionsof(full)), "the round trip")

        // Every field is set above, so nothing may be missing from the
        // options either - a field dropped from BOTH sides would round
        // trip and still be gone.
        eq(35, optionsof(full).size, "every ProviderSpec field crossed")
        eq(7, (optionsof(full)["auth"] as Map<*, *>).size, "every AuthSpec field crossed")
    }

    // ------------------------------------------------- the boundary

    // The core does not reach a plugin: a class loader over voxgig/plugin
    // and the CORE JAR ALONE builds a chain of built-in kinds, and cannot
    // even name a plugin class. `make check-core` runs the whole of
    // test/CoreOnly.kt against that classpath; this is the assertion.
    testcase("the core imports no plugin") {
        val coreonly = listOf(jar("voxgigplugin.jar"), jar("sekreto.jar"), jar("kotlin-stdlib.jar"))

        loaderover(coreonly).use { loader ->
            // The core loads, and its four built-in definitions with it.
            val builtins = loader.loadClass("com.voxgig.sekreto.ProvidersKt")
                .getMethod("getBUILTINS").invoke(null) as List<*>
            eq(4, builtins.size, "four built-ins, with no plugin jar in reach")

            for (kind in PLUGINS + listOf("Plugins", "Sigv4", "Httpjson", "Child")) {
                val name = "com.voxgig.sekreto.plugins." +
                    kind.replaceFirstChar { it.uppercase() } + "Kt"
                val found = try {
                    loader.loadClass(name)
                    true
                } catch (err: ClassNotFoundException) {
                    false
                }
                ok("$name is not reachable from the core", !found)
            }
        }

        // ...and no class IN the core jar so much as mentions one, nor a
        // socket, a cipher or a child process. A class file carries every
        // type it refers to as a UTF8 constant, so the bytes are the
        // record.
        //
        // BOTH SPELLINGS, and the dotted half is why. The constant pool
        // holds a resolved type with slashes, so the slash list covers
        // every reference the COMPILER resolved. A reference only
        // REFLECTION would reach is a Class.forName string literal, which
        // is dotted - so the slash list alone could not see the very case
        // this comment used to claim it saw.
        val banned = listOf(
            "com/voxgig/sekreto/plugins", "java/net/http", "java/net/Socket",
            "javax/crypto", "java/security/MessageDigest", "java/lang/ProcessBuilder",
            "com.voxgig.sekreto.plugins", "java.net.http", "java.net.Socket",
            "javax.crypto", "java.security.MessageDigest", "java.lang.ProcessBuilder",
        )

        var classes = 0
        ZipFile(jar("sekreto.jar")).use { zip ->
            for (entry in zip.entries()) {
                if (!entry.name.endsWith(".class")) {
                    continue
                }
                classes++
                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                val text = String(bytes, Charsets.ISO_8859_1)
                for (pattern in banned) {
                    ok("${entry.name} reaches $pattern", !text.contains(pattern))
                }
            }
        }
        ok("the core jar has classes to check", 0 < classes)
    }

    // ...and one plugin loads only itself. Reaching for `hashicorp` must
    // not drag in the AWS signer and eight other vault clients - which is
    // what a full-set import in the plugins package would do, and what the
    // python port's package initializer used to do.
    testcase("one plugin loads only itself") {
        val all = listOf(
            jar("voxgigplugin.jar"), jar("sekreto.jar"),
            jar("sekreto-plugins.jar"), jar("kotlin-stdlib.jar"),
        )

        val recorder = Recorder(all)
        recorder.use { loader ->
            // Initialize the file class that holds `val hashicorp`, which
            // is what `import ...plugins.hashicorp` compiles to a read of.
            Class.forName("com.voxgig.sekreto.plugins.HashicorpKt", true, loader)
        }

        eq(listOf("hashicorp"), recorder.kinds(), "the plugin kinds loaded")
        ok(
            "no aws, doppler or infisical class was loaded: ${recorder.asked}",
            recorder.asked.none { it.contains("Aws") || it.contains("Doppler") || it.contains("Infisical") },
        )
    }

    // The full set is what pulls all eleven in, and reaching for it is the
    // deliberate act of a CLI or a test harness rather than a side effect
    // of importing the library.
    testcase("the full set is loaded on demand") {
        val all = listOf(
            jar("voxgigplugin.jar"), jar("sekreto.jar"),
            jar("sekreto-plugins.jar"), jar("kotlin-stdlib.jar"),
        )

        val recorder = Recorder(all)
        val loaded = recorder.use { loader ->
            val cls = Class.forName("com.voxgig.sekreto.plugins.Plugins", true, loader)
            (cls.getField("ALL").get(null) as List<*>).size
        }

        eq(11, loaded, "the full set is eleven")
        eq(
            listOf(
                "aws", "azuresecrets", "boru", "doppler", "gcpsecrets",
                "hashicorp", "infisical", "minivault", "onepassword", "secretspec",
            ),
            recorder.kinds().filter { "plugins" != it && "httpjson" != it && "sigv4" != it },
            "reaching the full set loads every plugin file",
        )
    }

    // A store the system would not let the port reach could not answer,
    // and that is a failure however far above the file the refusal was. A
    // store under a plain file is absent, and so is one in a folder that
    // is not there.
    testcase("a store that cannot be reached fails") {
        val dir = Files.createTempDirectory("sekreto-kotlin-")
        val shut = dir.resolve("shut")

        fun answer(kind: String, at: String): String? {
            val first = if ("file" == kind) {
                ProviderSpec(kind = "file", dir = at)
            } else {
                ProviderSpec(kind = "dotenv", file = "$at/.env")
            }
            val secrets = Sekreto(
                providers = listOf(
                    first,
                    ProviderSpec(kind = "memory", values = mapOf("API_TOKEN" to "weaker")),
                ),
                docache = false,
            )

            try {
                return secrets.tryget("api.token")
            } finally {
                secrets.close()
            }
        }

        try {
            Files.createDirectories(shut.resolve("inner"))
            Files.writeString(shut.resolve("inner/API_TOKEN"), "stronger\n")
            Files.writeString(shut.resolve("inner/.env"), "API_TOKEN=stronger\n")
            Files.createSymbolicLink(dir.resolve("loop"), Paths.get("loop"))
            Files.writeString(dir.resolve("plain"), "a file\n")

            for (kind in listOf("file", "dotenv")) {
                eq("stronger", answer(kind, "$dir/shut/inner"), "$kind, in a folder that can be entered")

                for (under in listOf("/plain", "/plain/inner", "/absent", "/absent/inner")) {
                    eq("weaker", answer(kind, "$dir$under"), "$kind, in $under")
                }
            }

            val closed = mutableListOf("/loop", "/loop/inner")

            // Root enters a folder of any mode, so only another user can ask this.
            Files.setPosixFilePermissions(shut, PosixFilePermissions.fromString("---------"))
            if (!Files.isExecutable(shut)) {
                closed.add("/shut/inner")
            }

            for (under in closed) {
                for (kind in listOf("file", "dotenv")) {
                    val message = refusal { answer(kind, "$dir$under") }

                    ok(
                        "$kind, in $under: $message",
                        message.startsWith("sekreto: $kind provider cannot read $dir$under/"),
                    )
                }
            }
        } finally {
            Files.setPosixFilePermissions(shut, PosixFilePermissions.fromString("rwx------"))
            dir.toFile().deleteRecursively()
        }
    }

    // No spec case reaches the JSON reader, so it is asked here. What
    // JSON.parse refuses is refused, alone and inside a store's answer.
    testcase("a number that is not JSON's is refused") {
        val refused = listOf(
            "+1", "01", "-01", "00", "1.", "-1.", ".5", "-.5", "+.5", "1.e2", "1e", "1e+", "-",
            "+", ".", "0x10", "[01]", "[1.]", "[.5]", "[+1]", "[1,]", "[-]", "{\"a\":01}",
            "{\"data\":{\"data\":{\"token\":01}}}", "NaN", "Infinity", "-Infinity",
        )
        val read = listOf(
            "0" to 0.0, "-0" to 0.0, "10" to 10.0, "-1" to -1.0, "0.5" to 0.5, "-0.5" to -0.5,
            "1e2" to 100.0, "1E+2" to 100.0, "1.5e-3" to 0.0015, "0e0" to 0.0,
        )

        for (text in refused) {
            eq(null, Json.parse(text), text)
        }

        for ((text, want) in read) {
            val got = Json.parse(text)
            ok("$text, read as $got", got is Json.Num && want == got.value)
        }

        ok("[0,10,0.5]", Json.parse("[0,10,0.5]") is Json.Arr)
    }

    // Texts that JSON.parse refuses, and texts that it reads, each with what
    // it holds under `a`.
    testcase("a text is read as JSON.parse reads it") {
        val refused = listOf(
            "{\"a\":1} x", "{\"a\":1}{\"a\":2}", "{\"a\":1}}", "{\"a\":1},", "1 2", "[1]]", "truex",
            "nullx", "{\"a\":1 \"b\":2}", "[1 2]", "{\"a\":1]", "[1}", "{\"a\":1,}", "[1,]",
            "{,\"a\":1}", "[,1]", "{\"a\":1,,\"b\":2}", "[1,,2]", "{\"a\"}", "{\"a\" 1}",
            "{\"a\"=1}", "{\"a\":}", "{\"a\"::1}", "{a:1}", "{'a':1}", "'a'", "tru", "True",
            "undefined", "\"\\q\"", "\"\\'\"", "\"\\x41\"", "\"\\U0041\"", "\"\\0\"", "\"\\\n\"",
            "/* c */{\"a\":1}", "{\"a\":1/* c */}", "{\"a\":1}//c", "{\"a\":1//c\n}",
            "#c\n{\"a\":1}", "\"x\u0001y\"", "\"x\ty\"", "\"x\ny\"", "\"x\ry\"", "\"x\u001fy\"",
            "\"x\u0000y\"", "{\"x\ty\":1}", "[\u000c1]", "[\u000b1]", "[\u00001]", "[\u001c1]",
            "[\u00851]", "[\u00a01]", "[\u16801]", "[\u20001]", "[\u20281]", "[\u202f1]",
            "[\u205f1]", "[\u30001]", "\u000c1", "1\u000c", "1\u0000", "{\"a\":\"b", "{\"a\":\"b\"",
            "{\"a\":", "{\"a\"", "{\"a", "{", "[1", "[", "\"a", "\"a\\", "\"a\\u00", "", " ",
        )
        val read = listOf(
            " \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n" to "x",
            "{\"b\":{},\"c\":null,\"d\":true,\"e\":false,\"f\":-0.5e+1,\"a\":\"x\"}" to "x",
            "{\"a\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC\"}" to "\"\\/\b\u000c\n\r\tA\u00e9\u20ac",
            "{\"a\":\"\\\\q\"}" to "\\q", "{\"a\":\"// \\\"/* \\\\\"}" to "// \"/* \\",
            "{\"a\":\"\u007f\u0085\u2028\"}" to "\u007f\u0085\u2028",
            "{\"a\":\"x\",\"a\":\"y\"}" to "y",
            "{\"a\":\"x\",\"b\":1,\"a\":{\"a\":\"z\"},\"a\":\"y\"}" to "y",
            "{\"\":\"x\",\"a\":\"y\"}" to "y",
        )

        for (text in refused) {
            eq(null, Json.parse(text), text)
        }

        for ((text, want) in read) {
            eq(Json.Str(want), Json.parse(text)?.dig("a"), text)
        }
    }

    // A store's answer arrives before any trust check, so one without end
    // must not overflow the stack.
    testcase("nesting has a limit") {
        for ((open, held, close) in listOf(Triple("[", "", "]"), Triple("{\"a\":", "1", "}"))) {
            for (depth in listOf(1, 128, 129, 100000)) {
                val text = open.repeat(depth) + held + close.repeat(depth)
                eq(128 >= depth, null != Json.parse(text), "$depth levels of $open")
                eq(null, Json.parse(open.repeat(depth)), "$depth levels cut off")
            }
        }
    }

    testcase("an expiry is read as Number() reads it") {
        val nines = "9".repeat(1000)
        val zeros = "0".repeat(1000)
        val rows = EXPIRIES.map { Triple(it.first, Json.Str(it.second) as Json, it.third) } + listOf(
            Triple("num-3600", Json.Num(3600.0), "3540"),
            Triple("num-1.5", Json.Num(1.5), "1"),
            Triple("num-1e30", Json.Num(1e30), "1e30"),
            Triple("num-0", Json.Num(0.0), "never"),
            Triple("num-neg", Json.Num(-5.0), "never"),
            Triple("num-inf", Json.Num(Double.POSITIVE_INFINITY), "never"),
            Triple("num-neginf", Json.Num(Double.NEGATIVE_INFINITY), "never"),
            Triple("num-nan", Json.Num(Double.NaN), "never"),
            Triple("num-negzero", Json.Num(-0.0), "never"),
            Triple("num-max", Json.Num(Double.MAX_VALUE), "1e30"),
            Triple("num-least", Json.Num(Double.MIN_VALUE), "1"),
            Triple("num-long", Json.Num(Long.MAX_VALUE.toDouble()), "1e30"),
            Triple("num-past-long", Json.Num(9.3e18), "1e30"),
            Triple("num-long-ms", Json.Num(9.223372036854775e15), "1e30"),
            Triple("num-past-long-ms", Json.Num(9.3e15), "1e30"),
            Triple("num-int", Json.Num(Int.MAX_VALUE.toDouble()), "1e30"),
            Triple("a thousand digits", Json.Str(nines), "never"),
            Triple("a thousand digits below zero", Json.Str("-" + nines), "never"),
            Triple("a thousand hex digits", Json.Str("0x" + "f".repeat(1000)), "never"),
            Triple("256 hex digits", Json.Str("0x" + "f".repeat(256)), "never"),
            Triple("255 hex digits", Json.Str("0x" + "f".repeat(255)), "1e30"),
            Triple("an exponent of a thousand digits", Json.Str("1e" + nines), "never"),
            Triple("an exponent of a thousand digits below zero", Json.Str("1e-" + nines), "never"),
            Triple("a thousand zeros after the point", Json.Str("0." + zeros + "36e1004"), "3540"),
            Triple("a thousand zeros before it", Json.Str("36" + zeros + "e-998"), "3540"),
            Triple("the largest double", Json.Str("1.7976931348623157e308"), "1e30"),
            Triple("past the largest double", Json.Str("1.7976931348623159e308"), "never"),
            Triple("the least double", Json.Str("4.9e-324"), "1"),
            Triple("below the least double", Json.Str("2e-324"), "never"),
            Triple("a lone surrogate", Json.Str("3600\ud800"), "never"),
        )

        val apart = rows.filter { !agrees(it.third, leadof(it.second)) }
            .map { it.first + ": " + it.third + ", not " + leadof(it.second) }
        eq(emptyList<String>(), apart, "the rows apart from the canonical")
    }

    // An escape is four hex digits: a sign, a space, an underscore or a
    // digit of another script is none.
    testcase("an escape is four hex digits") {
        val refused = listOf(
            "\"\\u+041\"", "\"\\u-041\"", "\"\\u 041\"", "\"\\u00_1\"", "\"\\u0x41\"",
            "\"\\u004\"", "\"\\u004\uff11\"", "\"\\u\u0660\u0660\u0664\u0661\"", "\"\\u004",
        )
        for (text in refused) {
            eq(null, Json.parse(text), text)
        }

        val read = Json.parse("\"\\u0041\\u0061\\u005A\\u00fc\\uAbCd\"")
        ok("hex in both cases, read as $read", read is Json.Str && "AaZ\u00fc\uabcd" == read.value)
    }

    println("\n$passcount passed, $failcount failed")

    exitProcess(if (0 == failcount) 0 else 1)
}
