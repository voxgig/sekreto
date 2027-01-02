// THE BUILT-IN PROVIDER KINDS - the same four in every port.
//
// A provider answers one question: "do you have this secret?" It returns
// the value, or null to mean "ask the next one". Nothing else about a
// provider is visible to the caller - which is the point: an app reads
// `api.token` and never learns whether it came from the environment, a
// .env file or a mounted secret directory.
//
// What makes a kind built in is that it reads AT MOST A LOCAL FILE: no
// socket, no TLS, no crypto, no child process. These four are the floor
// every chain stands on, and a chain that reads secrets from options, the
// environment, a plaintext `.env` and a mounted secret directory works
// with no plugin loaded at all. Everything else - the vault clients, the
// cloud stores, the two CLIs, and `sigv4` with them - is a voxgig/plugin
// definition under `plugins/`, and this file is the reason the core links
// none of it (docs/design/plugin-providers.md).
//
// Two failure shapes, and they are never interchangeable. A store that does
// not hold the secret is a MISS (null) - the chain carries on. A store that
// could not answer - bad credentials, unreachable host, missing
// configuration - is an ERROR: falling through there would quietly reach
// for a weaker store.
//
// A port of typescript/src/provider/, which is canonical.

package com.voxgig.sekreto

import java.io.IOException
import java.net.URI
import java.nio.charset.Charset
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.attribute.BasicFileAttributes

object Providers {

    /**
     * Does this read failure mean "no secrets here", rather than "I could not
     * answer"?
     *
     * Absence is a MISS and the chain carries on; anything else - permission
     * denied, an unreadable mount, a failing disk - is an ERROR, because
     * returning a miss there falls silently through to a weaker store.
     *
     * Asked of the directories above the file, not of the file. The obvious
     * spelling, `!Files.exists(file)`, is wrong in exactly the case the rule
     * exists for: `Files.exists` is "did checkAccess throw", so it answers
     * *false* for an `AccessDeniedException` and turned a locked directory -
     * the canonical "unreadable mount" - into a miss. `Files.isDirectory`
     * answers false the same way, for a directory it could not reach. A path
     * through a plain file (ENOTDIR) really is "no secrets here", and the
     * nearest directory entry the system will describe says whether this is
     * one. The reason string is not consulted: it comes from the C library's
     * strerror and follows the machine's locale.
     */
    internal fun absent(file: Path): Boolean {
        var at = file.parent

        while (null != at) {
            try {
                return !Files.readAttributes(at, BasicFileAttributes::class.java).isDirectory
            } catch (err: NoSuchFileException) {
                return true
            } catch (err: IOException) {
                // Not reached either: the one above it decides.
            }
            at = at.parent
        }

        return false
    }

    /**
     * An address with any userinfo replaced by `[redacted]`, for messages.
     *
     * Every refusal below names the address it refused, and one of them fires
     * precisely because the address carries a credential - so printing it
     * verbatim wrote the password to stderr and into the logs. It cannot be
     * cleaned up afterwards either: that password was never resolved as a
     * secret, so redact() has never seen it and never will. The host is what
     * a reader needs to identify which chain entry is at fault; the userinfo
     * is not.
     */
    internal fun safeaddr(addr: String): String {
        val mark = addr.indexOf("://")
        if (-1 == mark) {
            return addr
        }

        val rest = addr.substring(mark + 3)
        val stop = rest.indexOfFirst { it in "/?#" }
        val authority = if (-1 == stop) rest else rest.substring(0, stop)

        val at = authority.lastIndexOf('@')
        if (-1 == at) {
            return addr
        }

        return addr.substring(0, mark + 3) + "[redacted]" + addr.substring(mark + 3 + at)
    }

    /**
     * Refuse to send a secret-bearing credential in the clear.
     *
     * A vault API is HTTPS in any real deployment; plaintext is a dev-mode
     * convenience. Sending a token over http to anything but the local
     * machine puts both the token and the secret it fetches on the wire for
     * anyone on the path, so sekreto will not do it. Loopback stays allowed:
     * that is `vault server -dev`, `boru vault serve`, and this repo's own
     * test harness.
     *
     * The address is read by hand, in the same handful of steps in every
     * port, rather than by each platform's URL parser. That is deliberate.
     * Twelve parsers disagree about malformed input - where userinfo ends,
     * whether `0177.0.0.1` is loopback, what an unclosed bracket means - and
     * a check that answers differently in different ports is not a check.
     *
     * The rule this parse obeys, and the reason it can be trusted: it is
     * never more permissive than the HTTP client that will dial the address.
     * It ends the authority at `/`, `?` or `#` only, so a client that also
     * breaks on `\` (WHATWG does) can only ever see a SHORTER host than this
     * does. It refuses userinfo outright rather than locating its end. It
     * compares the host literally, so a numeric form no parser here agrees
     * on is refused rather than guessed at.
     */
    fun checkaddr(addr: String) {
        val (host) = splitaddr(addr)

        if (addr.startsWith("https://")) {
            return
        }

        if ("localhost" == host || "127.0.0.1" == host || "::1" == host || "[::1]" == host) {
            return
        }

        throw SekretoError(
            "sekreto: refusing to send a token in plaintext to ${safeaddr(addr)} (use https)",
        )
    }

    /**
     * The host in lower case, brackets and all, and the port: the scheme's
     * own where the address names none. Refuses all that `checkaddr` does
     * but plaintext, for the metadata servers that are asked over http.
     */
    fun splitaddr(addr: String): Pair<String, Int> {
        val scheme = when {
            addr.startsWith("https://") -> "https://"
            addr.startsWith("http://") -> "http://"
            else -> throw SekretoError("sekreto: not an http(s) address: ${safeaddr(addr)}")
        }

        val rest = addr.substring(scheme.length)
        val end = rest.indexOfFirst { it in "/?#" }
        val authority = if (-1 == end) rest else rest.substring(0, end)

        // Userinfo is refused outright rather than parsed around, and on
        // https as well as http. No store this library speaks authenticates
        // by userinfo - they take a token or a signature - so an address
        // carrying one is a mistake at best. At worst it is the attack this
        // whole function exists to stop:
        // `http://localhost:8200@evil.example.com/` is a request to
        // evil.example.com that reads, to anything that splits the authority
        // on ':', as loopback.
        if (authority.contains("@")) {
            throw SekretoError("sekreto: refusing an address with embedded credentials: ${safeaddr(addr)}")
        }

        // A bracketed IPv6 literal keeps its brackets. Splitting the
        // authority on the first colon yields '[', so `http://[::1]:8200`
        // could never match - which made the '[::1]' entry above unreachable,
        // and refused a legitimate local vault.
        val mark = if (authority.startsWith("[")) {
            authority.indexOf("]") + 1
        } else {
            "$authority:".indexOf(':')
        }
        val port = authority.substring(mark)

        // An opening bracket with no closing one is not an address at all,
        // nor is a port that no client can dial.
        val named = PORT.matchEntire(port)?.groupValues?.get(1)
        if (null == named || 65535 < (named.toIntOrNull() ?: 0)) {
            throw SekretoError("sekreto: not a valid http(s) address: ${safeaddr(addr)}")
        }

        return Pair(
            authority.substring(0, mark).lowercase(),
            named.toIntOrNull() ?: if ("https://" == scheme) 443 else 80,
        )
    }

    private val PORT = Regex("(?::(?:0*+([1-9][0-9]{0,4}))?)?")

    /**
     * An environment variable as UTF-8 text, or null when it is not set.
     * Internal: the kinds and this port's own tool read the environment
     * through it, and it is no part of the API.
     *
     * The JVM decodes the environment by the locale, and with none it
     * loses every character past ASCII. Where it did not decode by UTF-8,
     * the bytes come from the record the system keeps of the environment
     * the process began with, which Linux has. That record stands for the
     * JVM's own reading only where the two agree, and any doubt leaves the
     * JVM's answer as it is.
     */
    fun envtext(name: String): String? {
        val held: String? = System.getenv(name)

        try {
            val jnu: String? = System.getProperty("sun.jnu.encoding")
            if (null == jnu || jnu.equals("UTF-8", true) || jnu.equals("UTF8", true)) {
                return held
            }

            val want = name.toByteArray(StandardCharsets.UTF_8)
            if (name != String(want, StandardCharsets.UTF_8)) {
                return held
            }

            val began = Files.readAllBytes(Paths.get("/proc/self/environ"))
            val value = envvalue(began, want) ?: return held

            val read = Charset.forName(jnu)
            val asname = String(want, read)
            val asvalue = String(value, read)
            for (entry in System.getenv().entries) {
                if (asname == entry.key && asvalue == entry.value) {
                    return String(value, StandardCharsets.UTF_8)
                }
            }

            return held
        } catch (err: IOException) {
            return held
        } catch (err: RuntimeException) {
            return held
        }
    }

    /** The bytes of the first variable of this name, or null for none. */
    private fun envvalue(began: ByteArray, want: ByteArray): ByteArray? {
        var at = 0
        while (at < began.size) {
            var end = at
            while (end < began.size && 0 != began[end].toInt()) {
                end++
            }

            var eq = at
            while (eq < end && '=' != began[eq].toInt().toChar()) {
                eq++
            }

            if (eq < end && eq - at == want.size &&
                began.copyOfRange(at, eq).contentEquals(want)
            ) {
                return began.copyOfRange(eq + 1, end)
            }

            at = end + 1
        }

        return null
    }

    /**
     * The path of the file that `text` names, with `suffix` on its last
     * name. Internal, as `envtext` is.
     *
     * A name is UTF-8 whatever the locale. The JVM writes one by the locale,
     * and so misses the file or refuses the name. Only a URI gives it the
     * bytes of a name.
     */
    fun pathof(text: String, suffix: String = ""): Path =
        if (ownname(text)) Paths.get(text + suffix) else rawpath(text + suffix)

    /**
     * Is a name to be written as the JVM writes it? It is where that is
     * UTF-8 too, and where the file of that name is there and the UTF-8 one
     * is not.
     */
    fun ownname(text: String): Boolean {
        val raw = text.toByteArray(StandardCharsets.UTF_8)
        if (StandardCharsets.UTF_8 == written() || raw.size == text.length ||
            text != String(raw, StandardCharsets.UTF_8)
        ) {
            return true
        }

        return try {
            val own = Paths.get(text)
            missing(rawpath(text)) && !missing(own)
        } catch (err: InvalidPathException) {
            false
        }
    }

    /**
     * The encoding in which the JVM writes a name for the system. UTF-8
     * stands for a system whose names are no bytes as well.
     */
    fun written(): Charset {
        if ('/' != java.io.File.separatorChar) {
            return StandardCharsets.UTF_8
        }
        return try {
            Charset.forName(System.getProperty("sun.jnu.encoding"))
        } catch (err: IllegalArgumentException) {
            StandardCharsets.UTF_8
        }
    }

    private fun rawpath(text: String): Path {
        val rooted = text.startsWith("/")
        val uri = StringBuilder(if (rooted) "file://" else "file:///")
        for (one in text.toByteArray(StandardCharsets.UTF_8)) {
            uri.append(if ('/' == one.toInt().toChar()) "/" else "%%%02X".format(one))
        }
        val path = Paths.get(URI.create(uri.toString()))

        return if (rooted) path else path.subpath(0, path.nameCount)
    }

    private fun missing(path: Path): Boolean = try {
        Files.readAttributes(path, BasicFileAttributes::class.java)
        false
    } catch (err: NoSuchFileException) {
        true
    } catch (err: IOException) {
        absent(path)
    }

    /** Environment variables: `api.token` from `API_TOKEN`. */
    class Env(
        private val prefix: String? = null,
        private val source: Map<String, String>? = null,
    ) : Provider {

        override fun lookup(name: String): String? {
            val key = envkey(name, prefix)
            return if (null == source) envtext(key) else source[key]
        }

        override fun describe(): String =
            "env" + if (prefix.isNullOrEmpty()) "" else ":$prefix"
    }

    /** A `.env` file, read once, keyed exactly like the environment. */
    class Dotenv(private val file: String, private val prefix: String? = null) : Provider {

        private var values: Map<String, String>? = null

        private fun load(): Map<String, String> {
            values?.let { return it }

            val path = pathof(file)

            val loaded: Map<String, String> = try {
                parsedotenv(String(Files.readAllBytes(path), StandardCharsets.UTF_8))
            } catch (err: NoSuchFileException) {
                // An absent file - or an absent directory - means "no secrets
                // here", exactly like the file provider.
                emptyMap()
            } catch (err: IOException) {
                if (absent(path)) {
                    emptyMap()
                } else {
                    throw SekretoError(
                        "sekreto: dotenv provider cannot read $file: ${err.message}",
                    )
                }
            }

            values = loaded
            return loaded
        }

        override fun lookup(name: String): String? = load()[envkey(name, prefix)]

        override fun describe(): String = "dotenv:$file"
    }

    /**
     * Literal values, keyed like environment variables. The spec uses this
     * to test chain behaviour without touching the outside world.
     */
    class Memory(
        values: Map<String, String>? = null,
        private val prefix: String? = null,
    ) : Provider {

        private val values: Map<String, String> = values ?: emptyMap()

        override fun lookup(name: String): String? = values[envkey(name, prefix)]

        override fun describe(): String =
            "memory" + if (prefix.isNullOrEmpty()) "" else ":$prefix"
    }

    /**
     * A directory of one-secret-per-file entries, keyed like the
     * environment: `api.token` reads `<dir>/API_TOKEN`.
     *
     * This is the shape of a mounted Kubernetes Secret, a Docker or Swarm
     * secret, and a systemd credentials directory, so those all work with no
     * further configuration. One trailing newline is stripped - tools that
     * write these files disagree about it, and a newline is never part of a
     * secret on purpose.
     */
    class File(dir: String?, private val prefix: String? = null) : Provider {

        private val dir: String = dir ?: ""

        override fun lookup(name: String): String? {
            val key = envkey(name, prefix)
            val file = if (dir.isEmpty()) key else java.io.File(dir, key).path
            val path = pathof(file)

            val text = try {
                String(Files.readAllBytes(path), StandardCharsets.UTF_8)
            } catch (err: NoSuchFileException) {
                // An absent file - or an absent directory - means "no secrets
                // here", exactly like a missing .env.
                return null
            } catch (err: IOException) {
                if (absent(path)) {
                    return null
                }
                throw SekretoError("sekreto: file provider cannot read $file: ${err.message}")
            }

            if (text.endsWith("\r\n")) {
                return text.dropLast(2)
            }
            if (text.endsWith("\n")) {
                return text.dropLast(1)
            }

            return text
        }

        override fun describe(): String = "file:$dir"
    }
}

/**
 * The four built-in kinds, as voxgig/plugin definitions.
 *
 * Every kind is made the same way, built-in or plugin, shipped or
 * custom: one `providerplugin` call. `Sekreto` puts these into its
 * catalog first, then whatever `plugins` handed in, so a plugin naming a
 * built-in kind replaces it - a host substituting an implementation,
 * never an accident, because these four names are documented.
 */
val BUILTINS: List<Definition> = listOf(
    providerplugin("env") { spec -> Providers.Env(spec.prefix) },
    providerplugin("memory") { spec -> Providers.Memory(spec.values, spec.prefix) },
    providerplugin("dotenv") { spec -> Providers.Dotenv(spec.file ?: ".env", spec.prefix) },
    providerplugin("file") { spec -> Providers.File(spec.dir ?: "", spec.prefix) },
)

/**
 * Every kind this library ships, built in or as a plugin, so that a kind
 * sekreto has never heard of can be told from one that exists as a
 * plugin and was not passed in.
 */
object KINDS {

    val builtin: List<String> = listOf("env", "memory", "dotenv", "file")

    val plugin: List<String> = listOf(
        "hashicorp", "boru", "awssecrets", "awsparams", "gcpsecrets",
        "azuresecrets", "onepassword", "doppler", "infisical", "secretspec",
        "minivault",
    )
}
