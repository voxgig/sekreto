// The shared HTTP-JSON transport, and the child-process runner.
//
// PLUGIN-ONLY, and that is the point of the file. A socket, a TLS
// handshake and a forked process are exactly what the core does not
// have, so the bounded, redirect-refusing, one JSON round-trip helper
// every vault client here is built on lives under `plugins/` with them.
// A chain of the four built-in kinds never links it.
//
// A port of typescript/plugins/httpjson.ts, which is canonical.

package com.voxgig.sekreto.plugins

import com.voxgig.sekreto.Json
import com.voxgig.sekreto.Providers.splitaddr
import com.voxgig.sekreto.Refuse
import com.voxgig.sekreto.SekretoError

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.SocketException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpHeaders
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.nio.charset.StandardCharsets
import java.time.Duration
import javax.net.ssl.SSLException

/** How long any single vault round-trip may take before it is treated
 * as unreachable. Ports carry the same bound. */
private val TIMEOUT: Duration = Duration.ofSeconds(10)

/**
 * How much of a response body will be read before the store is treated
 * as having answered incoherently. Ports carry the same bound.
 *
 * Far above anything real - the largest legitimate payload this library
 * fetches is Doppler's whole-config download, measured in kilobytes. A
 * bound is needed because the TIMEOUT is not one: ten seconds on a
 * loopback or datacentre link is gigabytes, and the body is accumulated
 * in memory before it is parsed. This runs on an application's startup
 * path, so the failure is the application never starting.
 */
private const val MAXBODY = 8 * 1024 * 1024

/** What a finished child process left behind. */
internal data class Ran(val out: String, val why: String, val status: Int)

/**
 * Run a child to completion and collect both its streams.
 *
 * The two streams are drained CONCURRENTLY. Reading stdout to EOF and
 * only then reading stderr deadlocks the moment the child writes more
 * than one pipe buffer (64 KiB on Linux) to stderr: the parent is blocked
 * waiting for stdout, the child is blocked waiting for room on stderr,
 * and neither can move. Nothing in this library sets a timeout, so that
 * hang is permanent - `get()` simply never returns. secretspec's
 * diagnostics are box-drawn and reach that size easily.
 *
 * The child's stdin is closed rather than left open on a pipe nobody
 * writes to, so a CLI that reads it - one prompting for a passphrase when
 * its environment variable is absent - sees EOF and gives up instead of
 * waiting forever.
 */
internal fun runcmd(builder: ProcessBuilder, command: String): Ran {
    try {
        val process = builder.start()

        process.outputStream.close()

        val errbuf = ByteArrayOutputStream()
        val drain = Thread {
            try {
                process.errorStream.transferTo(errbuf)
            } catch (err: IOException) {
                // The child went away mid-write; waitFor reports how.
            }
        }
        drain.isDaemon = true
        drain.start()

        val out = String(process.inputStream.readAllBytes(), StandardCharsets.UTF_8)
        val status = process.waitFor()
        drain.join()

        return Ran(out, String(errbuf.toByteArray(), StandardCharsets.UTF_8).trim(), status)
    } catch (err: IOException) {
        throw SekretoError("sekreto: cannot run $command: ${err.message}")
    } catch (err: InterruptedException) {
        Thread.currentThread().interrupt()
        throw SekretoError("sekreto: interrupted running $command")
    }
}

// HTTP/1.1, explicitly.
//
// java.net.http defaults to HTTP_2, and over cleartext that means an h2c
// upgrade: the first request goes out with `Upgrade: h2c`, the declared
// Content-Length, and NO BODY, and the body follows only after the
// server declines. A server that checks the two against each other -
// Fastify does, and Infisical is Fastify - rejects that request outright
// with "Request body size did not match Content-Length", so every POST
// this port makes to such a server fails before it is even read.
//
// The mocks in test/ are Node's own http module, which does not object,
// which is why this survived until the same code met a real Infisical.
// No vault API this library speaks needs HTTP/2.
//
// Redirects are never followed: a vault API does not legitimately
// redirect, and a followed redirect would carry X-Vault-Token to the
// redirect's host (and could downgrade https to http), which checkaddr -
// it only validates the configured address - cannot see.
private val CLIENT: HttpClient = HttpClient.newBuilder()
    .version(HttpClient.Version.HTTP_1_1)
    .followRedirects(HttpClient.Redirect.NEVER)
    .connectTimeout(TIMEOUT)
    .build()

/** One JSON round-trip's result: the status, and the parsed body. */
internal data class Answer(val status: Int, val body: Json?)

/**
 * One JSON round-trip. Network failure is always an error - an
 * unreachable store is a store that could not answer.
 */
internal fun fetchjson(
    method: String,
    url: String,
    headers: Map<String, String> = emptyMap(),
    body: String? = null,
    refuse: Refuse? = null,
): Answer {
    refuse?.refuse(method, url)?.let { throw it }

    splitaddr(bare(url))

    val builder = try {
        HttpRequest.newBuilder(URI.create(url))
    } catch (err: IllegalArgumentException) {
        throw SekretoError("sekreto: not a valid http(s) address: ${bare(url)}")
    }

    builder.timeout(TIMEOUT)
        .method(
            method,
            if (null == body) {
                HttpRequest.BodyPublishers.noBody()
            } else {
                HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)
            },
        )

    for ((key, value) in headers) {
        builder.header(key, headervalue(key, value, url))
    }

    // ofInputStream, not ofString: ofString buffers whatever arrives, so
    // an endless body would be accumulated in memory until the deadline -
    // which on a loopback or datacentre link is gigabytes.
    val response: HttpResponse<java.io.InputStream> = try {
        CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream())
    } catch (err: InterruptedException) {
        Thread.currentThread().interrupt()
        throw SekretoError("sekreto: cannot reach ${bare(url)}: interrupted")
    } catch (err: Exception) {
        throw SekretoError("sekreto: cannot reach ${bare(url)}: ${why(err)}")
    }

    // A success status promised JSON; a body that does not parse means
    // the store could not answer coherently, and treating it as a miss
    // would fall through to a weaker store. Error statuses may carry any
    // body - they are decided on status alone.
    // One byte over the bound is enough to know it was exceeded. An
    // endless body is a store that could not answer, so this raises
    // rather than returning a miss - the latter would fall through to a
    // weaker store on an attacker's cue.
    val text = try {
        response.body().use { stream ->
            if (!framed(response.headers())) {
                throw SekretoError("sekreto: malformed response from ${bare(url)}")
            }
            val raw = stream.readNBytes(MAXBODY + 1)
            if (MAXBODY < raw.size) {
                throw SekretoError("sekreto: oversized response from ${bare(url)}")
            }
            String(raw, StandardCharsets.UTF_8)
        }
    } catch (err: IOException) {
        throw SekretoError("sekreto: cannot reach ${bare(url)}: ${why(err)}")
    }

    val parsed = Json.parse(text)
    if (200 == response.statusCode() && null == parsed) {
        throw SekretoError("sekreto: malformed response from ${bare(url)}")
    }

    return Answer(response.statusCode(), parsed)
}

/**
 * A header's value as it is sent, without the blanks at its ends. Refused
 * where it is not printable ASCII: the client sends past it as `?`, and its
 * own refusal quotes the value. The port's own tool sends its token so.
 */
internal fun headervalue(name: String, value: String, url: String): String {
    val sent = value.trim { it in "\t\n\r " }
    if (!sent.all { '\t' == it || it in ' '..'~' }) {
        throw SekretoError(
            "sekreto: cannot send the $name header to ${bare(url)}: " +
                "it holds a character that no header can carry",
        )
    }
    return sent
}

/**
 * One length of digits alone, and none beside a transfer-encoding. The client
 * takes a sign, and the first of two.
 */
private fun framed(headers: HttpHeaders): Boolean {
    val lengths = headers.allValues("content-length")
    return lengths.isEmpty() ||
        (1 == lengths.size && Regex("[0-9]+").matches(lengths[0]) &&
            headers.allValues("transfer-encoding").isEmpty())
}

/**
 * The client's words where no answer had begun. Behind that they repeat the
 * answer, so the error is named alone. So is one that has no words, as a
 * refused connection has none.
 */
private fun why(err: Exception): String {
    val before = err is SocketException || err is HttpTimeoutException || err is SSLException
    return err.message.takeIf { before } ?: err.javaClass.name
}

/** A URL without its query string, for a message that must not leak one. */
internal fun bare(url: String): String = url.substringBefore('?')

/** The first candidate that is set and non-empty, or empty. */
internal fun first(vararg candidates: String?): String =
    candidates.firstOrNull { !it.isNullOrEmpty() } ?: ""

internal fun trimslash(text: String): String = text.removeSuffix("/")

/**
 * JavaScript's white space, which Number() trims. U+FEFF is in it, and
 * U+0085 is not. The port's own tool reads VAULT_KV with it.
 */
internal fun jsspace(ch: Char): Boolean =
    ch in '\u0009'..'\u000D' || ch in '\u2000'..'\u200A' ||
        ch in " \u00A0\u1680\u2028\u2029\u202F\u205F\u3000\uFEFF"

private fun digitof(ch: Char): Int = if (ch < '\u0080') Character.digit(ch, 16) else -1

private fun digitrun(text: String, from: Int): Int {
    var at = from
    while (at < text.length && text[at] in '0'..'9') {
        at++
    }
    return at
}

private fun decimal(literal: String): Boolean {
    var at = digitrun(literal, 0)
    var digits = at

    if (at < literal.length && '.' == literal[at]) {
        val end = digitrun(literal, at + 1)
        digits += end - (at + 1)
        at = end
    }

    if (0 == digits) {
        return false
    }

    if (at < literal.length && literal[at] in "eE") {
        var from = at + 1
        if (from < literal.length && literal[from] in "+-") {
            from++
        }

        at = digitrun(literal, from)
        if (at == from) {
            return false
        }
    }

    return at == literal.length
}

private fun radixof(kind: Char): Int = when (kind) {
    'x', 'X' -> 16
    'o', 'O' -> 8
    'b', 'B' -> 2
    else -> 0
}

private fun radixed(digits: String, radix: Int): Double {
    if (digits.any { digitof(it) !in 0 until radix }) {
        return Double.NaN
    }

    val kept = digits.trimStart('0')

    // A run this long is past a Double in any radix.
    return when {
        kept.isEmpty() -> 0.0
        1100 < kept.length -> Double.POSITIVE_INFINITY
        else -> BigInteger(kept, radix).toDouble()
    }
}

/** Text as the canonical's Number() reads it: NaN where it is no number there. */
internal fun textnumber(text: String): Double {
    var literal = text.dropWhile { jsspace(it) }.dropLastWhile { jsspace(it) }
    if (literal.isEmpty()) {
        return 0.0
    }

    if (2 < literal.length && '0' == literal[0] && 0 != radixof(literal[1])) {
        return radixed(literal.substring(2), radixof(literal[1]))
    }

    val sign = if ('-' == literal[0]) -1.0 else 1.0
    if (literal[0] in "+-") {
        literal = literal.substring(1)
    }

    return when {
        "Infinity" == literal -> sign * Double.POSITIVE_INFINITY
        decimal(literal) -> sign * literal.toDouble()
        else -> Double.NaN
    }
}

/**
 * When a logged-in token must be renewed, from its expiry in seconds (a
 * JSON number, or a string as Azure IMDS sends it, read as the canonical's
 * Number() reads it): now + max(seconds - 60, 1). A missing or zero expiry
 * means never renew, and so does a time past the clock.
 */
internal fun renewtime(expires: Json?): Long {
    val seconds = when (expires) {
        is Json.Num -> expires.value
        is Json.Str -> textnumber(expires.value)
        else -> 0.0
    }

    if (!(0 < seconds)) {
        return Long.MAX_VALUE
    }

    // toLong holds a wait past a Long at the largest Long.
    val now = System.currentTimeMillis()
    val wait = (maxOf(seconds - 60, 1.0) * 1000).toLong()

    return if (Long.MAX_VALUE - now < wait) Long.MAX_VALUE else now + wait
}
