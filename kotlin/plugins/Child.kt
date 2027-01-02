// What a child process is given, for the two kinds that run one: boru and
// secretspec. `runcmd` in Httpjson.kt runs it.

package com.voxgig.sekreto.plugins

import com.voxgig.sekreto.Providers.ownname
import com.voxgig.sekreto.Providers.written
import com.voxgig.sekreto.SekretoError

import java.io.File
import java.nio.charset.Charset
import java.nio.charset.StandardCharsets

/**
 * An argument or a variable of a child, as the text whose bytes the JVM
 * writes as the UTF-8 of `text`. Written by the locale it would hold `?` for
 * a character, and so ask for another secret.
 */
internal fun childtext(text: String, command: String): String =
    shaped(text.toByteArray(StandardCharsets.UTF_8), command)

/** A path for a child, by the rule of `Providers.pathof`. */
internal fun childpath(text: String, command: String): String =
    shaped(text.toByteArray(if (ownname(text)) written() else StandardCharsets.UTF_8), command)

private fun shaped(raw: ByteArray, command: String): String {
    // An older JVM writes a child's text in the default encoding.
    val older = '/' == File.separatorChar && 19 > Runtime.version().feature()
    val read = if (older) Charset.defaultCharset() else written()
    val text = String(raw, read)
    if (!raw.contentEquals(text.toByteArray(read))) {
        throw SekretoError(
            "sekreto: cannot run $command: the JVM hands over no text past ASCII" +
                " in this locale (use a UTF-8 one)",
        )
    }
    return text
}
