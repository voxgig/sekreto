// AWS Signature Version 4, hand-rolled - AND UNDER `plugins/`.
//
// The core of no port imports a hash function. Signing is what the two AWS
// kinds need and nothing else does, so it moved here with them: a chain of
// the four built-in kinds links no MessageDigest and no Mac, which is what
// `make check-core` reads back off the compiled core.
//
// The AWS providers need exactly one thing from the AWS SDK - request
// signing - and taking the SDK for it would break the no-dependency rule
// that keeps the ports honest. SigV4 is a stable, published algorithm built
// from HMAC-SHA256, which the JDK already has.
//
// `sigv4` is pure: the caller passes the timestamp, so the same input
// yields the same signature everywhere. That is what lets the shared spec
// carry known-answer cases that all ports must reproduce bit-for-bit, and
// lets the integration mock recompute the signature server-side.
//
// A port of typescript/plugins/sigv4.ts, which is canonical.

package com.voxgig.sekreto.plugins

import java.io.ByteArrayOutputStream
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import scala.collection.immutable.ListMap
import scala.collection.immutable.TreeMap

import com.voxgig.sekreto.Providers.splitaddr
import com.voxgig.sekreto.SekretoError

/** One request to sign - the same declarative shape the shared spec uses.
  * `datetime` is `YYYYMMDDTHHMMSSZ`, and it is the caller's, so that signing
  * is a pure function of its input.
  */
case class Signing(
    method: String,
    url: String,
    service: String,
    region: String,
    keyid: String,
    secret: String,
    datetime: String,
    headers: Map[String, String] = Map.empty,
    body: String = "",
    session: Option[String] = None,
)

private[plugins] def hex(bytes: Array[Byte]): String =
  val out = StringBuilder()

  for byte <- bytes do out.append("%02x".format(byte.toInt & 0xff))

  out.toString

private[plugins] def sha256hex(text: String): String =
  try hex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)))
  catch
    // Every JDK ships SHA-256; a JVM without it cannot sign anything.
    case err: NoSuchAlgorithmException =>
      throw SekretoError(s"sekreto: sigv4: no SHA-256: ${err.getMessage}")

private[plugins] def hmac(key: Array[Byte], text: String): Array[Byte] =
  try
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    mac.doFinal(text.getBytes(StandardCharsets.UTF_8))
  catch
    case err: GeneralSecurityException =>
      throw SekretoError(s"sekreto: sigv4: no HmacSHA256: ${err.getMessage}")

/** RFC 3986 escaping, which is stricter than the usual URL encoder: AWS
  * wants everything but unreserved characters escaped, with uppercase hex.
  */
private[plugins] def uriescape(text: String): String =
  val out = StringBuilder()

  for byte <- text.getBytes(StandardCharsets.UTF_8) do
    val ch = byte.toInt & 0xff

    if ('A'.toInt <= ch && 'Z'.toInt >= ch) ||
      ('a'.toInt <= ch && 'z'.toInt >= ch) ||
      ('0'.toInt <= ch && '9'.toInt >= ch) ||
      '-'.toInt == ch || '_'.toInt == ch || '.'.toInt == ch || '~'.toInt == ch
    then out.append(ch.toChar)
    else out.append('%').append("%02X".format(ch))

  out.toString

private val MALFORMED = "%(?![0-9A-Fa-f]{2})".r

/** Percent-decode, and nothing else: `+` stays `+`, as on the wire. */
private[plugins] def uridecode(text: String): String =
  def refused = SekretoError("sekreto: sigv4: malformed escape in the query")

  if MALFORMED.findFirstIn(text).nonEmpty then throw refused

  val bytes = text.getBytes(StandardCharsets.UTF_8)
  val out = ByteArrayOutputStream()
  var index = 0

  while index < bytes.length do
    if '%' == bytes(index) then
      val high = Character.digit(bytes(index + 1).toInt, 16)
      out.write(16 * high + Character.digit(bytes(index + 2).toInt, 16))
      index += 3
    else
      out.write(bytes(index).toInt)
      index += 1

  try StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(out.toByteArray)).toString
  catch case _: CharacterCodingException => throw refused

/** The canonical query string: each pair RFC 3986-escaped, sorted by escaped
  * key then escaped value.
  */
private[plugins] def canonicalquery(query: String): String =
  if query.isEmpty then ""
  else
    query
      .split("&", -1)
      .map: pair =>
        val eq = pair.indexOf('=')
        val key = if -1 == eq then pair else pair.substring(0, eq)
        val value = if -1 == eq then "" else pair.substring(eq + 1)
        (uriescape(uridecode(key)), uriescape(uridecode(value)))
      .sortBy(pair => (pair._1, pair._2))
      .map((key, value) => s"$key=$value")
      .mkString("&")

private val ADDRPARTS = "(?s)([^/?#]*//)?(?:[^/?#]*@)?([^/?#]*)(.*)".r

/** The address with its host as it is signed: in lower case, the port a plain
  * number, and the scheme's own left out.
  */
private[plugins] def plainaddr(addr: String): String = addr match
  case ADDRPARTS(mark, authority, rest) =>
    val scheme = Option(mark).getOrElse("").toLowerCase(Locale.ROOT)
    val (host, port) = splitaddr(scheme + authority + rest.takeWhile('?' != _))
    val own = if "https://" == scheme then 443 else 80

    scheme + host + (if own == port then "" else s":$port") + rest

/** Sign one request. Returns the headers to attach: authorization,
  * x-amz-date, and x-amz-security-token when a session token was given, in
  * that order - the spec compares the result as a JSON object, and callers
  * print it field by field.
  */
def sigv4(input: Signing): ListMap[String, String] =
  val addr = plainaddr(input.url)

  // Ahead of `URI.create`, whose error repeats the address.
  val query = canonicalquery(addr.takeWhile('#' != _).dropWhile('?' != _).drop(1))

  val url =
    try URI.create(addr)
    catch
      case _: IllegalArgumentException =>
        throw SekretoError(s"sekreto: not a valid http(s) address: ${addr.takeWhile('?' != _)}")

  val date = input.datetime.substring(0, 8)
  val session = input.session.filter(_.nonEmpty)

  // Every header that will be signed: the caller's extras, plus host and
  // x-amz-date (and the session token when present), lower-cased and trimmed
  // the way the canonical form requires. A TreeMap keeps them sorted by
  // name, which is the canonical order.
  //
  // Canonical header values are trimmed AND internally collapsed - AWS folds
  // sequential whitespace to one space before signing, so a header like
  // "a  b" must sign as "a b" or the service refuses it.
  var headers = TreeMap.empty[String, String]

  for (key, value) <- input.headers do
    headers = headers.updated(key.toLowerCase(Locale.ROOT), value.trim.replaceAll("\\s+", " "))

  headers = headers.updated("host", url.getRawAuthority)
  headers = headers.updated("x-amz-date", input.datetime)
  session.foreach(value => headers = headers.updated("x-amz-security-token", value))

  val canonicalheaders = headers.toList.map((key, value) => s"$key:$value\n").mkString
  val signedheaders = headers.keys.mkString(";")

  val rawpath = url.getRawPath
  val path = if null == rawpath || rawpath.isEmpty then "/" else rawpath

  val canonicalrequest = List(
    input.method.toUpperCase(Locale.ROOT),
    path,
    query,
    canonicalheaders,
    signedheaders,
    sha256hex(input.body),
  ).mkString("\n")

  val scope = s"$date/${input.region}/${input.service}/aws4_request"

  val stringtosign = List(
    "AWS4-HMAC-SHA256",
    input.datetime,
    scope,
    sha256hex(canonicalrequest),
  ).mkString("\n")

  val kdate = hmac(("AWS4" + input.secret).getBytes(StandardCharsets.UTF_8), date)
  val kregion = hmac(kdate, input.region)
  val kservice = hmac(kregion, input.service)
  val ksigning = hmac(kservice, "aws4_request")
  val signature = hex(hmac(ksigning, stringtosign))

  var out = ListMap.empty[String, String]

  out = out.updated(
    "authorization",
    s"AWS4-HMAC-SHA256 Credential=${input.keyid}/$scope" +
      s", SignedHeaders=$signedheaders" +
      s", Signature=$signature",
  )
  out = out.updated("x-amz-date", input.datetime)

  session.foreach(value => out = out.updated("x-amz-security-token", value))

  out
