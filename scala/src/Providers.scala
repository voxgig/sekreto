// THE BUILT-IN PROVIDER KINDS - the same four in every port.
//
// A provider answers one question: "do you have this secret?" It returns
// the value, or None to mean "ask the next one". Nothing else about a
// provider is visible to the caller - which is the point: an app reads
// `api.token` and never learns whether it came from the environment, a
// .env file or a mounted secret directory.
//
// What makes a kind built in is that it reads AT MOST A LOCAL FILE: no
// socket, no TLS, no crypto, no child process. These four are the floor
// every chain stands on, and a chain that reads secrets from options, the
// environment, a plaintext `.env` and a mounted secret directory works with
// no plugin loaded at all. Everything else - the vault clients, the cloud
// stores, the two CLIs, and `sigv4` with them - is a voxgig/plugin
// definition under `plugins/`, and this file is the reason the core links
// none of it (docs/design/plugin-providers.md).
//
// Two failure shapes, and they are never interchangeable. A store that does
// not hold the secret is a MISS (None) - the chain carries on. A store that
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
import java.util.Locale
import scala.annotation.tailrec

object Providers:

  /** An environment variable as UTF-8 text, or None when it is not set.
    * Internal: the kinds and this port's own tool read the environment
    * through it, and it is no part of the API.
    *
    * The JVM decodes the environment by the locale, and with none it loses
    * every character past ASCII. Where it did not decode by UTF-8, the
    * bytes come from the record the system keeps of the environment the
    * process began with, which Linux has. That record stands for the JVM's
    * own reading only where the two agree, and any doubt leaves the JVM's
    * answer as it is.
    */
  def getenv(name: String): Option[String] =
    val held = Option(System.getenv(name))

    try
      val jnu = System.getProperty("sun.jnu.encoding")
      val want = name.getBytes(StandardCharsets.UTF_8)

      if null == jnu || jnu.equalsIgnoreCase("UTF-8") || jnu.equalsIgnoreCase("UTF8") then held
      else if name != String(want, StandardCharsets.UTF_8) then held
      else
        envvalue(Files.readAllBytes(Paths.get("/proc/self/environ")), want) match
          case None => held
          case Some(value) =>
            val read = Charset.forName(jnu)
            val asname = String(want, read)
            val asvalue = String(value, read)
            val agrees = System.getenv().entrySet().stream()
              .anyMatch(entry => asname == entry.getKey && asvalue == entry.getValue)

            if agrees then Some(String(value, StandardCharsets.UTF_8)) else held
    catch
      case _: IOException      => held
      case _: RuntimeException => held

  /** The bytes of the first variable of this name, or None. */
  private def envvalue(began: Array[Byte], want: Array[Byte]): Option[Array[Byte]] =
    @tailrec
    def from(at: Int): Option[Array[Byte]] =
      if at >= began.length then None
      else
        var end = at
        while end < began.length && 0 != began(end) do end += 1

        var eq = at
        while eq < end && '=' != began(eq).toChar do eq += 1

        if eq < end && eq - at == want.length
          && java.util.Arrays.equals(java.util.Arrays.copyOfRange(began, at, eq), want)
        then Some(java.util.Arrays.copyOfRange(began, eq + 1, end))
        else from(end + 1)

    from(0)

  /** The path of the file that `text` names, with `suffix` on its last name.
    * Internal, as `getenv` is.
    *
    * A name is UTF-8 whatever the locale. The JVM writes one by the locale,
    * and so misses the file or refuses the name. Only a URI gives it the
    * bytes of a name.
    */
  def pathof(text: String, suffix: String = ""): Path =
    if ownname(text) then Paths.get(text + suffix) else rawpath(text + suffix)

  /** Is a name to be written as the JVM writes it? It is where that is UTF-8
    * too, and where the file of that name is there and the UTF-8 one is not.
    */
  def ownname(text: String): Boolean =
    val raw = text.getBytes(StandardCharsets.UTF_8)
    if StandardCharsets.UTF_8 == written || raw.length == text.length
      || text != String(raw, StandardCharsets.UTF_8)
    then true
    else
      try
        val own = Paths.get(text)
        missing(rawpath(text)) && !missing(own)
      catch case _: InvalidPathException => false

  /** The encoding in which the JVM writes a name for the system. UTF-8 stands
    * for a system whose names are no bytes as well.
    */
  def written: Charset =
    if '/' != java.io.File.separatorChar then StandardCharsets.UTF_8
    else
      try Charset.forName(System.getProperty("sun.jnu.encoding"))
      catch case _: IllegalArgumentException => StandardCharsets.UTF_8

  private def rawpath(text: String): Path =
    val rooted = text.startsWith("/")
    val uri = StringBuilder(if rooted then "file://" else "file:///")
    for one <- text.getBytes(StandardCharsets.UTF_8) do
      uri.append(if '/' == one then "/" else String.format("%%%02X", one))
    val path = Paths.get(URI.create(uri.toString))

    if rooted then path else path.subpath(0, path.getNameCount)

  private def missing(path: Path): Boolean =
    try
      Files.readAttributes(path, classOf[BasicFileAttributes])
      false
    catch
      case _: NoSuchFileException => true
      case _: IOException         => absent(path)

  /** Does this read failure mean "no secrets here", rather than "I could not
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
  private[sekreto] def absent(file: Path): Boolean =
    @tailrec def under(at: Path): Boolean =
      if null == at then false
      else
        val known: Option[Boolean] =
          try Some(!Files.readAttributes(at, classOf[BasicFileAttributes]).isDirectory)
          catch
            case _: NoSuchFileException => Some(true)
            // Not reached either: the one above it decides.
            case _: IOException => None

        known match
          case Some(answer) => answer
          case None => under(at.getParent)

    under(file.getParent)

  /** An address with any userinfo replaced by `[redacted]`, for messages.
    *
    * Every refusal below names the address it refused, and one of them fires
    * precisely because the address carries a credential - so printing it
    * verbatim wrote the password to stderr and into the logs. It cannot be
    * cleaned up afterwards either: that password was never resolved as a
    * secret, so redact() has never seen it and never will. The host is what
    * a reader needs to identify which chain entry is at fault; the userinfo
    * is not.
    */
  private[sekreto] def safeaddr(addr: String): String =
    val mark = addr.indexOf("://")

    if -1 == mark then addr
    else
      val rest = addr.substring(mark + 3)
      val stop = rest.indexWhere(ch => "/?#".contains(ch))
      val authority = if -1 == stop then rest else rest.substring(0, stop)

      val at = authority.lastIndexOf('@')

      if -1 == at then addr
      else addr.substring(0, mark + 3) + "[redacted]" + addr.substring(mark + 3 + at)

  /** Refuse to send a secret-bearing credential in the clear.
    *
    * A vault API is HTTPS in any real deployment; plaintext is a dev-mode
    * convenience. Sending a token over http to anything but the local
    * machine puts both the token and the secret it fetches on the wire for
    * anyone on the path, so sekreto will not do it. Loopback stays allowed:
    * that is `vault server -dev`, `boru vault serve`, and this repo's own
    * test harness.
    *
    * IN THE CORE, though every caller is a plugin. The rule an address is
    * held to must not vary with which vault client happens to be loaded,
    * and a plugin that forgot to call it would be a hole in a rule the
    * library states once. It reads a string and opens nothing.
    *
    * The address is read by hand, in the same handful of steps in every
    * port, rather than by each platform's URL parser. That is deliberate.
    * A dozen parsers disagree about malformed input - where userinfo ends,
    * whether `0177.0.0.1` is loopback, what an unclosed bracket means - and
    * a check that answers differently in different ports is not a check.
    *
    * The rule this parse obeys, and the reason it can be trusted: it is
    * never more permissive than the HTTP client that will dial the address.
    * It ends the authority at `/`, `?` or `#` only, so a client that also
    * breaks on `\` (WHATWG does) can only ever see a SHORTER host than this
    * does. It refuses userinfo outright rather than locating its end. It
    * compares the host literally, so a numeric form no parser here agrees on
    * is refused rather than guessed at.
    */
  def checkaddr(addr: String): Unit =
    val (host, _) = splitaddr(addr)

    if !addr.startsWith("https://")
      && "localhost" != host && "127.0.0.1" != host && "::1" != host && "[::1]" != host
    then
      throw SekretoError(
        s"sekreto: refusing to send a token in plaintext to ${safeaddr(addr)} (use https)",
      )

  private val PORT = "(?::(?:0*+([1-9][0-9]{0,4}))?)?".r

  /** The host in lower case, brackets and all, and the port: the scheme's own
    * where the address names none. Refuses all that `checkaddr` does but
    * plaintext, for the metadata servers that are asked over http.
    */
  def splitaddr(addr: String): (String, Int) =
    val scheme =
      if addr.startsWith("https://") then "https://"
      else if addr.startsWith("http://") then "http://"
      else throw SekretoError(s"sekreto: not an http(s) address: ${safeaddr(addr)}")

    val rest = addr.substring(scheme.length)
    val end = rest.indexWhere(ch => "/?#".contains(ch))
    val authority = if -1 == end then rest else rest.substring(0, end)

    // Userinfo is refused outright rather than parsed around, and on https
    // as well as http. No store this library speaks authenticates by
    // userinfo - they take a token or a signature - so an address carrying
    // one is a mistake at best. At worst it is the attack this whole
    // function exists to stop: `http://localhost:8200@evil.example.com/` is
    // a request to evil.example.com that reads, to anything that splits the
    // authority on ':', as loopback.
    if authority.contains("@") then
      throw SekretoError(
        s"sekreto: refusing an address with embedded credentials: ${safeaddr(addr)}",
      )

    // A bracketed IPv6 literal keeps its brackets. Splitting the authority
    // on the first colon yields '[', so `http://[::1]:8200` could never
    // match - which made the '[::1]' entry above unreachable, and refused
    // a legitimate local vault.
    val mark =
      if authority.startsWith("[") then authority.indexOf("]") + 1
      else (authority + ":").indexOf(":")

    // An opening bracket with no closing one is not an address at all, nor
    // is a port that no client can dial.
    val port = authority.substring(mark) match
      case PORT(null)                            => if "https://" == scheme then 443 else 80
      case PORT(digits) if 65535 >= digits.toInt => digits.toInt
      case _ =>
        throw SekretoError(s"sekreto: not a valid http(s) address: ${safeaddr(addr)}")

    (authority.substring(0, mark).toLowerCase(Locale.ROOT), port)

  /** Environment variables: `api.token` from `API_TOKEN`. */
  class Env(prefix: Option[String] = None, source: Option[Map[String, String]] = None)
      extends Provider:

    override def lookup(name: String): Option[String] =
      val key = envkey(name, prefix)
      source match
        case None         => getenv(key)
        case Some(values) => values.get(key)

    override def describe(): String =
      "env" + (if prefix.exists(_.nonEmpty) then s":${prefix.get}" else "")

  /** A `.env` file, read once, keyed exactly like the environment. */
  class Dotenv(file: String, prefix: Option[String] = None) extends Provider:

    private var values: Option[Map[String, String]] = None

    private def load(): Map[String, String] =
      values match
        case Some(loaded) => loaded
        case None =>
          val path = pathof(file)

          val loaded: Map[String, String] =
            try parsedotenv(String(Files.readAllBytes(path), StandardCharsets.UTF_8))
            catch
              // An absent file - or an absent directory - means "no secrets
              // here", exactly like the file provider.
              case _: NoSuchFileException => Map.empty
              case err: IOException =>
                if absent(path) then Map.empty
                else
                  throw SekretoError(
                    s"sekreto: dotenv provider cannot read $file: ${err.getMessage}",
                  )

          values = Some(loaded)
          loaded

    override def lookup(name: String): Option[String] = load().get(envkey(name, prefix))

    override def describe(): String = s"dotenv:$file"

  /** Literal values, keyed like environment variables. The spec uses this to
    * test chain behaviour without touching the outside world.
    */
  class Memory(source: Option[Map[String, String]] = None, prefix: Option[String] = None)
      extends Provider:

    private val values: Map[String, String] = source.getOrElse(Map.empty)

    override def lookup(name: String): Option[String] = values.get(envkey(name, prefix))

    override def describe(): String =
      "memory" + (if prefix.exists(_.nonEmpty) then s":${prefix.get}" else "")

  /** A directory of one-secret-per-file entries, keyed like the environment:
    * `api.token` reads `<dir>/API_TOKEN`.
    *
    * This is the shape of a mounted Kubernetes Secret, a Docker or Swarm
    * secret, and a systemd credentials directory, so those all work with no
    * further configuration. One trailing newline is stripped - tools that
    * write these files disagree about it, and a newline is never part of a
    * secret on purpose.
    */
  class File(dir: String, prefix: Option[String] = None) extends Provider:

    override def lookup(name: String): Option[String] =
      val key = envkey(name, prefix)
      val file = if dir.isEmpty then key else java.io.File(dir, key).getPath
      val path = pathof(file)

      val text =
        try Some(String(Files.readAllBytes(path), StandardCharsets.UTF_8))
        catch
          // An absent file - or an absent directory - means "no secrets
          // here", exactly like a missing .env.
          case _: NoSuchFileException => None
          case err: IOException =>
            if absent(path) then None
            else throw SekretoError(s"sekreto: file provider cannot read $file: ${err.getMessage}")

      text.map: body =>
        if body.endsWith("\r\n") then body.dropRight(2)
        else if body.endsWith("\n") then body.dropRight(1)
        else body

    override def describe(): String = s"file:$dir"

/** The four built-in kinds, as voxgig/plugin definitions.
  *
  * Every kind is made the same way, built-in or plugin, shipped or custom:
  * one `providerplugin` call. `Sekreto` puts these into its catalog first,
  * then whatever `plugins` handed in, so a plugin naming a built-in kind
  * replaces it - a host substituting an implementation, never an accident,
  * because these four names are documented.
  */
val BUILTINS: List[Definition] = List(
  providerplugin("env", spec => Providers.Env(spec.prefix)),
  providerplugin("memory", spec => Providers.Memory(spec.values, spec.prefix)),
  providerplugin("dotenv", spec => Providers.Dotenv(spec.file.getOrElse(".env"), spec.prefix)),
  providerplugin("file", spec => Providers.File(spec.dir.getOrElse(""), spec.prefix)),
)

/** Every kind this library ships, built in or as a plugin, so that a kind
  * sekreto has never heard of can be told from one that exists as a plugin
  * and was not passed in.
  *
  * A list of names and nothing more: naming a plugin here does not reach
  * it, which is the point - the core must not.
  */
object KINDS:

  val builtin: List[String] = List("env", "memory", "dotenv", "file")

  val plugin: List[String] = List(
    "hashicorp",
    "boru",
    "awssecrets",
    "awsparams",
    "gcpsecrets",
    "azuresecrets",
    "onepassword",
    "doppler",
    "infisical",
    "secretspec",
    "minivault",
  )
