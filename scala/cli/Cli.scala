// A tiny app that needs a secret.
//
// It asks sekreto for `api.token` and calls the token-protected API with
// it. Every port ships this same CLI, and test/integration.sh runs all of
// them against the same server from every secret source - which is what
// proves the library, rather than the spec alone.
//
// Usage: java -cp build/sekreto-cli.jar sekreto.Cli <api-url>
//            [--source <source>] [--store <name>]
//
// Sources: env dotenv file hashicorp boru boruwire awssecrets awsparams
//          gcpsecrets azuresecrets onepassword doppler infisical
//          secretspec minivault chain
//
// Each source's configuration arrives in the environment variables its own
// ecosystem already uses (VAULT_*, AWS_*, OP_CONNECT_*, ...), listed in
// chainfor below.

package sekreto

import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.PrintStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import scala.util.control.NonFatal

// Renamed on import: this file's own package is called `sekreto` too, and
// the builder function would otherwise be read as the package.
import com.voxgig.sekreto.{AuthSpec, Json, ProviderSpec, Providers, Refuse, dig}
import com.voxgig.sekreto.sekreto as makesekreto

// THE FULL SET, IMPORTED AND PASSED. The eleven kinds that open a socket,
// sign a request, spawn a process or do cryptography are plugins now, and
// a Sekreto can
// build only the kinds its constructor was handed - so a CLI that must
// reach every source names the set and hands it over. The import alone
// would not do it: loading is the list, never the import.
import com.voxgig.sekreto.plugins.Plugins
import com.voxgig.sekreto.plugins.headervalue
import com.voxgig.sekreto.plugins.jsspace

object Cli:

  private val LANG = "scala"


  // System.out encodes with the PLATFORM charset, and a process started

  // with no LANG gets ASCII: every non-ASCII character in a secret or a

  // caller silently becomes '?'. That is data loss, not a rendering quirk,

  // and it stays invisible until something non-ASCII shows up. Every other

  // port emits UTF-8 whatever the environment says, so this one does too.

  private val OUT = PrintStream(FileOutputStream(FileDescriptor.out), true, "UTF-8")


  // stderr carries a redacted store response, so it has the same problem.

  private val ERR = PrintStream(FileOutputStream(FileDescriptor.err), true, "UTF-8")

  private def env(name: String): Option[String] = Providers.getenv(name)

  private def envor(name: String, fallback: String): String =
    env(name).filter(_.nonEmpty).getOrElse(fallback)

  // A variable that goes back to the system, as a path, a program or a
  // child's argument, is read as the JVM reads it: the JVM writes it back
  // the same way, so the bytes it can keep arrive as they were.
  private def handed(name: String): Option[String] = Option(System.getenv(name))

  private def handedor(name: String, fallback: String): String =
    handed(name).filter(_.nonEmpty).getOrElse(fallback)

  private def chainfor(source: String): List[ProviderSpec] =
    val envspec = ProviderSpec(kind = "env", prefix = env("SEKRETO_PREFIX"))
    val dotenvspec =
      ProviderSpec(kind = "dotenv", file = Some(handedor("SEKRETO_DOTENV", ".env")))
    val filespec =
      ProviderSpec(kind = "file", dir = Some(handedor("SEKRETO_FILEDIR", "/run/secrets")))

    val hashicorpspec = ProviderSpec(
      kind = "hashicorp",
      addr = Some(envor("VAULT_ADDR", "")),
      token = Some(envor("VAULT_TOKEN", "")),
      mount = env("VAULT_MOUNT"),
      kv = env("VAULT_KV").flatMap(kvof),
      vaultnamespace = env("VAULT_NAMESPACE"),
      auth = env("VAULT_AUTH")
        .filter(_.nonEmpty)
        .map: method =>
          AuthSpec(
            method = method,
            role = env("VAULT_ROLE"),
            jwtfile = handed("VAULT_JWT_FILE"),
            roleid = env("VAULT_ROLE_ID"),
            secretid = env("VAULT_SECRET_ID"),
          ),
    )

    val boruspec = ProviderSpec(
      kind = "boru",
      command = Some(handedor("BORU_COMMAND", "boru")),
      namespace = handed("BORU_NAMESPACE"),
      home = handed("BORU_HOME"),
    )

    // The same vault over its wire protocol (`boru vault serve`) instead of
    // the CLI: an address plus a capability token from `vault grant`.
    val boruwirespec = ProviderSpec(
      kind = "boru",
      addr = Some(envor("BORU_ADDR", "")),
      token = Some(envor("BORU_TOKEN", "")),
      namespace = env("BORU_NAMESPACE"),
    )

    val awssecretsspec = ProviderSpec(
      kind = "awssecrets",
      region = env("AWS_REGION"),
      addr = env("AWS_ENDPOINT"),
    )

    val awsparamsspec = ProviderSpec(
      kind = "awsparams",
      region = env("AWS_REGION"),
      addr = env("AWS_ENDPOINT"),
      prefix = env("AWS_PARAM_PREFIX"),
    )

    val gcpspec = ProviderSpec(
      kind = "gcpsecrets",
      project = env("GCP_PROJECT"),
      addr = env("GCP_ADDR"),
      metadataaddr = env("GCP_METADATA_ADDR"),
    )

    val azurespec = ProviderSpec(
      kind = "azuresecrets",
      vault = env("AZURE_VAULT"),
      token = env("AZURE_TOKEN"),
      tenant = env("AZURE_TENANT"),
      clientid = env("AZURE_CLIENT_ID"),
      clientsecret = env("AZURE_CLIENT_SECRET"),
      loginaddr = env("AZURE_LOGIN_ADDR"),
      imdsaddr = env("AZURE_IMDS_ADDR"),
    )

    val onepasswordspec = ProviderSpec(
      kind = "onepassword",
      addr = env("OP_CONNECT_HOST"),
      token = env("OP_CONNECT_TOKEN"),
      vault = env("OP_VAULT"),
    )

    val dopplerspec = ProviderSpec(
      kind = "doppler",
      token = env("DOPPLER_TOKEN"),
      project = env("DOPPLER_PROJECT"),
      config = env("DOPPLER_CONFIG"),
      addr = env("DOPPLER_ADDR"),
    )

    // SecretSpec's own environment variables where it has them
    // (SECRETSPEC_FILE, _PROFILE, _PROVIDER, _REASON are read by the
    // secretspec CLI itself), so a shell already set up for secretspec needs
    // nothing further.
    // The mini vault, read-only here: the CLI is an app that needs a
    // secret, and writing one is a separate act with its own API.
    val minivaultspec = ProviderSpec(
      kind = "minivault",
      file = Some(handed("SEKRETO_VAULT_FILE").getOrElse("")),
      vaultkey = env("SEKRETO_VAULT_KEY"),
      passphrase = Some(env("SEKRETO_VAULT_PASSPHRASE").getOrElse("")),
    )

    val secretspecspec = ProviderSpec(
      kind = "secretspec",
      command = Some(handedor("SECRETSPEC_COMMAND", "secretspec")),
      file = handed("SECRETSPEC_FILE"),
      profile = handed("SECRETSPEC_PROFILE"),
      backend = handed("SECRETSPEC_PROVIDER"),
      reason = handed("SECRETSPEC_REASON"),
    )

    val infisicalspec = ProviderSpec(
      kind = "infisical",
      addr = env("INFISICAL_ADDR"),
      token = env("INFISICAL_TOKEN"),
      clientid = env("INFISICAL_CLIENT_ID"),
      clientsecret = env("INFISICAL_CLIENT_SECRET"),
      project = env("INFISICAL_PROJECT"),
      environment = env("INFISICAL_ENV"),
      path = env("INFISICAL_PATH"),
    )

    source match
      case "env"          => List(envspec)
      case "dotenv"       => List(dotenvspec)
      case "file"         => List(filespec)
      case "hashicorp"    => List(hashicorpspec)
      case "boru"         => List(boruspec)
      case "boruwire"     => List(boruwirespec)
      case "awssecrets"   => List(awssecretsspec)
      case "awsparams"    => List(awsparamsspec)
      case "gcpsecrets"   => List(gcpspec)
      case "azuresecrets" => List(azurespec)
      case "onepassword"  => List(onepasswordspec)
      case "doppler"      => List(dopplerspec)
      case "infisical"    => List(infisicalspec)
      case "secretspec"   => List(secretspecspec)
      case "minivault"    => List(minivaultspec)
      // The default: the chain an app would actually ship with - local
      // overrides first, shared vaults last.
      case _ => List(envspec, dotenvspec, hashicorpspec, boruspec)

  /** The value of a `--flag value` pair, or "" when the flag is absent. */
  private def flag(args: Array[String], name: String): String =
    val at = args.indexOf(name)
    if -1 == at || at + 1 >= args.length then "" else args(at + 1)

  /** SEKRETO_REFUSE: the methods this run refuses, comma-separated - how
    * test/integration.sh drives the `refuse` option end to end.
    */
  private def refusing(listed: Option[String]): Option[Refuse] =
    listed.map: text =>
      val methods = text.split(",").map(_.trim).toList
      (method, url) =>
        if methods.contains(method) then Some(RuntimeException(s"refused $method $url")) else None

  private def run(args: Array[String]): Int =
    val url = if args.nonEmpty then args(0) else "http://127.0.0.1:8099/whoami"

    val source = Some(flag(args, "--source")).filter(_.nonEmpty).getOrElse("chain")

    // --store names a store outright: the secret must come from that one,
    // not from whichever provider happens to answer first.
    val store = flag(args, "--store")

    val secrets = makesekreto(chainfor(source), Plugins.ALL, refuse = refusing(env("SEKRETO_REFUSE")))

    val token =
      try
        if store.isEmpty then secrets.get("api.token")
        else secrets.getfrom(store, "api.token")
      catch
        case NonFatal(err) =>
          ERR.println(s"sekreto-cli: ${err.getMessage}")
          return 2

    val bearer =
      try headervalue("Authorization", s"Bearer $token", url)
      catch
        case NonFatal(err) =>
          ERR.println(s"sekreto-cli: ${err.getMessage}")
          return 1

    val request = HttpRequest
      .newBuilder()
      .uri(URI.create(url))
      .header("Authorization", bearer)
      .header("X-Sekreto-Lang", LANG)
      .GET()
      .build()

    val response: HttpResponse[String] =
      try
        HttpClient
          .newBuilder()
          .version(HttpClient.Version.HTTP_1_1)
          .build()
          .send(request, HttpResponse.BodyHandlers.ofString())
      catch
        case NonFatal(err) =>
          ERR.println(
            "sekreto-cli: " + secrets.redact(Option(err.getMessage).getOrElse(err.toString)),
          )
          return 1

    if 200 != response.statusCode() then
      // Never print the token itself, even when the call fails.
      ERR.println("sekreto-cli: " + secrets.redact(response.body()))
      return 1

    val caller = Json.parse(response.body()).dig("caller")

    // Assembled field by field, in the spec's order. Printing a map here is
    // what has bitten port after port: the language's own key order is not
    // the one every other port prints.
    val line = StringBuilder("{\"ok\":true")
    line.append(",\"lang\":").append(Json.quote(LANG))
    line.append(",\"source\":").append(Json.quote(source))
    line.append(",\"store\":").append(Json.quote(store))
    line.append(",\"caller\":").append(caller.map(Json.stringify).getOrElse("null"))
    line.append("}")

    OUT.println(line.toString)

    0

  def main(args: Array[String]): Unit = System.exit(run(args))

/** VAULT_KV as the canonical's parseInt(text, 10) reads it: None when it
  * holds no number. The white space before it is JavaScript's.
  */
private def kvof(text: String): Option[Int] =
  "^[+-]?[0-9]+".r
    .findFirstIn(text.dropWhile(jsspace))
    .map(found => BigInt(found).max(Int.MinValue).min(Int.MaxValue).toInt)
