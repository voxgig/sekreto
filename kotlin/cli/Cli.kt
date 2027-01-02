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
// THE CLI PASSES THE FULL PLUGIN SET, because it is a harness that must
// be able to reach every store the library ships. An application passes
// only the kinds its own chain names - that is the point of the split,
// and this file is the one place in the port that legitimately wants all
// eleven (docs/design/plugin-providers.md).
//
// Sources: env dotenv file hashicorp boru boruwire awssecrets awsparams
//          gcpsecrets azuresecrets onepassword doppler infisical
//          secretspec minivault chain
//
// Each source's configuration arrives in the environment variables its own
// ecosystem already uses (VAULT_*, AWS_*, OP_CONNECT_*, ...), listed in
// chainfor below.

@file:JvmName("Cli")

package sekreto

import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.PrintStream

import com.voxgig.sekreto.AuthSpec
import com.voxgig.sekreto.Json
import com.voxgig.sekreto.ProviderSpec
import com.voxgig.sekreto.Providers.envtext
import com.voxgig.sekreto.Refuse
import com.voxgig.sekreto.plugins.Plugins
import com.voxgig.sekreto.plugins.headervalue
import com.voxgig.sekreto.plugins.jsspace
import com.voxgig.sekreto.sekreto
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import kotlin.system.exitProcess

private const val LANG = "kotlin"

// System.out encodes with the PLATFORM charset, and a process started with
// no LANG gets ASCII: every non-ASCII character in a secret or a caller
// silently becomes '?'. That is data loss, not a rendering quirk, and it
// stays invisible until something non-ASCII shows up. Every other port
// emits UTF-8 whatever the environment says, so this one does too.
private val OUT = PrintStream(FileOutputStream(FileDescriptor.out), true, Charsets.UTF_8)

// stderr carries a redacted store response, so it has the same problem.
private val ERR = PrintStream(FileOutputStream(FileDescriptor.err), true, Charsets.UTF_8)

private fun envor(name: String, fallback: String): String {
    val value = envtext(name)
    return if (value.isNullOrEmpty()) fallback else value
}

// A variable that goes back to the system, as a path, a program or a
// child's argument, is read as the JVM reads it: the JVM writes it back
// the same way, so the bytes it can keep arrive as they were.
private fun handedor(name: String, fallback: String): String {
    val value = System.getenv(name)
    return if (value.isNullOrEmpty()) fallback else value
}

private fun chainfor(source: String): List<ProviderSpec> {
    val envspec = ProviderSpec(kind = "env", prefix = envtext("SEKRETO_PREFIX"))
    val dotenvspec = ProviderSpec(kind = "dotenv", file = handedor("SEKRETO_DOTENV", ".env"))
    val filespec = ProviderSpec(kind = "file", dir = handedor("SEKRETO_FILEDIR", "/run/secrets"))

    val vaultauth = envtext("VAULT_AUTH")
    val hashicorpspec = ProviderSpec(
        kind = "hashicorp",
        addr = envor("VAULT_ADDR", ""),
        token = envor("VAULT_TOKEN", ""),
        mount = envtext("VAULT_MOUNT"),
        kv = kvof(envtext("VAULT_KV")),
        vaultnamespace = envtext("VAULT_NAMESPACE"),
        auth = if (vaultauth.isNullOrEmpty()) {
            null
        } else {
            AuthSpec(
                method = vaultauth,
                role = envtext("VAULT_ROLE"),
                jwtfile = System.getenv("VAULT_JWT_FILE"),
                roleid = envtext("VAULT_ROLE_ID"),
                secretid = envtext("VAULT_SECRET_ID"),
            )
        },
    )

    val boruspec = ProviderSpec(
        kind = "boru",
        command = handedor("BORU_COMMAND", "boru"),
        namespace = System.getenv("BORU_NAMESPACE"),
        home = System.getenv("BORU_HOME"),
    )

    // The same vault over its wire protocol (`boru vault serve`) instead of
    // the CLI: an address plus a capability token from `vault grant`.
    val boruwirespec = ProviderSpec(
        kind = "boru",
        addr = envor("BORU_ADDR", ""),
        token = envor("BORU_TOKEN", ""),
        namespace = envtext("BORU_NAMESPACE"),
    )

    val awssecretsspec = ProviderSpec(
        kind = "awssecrets",
        region = envtext("AWS_REGION"),
        addr = envtext("AWS_ENDPOINT"),
    )

    val awsparamsspec = ProviderSpec(
        kind = "awsparams",
        region = envtext("AWS_REGION"),
        addr = envtext("AWS_ENDPOINT"),
        prefix = envtext("AWS_PARAM_PREFIX"),
    )

    val gcpspec = ProviderSpec(
        kind = "gcpsecrets",
        project = envtext("GCP_PROJECT"),
        addr = envtext("GCP_ADDR"),
        metadataaddr = envtext("GCP_METADATA_ADDR"),
    )

    val azurespec = ProviderSpec(
        kind = "azuresecrets",
        vault = envtext("AZURE_VAULT"),
        token = envtext("AZURE_TOKEN"),
        tenant = envtext("AZURE_TENANT"),
        clientid = envtext("AZURE_CLIENT_ID"),
        clientsecret = envtext("AZURE_CLIENT_SECRET"),
        loginaddr = envtext("AZURE_LOGIN_ADDR"),
        imdsaddr = envtext("AZURE_IMDS_ADDR"),
    )

    val onepasswordspec = ProviderSpec(
        kind = "onepassword",
        addr = envtext("OP_CONNECT_HOST"),
        token = envtext("OP_CONNECT_TOKEN"),
        vault = envtext("OP_VAULT"),
    )

    val dopplerspec = ProviderSpec(
        kind = "doppler",
        token = envtext("DOPPLER_TOKEN"),
        project = envtext("DOPPLER_PROJECT"),
        config = envtext("DOPPLER_CONFIG"),
        addr = envtext("DOPPLER_ADDR"),
    )

    // SecretSpec's own environment variables where it has them
    // (SECRETSPEC_FILE, _PROFILE, _PROVIDER, _REASON are read by the
    // secretspec CLI itself), so a shell already set up for secretspec needs
    // nothing further.
    val secretspecspec = ProviderSpec(
        kind = "secretspec",
        command = handedor("SECRETSPEC_COMMAND", "secretspec"),
        file = System.getenv("SECRETSPEC_FILE"),
        profile = System.getenv("SECRETSPEC_PROFILE"),
        backend = System.getenv("SECRETSPEC_PROVIDER"),
        reason = System.getenv("SECRETSPEC_REASON"),
    )

    // The mini vault, read-only here: the CLI is an app that needs a
    // secret, and writing one is a separate act with its own API.
    val minivaultspec = ProviderSpec(
        kind = "minivault",
        file = System.getenv("SEKRETO_VAULT_FILE") ?: "",
        vaultkey = envtext("SEKRETO_VAULT_KEY"),
        passphrase = envtext("SEKRETO_VAULT_PASSPHRASE") ?: "",
    )

    val infisicalspec = ProviderSpec(
        kind = "infisical",
        addr = envtext("INFISICAL_ADDR"),
        token = envtext("INFISICAL_TOKEN"),
        clientid = envtext("INFISICAL_CLIENT_ID"),
        clientsecret = envtext("INFISICAL_CLIENT_SECRET"),
        project = envtext("INFISICAL_PROJECT"),
        environment = envtext("INFISICAL_ENV"),
        path = envtext("INFISICAL_PATH"),
    )

    return when (source) {
        "env" -> listOf(envspec)
        "dotenv" -> listOf(dotenvspec)
        "file" -> listOf(filespec)
        "hashicorp" -> listOf(hashicorpspec)
        "boru" -> listOf(boruspec)
        "boruwire" -> listOf(boruwirespec)
        "awssecrets" -> listOf(awssecretsspec)
        "awsparams" -> listOf(awsparamsspec)
        "gcpsecrets" -> listOf(gcpspec)
        "azuresecrets" -> listOf(azurespec)
        "onepassword" -> listOf(onepasswordspec)
        "doppler" -> listOf(dopplerspec)
        "infisical" -> listOf(infisicalspec)
        "secretspec" -> listOf(secretspecspec)
        "minivault" -> listOf(minivaultspec)
        // The default: the chain an app would actually ship with - local
        // overrides first, shared vaults last.
        else -> listOf(envspec, dotenvspec, hashicorpspec, boruspec)
    }
}

/** The value of a `--flag value` pair, or "" when the flag is absent. */
private fun flag(args: Array<String>, name: String): String {
    val at = args.indexOf(name)
    return if (-1 == at || at + 1 >= args.size) "" else args[at + 1]
}

// SEKRETO_REFUSE: the methods this run refuses, comma-separated - how
// test/integration.sh drives the `refuse` option end to end.
private fun refusing(listed: String?): Refuse? = listed?.let { given ->
    val methods = given.split(",").map { it.trim() }
    Refuse { method, url -> if (method in methods) RuntimeException("refused $method $url") else null }
}

private fun run(args: Array<String>): Int {
    val url = if (args.isNotEmpty()) args[0] else "http://127.0.0.1:8099/whoami"

    val source = flag(args, "--source").ifEmpty { "chain" }

    // --store names a store outright: the secret must come from that one, not
    // from whichever provider happens to answer first.
    val store = flag(args, "--store")

    val secrets = sekreto(chainfor(source), Plugins.ALL, refuse = refusing(envtext("SEKRETO_REFUSE")))

    val token = try {
        if (store.isEmpty()) secrets.get("api.token") else secrets.getfrom(store, "api.token")
    } catch (err: RuntimeException) {
        ERR.println("sekreto-cli: ${err.message}")
        return 2
    }

    val bearer = try {
        headervalue("Authorization", "Bearer $token", url)
    } catch (err: RuntimeException) {
        ERR.println("sekreto-cli: ${err.message}")
        return 1
    }

    val request = HttpRequest.newBuilder()
        .uri(URI.create(url))
        .header("Authorization", bearer)
        .header("X-Sekreto-Lang", LANG)
        .GET()
        .build()

    val response: HttpResponse<String> = try {
        HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .build()
            .send(request, HttpResponse.BodyHandlers.ofString())
    } catch (err: Exception) {
        ERR.println("sekreto-cli: " + secrets.redact(err.message ?: err.toString()))
        return 1
    }

    if (200 != response.statusCode()) {
        // Never print the token itself, even when the call fails.
        ERR.println("sekreto-cli: " + secrets.redact(response.body()))
        return 1
    }

    val caller = Json.parse(response.body())?.dig("caller")

    // Assembled field by field, in the spec's order. Printing a map here is
    // what has bitten port after port: the language's own key order is not
    // the one every other port prints.
    val line = StringBuilder("{\"ok\":true")
    line.append(",\"lang\":").append(Json.quote(LANG))
    line.append(",\"source\":").append(Json.quote(source))
    line.append(",\"store\":").append(Json.quote(store))
    line.append(",\"caller\":").append(if (null == caller) "null" else Json.stringify(caller))
    line.append("}")

    OUT.println(line)

    return 0
}

fun main(args: Array<String>) {
    exitProcess(run(args))
}

/**
 * VAULT_KV as the canonical's parseInt(text, 10) reads it: null when it
 * holds no number. The white space before it is JavaScript's.
 */
private fun kvof(text: String?): Int? {
    val past = (text ?: "").dropWhile { jsspace(it) }
    val found = Regex("^[+-]?[0-9]+").find(past) ?: return null

    return found.value.toBigInteger()
        .coerceIn(Int.MIN_VALUE.toBigInteger(), Int.MAX_VALUE.toBigInteger())
        .toInt()
}
