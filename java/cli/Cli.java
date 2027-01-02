// A tiny app that needs a secret.
//
// It asks sekreto for `api.token` and calls the token-protected API with
// it. Every port ships this same CLI, and test/integration.sh runs all of
// them against the same server from every secret source - which is what
// proves the library, rather than the spec alone.
//
// Usage: java -cp build/classes sekreto.Cli <api-url> [--source <source>]
//                                                     [--store <name>]
//
// Sources: env dotenv file hashicorp boru boruwire awssecrets awsparams
//          gcpsecrets azuresecrets onepassword doppler infisical
//          secretspec minivault chain
//
// Each source's configuration arrives in the environment variables its
// own ecosystem already uses (VAULT_*, AWS_*, OP_CONNECT_*, ...), listed
// in chainspecs below.

package sekreto;

import com.voxgig.sekreto.Json;
import com.voxgig.sekreto.Refuse;
import com.voxgig.sekreto.Sekreto;
import com.voxgig.sekreto.Support;
import com.voxgig.sekreto.plugins.Httpjson;
import com.voxgig.sekreto.plugins.Plugins;
import java.io.PrintStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class Cli {

  private static final String LANG = "java";

  // System.out encodes with the PLATFORM charset, and a service started
  // with no LANG gets ASCII: every non-ASCII character in a secret or a
  // caller silently becomes '?'. That is data loss, not a rendering
  // quirk, and it is invisible until something non-ASCII shows up. Every
  // other port emits UTF-8 whatever the environment says, so this one
  // does too - the library's output must not depend on how the caller was
  // started.
  private static final PrintStream OUT =
      new PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out), true,
          StandardCharsets.UTF_8);

  // stderr carries a redacted store response, so it has the same problem.
  private static final PrintStream ERR =
      new PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.err), true,
          StandardCharsets.UTF_8);

  private Cli() {}

  static String envor(String name, String fallback) {
    String value = Support.envtext(name);
    return null == value || value.isEmpty() ? fallback : value;
  }

  // A variable that goes back to the system, as a path, a program or a
  // child's argument, is read as the JVM reads it: the JVM writes it back
  // the same way, so the bytes it can keep arrive as they were.
  static String handedor(String name, String fallback) {
    String value = System.getenv(name);
    return null == value || value.isEmpty() ? fallback : value;
  }

  static Map<String, Object> spec(Object... pairs) {
    Map<String, Object> out = new LinkedHashMap<>();
    for (int index = 0; index + 1 < pairs.length; index += 2) {
      out.put(String.valueOf(pairs[index]), pairs[index + 1]);
    }
    return out;
  }

  static List<Object> chainspecs(String source) {
    Map<String, Object> envspec = spec("kind", "env", "prefix", Support.envtext("SEKRETO_PREFIX"));
    Map<String, Object> dotenvspec =
        spec("kind", "dotenv", "file", handedor("SEKRETO_DOTENV", ".env"));
    Map<String, Object> filespec =
        spec("kind", "file", "dir", handedor("SEKRETO_FILEDIR", "/run/secrets"));

    Map<String, Object> hashicorpspec = spec(
        "kind", "hashicorp",
        "addr", envor("VAULT_ADDR", ""),
        "token", envor("VAULT_TOKEN", ""),
        "mount", Support.envtext("VAULT_MOUNT"),
        "vaultnamespace", Support.envtext("VAULT_NAMESPACE"));
    // As the canonical's parseInt(text, 10) reads it: none when it holds no number.
    String kvtext = Objects.toString(Support.envtext("VAULT_KV"), "");
    int kvfrom = 0;
    while (kvfrom < kvtext.length() && Httpjson.jsspace(kvtext.charAt(kvfrom))) {
      kvfrom++;
    }

    Matcher vaultkv = Pattern.compile("^[+-]?[0-9]+").matcher(kvtext.substring(kvfrom));
    if (vaultkv.find()) {
      hashicorpspec.put("kv", new BigInteger(vaultkv.group())
          .max(BigInteger.valueOf(Integer.MIN_VALUE))
          .min(BigInteger.valueOf(Integer.MAX_VALUE))
          .intValue());
    }
    String vaultauth = Support.envtext("VAULT_AUTH");
    if (null != vaultauth && !vaultauth.isEmpty()) {
      hashicorpspec.put("auth", spec(
          "method", vaultauth,
          "role", Support.envtext("VAULT_ROLE"),
          "jwtfile", System.getenv("VAULT_JWT_FILE"),
          "roleid", Support.envtext("VAULT_ROLE_ID"),
          "secretid", Support.envtext("VAULT_SECRET_ID")));
    }

    Map<String, Object> boruspec = spec(
        "kind", "boru",
        "command", handedor("BORU_COMMAND", "boru"),
        "namespace", System.getenv("BORU_NAMESPACE"),
        "home", System.getenv("BORU_HOME"));

    // The same vault over its wire protocol (`boru vault serve`) instead
    // of the CLI: an address plus a capability token from `vault grant`.
    Map<String, Object> boruwirespec = spec(
        "kind", "boru",
        "addr", envor("BORU_ADDR", ""),
        "token", envor("BORU_TOKEN", ""),
        "namespace", Support.envtext("BORU_NAMESPACE"));

    Map<String, Object> awssecretsspec = spec(
        "kind", "awssecrets",
        "region", Support.envtext("AWS_REGION"),
        "addr", Support.envtext("AWS_ENDPOINT"));

    Map<String, Object> awsparamsspec = spec(
        "kind", "awsparams",
        "region", Support.envtext("AWS_REGION"),
        "addr", Support.envtext("AWS_ENDPOINT"),
        "prefix", Support.envtext("AWS_PARAM_PREFIX"));

    Map<String, Object> gcpspec = spec(
        "kind", "gcpsecrets",
        "project", Support.envtext("GCP_PROJECT"),
        "addr", Support.envtext("GCP_ADDR"),
        "metadataaddr", Support.envtext("GCP_METADATA_ADDR"));

    Map<String, Object> azurespec = spec(
        "kind", "azuresecrets",
        "vault", Support.envtext("AZURE_VAULT"),
        "token", Support.envtext("AZURE_TOKEN"),
        "tenant", Support.envtext("AZURE_TENANT"),
        "clientid", Support.envtext("AZURE_CLIENT_ID"),
        "clientsecret", Support.envtext("AZURE_CLIENT_SECRET"),
        "loginaddr", Support.envtext("AZURE_LOGIN_ADDR"),
        "imdsaddr", Support.envtext("AZURE_IMDS_ADDR"));

    Map<String, Object> onepasswordspec = spec(
        "kind", "onepassword",
        "addr", Support.envtext("OP_CONNECT_HOST"),
        "token", Support.envtext("OP_CONNECT_TOKEN"),
        "vault", Support.envtext("OP_VAULT"));

    Map<String, Object> dopplerspec = spec(
        "kind", "doppler",
        "token", Support.envtext("DOPPLER_TOKEN"),
        "project", Support.envtext("DOPPLER_PROJECT"),
        "config", Support.envtext("DOPPLER_CONFIG"),
        "addr", Support.envtext("DOPPLER_ADDR"));

    // SecretSpec's own environment variables where it has them, so a
    // shell already set up for secretspec needs nothing further.
    Map<String, Object> secretspecspec = spec(
        "kind", "secretspec",
        "command", handedor("SECRETSPEC_COMMAND", "secretspec"),
        "file", System.getenv("SECRETSPEC_FILE"),
        "profile", System.getenv("SECRETSPEC_PROFILE"),
        "backend", System.getenv("SECRETSPEC_PROVIDER"),
        "reason", System.getenv("SECRETSPEC_REASON"));

    // The mini vault, read-only here: the CLI is an app that needs a
    // secret, and writing one is a separate act with its own API.
    Map<String, Object> minivaultspec = spec(
        "kind", "minivault",
        "file", handedor("SEKRETO_VAULT_FILE", ""),
        "vaultkey", Support.envtext("SEKRETO_VAULT_KEY"),
        "passphrase", envor("SEKRETO_VAULT_PASSPHRASE", ""));

    Map<String, Object> infisicalspec = spec(
        "kind", "infisical",
        "addr", Support.envtext("INFISICAL_ADDR"),
        "token", Support.envtext("INFISICAL_TOKEN"),
        "clientid", Support.envtext("INFISICAL_CLIENT_ID"),
        "clientsecret", Support.envtext("INFISICAL_CLIENT_SECRET"),
        "project", Support.envtext("INFISICAL_PROJECT"),
        "environment", Support.envtext("INFISICAL_ENV"),
        "path", Support.envtext("INFISICAL_PATH"));

    List<Object> chain = new ArrayList<>();

    if ("env".equals(source)) {
      chain.add(envspec);
    } else if ("dotenv".equals(source)) {
      chain.add(dotenvspec);
    } else if ("file".equals(source)) {
      chain.add(filespec);
    } else if ("hashicorp".equals(source)) {
      chain.add(hashicorpspec);
    } else if ("boru".equals(source)) {
      chain.add(boruspec);
    } else if ("boruwire".equals(source)) {
      chain.add(boruwirespec);
    } else if ("awssecrets".equals(source)) {
      chain.add(awssecretsspec);
    } else if ("awsparams".equals(source)) {
      chain.add(awsparamsspec);
    } else if ("gcpsecrets".equals(source)) {
      chain.add(gcpspec);
    } else if ("azuresecrets".equals(source)) {
      chain.add(azurespec);
    } else if ("onepassword".equals(source)) {
      chain.add(onepasswordspec);
    } else if ("doppler".equals(source)) {
      chain.add(dopplerspec);
    } else if ("infisical".equals(source)) {
      chain.add(infisicalspec);
    } else if ("secretspec".equals(source)) {
      chain.add(secretspecspec);
    } else if ("minivault".equals(source)) {
      chain.add(minivaultspec);
    } else {
      // The default: the chain an app would actually ship with - local
      // overrides first, shared vaults last.
      chain.addAll(Arrays.asList(envspec, dotenvspec, hashicorpspec, boruspec));
    }

    return chain;
  }

  @SuppressWarnings("unchecked")
  static int run(String[] args) {
    String url = 0 < args.length ? args[0] : "http://127.0.0.1:8099/whoami";

    String source = "chain";
    for (int index = 0; index < args.length; index++) {
      if ("--source".equals(args[index]) && index + 1 < args.length) {
        source = args[index + 1];
      }
    }

    // --store names a store outright: the secret must come from that one, not
    // from whichever provider happens to answer first.
    String store = "";
    for (int index = 0; index < args.length; index++) {
      if ("--store".equals(args[index]) && index + 1 < args.length) {
        store = args[index + 1];
      }
    }

    // THE CLI PASSES THE FULL SET, because its --source names any of the
    // fourteen kinds at run time. An app that knows its chain names only
    // the plugins it configures, and javac links no more than those.
    Sekreto secrets = new Sekreto(new Sekreto.Options()
        .plugins(Plugins.ALL)
        .providers(chainspecs(source))
        .refuse(refusing(Support.envtext("SEKRETO_REFUSE"))));

    String token;
    try {
      token = store.isEmpty() ? secrets.get("api.token") : secrets.getfrom(store, "api.token");
    } catch (RuntimeException err) {
      ERR.println("sekreto-cli: " + err.getMessage());
      return 2;
    }

    String bearer;
    try {
      bearer = Httpjson.headervalue("Authorization", "Bearer " + token, url);
    } catch (RuntimeException err) {
      ERR.println("sekreto-cli: " + err.getMessage());
      return 1;
    }

    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create(url))
        .header("Authorization", bearer)
        .header("X-Sekreto-Lang", LANG)
        .GET()
        .build();

    HttpResponse<String> response;
    try {
      // HTTP/1.1, for the same reason the library pins it (see CLIENT in
      // Providers.java): java.net.http defaults to HTTP_2, and over
      // cleartext that means an h2c upgrade a strict server rejects.
      // This request is a GET with no body, so the Content-Length
      // mismatch that breaks POSTs cannot bite here - but that is luck,
      // not design, and this is the request that carries the bearer
      // token to a URL the caller supplied.
      HttpClient client = HttpClient.newBuilder()
          .version(HttpClient.Version.HTTP_1_1)
          .build();
      response = client.send(request, HttpResponse.BodyHandlers.ofString());
    } catch (Exception err) {
      ERR.println("sekreto-cli: " + secrets.redact(String.valueOf(err.getMessage())));
      return 1;
    }

    if (200 != response.statusCode()) {
      // Never print the token itself, even when the call fails.
      ERR.println("sekreto-cli: " + secrets.redact(response.body()));
      return 1;
    }

    Object body = Json.parse(response.body());
    Object caller = body instanceof Map ? ((Map<String, Object>) body).get("caller") : null;

    OUT.println(
        Json.stringify(
            spec("ok", Boolean.TRUE, "lang", LANG, "source", source, "store", store,
                "caller", caller)));

    return 0;
  }

  // SEKRETO_REFUSE: the methods this run refuses, comma-separated - how
  // test/integration.sh drives the `refuse` option end to end.
  static Refuse refusing(String listed) {
    if (null == listed) {
      return null;
    }
    List<String> methods = new ArrayList<>();
    for (String method : listed.split(",")) {
      methods.add(method.trim());
    }
    return (method, url) -> methods.contains(method)
        ? new RuntimeException("refused " + method + " " + url)
        : null;
  }

  public static void main(String[] args) {
    System.exit(run(args));
  }
}
