# A tiny app that needs a secret.
#
# It asks sekreto for `api.token` and calls the token-protected API with
# it. Every port ships this same CLI, and test/integration.sh runs all of
# them against the same server from every secret source - which is what
# proves the library, rather than the spec alone.
#
# Usage: build/sekreto-cli <api-url> [--source <source>] [--store <name>]
#
# Sources: env dotenv file hashicorp boru boruwire awssecrets awsparams
#          gcpsecrets azuresecrets onepassword doppler infisical
#          secretspec minivault chain
#
# Each source's configuration arrives in the environment variables its own
# ecosystem already uses (VAULT_*, AWS_*, OP_CONNECT_*, ...), listed in
# chainfor below.
#
# THE FULL SET, PASSED TO Sekreto. The CLI is asked for any provider kind
# on the command line, so it is the one consumer that legitimately wants
# all eleven plugins; an app passes the one or two it configures. Nothing in
# the conformance suite can see this call - it hands every plugin to every
# chain it builds - so test/plugins_test.exs pins it.

defmodule Sekreto.Cli do
  @moduledoc "The integration CLI: the app that needs a secret."

  alias Sekreto.AuthSpec
  alias Sekreto.Json
  alias Sekreto.Plugins
  alias Sekreto.Plugins.Http
  alias Sekreto.ProviderSpec
  alias Sekreto.Providers

  @lang "elixir"

  # SEKRETO_REFUSE: the methods this run refuses, comma-separated - how
  # test/integration.sh drives the `refuse:` option end to end.
  defp refusing do
    case Providers.envtext("SEKRETO_REFUSE") do
      nil ->
        nil

      listed ->
        methods = listed |> String.split(",") |> Enum.map(&String.trim/1)

        fn method, url ->
          if method in methods, do: %RuntimeError{message: "refused " <> method <> " " <> url}
        end
    end
  end

  defp env(name), do: Providers.envtext(name) || ""

  # What follows the white space `text` starts with. The set is
  # JavaScript's, which is not Unicode's.
  defp pastspace(<<ch::utf8, rest::binary>>)
       when ch in 0x09..0x0D or ch in 0x2000..0x200A or
              ch in [0x20, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF],
       do: pastspace(rest)

  defp pastspace(text), do: text

  defp envor(name, fallback) do
    case env(name) do
      "" -> fallback
      value -> value
    end
  end

  # A variable that goes back to the system, as a path, a program or a
  # child's argument, keeps the VM's own reading.
  defp handed(name), do: System.get_env(name) || ""

  defp handedor(name, fallback) do
    case handed(name) do
      "" -> fallback
      value -> value
    end
  end

  defp chainfor(source) do
    envspec = %ProviderSpec{kind: "env", prefix: env("SEKRETO_PREFIX")}
    dotenvspec = %ProviderSpec{kind: "dotenv", file: handedor("SEKRETO_DOTENV", ".env")}
    filespec = %ProviderSpec{kind: "file", dir: handedor("SEKRETO_FILEDIR", "/run/secrets")}

    hashicorpspec = %ProviderSpec{
      kind: "hashicorp",
      addr: env("VAULT_ADDR"),
      token: env("VAULT_TOKEN"),
      mount: env("VAULT_MOUNT"),
      kv:
        # As the canonical's parseInt(text, 10) reads it: nil when it holds
        # no number.
        case Regex.run(~r/\A([+-]?[0-9]+)/, pastspace(env("VAULT_KV"))) do
          [_all, digits] -> String.to_integer(digits)
          _other -> nil
        end,
      vaultnamespace: env("VAULT_NAMESPACE"),
      auth:
        case env("VAULT_AUTH") do
          "" ->
            nil

          method ->
            %AuthSpec{
              method: method,
              role: env("VAULT_ROLE"),
              jwtfile: handed("VAULT_JWT_FILE"),
              roleid: env("VAULT_ROLE_ID"),
              secretid: env("VAULT_SECRET_ID")
            }
        end
    }

    boruspec = %ProviderSpec{
      kind: "boru",
      command: handedor("BORU_COMMAND", "boru"),
      namespace: handed("BORU_NAMESPACE"),
      home: handed("BORU_HOME")
    }

    # The same vault over its wire protocol (`boru vault serve`) instead of
    # the CLI: an address plus a capability token from `vault grant`.
    boruwirespec = %ProviderSpec{
      kind: "boru",
      addr: env("BORU_ADDR"),
      token: env("BORU_TOKEN"),
      namespace: env("BORU_NAMESPACE")
    }

    awssecretsspec = %ProviderSpec{
      kind: "awssecrets",
      region: env("AWS_REGION"),
      addr: env("AWS_ENDPOINT")
    }

    awsparamsspec = %ProviderSpec{
      kind: "awsparams",
      region: env("AWS_REGION"),
      addr: env("AWS_ENDPOINT"),
      prefix: env("AWS_PARAM_PREFIX")
    }

    gcpspec = %ProviderSpec{
      kind: "gcpsecrets",
      project: env("GCP_PROJECT"),
      addr: env("GCP_ADDR"),
      metadataaddr: env("GCP_METADATA_ADDR")
    }

    azurespec = %ProviderSpec{
      kind: "azuresecrets",
      vault: env("AZURE_VAULT"),
      token: env("AZURE_TOKEN"),
      tenant: env("AZURE_TENANT"),
      clientid: env("AZURE_CLIENT_ID"),
      clientsecret: env("AZURE_CLIENT_SECRET"),
      loginaddr: env("AZURE_LOGIN_ADDR"),
      imdsaddr: env("AZURE_IMDS_ADDR")
    }

    onepasswordspec = %ProviderSpec{
      kind: "onepassword",
      addr: env("OP_CONNECT_HOST"),
      token: env("OP_CONNECT_TOKEN"),
      vault: env("OP_VAULT")
    }

    dopplerspec = %ProviderSpec{
      kind: "doppler",
      token: env("DOPPLER_TOKEN"),
      project: env("DOPPLER_PROJECT"),
      config: env("DOPPLER_CONFIG"),
      addr: env("DOPPLER_ADDR")
    }

    # SecretSpec's own environment variables where it has them
    # (SECRETSPEC_FILE, _PROFILE, _PROVIDER, _REASON are read by the
    # secretspec CLI itself), so a shell already set up for secretspec needs
    # nothing further.
    secretspecspec = %ProviderSpec{
      kind: "secretspec",
      command: handedor("SECRETSPEC_COMMAND", "secretspec"),
      file: handed("SECRETSPEC_FILE"),
      profile: handed("SECRETSPEC_PROFILE"),
      backend: handed("SECRETSPEC_PROVIDER"),
      reason: handed("SECRETSPEC_REASON")
    }

    # The mini vault, read-only here: the CLI is an app that needs a
    # secret, and writing one is a separate act with its own API.
    minivaultspec = %ProviderSpec{
      kind: "minivault",
      file: handedor("SEKRETO_VAULT_FILE", ""),
      vaultkey: envor("SEKRETO_VAULT_KEY", ""),
      passphrase: envor("SEKRETO_VAULT_PASSPHRASE", "")
    }

    infisicalspec = %ProviderSpec{
      kind: "infisical",
      addr: env("INFISICAL_ADDR"),
      token: env("INFISICAL_TOKEN"),
      clientid: env("INFISICAL_CLIENT_ID"),
      clientsecret: env("INFISICAL_CLIENT_SECRET"),
      project: env("INFISICAL_PROJECT"),
      environment: env("INFISICAL_ENV"),
      path: env("INFISICAL_PATH")
    }

    case source do
      "env" -> [envspec]
      "dotenv" -> [dotenvspec]
      "file" -> [filespec]
      "hashicorp" -> [hashicorpspec]
      "boru" -> [boruspec]
      "boruwire" -> [boruwirespec]
      "awssecrets" -> [awssecretsspec]
      "awsparams" -> [awsparamsspec]
      "gcpsecrets" -> [gcpspec]
      "azuresecrets" -> [azurespec]
      "onepassword" -> [onepasswordspec]
      "doppler" -> [dopplerspec]
      "infisical" -> [infisicalspec]
      "secretspec" -> [secretspecspec]
      "minivault" -> [minivaultspec]
      # The default: the chain an app would actually ship with - local
      # overrides first, shared vaults last.
      _other -> [envspec, dotenvspec, hashicorpspec, boruspec]
    end
  end

  # The value of a `--flag value` pair, or "" when the flag is absent.
  # Positional, by index-of: no argument-parsing library.
  defp flag(args, name) do
    case Enum.find_index(args, fn arg -> name == arg end) do
      nil -> ""
      at -> Enum.at(args, at + 1, "")
    end
  end

  defp fail(message, code) do
    IO.puts(:stderr, "sekreto-cli: " <> message)
    code
  end

  defp run(args) do
    url = List.first(args) || "http://127.0.0.1:8099/whoami"

    source =
      case flag(args, "--source") do
        "" -> "chain"
        value -> value
      end

    # --store names a store outright: the secret must come from that one,
    # not from whichever provider happens to answer first. An unknown store
    # is an error, not a miss.
    store = flag(args, "--store")

    secrets =
      try do
        Sekreto.new(chainfor(source), plugins: Plugins.all(), refuse: refusing())
      rescue
        err -> throw({:fail, fail(Exception.message(err), 2)})
      end

    token =
      try do
        if "" == store do
          Sekreto.get(secrets, "api.token")
        else
          Sekreto.getfrom(secrets, store, "api.token")
        end
      rescue
        err -> throw({:fail, fail(Sekreto.redactall(secrets, Exception.message(err)), 2)})
      end

    answer =
      try do
        Http.fetch("GET", url, [
          {"Authorization", "Bearer " <> token},
          {"X-Sekreto-Lang", @lang}
        ])
      rescue
        err -> throw({:fail, fail(Sekreto.redactall(secrets, Exception.message(err)), 1)})
      end

    if 200 != answer.status do
      # Never print the token itself, even when the call fails.
      throw({:fail, fail(Sekreto.redactall(secrets, answer.body), 1)})
    end

    caller =
      case Json.parse(answer.body) do
        {:ok, body} -> Json.dig(body, ["caller"])
        :error -> :none
      end

    # Assembled field by field, in the spec's order. Printing a map here is
    # what has bitten port after port: the language's own key order is not
    # the one every other port prints.
    IO.puts(
      "{\"ok\":true" <>
        ",\"lang\":" <>
        Json.quotestr(@lang) <>
        ",\"source\":" <>
        Json.quotestr(source) <>
        ",\"store\":" <>
        Json.quotestr(store) <>
        ",\"caller\":" <> Json.stringify(caller) <> "}"
    )

    0
  end

  @doc "The escript entry point. Arguments arrive as charlists."
  def main(args) do
    # An escript's io devices default to LATIN1, whatever the locale says -
    # unlike the JVM ports, LC_ALL does not rescue this one. In latin1 mode
    # Erlang writes a codepoint above 255 as the literal text \x{2603} and
    # one in 128..255 as a single raw byte, so a secret or a caller with an
    # accented character came out as invalid UTF-8 inside invalid JSON.
    # Every other port emits UTF-8, so this one does too.
    :io.setopts(:standard_io, encoding: :unicode)
    :io.setopts(:standard_error, encoding: :unicode)

    code =
      try do
        run(Enum.map(args, &to_string/1))
      catch
        {:fail, code} -> code
      end

    System.halt(code)
  end
end
