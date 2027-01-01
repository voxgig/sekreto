# The round-trip every remote store shares - and OUTSIDE THE CORE with the
# client under it.
#
# Eight of the eleven plugin kinds read a vault over HTTPS, and all eight
# want the same three things: one JSON round-trip whose failures are
# never a miss, a login token renewed shortly before its lease runs out,
# and a handful of conversions between a JSON value and the string a
# secret is. Written once here rather than eight times, and never in the
# core: a chain of the four built-ins must not link an HTTP client.
#
# `runcmd` is NOT here. The two kinds that read a store through its own
# CLI - boru and secretspec - reach `Sekreto.Plugins.Proc` instead, so
# that secretspec, which opens no socket at all, loads no socket code.

defmodule Sekreto.Plugins.Httpjson do
  @moduledoc """
  The shared plugin edge: one JSON round-trip, token renewal, and the
  small conversions the vault clients share.

  A plugin module: nothing under `src/` names it. See
  docs/design/plugin-providers.md.
  """

  alias Sekreto.Cell
  alias Sekreto.Error
  alias Sekreto.Json
  alias Sekreto.Plugins.Http

  @doc """
  The renewal time of a token that has no expiry: never.

  A configured token is kept forever; only a logged-in one carries a
  lease. Answered by a function rather than held in a module attribute,
  because every plugin that keeps a token cell needs the same value and
  an attribute cannot cross a module.
  """
  def never, do: 9_223_372_036_854_775_807

  @doc "An address without its trailing slash."
  def trimslash(text), do: Sekreto.dropsuffix(text, "/")

  @doc """
  One JSON round-trip. Answers `%{status: integer, body: json | :none}`.

  Network failure is always an error - an unreachable store is a store that
  could not answer. A success status promised JSON, so a 200 whose body
  does not parse is a store that answered incoherently, and treating that
  as a miss would fall through to a weaker store. Error statuses may carry
  any body at all: they are decided on status alone.

  `refuse` is asked first, with the method and the URL: nil lets the
  request go, and anything else is raised as it is, before anything is
  opened.
  """
  def fetchjson(method, url, headers \\ [], body \\ nil, refuse \\ nil) do
    case if(nil == refuse, do: nil, else: refuse.(method, url)) do
      nil -> :ok
      refused -> raise refused
    end

    answer = Http.fetch(method, url, headers, body)

    parsed =
      case Json.parse(answer.body) do
        {:ok, value} -> value
        :error -> :none
      end

    if 200 == answer.status and :none == parsed do
      raise Error, message: "sekreto: malformed response from " <> Http.bare(url)
    end

    %{status: answer.status, body: parsed}
  end

  # JavaScript's white space, which Number() trims: U+FEFF is in it, and
  # U+0085 is not.
  defguardp jsspace(ch)
            when ch in 0x09..0x0D or ch in 0x2000..0x200A or
                   ch in [0x20, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF]

  # Past this a whole number rounds to no float.
  @pastfloat Integer.pow(2, 1024) - Integer.pow(2, 970)

  @doc false
  # Internal: what follows the white space `text` starts with. The port's
  # own tool reads VAULT_KV with it.
  def pastspace(<<ch::utf8, rest::binary>>) when jsspace(ch), do: pastspace(rest)
  def pastspace(text), do: text

  defp beforespace(text) do
    size = byte_size(text)

    width =
      Enum.find(1..min(3, size)//1, 0, fn width ->
        match?(<<ch::utf8>> when jsspace(ch), binary_part(text, size - width, width))
      end)

    if 0 == width, do: text, else: beforespace(binary_part(text, 0, size - width))
  end

  # Text as the canonical's Number() reads it. The VM has no float for
  # what is not a number, nor for what is past one, so those are atoms.
  defp textnumber(text) do
    case text |> pastspace() |> beforespace() do
      "" ->
        0

      <<"0", kind, digits::binary>> when kind in [?x, ?X, ?o, ?O, ?b, ?B] and "" != digits ->
        radixed(kind, digits)

      "+" <> literal ->
        decimal(1, literal)

      "-" <> literal ->
        decimal(-1, literal)

      literal ->
        decimal(1, literal)
    end
  end

  defp radixed(kind, digits) do
    base = if kind in [?x, ?X], do: 16, else: if(kind in [?o, ?O], do: 8, else: 2)
    kept = String.trim_leading(digits, "0")

    cond do
      not Enum.all?(:binary.bin_to_list(digits), &radixdigit?(&1, base)) -> :nan
      "" == kept -> 0
      # A run this long is past a float in any radix.
      1100 < byte_size(kept) -> :infinity
      true -> bounded(String.to_integer(kept, base))
    end
  end

  defp radixdigit?(ch, 16), do: ch in ?0..?9 or ch in ?a..?f or ch in ?A..?F
  defp radixdigit?(ch, base), do: ch in ?0..(?0 + base - 1)

  defp bounded(whole) when @pastfloat <= whole, do: :infinity
  defp bounded(whole), do: whole

  defp decimal(sign, "Infinity"), do: if(0 < sign, do: :infinity, else: :neginfinity)

  defp decimal(sign, literal) do
    {whole, rest} = rundigits(literal, 0)

    {part, rest} =
      case rest do
        "." <> more -> rundigits(more, 0)
        more -> {"", more}
      end

    power = exponent(rest)

    if :nan == power or ("" == whole and "" == part),
      do: :nan,
      else: scaled(sign, whole, part, power)
  end

  defp rundigits(text, count) do
    case text do
      <<_run::binary-size(count), ch, _rest::binary>> when ch in ?0..?9 ->
        rundigits(text, count + 1)

      <<run::binary-size(count), rest::binary>> ->
        {run, rest}
    end
  end

  defp exponent(""), do: 0

  defp exponent(<<mark, rest::binary>>) when mark in [?e, ?E] do
    {sign, digits} =
      case rest do
        "+" <> more -> {1, more}
        "-" <> more -> {-1, more}
        more -> {1, more}
      end

    case rundigits(digits, 0) do
      {"", _rest} -> :nan
      {found, ""} -> sign * exponentsize(String.trim_leading(found, "0"))
      _other -> :nan
    end
  end

  defp exponent(_other), do: :nan

  # An exponent this long is past a float's range, whatever it holds.
  defp exponentsize(""), do: 0
  defp exponentsize(kept) when 18 < byte_size(kept), do: 1_000_000_000_000_000_000
  defp exponentsize(kept), do: String.to_integer(kept)

  # The digits as a digit, a point, the digits that can move the rounding
  # and a power of ten, which is the one form :erlang.binary_to_float
  # reads. One last digit stands for the rest.
  defp scaled(sign, whole, part, power) do
    digits = whole <> part
    mantissa = String.trim_leading(digits, "0")
    lead = power + byte_size(whole) - (byte_size(digits) - byte_size(mantissa)) - 1

    cond do
      "" == mantissa ->
        0.0

      308 < lead ->
        if 0 < sign, do: :infinity, else: :neginfinity

      lead < -330 ->
        0.0

      true ->
        <<first::binary-size(1), more::binary>> = mantissa
        kept = binary_part(more, 0, min(byte_size(more), 800))
        tail = binary_part(more, byte_size(kept), byte_size(more) - byte_size(kept))
        sticky = if :nomatch == :binary.match(tail, ~w(1 2 3 4 5 6 7 8 9)), do: "", else: "1"

        written = first <> "." <> kept <> sticky <> "0e" <> Integer.to_string(lead)

        try do
          sign * :erlang.binary_to_float(written)
        rescue
          ArgumentError -> if 0 < sign, do: :infinity, else: :neginfinity
        end
    end
  end

  @doc """
  When a logged-in token must be renewed, from its expiry in seconds (a
  JSON number, or a string as Azure IMDS sends it): now + max(seconds - 60,
  1). A missing or zero expiry means never renew, as does text that is no
  number where the canonical's Number() reads it.
  """
  def renewtime(expires) do
    seconds =
      case expires do
        {:num, value} ->
          value

        {:str, value} ->
          textnumber(value)

        _other ->
          0.0
      end

    if not is_number(seconds) or 0 >= seconds do
      never()
    else
      System.system_time(:millisecond) + waitms(seconds)
    end
  end

  # The VM raises past a float's range, which a long lifetime times 1000
  # is, so a long one is counted in whole numbers.
  defp waitms(seconds) when is_integer(seconds), do: max(seconds - 60, 1) * 1000
  defp waitms(seconds) when 1.0e15 < seconds, do: (trunc(seconds) - 60) * 1000
  defp waitms(seconds), do: trunc(max(seconds - 60, 1.0) * 1000)

  @doc """
  Is this token cell due for renewal? A cell holding no token has never
  logged in; one past its renewal time is about to expire.
  """
  def expired?(cell) do
    held = Cell.get(cell)
    "" == held.token or System.system_time(:millisecond) >= held.renewat
  end

  @doc """
  Strict base64.

  Whitespace is stripped first - the canonical function accepts embedded
  newlines - and then anything outside the standard alphabet, or a length
  that is not a multiple of four, is REFUSED. A lenient decoder silently
  skips what it does not recognise and hands back plausible bytes for a
  corrupted payload, which then get returned as the secret.
  """
  def unbase64(text) do
    stripped = String.replace(text, ~r/\s/, "")

    case Base.decode64(stripped, padding: true) do
      {:ok, bytes} -> bytes
      :error -> :error
    end
  end

  @doc "A JSON accessor's `:none` as the miss the chain reads: nil."
  def nonone(:none), do: nil
  def nonone(value), do: value

  @doc "Any value as text, for a message: a status code, a kv version."
  def tostr(value) when is_binary(value), do: value
  def tostr(value) when is_integer(value), do: Integer.to_string(value)
  def tostr(value) when is_float(value), do: Json.numstr(value)
  def tostr(value), do: inspect(value)
end
