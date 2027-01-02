# RUN: elixir -pa build -pa $PLUGINBUILD test/env_test.exs
#
# The environment is read as UTF-8 whatever the locale.
#
# A VM decides how it reads its environment when it starts, so each
# setting is a child VM, started through `sh` with variables given as
# bytes. The child asks an `env` store for each row and prints what came
# back as code points, and the ones this file expects are written out in
# it.

alias Sekreto.ProviderSpec
alias Sekreto.Providers

defmodule EnvTest do
  @moduledoc "The environment, in each locale setting."

  # The child's variables in order: name, value. A name another begins
  # with comes after it, where a loose match shows.
  @entries [
    {"API_TOKEN_2", "second"},
    {"API_TOKEN", <<"tok-", 0xC3, 0xA9, 0xE2, 0x98, 0x83, 0xF0, 0x9F, 0x98, 0x80>>},
    {"API", "short"},
    {"EQ_TOKEN", "a=b=="},
    {"EMPTY_TOKEN", ""},
    {<<0xC3, 0x89, "_API_TOKEN">>, <<"named-", 0xC3, 0xA9>>},
    {"LETTER_TOKEN", <<"tok-", 0xC3, 0xBF>>},
    {"BAD_FF", <<"tok-", 0xFF>>},
    {"BAD_CUT", <<"a", 0xE2, 0x98>>},
    {"BAD_LONE", <<0xED, 0xA0, 0x80, "z">>}
  ]

  # Where the system shows what a program was started with, a value that is
  # not UTF-8 keeps its bytes. Elsewhere it is what the VM reads, a byte to
  # a character, and cannot be told from the text of those characters.
  @kept if File.exists?("/proc/self/environ"), do: "bytes ", else: ""

  # A label, the store's prefix, the secret's name, and the answer's code
  # points in hex, or `miss`. They are the canonical's in every setting,
  # but for the last three: text is bytes here, where the canonical
  # replaces a byte that is not UTF-8.
  @rows [
    {"value", "", "api.token", "74 6F 6B 2D E9 2603 1F600"},
    {"longer", "", "api.token.2", "73 65 63 6F 6E 64"},
    {"shorter", "", "api", "73 68 6F 72 74"},
    {"equals", "", "eq.token", "61 3D 62 3D 3D"},
    {"empty", "", "empty.token", ""},
    {"name", <<0xC3, 0x89, "_">>, "api.token", "6E 61 6D 65 64 2D E9"},
    {"unset", "", "api.toke", "miss"},
    {"letter", "", "letter.token", "74 6F 6B 2D FF"},
    {"badff", "", "bad.ff", @kept <> "74 6F 6B 2D FF"},
    {"badcut", "", "bad.cut", @kept <> "61 E2 98"},
    {"badlone", "", "bad.lone", @kept <> "ED A0 80 7A"}
  ]

  # Variables the child puts there itself: a label, the name, the value,
  # the store's prefix, the secret's name, and the answer's code points.
  @puts [
    {"put", "PUT_TOKEN", "by put", "", "put.token", "62 79 20 70 75 74"},
    {"put, past ASCII", "PUT_TOKEN", <<"put-", 0xC3, 0xA9>>, "", "put.token", "70 75 74 2D E9"},
    {"put by a name past ASCII", <<0xC3, 0x89, "_PUT">>, "by put", <<0xC3, 0x89, "_">>, "put",
     "62 79 20 70 75 74"},
    {"not put by a name past Latin-1", "OTHER", "by put", <<0xE2, 0x98, 0x83, "_">>, "put", "miss"}
  ]

  # Names no variable has. The reader answers them as `System.get_env/1`
  # does.
  @odd ["", "EQ_TOKEN=a", "API_TOKEN=", <<"API_TOKEN", 0>>, "=", "API_TOKE", <<0xFF>>]

  # BIG_TOKEN is this many of `x` and then U+00E9. Linux takes no variable
  # of a megabyte, so the largest size that starts is the one read, and
  # the test says which.
  @bigsizes [1_048_576, 100_000]

  @settings [
    {"no locale", ""},
    {"LC_ALL=C", "LC_ALL=C"},
    {"LC_ALL=POSIX", "LC_ALL=POSIX"},
    {"LC_ALL=C.UTF-8", "LC_ALL=C.UTF-8"},
    {"LANG=C.UTF-8", "LANG=C.UTF-8"}
  ]

  def settings, do: @settings

  def points(nil), do: "miss"

  def points(text) do
    if String.valid?(text) do
      text |> String.to_charlist() |> Enum.map_join(" ", &Integer.to_string(&1, 16))
    else
      "bytes " <> (text |> :binary.bin_to_list() |> Enum.map_join(" ", &Integer.to_string(&1, 16)))
    end
  end

  def ask(prefix, name) do
    Sekreto.tryget(Sekreto.new([%ProviderSpec{kind: "env", prefix: prefix}]), name)
  end

  defp answer(read, name) do
    inspect(read.(name))
  rescue
    err -> "raised " <> inspect(err.__struct__)
  end

  @doc """
  What a child prints: how the VM reads its environment, a line a row, the
  big value by its counts, and how many odd names the reader answers apart.
  """
  def child do
    got = fn prefix, name ->
      try do
        points(ask(prefix, name))
      rescue
        err -> "raised " <> inspect(err.__struct__)
      end
    end

    rows =
      Enum.map(@rows, fn {label, prefix, name, _want} -> label <> "\t" <> got.(prefix, name) end)

    puts =
      Enum.map(@puts, fn {label, variable, value, prefix, name, _want} ->
        System.put_env(variable, value)
        line = label <> "\t" <> got.(prefix, name)
        System.delete_env(variable)
        line
      end)

    big =
      case ask("", "big.token") do
        nil ->
          "big\tmiss"

        text ->
          chars = String.to_charlist(text)

          "big\tn=#{length(chars)} x=#{Enum.count(chars, &(?x == &1))} last=" <>
            Integer.to_string(List.last(chars, 0), 16)
      end

    apart =
      Enum.count(@odd, fn odd ->
        answer(&Providers.envtext/1, odd) != answer(&System.get_env/1, odd)
      end)

    lines =
      ["encoding\t#{:file.native_name_encoding()}"] ++ rows ++ puts ++ [big, "odd\t#{apart}"]

    :ok = :file.write(:standard_io, Enum.join(lines, "\n") <> "\n")
  end

  defp octal(bytes) do
    for <<byte <- bytes>>, into: "" do
      "\\" <> String.pad_leading(Integer.to_string(byte, 8), 3, "0")
    end
  end

  # The script is ASCII: `printf` makes each variable's bytes, so nothing
  # here passes through the parent's own reading of text.
  #
  # It starts the VM by its own program and not by the `elixir` script.
  # That script runs under `sh`, and a shell such as dash hands on no
  # variable whose name it would not take itself, so a name past ASCII
  # would never reach the VM.
  defp script(setting) do
    entries =
      Enum.map_join(@entries, fn {name, value} ->
        " \"$(printf '" <> octal(name) <> "=" <> octal(value) <> "')\""
      end)

    "exec env -i \"PATH=$PATH\" \"HOME=$HOME\" ${LOCPATH:+\"LOCPATH=$LOCPATH\"}" <>
      if("" == setting, do: "", else: " " <> setting) <>
      " \"ROOTDIR=$1\" \"BINDIR=$2\" EMU=beam PROGNAME=erl" <>
      entries <>
      " \"BIG_TOKEN=$(head -c \"$7\" /dev/zero | tr '\\0' x)$(printf '\\303\\251')\"" <>
      " \"$2/erlexec\" -noshell -elixir_root \"$3\" -pa \"$3/elixir/ebin\"" <>
      " -pa \"$4\" -pa \"$5\" -s elixir start_cli -extra \"$6\" child"
  end

  @doc "A child's lines by label, or nil where the system would not start it."
  def run(setting, size) do
    root = to_string(:code.root_dir())
    erts = "erts-" <> to_string(:erlang.system_info(:version))

    words = [
      "-c",
      script(setting),
      "sh",
      root,
      System.get_env("BINDIR") || Path.join([root, erts, "bin"]),
      Path.dirname(to_string(:code.lib_dir(:elixir))),
      Path.dirname(to_string(:code.which(Sekreto))),
      Path.dirname(to_string(:code.which(Voxgig.Plugin.Host))),
      __ENV__.file,
      Integer.to_string(size)
    ]

    {said, status} = System.cmd("sh", words, stderr_to_stdout: true)

    cond do
      126 == status and String.contains?(said, "too long") ->
        nil

      0 != status ->
        raise RuntimeError, message: "the child ended with #{status}: #{said}"

      true ->
        for line <- String.split(said, "\n"), String.contains?(line, "\t"), into: %{} do
          [label, rest] = String.split(line, "\t", parts: 2)
          {label, rest}
        end
    end
  end

  defp same(label, got, want) do
    if want != got do
      raise RuntimeError, message: "#{label}: got #{inspect(got)}, want #{inspect(want)}"
    end
  end

  @doc "One setting: every row, however the VM read there. Answers the size read too."
  def check(setting, 0) do
    Enum.find_value(@bigsizes, fn size ->
      case run(setting, size) do
        nil ->
          IO.puts(
            "skip - a value of #{size} bytes: " <>
              "the system starts no process with a variable that long"
          )

          nil

        lines ->
          check(lines, size, :read)
      end
    end) || raise RuntimeError, message: "the system starts no child with a big value"
  end

  def check(setting, size) do
    case run(setting, size) do
      nil -> raise RuntimeError, message: "the system starts no child with a value of #{size}"
      lines -> check(lines, size, :read)
    end
  end

  defp check(lines, size, :read) do
    for {label, _prefix, _name, want} <- @rows do
      same(label, lines[label], want)
    end

    for {label, _variable, _value, _prefix, _name, want} <- @puts do
      same(label, lines[label], want)
    end

    same("big", lines["big"], "n=#{size + 1} x=#{size} last=E9")
    same("odd", lines["odd"], "0")

    {lines["encoding"], size}
  end
end

if ["child"] == System.argv() do
  EnvTest.child()
  System.halt(0)
end

# A locale that is neither C nor UTF-8 makes no third way of reading: the
# VM reads by UTF-8 or a byte to a character, and the settings here show
# both where the machine has a UTF-8 locale.
{passcount, failcount, _size} =
  Enum.reduce(EnvTest.settings(), {0, 0, 0}, fn {name, setting}, {pass, fail, size} ->
    try do
      {encoding, read} = EnvTest.check(setting, size)
      IO.puts("ok   - #{name} (the VM read by #{encoding})")

      if String.contains?(setting, "UTF-8") and "utf8" != encoding do
        IO.puts(
          "note - #{name}: this machine has no such locale, " <>
            "so no VM here read by UTF-8 for it"
        )
      end

      {pass + 1, fail, read}
    rescue
      err ->
        IO.puts("FAIL - #{name}")
        IO.puts("       " <> Exception.message(err))
        {pass, fail + 1, size}
    end
  end)

IO.puts("\n#{passcount} passed, #{failcount} failed")

System.halt(if 0 == failcount, do: 0, else: 1)
