# The child-process half of the two plugins that read a store through its
# own CLI - boru and secretspec - in one place and OUTSIDE THE CORE.
#
# A chain of the four built-in kinds never spawns anything, so this module
# is one of the three things that make a kind a plugin: a socket, a
# signature, a child. It is its own module rather than part of `httpjson`
# because secretspec opens no socket at all, and reaching an HTTP helper
# for a shared string function would load a TLS stack into a process that
# only ever runs a program.
#
# The canonical port has no module of this shape, because node's
# `spawnSync` needs no wrapper. The BEAM's ports do.

defmodule Sekreto.Plugins.Proc do
  @moduledoc """
  Run a child to completion and collect both its streams.

  A plugin module: nothing under `src/` names it. See
  docs/design/plugin-providers.md.
  """

  alias Sekreto.Error

  @doc """
  Run a child to completion and collect both its streams.

  The BEAM's ports cannot give a parent the child's stderr on a channel of
  its own - and boru's and SecretSpec's miss detection is a phrase they
  print THERE, so merging it into stdout would put a diagnostic where a
  secret is supposed to be. The child is therefore started through `sh`
  with its stderr redirected to a file and its stdin taken from
  `/dev/null`, which also delivers the other two obligations: a CLI that
  prompts for a passphrase sees EOF rather than hanging, and a child that
  writes more than one 64 KiB pipe buffer to stderr cannot deadlock,
  because nothing is draining a pipe.

  The arguments go through `$0` and `$@`, so nothing is ever parsed by the
  shell, and the redirect target arrives in the environment rather than
  spliced into the script text.

  An argument arrives as the bytes it is. The program and a variable go
  through the VM's own encoding, and so through `written`.
  """
  def runcmd(command, args, env \\ []) do
    exe = System.find_executable(written(command))

    if nil == exe do
      raise Error, message: "sekreto: cannot run " <> command <> ": no such file or directory"
    end

    errfile =
      Path.join(
        System.tmp_dir() || "/tmp",
        "sekreto-stderr-#{:erlang.unique_integer([:positive])}"
      )

    script = ~s|exec "$0" "$@" </dev/null 2>"$SEKRETO_STDERR_FILE"|

    try do
      {out, status} =
        System.cmd("/bin/sh", ["-c", script, bytes(exe) | args],
          env: Enum.map([{"SEKRETO_STDERR_FILE", errfile} | env], &variable/1),
          stderr_to_stdout: false
        )

      why =
        case File.read(errfile) do
          {:ok, text} -> String.trim(text)
          {:error, _why} -> ""
        end

      %{out: out, why: why, status: status}
    rescue
      err in [ErlangError, ArgumentError] ->
        raise Error, message: "sekreto: cannot run " <> command <> ": " <> Exception.message(err)
    after
      File.rm(errfile)
    end
  end

  defp variable({name, value}), do: {name, written(value)}

  # Without a UTF-8 locale the VM writes a name a character to a byte. There
  # the UTF-8 bytes of a text go as the text of those characters, but for a
  # file that is there by the name as the VM writes it, and not by the other.
  defp written(text) do
    own = bytes(text)

    if own == text or (is_binary(own) and not File.exists?(text) and File.exists?(own)),
      do: text,
      else: :unicode.characters_to_binary(text, :latin1, :utf8)
  end

  # The bytes that the VM read a text from, or would write it as.
  defp bytes(text) do
    if :latin1 == :file.native_name_encoding(),
      do: :unicode.characters_to_binary(text, :utf8, :latin1),
      else: text
  end
end
