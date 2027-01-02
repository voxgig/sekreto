# RUN: elixir -pa build -pa $PLUGINBUILD test/minivault_test.exs
# RUN-SOME: ... test/minivault_test.exs written
#
# The mini vault, from both sides: the store a chain reads, and the
# programmatic API a plugin definition can publish beside it.
#
# The vault is not in spec/sekreto.json and cannot be until every port
# ships the kind. The spec runs against all twenty-three of them, so an
# entry naming `minivault` would fail the ports that have no such
# provider. What the shared corpus would have carried is here instead,
# plus the one thing it could not carry either way: a file written by this
# port and read by another, pinned by test/fixture/*.skmv.

alias Sekreto.Plugins.Minivault, as: MV
alias Sekreto.ProviderSpec

defmodule MiniVaultTest do
  @master "master-passphrase"

  # The rounds every test here uses. The library default is 210000, which
  # is the point of PBKDF2 and the wrong thing to pay per assertion.
  @rounds 1000

  def master, do: @master
  def rounds, do: @rounds

  def same(want, got, what) do
    if want != got do
      raise RuntimeError,
        message: "#{what}:\n  want: #{inspect(want)}\n  got:  #{inspect(got)}"
    end
  end

  def holds(got, want, what) do
    if not (is_binary(got) and String.contains?(got, want)) do
      raise RuntimeError, message: "#{what}:\n  want to contain: #{want}\n  got: #{inspect(got)}"
    end
  end

  @doc "The message a `Sekreto.Error` refused with."
  def refused(body) do
    try do
      body.()
      raise RuntimeError, message: "nothing refused"
    rescue
      err in Sekreto.Error -> Exception.message(err)
    end
  end

  def testcase(name, body, {only, pass, fail}) do
    if nil != only and name != only do
      {only, pass, fail}
    else
      try do
        body.()
        IO.puts("ok   - #{name}")
        {only, pass + 1, fail}
      rescue
        err ->
          IO.puts("FAIL - #{name}")
          IO.puts("  " <> Exception.message(err))
          {only, pass, fail + 1}
      end
    end
  end
end

work = Path.join(System.tmp_dir!(), "sekreto-minivault-#{:erlang.unique_integer([:positive])}")
File.mkdir_p!(work)
counter = :counters.new(1, [])

vaultpath = fn ->
  :counters.add(counter, 1, 1)
  Path.join(work, "vault#{:counters.get(counter, 1)}.skmv")
end

fresh = fn ->
  MV.createvault(%{
    "file" => vaultpath.(),
    "passphrase" => MiniVaultTest.master(),
    "iterations" => MiniVaultTest.rounds()
  })
end

openas = fn file, key, phrase ->
  MV.openvault(%{"file" => file, "key" => key, "passphrase" => phrase})
end

# Where the committed vaults live, found by walking up.
fixturedir = fn ->
  Enum.reduce_while(0..7, File.cwd!(), fn _step, dir ->
    cand = Path.join([dir, "test", "fixture"])
    if File.exists?(Path.join(cand, "minivault.skmv")),
      do: {:halt, cand},
      else: {:cont, Path.dirname(dir)}
  end)
end

# EVERY committed vault, read off disk rather than listed here. A
# hard-coded list is one more place to edit when a port lands, and the edit
# that gets forgotten is the one that makes this suite stop checking the
# port that just arrived.
fixtures = fn -> fixturedir.() |> Path.join("*.skmv") |> Path.wildcard() |> Enum.sort() end

# A committed vault, copied so that a test which writes cannot edit the
# bytes the format contract is made of.
fixture = fn name ->
  mine = vaultpath.()
  File.cp!(Path.join(fixturedir.(), name), mine)
  mine
end

# Each key record's id, salt and rounds, read straight off the bytes: what
# `rekey` promises about the salt is invisible through the API.
keyrecords = fn file ->
  <<_head::binary-size(8), count::unsigned-big-integer-size(32), rest::binary>> = File.read!(file)

  {out, _} =
    Enum.reduce(1..count//1, {[], rest}, fn _, {out, bytes} ->
      <<idlen, id::binary-size(idlen), saltlen, salt::binary-size(saltlen),
        iters::unsigned-big-integer-size(32), ivlen, _iv::binary-size(ivlen),
        bloblen::unsigned-big-integer-size(32), _blob::binary-size(bloblen),
        mivlen, _miv::binary-size(mivlen), mbloblen::unsigned-big-integer-size(32),
        _mblob::binary-size(mbloblen), bytes::binary>> = bytes

      {[%{"id" => id, "salt" => Base.encode16(salt), "iters" => iters} | out], bytes}
    end)

  Enum.reverse(out)
end

recordof = fn file, id -> Enum.find(keyrecords.(file), &(&1["id"] == id)) end

wrong = fn key -> "sekreto: minivault: wrong passphrase for key " <> key <> ", or a damaged vault" end

chain = fn providers ->
  Sekreto.new(providers, plugins: [MV.minivault()], cache: false)
end

# --- the file --------------------------------------------------------

anewvault = fn ->
  vault = fresh.()

  MiniVaultTest.same([], MV.list(vault), "list")
  MiniVaultTest.same("master", MV.key(vault), "key")

  MiniVaultTest.same(
    %{"key" => "master", "master" => true, "write" => true, "grants" => []},
    MV.open(vault),
    "open"
  )
end

written = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")
  MV.set(vault, "db.pass", "hunter2")

  MiniVaultTest.same("tok01", MV.get(vault, "api.token"), "get")
  MiniVaultTest.same(["api.token", "db.pass"], MV.list(vault), "list")
  MiniVaultTest.same(true, MV.has?(vault, "api.token"), "has?")
  MiniVaultTest.same(false, MV.has?(vault, "nope"), "has? nope")
  MiniVaultTest.same(nil, MV.get(vault, "nope"), "get nope")

  again = openas.(MV.file(vault), nil, MiniVaultTest.master())
  MiniVaultTest.same("tok01", MV.get(again, "api.token"), "a new handle")
end

binaryfile = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")
  raw = File.read!(MV.file(vault))

  MiniVaultTest.same("SKMV", binary_part(raw, 0, 4), "magic")
  # The key ids are plaintext and documented as such; a secret name is
  # not, and neither is a value.
  MiniVaultTest.same(true, String.contains?(raw, "master"), "the key id is plaintext")
  MiniVaultTest.same(false, String.contains?(raw, "api.token"), "the name is not")
  MiniVaultTest.same(false, String.contains?(raw, "tok01"), "the value is not")
end

rewrite = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "one")
  MV.set(vault, "api.token", "two")

  MiniVaultTest.same("two", MV.get(vault, "api.token"), "get")
  MiniVaultTest.same(["api.token"], MV.list(vault), "list")
end

remove = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")
  MV.remove(vault, "api.token")

  MiniVaultTest.same([], MV.list(vault), "list")
  MiniVaultTest.same(nil, MV.get(vault, "api.token"), "get")

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.remove(vault, "api.token") end),
    "no such secret",
    "remove again"
  )
end

badname = fn ->
  vault = fresh.()
  MiniVaultTest.refused(fn -> MV.get(vault, "") end)
  MiniVaultTest.refused(fn -> MV.set(vault, "bad name", "x") end)
end

# --- the keys --------------------------------------------------------

restricted = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")
  MV.set(vault, "db.pass", "hunter2")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-phrase",
    "names" => ["api.token"],
    "iterations" => MiniVaultTest.rounds()
  })

  ci = openas.(MV.file(vault), "ci", "ci-phrase")

  MiniVaultTest.same(["api.token"], MV.list(ci), "list")
  MiniVaultTest.same("tok01", MV.get(ci, "api.token"), "the grant")
  # Not an error: the vault answers as the key that opened it, so a name
  # outside the grant is a miss.
  MiniVaultTest.same(nil, MV.get(ci, "db.pass"), "outside the grant")

  MiniVaultTest.same(
    %{"key" => "ci", "master" => false, "write" => false, "grants" => ["api.token"]},
    MV.open(ci),
    "open"
  )
end

readonly = fn ->
  vault = fresh.()
  MV.set(vault, "db.pass", "hunter2")

  MV.grant(vault, %{
    "key" => "ro",
    "passphrase" => "ro-phrase",
    "names" => ["db.pass"],
    "iterations" => MiniVaultTest.rounds()
  })

  MV.grant(vault, %{
    "key" => "rw",
    "passphrase" => "rw-phrase",
    "names" => ["db.pass"],
    "write" => true,
    "iterations" => MiniVaultTest.rounds()
  })

  ro = openas.(MV.file(vault), "ro", "ro-phrase")

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.set(ro, "db.pass", "nope") end),
    "read-only",
    "a read-only key"
  )

  rw = openas.(MV.file(vault), "rw", "rw-phrase")
  MV.set(rw, "db.pass", "changed")
  MiniVaultTest.same("changed", MV.get(vault, "db.pass"), "a write key")
end

ungranted = fn ->
  vault = fresh.()
  MV.set(vault, "db.pass", "hunter2")

  MV.grant(vault, %{
    "key" => "rw",
    "passphrase" => "rw-phrase",
    "names" => ["db.pass"],
    "write" => true,
    "iterations" => MiniVaultTest.rounds()
  })

  rw = openas.(MV.file(vault), "rw", "rw-phrase")

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.set(rw, "other.name", "x") end),
    "was not granted",
    "an ungranted name"
  )
end

laternamed = fn ->
  vault = fresh.()

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-phrase",
    "names" => ["later.name"],
    "iterations" => MiniVaultTest.rounds()
  })

  ci = openas.(MV.file(vault), "ci", "ci-phrase")
  MiniVaultTest.same([], MV.list(ci), "before")
  MiniVaultTest.same(nil, MV.get(ci, "later.name"), "before")

  MV.set(vault, "later.name", "here now")

  MiniVaultTest.same("here now", MV.get(ci, "later.name"), "after")
  MiniVaultTest.same(["later.name"], MV.list(ci), "after")
end

keylist = fn ->
  vault = fresh.()

  MV.grant(vault, %{
    "key" => "ro",
    "passphrase" => "p1",
    "names" => ["a.one"],
    "iterations" => MiniVaultTest.rounds()
  })

  MV.grant(vault, %{
    "key" => "rw",
    "passphrase" => "p2",
    "names" => ["a.one", "b.two"],
    "write" => true,
    "iterations" => MiniVaultTest.rounds()
  })

  MiniVaultTest.same(
    [
      %{"key" => "master", "master" => true, "write" => true, "grants" => []},
      %{"key" => "ro", "master" => false, "write" => false, "grants" => ["a.one"]},
      %{"key" => "rw", "master" => false, "write" => true, "grants" => ["a.one", "b.two"]}
    ],
    MV.keys(vault),
    "keys"
  )
end

masteronly = fn ->
  vault = fresh.()
  MV.set(vault, "a.one", "x")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-phrase",
    "names" => ["a.one"],
    "write" => true,
    "iterations" => MiniVaultTest.rounds()
  })

  ci = openas.(MV.file(vault), "ci", "ci-phrase")

  [
    fn -> MV.keys(ci) end,
    fn -> MV.remove(ci, "a.one") end,
    fn -> MV.rotate(ci) end,
    fn -> MV.revoke(ci, "master") end,
    fn -> MV.grant(ci, %{"key" => "x", "passphrase" => "y", "names" => []}) end
  ]
  |> Enum.each(fn call ->
    MiniVaultTest.holds(MiniVaultTest.refused(call), "master key", "a master-only method")
  end)
end

repeatedid = fn ->
  vault = fresh.()

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "one",
    "names" => [],
    "iterations" => MiniVaultTest.rounds()
  })

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn ->
      MV.grant(vault, %{
        "key" => "ci",
        "passphrase" => "two",
        "names" => [],
        "iterations" => MiniVaultTest.rounds()
      })
    end),
    "key already exists",
    "a repeated id"
  )
end

revoke = fn ->
  vault = fresh.()
  MV.set(vault, "a.one", "x")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-phrase",
    "names" => ["a.one"],
    "iterations" => MiniVaultTest.rounds()
  })

  ci = openas.(MV.file(vault), "ci", "ci-phrase")
  MiniVaultTest.same("x", MV.get(ci, "a.one"), "before")

  MV.revoke(vault, "ci")

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.get(ci, "a.one") end),
    "no such key",
    "after"
  )

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.revoke(vault, "master") end),
    "cannot revoke itself",
    "itself"
  )
end

rotate = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")
  MV.set(vault, "db.pass", "hunter2")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-phrase",
    "names" => ["api.token"],
    "iterations" => MiniVaultTest.rounds()
  })

  MV.rotate(vault)

  MiniVaultTest.same(["api.token", "db.pass"], MV.list(vault), "list")
  MiniVaultTest.same("tok01", MV.get(vault, "api.token"), "api.token")
  MiniVaultTest.same("hunter2", MV.get(vault, "db.pass"), "db.pass")
  MiniVaultTest.same(["master"], Enum.map(MV.keys(vault), & &1["key"]), "keys")

  ci = openas.(MV.file(vault), "ci", "ci-phrase")
  MiniVaultTest.refused(fn -> MV.get(ci, "api.token") end)
end

# --- rekey -----------------------------------------------------------

rekeyretires = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")

  MV.rekey(vault, "new-master")

  MiniVaultTest.same(
    wrong.("master"),
    MiniVaultTest.refused(fn ->
      MV.get(openas.(MV.file(vault), nil, MiniVaultTest.master()), "api.token")
    end),
    "the old passphrase"
  )

  MiniVaultTest.same("tok01", MV.get(openas.(MV.file(vault), nil, "new-master"), "api.token"),
    "the new passphrase")
end

rekeykeeps = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")
  MV.set(vault, "db.pass", "hunter2")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-pass",
    "names" => ["api.token"],
    "iterations" => MiniVaultTest.rounds()
  })

  keys = MV.keys(vault)

  MV.rekey(vault, "new-master")

  reopened = openas.(MV.file(vault), nil, "new-master")

  MiniVaultTest.same(
    %{"key" => "master", "master" => true, "write" => true, "grants" => []},
    MV.open(reopened),
    "open"
  )

  MiniVaultTest.same(keys, MV.keys(reopened), "keys")
  MiniVaultTest.same(["api.token", "db.pass"], MV.list(reopened), "list")
  MiniVaultTest.same("tok01", MV.get(reopened, "api.token"), "api.token")
  MiniVaultTest.same("hunter2", MV.get(reopened, "db.pass"), "db.pass")
  MiniVaultTest.same(["master", "ci"], Enum.map(keyrecords.(MV.file(vault)), & &1["id"]), "order")
end

rekeyothers = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-pass",
    "names" => ["api.token"],
    "iterations" => MiniVaultTest.rounds()
  })

  before = recordof.(MV.file(vault), "ci")

  MV.rekey(vault, "new-master")

  MiniVaultTest.same(before, recordof.(MV.file(vault), "ci"), "the ci record")
  MiniVaultTest.same("tok01", MV.get(openas.(MV.file(vault), "ci", "ci-pass"), "api.token"), "ci")
end

rekeysalt = fn ->
  vault = fresh.()
  before = recordof.(MV.file(vault), "master")

  MV.rekey(vault, MiniVaultTest.master())

  after_ = recordof.(MV.file(vault), "master")

  if after_["salt"] == before["salt"], do: raise(RuntimeError, message: "the salt did not change")
  MiniVaultTest.same(byte_size(before["salt"]), byte_size(after_["salt"]), "salt length")
  MiniVaultTest.same([], MV.list(openas.(MV.file(vault), nil, MiniVaultTest.master())), "opens")
end

rekeyrounds = fn ->
  vault = fresh.()
  rounds = fn -> recordof.(MV.file(vault), "master")["iters"] end

  MV.rekey(vault, "second")
  MiniVaultTest.same(MiniVaultTest.rounds(), rounds.(), "none")

  MV.rekey(vault, "third", %{"iterations" => 0})
  MiniVaultTest.same(MiniVaultTest.rounds(), rounds.(), "zero")

  MV.rekey(vault, "fourth", %{"iterations" => 1500})
  MiniVaultTest.same(1500, rounds.(), "1500")
  MiniVaultTest.same([], MV.list(openas.(MV.file(vault), nil, "fourth")), "opens")

  MV.rekey(vault, "fifth", %{})
  MiniVaultTest.same(1500, rounds.(), "empty options")
end

rekeywhole = fn ->
  vault = fresh.()

  Enum.each([{1000.0, 1000}, {1.0e3, 1000}, {0.0, 1200}, {-0.0, 1200}], fn {iterations, rounds} ->
    MV.rekey(vault, "before", %{"iterations" => 1200})
    MV.rekey(vault, "after", %{"iterations" => iterations})

    MiniVaultTest.same(
      rounds,
      recordof.(MV.file(vault), "master")["iters"],
      "iterations #{inspect(iterations)}"
    )

    MiniVaultTest.same(
      [],
      MV.list(openas.(MV.file(vault), nil, "after")),
      "opens, #{inspect(iterations)}"
    )
  end)
end

rekeyrefuses = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")
  before = File.read!(MV.file(vault))

  nopass = "sekreto: minivault: a rekey needs a passphrase"
  MiniVaultTest.same(nopass, MiniVaultTest.refused(fn -> MV.rekey(vault, "") end), "empty")
  MiniVaultTest.same(nopass, MiniVaultTest.refused(fn -> MV.rekey(vault, nil) end), "missing")
  MiniVaultTest.same(nopass, MiniVaultTest.refused(fn -> MV.rekey(vault, 42) end), "not text")

  badrounds =
    "sekreto: minivault: rekey iterations must be a whole number from 1 to 4294967295"

  # No NaN: the BEAM has none to pass.
  Enum.each([-1, 1.5, 4_294_967_296, "1000", -1.0, 4_294_967_296.0], fn iterations ->
    MiniVaultTest.same(
      badrounds,
      MiniVaultTest.refused(fn -> MV.rekey(vault, "new-master", %{"iterations" => iterations}) end),
      "iterations #{inspect(iterations)}"
    )
  end)

  MiniVaultTest.same(before, File.read!(MV.file(vault)), "the file")
  MiniVaultTest.same("tok01", MV.get(vault, "api.token"), "still reads")
end

rekeywrong = fn ->
  vault = fresh.()
  before = File.read!(MV.file(vault))

  MiniVaultTest.same(
    wrong.("master"),
    MiniVaultTest.refused(fn -> MV.rekey(openas.(MV.file(vault), nil, "not it"), "mine now") end),
    "a wrong passphrase"
  )

  MiniVaultTest.same(before, File.read!(MV.file(vault)), "the file")
end

rekeyhandle = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")

  other = openas.(MV.file(vault), nil, MiniVaultTest.master())
  MiniVaultTest.same("tok01", MV.get(other, "api.token"), "other before")

  MV.rekey(vault, "new-master")

  MiniVaultTest.same("tok01", MV.get(vault, "api.token"), "the same handle")
  MV.set(vault, "db.pass", "hunter2")
  MV.close(vault)
  MiniVaultTest.same("hunter2", MV.get(vault, "db.pass"), "after close")

  # A RAISE, never a miss: a vault that missed here would send a chain on
  # to a weaker store.
  MiniVaultTest.same(wrong.("master"),
    MiniVaultTest.refused(fn -> MV.get(other, "api.token") end), "other after")

  MiniVaultTest.same(
    wrong.("master"),
    MiniVaultTest.refused(fn ->
      MV.has?(openas.(MV.file(vault), nil, MiniVaultTest.master()), "api.token")
    end),
    "a fresh handle"
  )
end

rekeyrestricted = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")
  MV.set(vault, "db.pass", "hunter2")

  MV.grant(vault, %{
    "key" => "ro",
    "passphrase" => "ro-pass",
    "names" => ["api.token"],
    "iterations" => MiniVaultTest.rounds()
  })

  MV.grant(vault, %{
    "key" => "rw",
    "passphrase" => "rw-pass",
    "names" => ["db.pass"],
    "write" => true,
    "iterations" => MiniVaultTest.rounds()
  })

  keys = MV.keys(vault)

  readonly = openas.(MV.file(vault), "ro", "ro-pass")
  MV.rekey(readonly, "ro-new")
  MiniVaultTest.same("tok01", MV.get(readonly, "api.token"), "read-only reads")

  MiniVaultTest.same(
    "sekreto: minivault: key ro is read-only",
    MiniVaultTest.refused(fn -> MV.set(readonly, "api.token", "x") end),
    "read-only refuses"
  )

  writable = openas.(MV.file(vault), "rw", "rw-pass")
  MV.rekey(writable, "rw-new", %{"iterations" => 1200})
  MV.set(writable, "db.pass", "rotated")

  MiniVaultTest.same(wrong.("ro"),
    MiniVaultTest.refused(fn -> MV.list(openas.(MV.file(vault), "ro", "ro-pass")) end),
    "the old ro passphrase")

  MiniVaultTest.same(
    %{"key" => "ro", "master" => false, "write" => false, "grants" => ["api.token"]},
    MV.open(openas.(MV.file(vault), "ro", "ro-new")),
    "the new ro passphrase"
  )

  MiniVaultTest.same(1200, recordof.(MV.file(vault), "rw")["iters"], "rw rounds")

  # The master's view is untouched: rekeying needs no root, and the
  # metadata a master sealed is carried over as it was.
  MiniVaultTest.same(keys, MV.keys(vault), "keys")
  MiniVaultTest.same("rotated", MV.get(vault, "db.pass"), "db.pass")

  MiniVaultTest.same("tok01",
    MV.get(openas.(MV.file(vault), nil, MiniVaultTest.master()), "api.token"), "master")
end

rotaterekey = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-pass",
    "names" => ["api.token"],
    "iterations" => MiniVaultTest.rounds()
  })

  MV.rotate(vault)
  MV.rekey(vault, "new-master")

  MiniVaultTest.same(["master"], Enum.map(MV.keys(vault), & &1["key"]), "keys")

  MiniVaultTest.same("sekreto: minivault: no such key: ci",
    MiniVaultTest.refused(fn -> MV.list(openas.(MV.file(vault), "ci", "ci-pass")) end), "ci")

  MiniVaultTest.same(wrong.("master"),
    MiniVaultTest.refused(fn -> MV.list(openas.(MV.file(vault), nil, MiniVaultTest.master())) end),
    "the old passphrase")

  MiniVaultTest.same("tok01", MV.get(openas.(MV.file(vault), nil, "new-master"), "api.token"),
    "the new passphrase")
end

# --- refusals --------------------------------------------------------

wrongphrase = fn ->
  vault = fresh.()
  MV.set(vault, "a.one", "x")

  bad = openas.(MV.file(vault), nil, "wrong")

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.get(bad, "a.one") end),
    "wrong passphrase",
    "a wrong passphrase"
  )

  nokey = openas.(MV.file(vault), "nope", MiniVaultTest.master())
  MiniVaultTest.refused(fn -> MV.get(nokey, "a.one") end)

  missing = openas.(Path.join(work, "nothing.skmv"), nil, MiniVaultTest.master())

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.get(missing, "a.one") end),
    "no vault file",
    "a missing file"
  )
end

damaged = fn ->
  vault = fresh.()
  MV.set(vault, "a.one", "x")
  raw = File.read!(MV.file(vault))

  short = vaultpath.()
  File.write!(short, binary_part(raw, 0, byte_size(raw) - 10))

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.get(openas.(short, nil, MiniVaultTest.master()), "a.one") end),
    "truncated",
    "short"
  )

  trailing = vaultpath.()
  File.write!(trailing, raw <> "junk")

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn ->
      MV.get(openas.(trailing, nil, MiniVaultTest.master()), "a.one")
    end),
    "trailing bytes",
    "trailing"
  )

  notvault = vaultpath.()
  File.write!(notvault, "NOPE" <> binary_part(raw, 4, byte_size(raw) - 4))

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn ->
      MV.get(openas.(notvault, nil, MiniVaultTest.master()), "a.one")
    end),
    "not a vault file",
    "magic"
  )
end

createover = fn ->
  vault = fresh.()

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn ->
      MV.createvault(%{
        "file" => MV.file(vault),
        "passphrase" => MiniVaultTest.master(),
        "iterations" => MiniVaultTest.rounds()
      })
    end),
    "already exists",
    "createvault over one"
  )
end

needsfile = fn ->
  MiniVaultTest.refused(fn ->
    MV.openvault(%{"file" => "", "passphrase" => MiniVaultTest.master()})
  end)

  MiniVaultTest.refused(fn ->
    MV.openvault(%{"file" => vaultpath.(), "passphrase" => ""})
  end)
end

# TWO HANDLES ON ONE FILE, WRITING AT ONCE, LOSE NOTHING. Each handle is
# its own map with its own snapshot, so without the shared per-path lock
# both processes finish `load` before either saves and the second rename
# discards the first one's secret while reporting success. DOCS.md
# promises this within one process.
concurrent = fn ->
  vault = fresh.()
  path = MV.file(vault)
  rounds = 40

  writer = fn tag ->
    Task.async(fn ->
      mine = MV.openvault(%{"file" => path, "passphrase" => MiniVaultTest.master()})

      Enum.each(0..(rounds - 1), fn round ->
        MV.set(mine, "t#{tag}.n#{round}", "v#{round}")
      end)
    end)
  end

  [writer.("one"), writer.("two")] |> Enum.each(&Task.await(&1, 60_000))

  MiniVaultTest.same(2 * rounds, length(MV.list(vault)), "every write survived")
end

# An EMPTY key is no key, so it means `master`. It is not a contrived
# case: the CLI reads SEKRETO_VAULT_KEY, and an unset shell variable
# expands to the empty string rather than to nothing at all - and
# elixir's `||` answers for nil alone, because "" is truthy.
emptykey = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")

  opened =
    MV.openvault(%{
      "file" => MV.file(vault),
      "key" => "",
      "passphrase" => MiniVaultTest.master()
    })

  MiniVaultTest.same("tok01", MV.get(opened, "api.token"), "api.token")
  MiniVaultTest.same("master", MV.open(opened)["key"], "key")
end

roundcount = fn ->
  asked = fn path, iterations ->
    %{"file" => path, "passphrase" => MiniVaultTest.master(), "iterations" => iterations}
  end

  for iterations <- [nil, 0, "", false] do
    path = vaultpath.()
    MV.createvault(asked.(path, iterations))
    MiniVaultTest.same(210_000, hd(keyrecords.(path))["iters"], "none: #{inspect(iterations)}")
  end

  opened = vaultpath.()
  MV.list(MV.openvault(Map.put(asked.(opened, 0), "create", true)))
  MiniVaultTest.same(210_000, hd(keyrecords.(opened))["iters"], "a store that creates with 0")

  granted = fresh.()

  MV.grant(granted, %{
    "key" => "zero",
    "passphrase" => "zero-phrase",
    "names" => ["api.token"],
    "iterations" => 0
  })

  MiniVaultTest.same(
    MiniVaultTest.rounds(),
    recordof.(MV.file(granted), "zero")["iters"],
    "grant with 0"
  )

  for {iterations, rounds} <- [{1, 1}, {2, 2}, {1000, 1000}, {1000.0, 1000}] do
    path = vaultpath.()
    MV.createvault(asked.(path, iterations))
    MiniVaultTest.same(rounds, hd(keyrecords.(path))["iters"], "count: #{inspect(iterations)}")
  end

  refused = [
    {1.5, "1.5"},
    {"5", ~s("5")},
    {"five", ~s("five")},
    {true, "true"},
    {[1000], "[1000]"},
    {-1, "-1"},
    {2_147_483_648, "2147483648"},
    {4_294_967_295, "4294967295"},
    {4_294_967_297, "4294967297"},
    {1.0e21, "1000000000000000000000"}
  ]

  for {iterations, shown} <- refused do
    want = "sekreto: minivault: unusable round count: " <> shown
    path = vaultpath.()

    MiniVaultTest.same(
      want,
      MiniVaultTest.refused(fn -> MV.createvault(asked.(path, iterations)) end),
      "create " <> shown
    )

    lazy = MV.openvault(Map.put(asked.(path, iterations), "create", true))
    MiniVaultTest.same(want, MiniVaultTest.refused(fn -> MV.list(lazy) end), "lazy " <> shown)
    MiniVaultTest.same(false, File.exists?(path), "no file of " <> shown)
  end

  vault = fresh.()
  before = File.read!(MV.file(vault))

  MiniVaultTest.same(
    "sekreto: minivault: unusable round count: 1.5",
    MiniVaultTest.refused(fn ->
      MV.grant(vault, %{
        "key" => "ci",
        "passphrase" => "ci-phrase",
        "names" => ["api.token"],
        "iterations" => 1.5
      })
    end),
    "grant"
  )

  MiniVaultTest.same(before, File.read!(MV.file(vault)), "the file is unchanged")
end

createflag = fn ->
  path = vaultpath.()

  refuses =
    MV.openvault(%{
      "file" => path,
      "passphrase" => MiniVaultTest.master(),
      "iterations" => MiniVaultTest.rounds()
    })

  MiniVaultTest.refused(fn -> MV.list(refuses) end)
  MiniVaultTest.same(false, File.exists?(path), "no file")

  makes =
    MV.openvault(%{
      "file" => path,
      "passphrase" => MiniVaultTest.master(),
      "iterations" => MiniVaultTest.rounds(),
      "create" => true
    })

  MiniVaultTest.same([], MV.list(makes), "created")
  MiniVaultTest.same(true, File.exists?(path), "the file")
end

longkeyid = fn ->
  vault = fresh.()

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn ->
      MV.grant(vault, %{
        "key" => String.duplicate("k", 256),
        "passphrase" => "p",
        "names" => [],
        "iterations" => MiniVaultTest.rounds()
      })
    end),
    "longer than 255",
    "a long key id"
  )

  MiniVaultTest.same(["master"], Enum.map(MV.keys(vault), & &1["key"]), "unchanged")
end

# --- the handle ------------------------------------------------------

infocopy = fn ->
  vault = fresh.()
  MV.set(vault, "a.one", "x")

  MV.grant(vault, %{
    "key" => "ro",
    "passphrase" => "ro-phrase",
    "names" => ["a.one"],
    "iterations" => MiniVaultTest.rounds()
  })

  ro = openas.(MV.file(vault), "ro", "ro-phrase")

  # A map is a value here, so what a caller changes is its own copy - the
  # defect the review round found in the canonical cannot happen in a
  # language with no shared mutable map.
  _mine = MV.open(ro) |> Map.put("write", true) |> Map.put("grants", ["a.one", "b.two"])

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.set(ro, "a.one", "nope") end),
    "read-only",
    "still read-only"
  )

  MiniVaultTest.same(["a.one"], MV.open(ro)["grants"], "still one grant")
end

revokedcached = fn ->
  vault = fresh.()
  MV.set(vault, "a.one", "x")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-phrase",
    "names" => ["a.one"],
    "iterations" => MiniVaultTest.rounds()
  })

  ci = openas.(MV.file(vault), "ci", "ci-phrase")
  MiniVaultTest.same("x", MV.get(ci, "a.one"), "before")

  MV.revoke(vault, "ci")
  MiniVaultTest.refused(fn -> MV.get(ci, "a.one") end)
end

regranted = fn ->
  vault = fresh.()
  MV.set(vault, "a.one", "x")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "first",
    "names" => ["a.one"],
    "iterations" => MiniVaultTest.rounds()
  })

  ci = openas.(MV.file(vault), "ci", "first")
  MiniVaultTest.same("x", MV.get(ci, "a.one"), "before")

  MV.revoke(vault, "ci")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "second",
    "names" => ["a.one"],
    "iterations" => MiniVaultTest.rounds()
  })

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.get(ci, "a.one") end),
    "wrong passphrase",
    "the old passphrase"
  )

  MiniVaultTest.same(
    "x",
    MV.get(openas.(MV.file(vault), "ci", "second"), "a.one"),
    "the new one"
  )
end

closehandle = fn ->
  vault = fresh.()
  MV.set(vault, "a.one", "x")
  MiniVaultTest.same("x", MV.get(vault, "a.one"), "before")

  MV.close(vault)
  MiniVaultTest.same("x", MV.get(vault, "a.one"), "after")
end

# --- the format, across ports ----------------------------------------

# EVERY COMMITTED VAULT, not only this port's. A suite that reads only the
# vault its own port wrote proves the reader agrees with the writer beside
# it - which a port whose serializer and parser share a mistake satisfies
# perfectly.
fixturecases =
  Enum.map(fixtures.(), fn path ->
    name = Path.basename(path)

    {"fixture:" <> name,
     fn ->
       file = fixture.(name)

       master = openas.(file, nil, "fixture-master")

       MiniVaultTest.same(
         ["api.token", "db.pass", "deep.nested.name"],
         MV.list(master),
         "list"
       )

       MiniVaultTest.same("fixture-token", MV.get(master, "api.token"), "api.token")
       MiniVaultTest.same("fixture-pass", MV.get(master, "db.pass"), "db.pass")
       MiniVaultTest.same("fixture-deep", MV.get(master, "deep.nested.name"), "deep")

       MiniVaultTest.same(
         [
           %{"key" => "master", "master" => true, "write" => true, "grants" => []},
           %{
             "key" => "reader",
             "master" => false,
             "write" => false,
             "grants" => ["api.token"]
           },
           %{"key" => "writer", "master" => false, "write" => true, "grants" => ["db.pass"]}
         ],
         MV.keys(master),
         "keys"
       )

       reader = openas.(file, "reader", "fixture-reader")
       MiniVaultTest.same(["api.token"], MV.list(reader), "reader list")
       MiniVaultTest.same("fixture-token", MV.get(reader, "api.token"), "reader grant")
       MiniVaultTest.same(nil, MV.get(reader, "db.pass"), "reader miss")

       writer = openas.(file, "writer", "fixture-writer")
       MV.set(writer, "db.pass", "written by this port")
       MiniVaultTest.same("written by this port", MV.get(master, "db.pass"), "writer")
     end}
  end)

rekeycases =
  Enum.map(fixtures.(), fn path ->
    name = Path.basename(path)

    {"fixture rekey:" <> name,
     fn ->
       file = fixture.(name)

       MV.rekey(openas.(file, nil, "fixture-master"), "fixture-rekeyed")

       MiniVaultTest.same(wrong.("master"),
         MiniVaultTest.refused(fn -> MV.list(openas.(file, nil, "fixture-master")) end),
         "the old passphrase")

       master = openas.(file, nil, "fixture-rekeyed")
       MiniVaultTest.same("fixture-deep", MV.get(master, "deep.nested.name"), "deep")
       MiniVaultTest.same(3, length(MV.keys(master)), "keys")

       MiniVaultTest.same("fixture-token",
         MV.get(openas.(file, "reader", "fixture-reader"), "api.token"), "reader")
     end}
  end)

# THE REKEYED FIXTURE IS THIS PORT'S REKEY OUTPUT, which every port then
# reads: each key record carries a salt its base file does not.
rekeyedfixture = fn ->
  base = keyrecords.(Path.join(fixturedir.(), "minivault-ex.skmv"))
  rekeyed = keyrecords.(Path.join(fixturedir.(), "minivault-ex-rekey.skmv"))

  MiniVaultTest.same(Enum.map(base, & &1["id"]), Enum.map(rekeyed, & &1["id"]), "ids")

  Enum.zip(base, rekeyed)
  |> Enum.each(fn {was, now} ->
    MiniVaultTest.same(MiniVaultTest.rounds(), now["iters"], "rounds of " <> now["id"])
    if was["salt"] == now["salt"], do: raise(RuntimeError, message: "same salt: " <> now["id"])
  end)
end

# --- the chain -------------------------------------------------------

inachain = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "from the vault")

  secrets =
    chain.([
      %ProviderSpec{kind: "memory", values: [{"DB_PASS", "from memory"}]},
      %ProviderSpec{
        kind: "minivault",
        file: MV.file(vault),
        passphrase: MiniVaultTest.master()
      }
    ])

  MiniVaultTest.same("from the vault", Sekreto.get(secrets, "api.token"), "the vault")
  MiniVaultTest.same("from memory", Sekreto.get(secrets, "db.pass"), "memory")
end

fallthrough = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "from the vault")
  MV.set(vault, "db.pass", "in the vault, not granted")

  MV.grant(vault, %{
    "key" => "ci",
    "passphrase" => "ci-phrase",
    "names" => ["api.token"],
    "iterations" => MiniVaultTest.rounds()
  })

  secrets =
    chain.([
      %ProviderSpec{
        kind: "minivault",
        file: MV.file(vault),
        vaultkey: "ci",
        passphrase: "ci-phrase"
      },
      %ProviderSpec{kind: "memory", values: [{"DB_PASS", "from memory"}]}
    ])

  MiniVaultTest.same("from the vault", Sekreto.get(secrets, "api.token"), "the grant")
  MiniVaultTest.same("from memory", Sekreto.get(secrets, "db.pass"), "falls through")
end

asapi = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")

  secrets =
    chain.([
      %ProviderSpec{
        kind: "minivault",
        file: MV.file(vault),
        passphrase: MiniVaultTest.master()
      }
    ])

  api = MV.vaultof(secrets)
  MiniVaultTest.same(["api.token"], MV.list(api), "list")

  MV.set(api, "db.pass", "written through the api")
  MiniVaultTest.same("written through the api", Sekreto.get(secrets, "db.pass"), "the chain")
end

namedstore = fn ->
  vault = fresh.()
  MV.set(vault, "api.token", "tok01")

  secrets =
    chain.([
      %ProviderSpec{
        kind: "minivault",
        name: "app",
        file: MV.file(vault),
        passphrase: MiniVaultTest.master()
      }
    ])

  MiniVaultTest.same(["api.token"], MV.list(MV.vaultof(secrets, "app")), "by name")
  MiniVaultTest.same(["api.token"], MV.list(MV.vaultof(secrets)), "by alias")

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.vaultof(secrets, "minivault") end),
    "no minivault store named",
    "a name that is not there"
  )
end

novault = fn ->
  secrets = chain.([%ProviderSpec{kind: "memory", values: []}])

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> MV.vaultof(secrets) end),
    "no minivault store",
    "no vault"
  )
end

badconfig = fn ->
  MiniVaultTest.holds(
    MiniVaultTest.refused(fn ->
      chain.([%ProviderSpec{kind: "minivault", passphrase: MiniVaultTest.master()}])
    end),
    "a vault needs a file",
    "no file"
  )

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn ->
      chain.([%ProviderSpec{kind: "minivault", file: vaultpath.()}])
    end),
    "a vault needs a passphrase",
    "no passphrase"
  )
end

lazy = fn ->
  # No file, and construction still succeeds: the handle is lazy.
  secrets =
    chain.([
      %ProviderSpec{
        kind: "minivault",
        file: vaultpath.(),
        passphrase: MiniVaultTest.master()
      }
    ])

  MiniVaultTest.holds(
    MiniVaultTest.refused(fn -> Sekreto.get(secrets, "api.token") end),
    "no vault file",
    "at the first lookup"
  )
end

# --- the run ---------------------------------------------------------

state = {List.first(System.argv()), 0, 0}

state = MiniVaultTest.testcase("newvault", anewvault, state)
state = MiniVaultTest.testcase("written", written, state)
state = MiniVaultTest.testcase("binary", binaryfile, state)
state = MiniVaultTest.testcase("rewrite", rewrite, state)
state = MiniVaultTest.testcase("remove", remove, state)
state = MiniVaultTest.testcase("badname", badname, state)
state = MiniVaultTest.testcase("restricted", restricted, state)
state = MiniVaultTest.testcase("readonly", readonly, state)
state = MiniVaultTest.testcase("ungranted", ungranted, state)
state = MiniVaultTest.testcase("laternamed", laternamed, state)
state = MiniVaultTest.testcase("keys", keylist, state)
state = MiniVaultTest.testcase("masteronly", masteronly, state)
state = MiniVaultTest.testcase("repeatedid", repeatedid, state)
state = MiniVaultTest.testcase("revoke", revoke, state)
state = MiniVaultTest.testcase("rotate", rotate, state)
state = MiniVaultTest.testcase("rekey", rekeyretires, state)
state = MiniVaultTest.testcase("rekeykeeps", rekeykeeps, state)
state = MiniVaultTest.testcase("rekeyothers", rekeyothers, state)
state = MiniVaultTest.testcase("rekeysalt", rekeysalt, state)
state = MiniVaultTest.testcase("rekeyrounds", rekeyrounds, state)
state = MiniVaultTest.testcase("rekeywhole", rekeywhole, state)
state = MiniVaultTest.testcase("rekeyrefuses", rekeyrefuses, state)
state = MiniVaultTest.testcase("rekeywrong", rekeywrong, state)
state = MiniVaultTest.testcase("rekeyhandle", rekeyhandle, state)
state = MiniVaultTest.testcase("rekeyrestricted", rekeyrestricted, state)
state = MiniVaultTest.testcase("rotaterekey", rotaterekey, state)
state = MiniVaultTest.testcase("wrongphrase", wrongphrase, state)
state = MiniVaultTest.testcase("damaged", damaged, state)
state = MiniVaultTest.testcase("createover", createover, state)
state = MiniVaultTest.testcase("needsfile", needsfile, state)
state = MiniVaultTest.testcase("concurrent", concurrent, state)
state = MiniVaultTest.testcase("emptykey", emptykey, state)
state = MiniVaultTest.testcase("createflag", createflag, state)
state = MiniVaultTest.testcase("roundcount", roundcount, state)
state = MiniVaultTest.testcase("longkeyid", longkeyid, state)
state = MiniVaultTest.testcase("infocopy", infocopy, state)
state = MiniVaultTest.testcase("revokedcached", revokedcached, state)
state = MiniVaultTest.testcase("regranted", regranted, state)
state = MiniVaultTest.testcase("close", closehandle, state)

state =
  Enum.reduce(fixturecases, state, fn {name, body}, acc ->
    MiniVaultTest.testcase(name, body, acc)
  end)

state =
  Enum.reduce(rekeycases, state, fn {name, body}, acc ->
    MiniVaultTest.testcase(name, body, acc)
  end)

state = MiniVaultTest.testcase("rekeyedfixture", rekeyedfixture, state)

state = MiniVaultTest.testcase("chain", inachain, state)
state = MiniVaultTest.testcase("chainfallthrough", fallthrough, state)
state = MiniVaultTest.testcase("api", asapi, state)
state = MiniVaultTest.testcase("namedstore", namedstore, state)
state = MiniVaultTest.testcase("novault", novault, state)
state = MiniVaultTest.testcase("badconfig", badconfig, state)
state = MiniVaultTest.testcase("lazy", lazy, state)

{_only, passcount, failcount} = state

File.rm_rf!(work)

IO.puts("\n#{passcount} passed, #{failcount} failed")

System.halt(if 0 == failcount, do: 0, else: 1)
