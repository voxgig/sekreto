/// The mini vault.
module Voxgig.Sekreto.Test.Vault

open System
open System.IO
open System.Text
open System.Text.Json
open System.Threading.Tasks
open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins
open Voxgig.Sekreto.Test.Suite

let private MASTER = "master-passphrase"

// The 210000 rounds of a key by default are not for each case to pay.
let private ROUNDS = Some 1000

let private making (file: string) : VaultOptions =
    { VaultOptions.Default with
        File = file
        Passphrase = MASTER
        Iterations = ROUNDS }

let private fresh () : Vault = MiniVault.createvault (making (newpath ".skmv"))

let private openas (file: string) (key: string) (passphrase: string) : Vault =
    MiniVault.openvault
        { VaultOptions.Default with
            File = file
            Key = key
            Passphrase = passphrase }

let private records (file: string) : KeyRecord list = (Skmv.read (File.ReadAllBytes file)).Keys

let private record (file: string) (key: string) : KeyRecord =
    records file |> List.find (fun record -> key = record.Id)

/// A vault with two secrets.
let private filled () : Vault =
    let vault = fresh ()
    vault.Set("api.token", "tok01")
    vault.Set("db.pass", "hunter2")
    vault

/// One whose file does not have them in the order of their names.
let rec private shuffled () : Vault =
    let vault = filled ()
    let root = (Handle.opened MASTER (record vault.File "master")).Root.Value
    let first = Handle.entryid (Handle.secretkey root "db.pass")
    if first = (Skmv.read (File.ReadAllBytes vault.File)).Entries.Head.Id then vault else shuffled ()

let private granting (key: string) (names: string list) (write: bool) : GrantSpec =
    { Key = key
      Passphrase = key + "-pass"
      Names = names
      Write = write
      Iterations = ROUNDS }

/// Makes a restricted key, and a handle that opens the vault with it.
let private grant (vault: Vault) (key: string) (names: string list) (write: bool) : Vault =
    vault.Grant(granting key names write)
    openas vault.File key (key + "-pass")

let private info (key: string) (write: bool) (grants: string list) : KeyInfo =
    { Key = key
      Master = false
      Write = write
      Grants = grants }

let private master =
    { info "master" true [] with
        Master = true }

let private fails (message: string) (call: unit -> 'a) : unit =
    refused ("sekreto: minivault: " + message) call

let private wrong (key: string) : string =
    "wrong passphrase for key " + key + ", or a damaged vault"

let private alone () : unit =
    testcase "vault: a new one is empty, and is open to its master key" (fun () ->
        let vault = fresh ()
        equal master (vault.Open())
        equal ([], None, false) (vault.List(), vault.Get "api.token", vault.Has "api.token"))

    testcase "vault: a secret that one handle wrote, another reads" (fun () ->
        let vault = filled ()
        equal [ "api.token"; "db.pass" ] (vault.List())
        vault.Set("api.token", "")
        vault.Set("db.pass", "é\u0000🔑")
        let other = openas vault.File "" MASTER
        equal ("master", [ "api.token"; "db.pass" ]) (other.Key, other.List())
        equal (Some "", Some "é\u0000🔑") (other.Get "api.token", other.Get "db.pass")
        equal true (other.Has "api.token"))

    testcase "vault: the file shows the ids of its keys, and no name or value" (fun () ->
        let vault = filled ()
        let bytes = File.ReadAllBytes vault.File
        equal "SKMV\001\001\001\000" (Encoding.Latin1.GetString(bytes, 0, 8))
        let text = Encoding.Latin1.GetString bytes
        holds "master" text

        for hidden in [ "api"; "token"; "tok01"; "hunter2" ] do
            lacks hidden text

        // Nor which secret was written first.
        for name in [ "a"; "b"; "c"; "d"; "e"; "f" ] do
            vault.Set(name, name)

        let ids =
            [ for entry in (Skmv.read (File.ReadAllBytes vault.File)).Entries -> Convert.ToHexString entry.Id ]

        equal (List.sort ids) ids)

    testcase "vault: a secret that is dropped is gone" (fun () ->
        let vault = filled ()
        vault.Remove "api.token"
        equal ([ "db.pass" ], None) (vault.List(), vault.Get "api.token")
        fails "no such secret: api.token" (fun () -> vault.Remove "api.token"))

    testcase "vault: a name and a value have to be ones" (fun () ->
        let vault = filled ()

        for call in
            [ (fun () -> vault.Set("Api.Token", "x"))
              (fun () -> vault.Get "Api.Token" |> ignore)
              (fun () -> vault.Has "Api.Token" |> ignore)
              (fun () -> vault.Remove "Api.Token")
              (fun () -> vault.Grant(granting "ci" [ "db.pass"; "Api.Token" ] false)) ] do
            refused "sekreto: invalid name: Api.Token" call

        fails "a secret value must be text: api.token" (fun () -> vault.Set("api.token", null))
        equal ([ "master" ], Some "tok01") (vault.Keys() |> List.map _.Key, vault.Get "api.token"))

    testcase "vault: what is sealed of a key is what every port reads" (fun () ->
        let vault = filled ()
        grant vault "ci" [ "db.pass"; "api.token" ] true |> ignore
        let master, ci = record vault.File "master", record vault.File "ci"
        let root = (Handle.opened MASTER master).Root.Value
        let ring (passphrase: string) (key: KeyRecord) = Skmv.textof (Handle.openring passphrase key)
        let meta (key: KeyRecord) = Skmv.textof (Skmv.unseal (Handle.metakey root) ("skmv1:meta:" + key.Id) "" key.Meta)
        let text (key: byte[]) = Json.text (Convert.ToBase64String key)
        equal ("{\"v\":1,\"write\":true,\"root\":" + text root + "}") (ring MASTER master)
        equal """{"v":1,"master":true,"write":true,"grants":[]}""" (meta master)

        equal
            ("{\"v\":1,\"write\":true,\"grants\":{\"api.token\":"
             + text (Handle.secretkey root "api.token")
             + ",\"db.pass\":"
             + text (Handle.secretkey root "db.pass")
             + "}}")
            (ring "ci-pass" ci)

        equal """{"v":1,"master":false,"write":true,"grants":["api.token","db.pass"]}""" (meta ci))

    testcase "vault: what is not stated of one, and of a grant" (fun () ->
        equal
            VaultOptions.Default
            { File = ""
              Key = "master"
              Passphrase = ""
              Iterations = None
              Create = false }

        equal
            GrantSpec.Default
            { Key = ""
              Passphrase = ""
              Names = []
              Write = false
              Iterations = None })

    testcase "vault: what it is opened with has to be stated" (fun () ->
        fails "a vault needs a file" (fun () -> openas "" "master" MASTER)
        fails "a vault needs a file" (fun () -> openas null "master" MASTER)
        fails "a vault needs a passphrase" (fun () -> openas "x" "master" "")
        fails "a vault needs a passphrase" (fun () -> openas "x" "master" null)
        let vault = fresh ()
        fails "a grant needs a key id" (fun () -> vault.Grant(granting "" [] false))

        fails "a grant needs a passphrase" (fun () ->
            vault.Grant
                { granting "ci" [] false with
                    Passphrase = null }))

    testcase "vault: the id of a key has 255 bytes at most" (fun () ->
        let vault = filled ()

        for id in [ "a" + String('k', 255); "a" + String('é', 128) ] do
            let message = "key id is longer than 255 bytes: " + id.Substring(0, 32) + "..."
            fails message (fun () -> openas vault.File id MASTER)
            fails message (fun () -> vault.Grant(granting id [] false))

        let longest = String('k', 255)
        equal (Some "tok01") ((grant vault longest [ "api.token" ] false).Get "api.token"))

let private restricted () : unit =
    testcase "vault: a restricted key reads its grants, and misses the rest" (fun () ->
        let vault = filled ()
        let ci = grant vault "ci" [ "api.token" ] false
        equal (info "ci" false [ "api.token" ]) (ci.Open())
        equal (Some "tok01", None, false) (ci.Get "api.token", ci.Get "db.pass", ci.Has "db.pass")
        equal [ "api.token" ] (ci.List()))

    testcase "vault: a key writes only where it may" (fun () ->
        let vault = filled ()
        let ro = grant vault "ro" [ "db.pass" ] false
        let rw = grant vault "rw" [ "db.pass" ] true
        fails "key ro is read-only" (fun () -> ro.Set("db.pass", "x"))
        fails "key rw was not granted api.token" (fun () -> rw.Set("api.token", "x"))
        rw.Set("db.pass", "rotated")
        equal (Some "rotated", Some "rotated") (vault.Get "db.pass", ro.Get "db.pass"))

    testcase "vault: a name can be granted before it has a secret" (fun () ->
        let vault = fresh ()
        let rw = grant vault "rw" [ "later.value" ] true
        equal ([], None) (rw.List(), rw.Get "later.value")

        fails "creating the secret later.value needs a master key, and rw is restricted" (fun () ->
            rw.Set("later.value", "mine"))

        vault.Set("later.value", "the master's")
        equal ([ "later.value" ], Some "the master's") (rw.List(), rw.Get "later.value")
        rw.Set("later.value", "mine")
        equal (Some "mine") (vault.Get "later.value"))

    testcase "vault: a master sees what each key may do" (fun () ->
        let vault = fresh ()
        grant vault "ci" [ "api.token" ] false |> ignore
        grant vault "ops" [ "db.pass"; "api.token" ] true |> ignore

        equal
            [ master; info "ci" false [ "api.token" ]; info "ops" true [ "api.token"; "db.pass" ] ]
            (vault.Keys()))

    testcase "vault: what a master key alone may do" (fun () ->
        let vault = filled ()
        let ci = grant vault "ci" [ "api.token" ] true
        let before = File.ReadAllBytes vault.File

        for doing, call in
            [ "listing the keys", (fun () -> ci.Keys() |> ignore)
              "removing a secret", (fun () -> ci.Remove "api.token")
              "granting a key", (fun () -> ci.Grant GrantSpec.Default)
              "revoking a key", (fun () -> ci.Revoke "master")
              "rotating the vault", ci.Rotate ] do
            fails (doing + " needs a master key, and ci is restricted") call

        equal before (File.ReadAllBytes vault.File))

    testcase "vault: a key is there once, and is not its own to revoke" (fun () ->
        let vault = filled ()
        grant vault "ci" [] false |> ignore
        fails "key already exists: ci" (fun () -> vault.Grant(granting "ci" [] false))
        vault.Revoke "ci"
        equal [ master ] (vault.Keys())
        fails "a key cannot revoke itself: master" (fun () -> vault.Revoke "master")
        fails "no such key: ci" (fun () -> vault.Revoke "ci"))

    testcase "vault: a key that is revoked stops reading, and its passphrase opens no later one" (fun () ->
        let vault = filled ()
        let ci = grant vault "ci" [ "api.token" ] false
        equal (Some "tok01") (ci.Get "api.token")
        vault.Revoke "ci"
        fails "no such key: ci" (fun () -> ci.Get "api.token")
        fails "no such key: ci" ci.List

        vault.Grant
            { granting "ci" [ "api.token" ] false with
                Passphrase = "second" }

        fails (wrong "ci") (fun () -> ci.Get "api.token")
        equal (Some "tok01") ((openas vault.File "ci" "second").Get "api.token"))

let private renewing () : unit =
    testcase "vault: rotating keeps the secrets, and drops every other key" (fun () ->
        let vault = filled ()
        let ci = grant vault "ci" [ "api.token" ] false
        let before = Skmv.read (File.ReadAllBytes vault.File)
        vault.Rotate()
        let after = Skmv.read (File.ReadAllBytes vault.File)
        equal ([ "api.token"; "db.pass" ], Some "tok01") (vault.List(), vault.Get "api.token")
        equal [ master ] (vault.Keys())
        fails "no such key: ci" ci.List
        equal (Some "hunter2") ((openas vault.File "" MASTER).Get "db.pass")
        equal [ 1000u ] (after.Keys |> List.map _.Rounds)

        // What a copy of the file, or a key of it, could still read.
        let ids (vault: VaultFile) = Set [ for entry in vault.Entries -> Convert.ToHexString entry.Id ]
        equal 0 (Set.intersect (ids before) (ids after)).Count)

    testcase "vault: after a rekey the new passphrase opens the key, and the old one does not" (fun () ->
        let vault = filled ()
        let ci = grant vault "ci" [ "api.token" ] false
        let other = openas vault.File "" MASTER
        equal (Some "tok01") (other.Get "api.token")
        let keys, before = vault.Keys(), record vault.File "ci"
        vault.Rekey "new"

        for old in [ other; openas vault.File "" MASTER ] do
            fails (wrong "master") (fun () -> old.Get "api.token")
            fails (wrong "master") (fun () -> old.Has "nothing")

        // This handle goes on, and would after opening the key again.
        vault.Set("db.pass", "changed")
        vault.Close()
        equal (Some "changed") (vault.Get "db.pass")

        let opened = openas vault.File "" "new"
        equal (master, keys) (opened.Open(), opened.Keys())
        equal (Some "tok01", Some "changed") (opened.Get "api.token", opened.Get "db.pass")
        equal before (record vault.File "ci")
        equal (Some "tok01") (ci.Get "api.token"))

    testcase "vault: a rekey draws a salt, and keeps the rounds unless it is given some" (fun () ->
        let vault = fresh ()
        let before = record vault.File "master"
        vault.Rekey MASTER
        let after = record vault.File "master"
        equal (16, false) (after.Salt.Length, before.Salt = after.Salt)
        equal master ((openas vault.File "" MASTER).Open())

        for asked, rounds in [ None, 1000u; Some 0, 1000u; Some 1500, 1500u; None, 1500u ] do
            vault.Rekey(MASTER, ?iterations = asked)
            equal rounds (record vault.File "master").Rounds)

    testcase "vault: a rekey that is refused changes nothing" (fun () ->
        let vault = filled ()
        let before = File.ReadAllBytes vault.File

        for phrase in [ ""; null ] do
            fails "a rekey needs a passphrase" (fun () -> vault.Rekey phrase)

        fails "rekey iterations must be a whole number from 1 to 4294967295" (fun () -> vault.Rekey("new", -1))
        fails (wrong "master") (fun () -> (openas vault.File "" "not it").Rekey "mine")
        equal before (File.ReadAllBytes vault.File)
        equal (Some "tok01") (vault.Get "api.token"))

    testcase "vault: a restricted key can rekey itself, read-only or not" (fun () ->
        let vault = filled ()
        let ro = grant vault "ro" [ "api.token" ] false
        let rw = grant vault "rw" [ "db.pass" ] true
        let keys = vault.Keys()
        ro.Rekey "ro-new"
        rw.Rekey("rw-new", 1200)
        equal (Some "tok01") (ro.Get "api.token")
        fails "key ro is read-only" (fun () -> ro.Set("api.token", "x"))
        rw.Set("db.pass", "changed")
        fails (wrong "ro") (openas vault.File "ro" "ro-pass").List
        equal (info "ro" false [ "api.token" ]) ((openas vault.File "ro" "ro-new").Open())
        equal (1000u, 1200u) ((record vault.File "ro").Rounds, (record vault.File "rw").Rounds)
        equal (keys, Some "changed") (vault.Keys(), vault.Get "db.pass"))

let private files () : unit =
    testcase "vault: a wrong passphrase, an unknown key, and no file" (fun () ->
        let vault = filled ()
        fails (wrong "master") (fun () -> (openas vault.File "" "not it").Get "api.token")
        fails "no such key: ghost" (fun () -> (openas vault.File "ghost" MASTER).Get "api.token")

        for gone in [ newpath ""; Path.Combine(newpath "", "a"); Path.Combine(vault.File, "a") ] do
            fails ("no vault file: " + gone) (fun () -> (openas gone "" MASTER).Get "api.token")

        holds
            ("sekreto: minivault: cannot read " + folder + ": ")
            (refusal (fun () -> (openas folder "" MASTER).Get "api.token")))

    testcase "vault: a damaged file is no other vault" (fun () ->
        let vault = filled ()
        let bytes = File.ReadAllBytes vault.File

        let read (bytes: byte[]) : string option =
            let file = newpath ""
            File.WriteAllBytes(file, bytes)
            (openas file "" MASTER).Get "api.token"

        for size in [ 4..43 ] @ [ bytes.Length - 20; bytes.Length - 1 ] do
            fails "the vault file is truncated" (fun () -> read bytes[.. size - 1])

        fails "the vault file has trailing bytes" (fun () -> read (Array.append bytes [| 0uy |]))
        fails "not a vault file" (fun () -> read (Encoding.ASCII.GetBytes "not a vault at all, but long enough"))

        let bent (at: int) : byte[] = bytes |> Array.mapi (fun index one -> if at = index then one ^^^ 0xffuy else one)
        fails "unsupported format version: 254" (fun () -> read (bent 4))
        fails "unsupported kdf or cipher: 254/1" (fun () -> read (bent 5))
        fails "unsupported kdf or cipher: 1/254" (fun () -> read (bent 6))
        equal (Some "tok01") (read (bent 7)))

    testcase "vault: no byte can be bent to another value" (fun () ->
        let vault = MiniVault.createvault { making (newpath "") with Iterations = Some 1 }
        vault.Set("api.token", "tok01")
        let bytes = File.ReadAllBytes vault.File

        // Another number of rounds would only take its time.
        let rounds = 12 + 1 + 6 + 1 + 16
        equal [| 0uy; 0uy; 0uy; 1uy |] bytes[rounds .. rounds + 3]

        for at in Seq.except [ rounds .. rounds + 3 ] (seq { 8 .. bytes.Length - 1 }) do
            let file = newpath ""
            File.WriteAllBytes(file, bytes |> Array.mapi (fun index one -> if at = index then one ^^^ 1uy else one))

            let outcome =
                try
                    (openas file "" MASTER).Get "api.token"
                with :? SekretoError ->
                    None

            // The master's own view of a key, and the name, are not read here.
            if outcome.IsSome then
                equal (Some "tok01") outcome)

    testcase "vault: a value, a name and a record that are damaged" (fun () ->
        let vault = shuffled ()
        let ci = grant vault "ci" [ "api.token" ] false
        let found = Skmv.read (File.ReadAllBytes vault.File)
        let bend (value: Sealed) = { value with Blob = Array.rev value.Blob }

        let put (change: EntryRecord -> EntryRecord) (keys: KeyRecord -> KeyRecord) =
            let changed =
                { Keys = List.map keys found.Keys
                  Entries = List.map change found.Entries }

            File.WriteAllBytes(vault.File, Skmv.write changed)

        put (fun entry -> { entry with Value = bend entry.Value }) id
        equal [ "api.token"; "db.pass" ] (vault.List())
        fails "the value of api.token is damaged" (fun () -> vault.Get "api.token")
        fails "the value of api.token is damaged" (fun () -> ci.Get "api.token")
        fails "the value of api.token is damaged" vault.Rotate

        put (fun entry -> { entry with Name = bend entry.Name }) id
        fails "a secret name is damaged" vault.List
        equal (Some "tok01", [ "api.token" ]) (vault.Get "api.token", ci.List())

        // One secret's name in the place of another's too: none is lost.
        put (fun entry -> { entry with Name = found.Entries.Head.Name }) id
        let before, twice = File.ReadAllBytes vault.File, vault.List().Head
        equal [ twice; twice ] (vault.List())
        fails ("the value of " + twice + " is damaged") vault.Rotate
        equal before (File.ReadAllBytes vault.File)

        // A key's own record, of which a master can still say that it is there.
        put id (fun key -> { key with Meta = bend key.Meta })
        equal [ info "master" false []; info "ci" false [] ] (vault.Keys())
        equal (Some "tok01") (ci.Get "api.token")

        put id (fun key -> { key with Ring = { key.Ring with Iv = [| 1uy |] } })
        fails (wrong "ci" + ": truncated") (fun () -> ci.Get "api.token"))

    testcase "vault: a count of rounds that none can run stops its own key alone" (fun () ->
        let vault = filled ()
        let opened = grant vault "ci" [ "api.token" ] false
        opened.Open() |> ignore

        for rounds in [ 0u; 2147483648u; UInt32.MaxValue ] do
            let found = Skmv.read (File.ReadAllBytes vault.File)
            let bent = found.Keys |> List.map (fun key -> if "ci" = key.Id then { key with Rounds = rounds } else key)
            File.WriteAllBytes(vault.File, Skmv.write { found with Keys = bent })
            equal rounds (record vault.File "ci").Rounds
            fails ("unusable round count: " + string rounds) (openas vault.File "ci" "ci-pass").Open
            equal (Some "tok01", 2) (vault.Get "api.token", vault.Keys().Length)
            equal (Some "tok01") (opened.Get "api.token"))

    testcase "vault: a ring of another form" (fun () ->
        let vault = filled ()
        grant vault "ci" [ "api.token" ] false |> ignore
        let found = Skmv.read (File.ReadAllBytes vault.File)

        let holding (ring: string) : Vault =
            let bent (key: KeyRecord) =
                let sealing = Skmv.stretch "ci-pass" key.Salt key.Rounds
                { key with Ring = Skmv.seal sealing (Handle.RING + key.Id) (Skmv.utf8 ring) }

            File.WriteAllBytes(vault.File, Skmv.write { found with Keys = List.map bent found.Keys })
            openas vault.File "ci" "ci-pass"

        for ring, why in
            [ "", "unreadable key ring for ci"
              "null", "unreadable key ring for ci"
              "[]", "unreadable key ring for ci"
              """{"v":1,"grants":{"api.token":5}}""", "missing a granted key"
              """{"v":1,"root":null}""", "missing the root key" ] do
            fails why (holding ring).Open

        for ring in [ "{}"; """{"v":1,"write":"yes","grants":null}"""; """{"v":1,"grants":["api.token"]}""" ] do
            let ci = holding ring
            equal (info "ci" false [], None) (ci.Open(), ci.Get "api.token"))

    testcase "vault: what a master reads of a key, of another form" (fun () ->
        let vault = filled ()
        grant vault "ci" [ "api.token" ] true |> ignore
        let found = Skmv.read (File.ReadAllBytes vault.File)
        let root = (Handle.opened MASTER found.Keys.Head).Root.Value

        for meta, read in
            [ "", info "ci" false []
              "null", info "ci" false []
              "[]", info "ci" false []
              "{}", info "ci" false []
              """{"v":1,"master":"yes","write":1,"grants":{"a":1}}""", info "ci" false []
              """{"v":1,"master":true,"write":false,"grants":["b",5,"a","B"]}""",
              { info "ci" false [ "5"; "B"; "a"; "b" ] with
                  Master = true } ] do
            let bent (key: KeyRecord) =
                if "ci" = key.Id then
                    { key with
                        Meta = Skmv.seal (Handle.metakey root) (Handle.META + key.Id) (Skmv.utf8 meta) }
                else
                    key

            File.WriteAllBytes(vault.File, Skmv.write { found with Keys = List.map bent found.Keys })
            equal [ master; read ] (vault.Keys()))

    testcase "vault: a file that is there is not made anew" (fun () ->
        let vault = filled ()
        let before = File.ReadAllBytes vault.File
        fails ("vault file already exists: " + vault.File) (fun () -> MiniVault.createvault (making vault.File))
        fails ("vault file already exists: " + folder) (fun () -> MiniVault.createvault (making folder))
        equal before (File.ReadAllBytes vault.File)

        // A link with nothing behind it would be written through.
        let link, target = newpath "", newpath ""
        File.CreateSymbolicLink(link, target) |> ignore
        fails ("vault file already exists: " + link) (fun () -> MiniVault.createvault (making link))
        equal false (File.Exists target)

        let nowhere = Path.Combine(newpath "", "a")

        holds
            ("sekreto: minivault: cannot write " + nowhere + ": ")
            (refusal (fun () -> MiniVault.createvault (making nowhere))))

    testcase "vault: it is made at the first use where that is asked for" (fun () ->
        let made = MiniVault.openvault { making (newpath "") with Create = true }
        equal false (File.Exists made.File)
        made.Set("api.token", "tok01")
        equal (Some "tok01") ((openas made.File "" MASTER).Get "api.token")
        equal (Some "tok01") ((MiniVault.openvault { making made.File with Create = true }).Get "api.token"))

    testcase "vault: the file is its owner's alone, and no other is left behind" (fun () ->
        let dir = (Directory.CreateDirectory(newpath "")).FullName
        let vault = MiniVault.createvault (making (Path.Combine(dir, "v.skmv")))
        let own = UnixFileMode.UserRead ||| UnixFileMode.UserWrite
        equal own (File.GetUnixFileMode vault.File)
        vault.Set("api.token", "tok01")
        equal own (File.GetUnixFileMode vault.File)

        // The folder cannot be replaced by a file.
        let taken = (Directory.CreateDirectory(Path.Combine(dir, "taken"))).FullName
        let message = refusal (fun () -> Handle.replace taken { Keys = []; Entries = [] })
        holds ("sekreto: minivault: cannot write " + taken + ": ") message
        let left = Directory.GetFileSystemEntries dir |> Array.map Path.GetFileName
        equal [| "taken"; "v.skmv" |] (Array.sort left))

    testcase "vault: what many handles write at once is all there" (fun () ->
        let vault = fresh ()
        let spelled = Path.Combine(folder, "..", Path.GetFileName folder, Path.GetFileName vault.File)

        Parallel.For(
            0,
            40,
            fun index ->
                let handle = openas (if 0 = index % 2 then vault.File else spelled) "" MASTER
                handle.Set("n" + string index, string index)
                equal (Some(string index)) (handle.Get("n" + string index))
        )
        |> ignore

        equal 40 (vault.List().Length))

    testcase "vault: nothing that prints one shows a passphrase" (fun () ->
        for shown in [ sprintf "%A" (making "f"); string (making "f") ] do
            equal "VaultOptions f master" shown

        let spec = granting "ci" [ "api.token"; "db.pass" ] true

        for shown in [ sprintf "%A" spec; string spec ] do
            equal "GrantSpec ci api.token,db.pass" shown

        let vault = filled ()

        for shown in [ sprintf "%A" vault; string vault; JsonSerializer.Serialize vault ] do
            lacks "-pass" shown)

let private counts () : unit =
    testcase "vault: 210000 rounds where none are stated, and 0 states none" (fun () ->
        for asked in [ None; Some 0 ] do
            let made = MiniVault.createvault { making (newpath "") with Iterations = asked }
            let options = { making (newpath "") with Iterations = asked; Create = true }
            let opened = MiniVault.openvault options
            equal [] (opened.List())

            for vault in [ made; opened ] do
                equal [ 210000u ] (records vault.File |> List.map _.Rounds)

        // A grant takes those of its vault's handle.
        let vault = fresh ()
        vault.Grant { granting "one" [] false with Iterations = None }
        vault.Grant { granting "two" [] false with Iterations = Some 0 }
        vault.Grant { granting "three" [] false with Iterations = Some 7 }
        equal [ 1000u; 1000u; 1000u; 7u ] (records vault.File |> List.map _.Rounds))

    testcase "vault: a count of rounds that no key can have makes no vault" (fun () ->
        equal (Ok 2147483647u) (Handle.roundsof Int32.MaxValue (Error ""))

        for count, shown in
            [ box -1, "-1"
              box 1.5, "1.5"
              box 2147483648L, "2147483648"
              box "1000", "1000"
              box true, "true"
              box infinity, "Infinity" ] do
            let file = newpath ""

            let secrets =
                chain
                    [ spec "minivault" [ "file", file; "passphrase", MASTER; "iterations", count; "create", true ] ]

            fails ("unusable round count: " + shown) (fun () -> secrets.TryGet "api.token")
            equal false (File.Exists file)

        let vault = fresh ()

        for count in [ -1; Int32.MinValue ] do
            let options = { making (newpath "") with Iterations = Some count; Create = true }
            let refused = $"unusable round count: {count}"
            fails refused (fun () -> MiniVault.createvault options)
            fails refused (fun () -> (MiniVault.openvault options).List())
            fails refused (fun () -> vault.Grant { granting "ci" [] false with Iterations = Some count })
            equal false (File.Exists options.File)

        equal [ "master" ] (vault.Keys() |> List.map _.Key))

    testcase "vault: where no key is made, no count of rounds is looked at" (fun () ->
        let vault = filled ()
        let other = MiniVault.openvault { making vault.File with Iterations = Some -1 }
        equal (Some "tok01") (other.Get "api.token")

        fails "unusable round count: -1" (fun () ->
            other.Grant { granting "ci" [] false with Iterations = None })

        other.Grant(granting "ci" [] false)
        other.Rotate()
        other.Rekey "new"
        equal [ 1000u ] (records vault.File |> List.map _.Rounds))

/// Every committed vault, by the port that wrote it. They are read from the
/// folder, so that no list has to grow with it.
let private committed () : unit =
    let fixtures = repofolder "test/fixture"

    let copied (name: string) : string =
        let file = newpath ".skmv"
        File.Copy(Path.Combine(fixtures, name), file)
        file

    for path in Directory.GetFiles(fixtures, "*.skmv") |> Array.sort do
        let name = Path.GetFileName path

        testcase ("vault: " + name + " is read by each of its keys, written and rekeyed") (fun () ->
            let file = copied name
            let vault = openas file "" "fixture-master"
            equal [ "api.token"; "db.pass"; "deep.nested.name" ] (vault.List())

            equal
                [ Some "fixture-token"; Some "fixture-pass"; Some "fixture-deep" ]
                (vault.List() |> List.map vault.Get)

            equal [ master; info "reader" false [ "api.token" ]; info "writer" true [ "db.pass" ] ] (vault.Keys())

            let reader = openas file "reader" "fixture-reader"
            equal [ "api.token" ] (reader.List())
            equal (Some "fixture-token", None) (reader.Get "api.token", reader.Get "db.pass")

            (openas file "writer" "fixture-writer").Set("db.pass", "written by this port")
            equal (Some "written by this port") (vault.Get "db.pass")

            vault.Rekey "fixture-rekeyed"
            fails (wrong "master") (openas file "" "fixture-master").List
            equal (Some "fixture-deep") ((openas file "" "fixture-rekeyed").Get "deep.nested.name")
            equal (Some "fixture-token") (reader.Get "api.token"))

    testcase "vault: the rekeyed fixture has a salt of its own for every key" (fun () ->
        let salts (name: string) =
            [ for record in records (copied name) -> record.Id, record.Rounds, Convert.ToHexString record.Salt ]

        let before, after = salts "minivault-fs.skmv", salts "minivault-fs-rekey.skmv"
        equal [ "master", 1000u; "reader", 1000u; "writer", 1000u ] [ for id, rounds, _ in after -> id, rounds ]
        equal 6 (List.distinct (before @ after)).Length)

let private chained () : unit =
    let store (vault: Vault) (options: (string * obj) list) : ProviderEntry =
        spec "minivault" ([ "file", box vault.File; "passphrase", MASTER ] @ options)

    testcase "vault: in a chain, a key that may not read a secret passes it on" (fun () ->
        let vault = filled ()
        grant vault "ci" [ "api.token" ] false |> ignore

        let secrets =
            chain
                [ store vault [ "vaultkey", "ci"; "passphrase", "ci-pass" ]
                  spec "memory" [ "values", Json.map [ "DB_PASS", "the fallback"; "API_TOKEN", "weaker" ] ] ]

        equal ("tok01", "the fallback") (secrets.Get "api.token", secrets.Get "db.pass")
        equal None (secrets.TryFrom("minivault", "db.pass"))
        equal [ "minivault:" + vault.File; "memory" ] (secrets.Sources()))

    testcase "vault: the vault behind a store is there to be written" (fun () ->
        let one, two = filled (), fresh ()
        let secrets = chain [ store one [] ]
        let vault = MiniVault.vaultof secrets None
        equal one.File vault.File
        vault.Set("added.here", "through the chain")
        equal "through the chain" (secrets.Get "added.here")
        equal true (Object.ReferenceEquals(vault, secrets.Host().Exports "minivault/vault"))
        equal one.File (MiniVault.vaultof secrets (Some "minivault")).File

        // One vault is found under any name, and of two each by its own.
        let secrets = chain [ store one [ "name", "app" ] ]
        equal one.File (MiniVault.vaultof secrets None).File
        equal one.File (MiniVault.vaultof secrets (Some "app")).File
        let secrets = chain [ store one [ "name", "app" ]; store two [ "name", "ops" ] ]
        equal two.File (MiniVault.vaultof secrets (Some "ops")).File

        match raised (fun () -> MiniVault.vaultof secrets None) with
        | :? PluginError as err -> equal "plugin_export_ambiguous" err.Code
        | err -> failwithf "expected a PluginError, got %O" err)

    testcase "vault: a store without a vault says so" (fun () ->
        let secrets = chain [ store (fresh ()) [ "name", "app" ]; spec "memory" [] ]

        for name in [ "minivault"; "nosuchstore"; "memory"; "APP"; "" ] do
            fails ("no minivault store named " + name + " in this chain") (fun () ->
                MiniVault.vaultof secrets (Some name))

        secrets.Close()

        for secrets in [ secrets; chain [ spec "memory" [] ] ] do
            fails "no minivault store in this chain" (fun () -> MiniVault.vaultof secrets None))

    testcase "vault: a chain refuses one that is not stated, and reads none before it is asked" (fun () ->
        let file = newpath ""
        let of' (options: (string * obj) list) = chain [ spec "minivault" options ]
        fails "a vault needs a file" (fun () -> of' [])
        fails "a vault needs a passphrase" (fun () -> of' [ "file", file ])
        fails "a vault needs a file" (fun () -> of' [ "file", 5; "passphrase", MASTER ])
        fails "a vault needs a key id" (fun () -> of' [ "file", file; "passphrase", MASTER; "vaultkey", 5 ])

        let secrets = of' [ "file", file; "passphrase", MASTER ]
        fails ("no vault file: " + file) (fun () -> secrets.Get "api.token"))

let run () : unit =
    alone ()
    restricted ()
    renewing ()
    files ()
    counts ()
    committed ()
    chained ()
