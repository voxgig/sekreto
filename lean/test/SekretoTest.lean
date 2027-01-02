/-
RUN: make test
RUN-SOME: make test GROUP=envkey

The sekreto conformance suite. Every port runs these same groups, from
the same spec/sekreto.json, through its own voxgig/omni runner.

No third-party test framework: a failing omni check comes back as
`Except.error message`, and the forty-line harness at the bottom reports
it.

TWO ADAPTATIONS HAPPEN HERE, and nowhere else.

The first is the value model. omni's is `Lean.Json` wrapped in
`Option` - `none` meaning ABSENT, as distinct from `some .null` meaning a
JSON null. The library's is its own `Sekreto.Json` and its own typed
`ProviderSpec`. The bridge below converts between them explicitly, so
nothing about absent, null and value is guessed. A miss comes back as
omni's `Json.null`, which omni's default flags rewrite to `"__NULL__"` on
both sides.

The second is the monad. omni's `Subject` is `List Val → Except String
Val`: PURE, because Lean is, and because every other omni port's checks
are. The library is in `IO`, because reading the environment, a file or a
vault is. `runio` is the join, and it is the only unsafe thing in this
port - confined to the test, never to the library, exactly as the
`validname` boolean adaptation is.

Note also what is NOT adapted here: the chain is built INSIDE each
subject, so that a constructor refusal - `unsupported kv version`, which
four entries expect - reaches omni as a subject error rather than
escaping the run.

AFTER THE FOURTEEN GROUPS COMES THE PLUGIN SEAM, which the spec cannot
see. Every chain the corpus builds is handed every plugin, so the corpus
can never notice a consumer that passes the wrong ones, a kind that is
refused for the wrong reason, or a core that reaches into `plugins/`.
Those checks are at the bottom of this file, and the authoritative half
of the last one is `make check-core`, which reads the compiled objects.
-/

import Sekreto
import SekretoPlugins
import Omni

open Lean
open Omni
open Sekreto (ProviderSpec AuthSpec Signing)

/-- Run an `IO` action from a pure omni subject.

`unsafeIO` is the whole of it: Lean's `IO` is a state monad over a token
world, and running one outside `IO` is exactly what that function is for.
The `implemented_by`/`opaque` pair is the ordinary way to keep an unsafe
implementation behind a safe name. -/
unsafe def runioImpl {α : Type} (act : IO α) : Except String α :=
  match unsafeIO act with
  | .ok value => .ok value
  | .error err => .error (toString err)

@[implemented_by runioImpl]
opaque runio {α : Type} (act : IO α) : Except String α := .error "sekreto: io not run"

/-- Find the shared spec directory by walking up from the working dir. -/
partial def specfile (name : String) : IO String := do
  let rec search (dir : String) (step : Nat) : IO String := do
    if step ≥ 8 then
      throw (IO.userError s!"sekreto: spec not found: {name}")
    else
      let cand := s!"{dir}/spec/{name}"
      if ← System.FilePath.pathExists cand then pure cand else search s!"{dir}/.." (step + 1)
  search "." 0

-- ------------------------------------------------------------ the bridge

/-- A JSON string as text; anything else, including absence, as the empty
string. That is what the library's `String` entry points expect, and
`validname ""` is false, which is what the corpus's non-string cases
want. -/
def textof (value : Val) : String := (asstr value).getD ""

/-- The name a group's entry asks about. -/
def nameof (entry : Val) : String := textof (jget entry "name")

/-- The store a directed group's entry names. -/
def storeof (entry : Val) : String := textof (jget entry "store")

/-- An ordered map of strings, as the spec writes one. -/
def pairsof (value : Val) : Sekreto.Pairs String :=
  ((asmap value).getD []).map (fun kv => (kv.1, stringify (some kv.2)))

/-- An ordered map of strings, as omni compares one. -/
def toomni (pairs : Sekreto.Pairs String) : Json :=
  jmap (pairs.map (fun kv => (kv.1, jstr kv.2)))

/-- A list of strings, as omni compares them. -/
def textlist (values : List String) : Json := jlist (values.map jstr)

/-- A miss, as omni compares one: an explicit JSON null, which the
default flags rewrite to `__NULL__` on both sides. -/
def missing : Json := Json.null

/-- One provider spec, out of the spec's declarative chain description. -/
def specof (entry : Json) : ProviderSpec :=
  let here := some entry
  let field (key : String) : String := textof (jget here key)

  let auth : Option AuthSpec :=
    match asmap (jget here "auth") with
    | none => none
    | some _ =>
      let a := jget here "auth"
      let afield (key : String) : String := textof (jget a key)
      some {
        method := afield "method", mount := afield "mount", role := afield "role",
        jwt := afield "jwt", jwtfile := afield "jwtfile",
        roleid := afield "roleid", secretid := afield "secretid" }

  {
    kind := field "kind", name := field "name", «prefix» := field "prefix",
    file := field "file", values := pairsof (jget here "values"), dir := field "dir",
    addr := field "addr", token := field "token", mount := field "mount",
    kvjson := (let kv := jget here "kv"; if isabsent kv then "" else jsonstr kv),
    vaultnamespace := field "vaultnamespace", auth := auth,
    command := field "command", profile := field "profile", backend := field "backend",
    reason := field "reason", «namespace» := field "namespace", home := field "home",
    region := field "region", keyid := field "keyid", secret := field "secret",
    session := field "session", project := field "project", vault := field "vault",
    tenant := field "tenant", clientid := field "clientid",
    clientsecret := field "clientsecret", loginaddr := field "loginaddr",
    imdsaddr := field "imdsaddr", metadataaddr := field "metadataaddr",
    apiversion := field "apiversion", config := field "config",
    environment := field "environment", path := field "path" }

/-- A case's `refuse` lists the methods refused, each as
`refused <method> <url>`. -/
def refuser (listed : Val) : Option Sekreto.Refuse :=
  (aslist listed).map (fun methods =>
    let names := methods.toList.map (fun method => textof (some method))
    fun method url => pure (if names.contains method then
      some (Sekreto.sekretoError ("refused " ++ method ++ " " ++ url)) else none))

/-- Build a Sekreto from the spec's declarative chain description.

Caching is OFF on every constructed chain, so no group can pass on a
value another group resolved. -/
def chainof (entry : Val) : IO Sekreto :=
  -- Every plugin, to every chain the spec builds: the spec names kinds
  -- from both halves and does not know the split exists.
  Sekreto.sekreto {
    plugins := Sekreto.allplugins,
    providers := ((aslist (jget entry "chain")).getD #[]).toList.map specof,
    cache := false,
    refuse := refuser (jget entry "refuse") }

-- ----------------------------------------------------------- the subjects

-- `validname` answers whatever the language calls true; the spec says
-- JSON true, so the adaptation happens here rather than in the library.
def VALIDNAME : Subject := fun args =>
  .ok (some (jbool (Sekreto.validname (textof (args.getD 0 none)))))

def ENVKEY : Subject := fun args =>
  let entry := args.getD 0 none
  (Sekreto.envkey (nameof entry) (textof (jget entry "prefix"))).map (fun key => some (jstr key))

def VAULTREF : Subject := fun args =>
  (Sekreto.vaultref (textof (args.getD 0 none))).map (fun ref =>
    some (jmap [("path", jstr ref.path), ("field", jstr ref.field)]))

def FLATNAME : Subject := fun args =>
  let entry := args.getD 0 none
  (Sekreto.flatname (nameof entry) (textof (jget entry "sep"))).map (fun flat => some (jstr flat))

def AWSPARAM : Subject := fun args =>
  let entry := args.getD 0 none
  (Sekreto.awsparam (nameof entry) (textof (jget entry "prefix"))).map (fun path =>
    some (jstr path))

def PARSEDOTENV : Subject := fun args =>
  .ok (some (toomni (Sekreto.parsedotenv (textof (args.getD 0 none)))))

def RESOLVE : Subject := fun args =>
  let entry := args.getD 0 none
  (runio (do (← chainof entry).get (nameof entry))).map (fun value => some (jstr value))

def TRYSECRET : Subject := fun args =>
  let entry := args.getD 0 none
  (runio (do (← chainof entry).tryget (nameof entry))).map (fun value =>
    some (match value with | some held => jstr held | none => missing))

def SOURCES : Subject := fun args =>
  (runio (do (← chainof (args.getD 0 none)).sources)).map (fun found => some (textlist found))

def STORES : Subject := fun args =>
  (runio (do (← chainof (args.getD 0 none)).stores)).map (fun found => some (textlist found))

def GETFROM : Subject := fun args =>
  let entry := args.getD 0 none
  (runio (do (← chainof entry).getfrom (storeof entry) (nameof entry))).map (fun value =>
    some (jstr value))

def TRYFROM : Subject := fun args =>
  let entry := args.getD 0 none
  (runio (do (← chainof entry).tryfrom (storeof entry) (nameof entry))).map (fun value =>
    some (match value with | some held => jstr held | none => missing))

-- Answers the ordered output map itself, which omni compares as a JSON
-- object against the spec's known-answer signatures.
def SIGV4 : Subject := fun args =>
  let entry := args.getD 0 none
  let input : Signing := {
    method := textof (jget entry "method"),
    url := textof (jget entry "url"),
    service := textof (jget entry "service"),
    region := textof (jget entry "region"),
    keyid := textof (jget entry "keyid"),
    secret := textof (jget entry "secret"),
    datetime := textof (jget entry "datetime"),
    headers := pairsof (jget entry "headers"),
    body := textof (jget entry "body"),
    session := textof (jget entry "session") }
  (Sekreto.sigv4 input).map (fun signed => some (toomni signed))

def REDACT : Subject := fun args =>
  let entry := args.getD 0 none
  let values := ((aslist (jget entry "values")).getD #[]).toList.map (fun held =>
    textof (some held))
  .ok (some (jstr (Sekreto.redact (textof (jget entry "text")) values)))

-- -------------------------------------------------------- the plugin seam

-- `open Sekreto` for the seam and nothing else. The bridge above needs
-- omni's `Json`, and the library ships a `Sekreto.Json` of its own, so
-- opening the namespace for the whole file would make the two ambiguous.
section Seam
open Sekreto

/-- What a seam check answers: nothing, or what went wrong. -/
abbrev Fault := Option String

def wants (what wanted got : String) : Fault :=
  if wanted == got then none else
    some (what ++ "\n  wanted: " ++ wanted ++ "\n  got:    " ++ got)

/-- The first fault, or none. -/
def firstfault (faults : List Fault) : Fault :=
  faults.foldl (fun held next => held.orElse (fun _ => next)) none

/-- What a refusal said, or `<accepted>` when there was none. -/
def refusal {α : Type} (act : IO α) : IO String :=
  tryCatch (do let _ ← act; return "<accepted>") (fun err => return Sekreto.why err)

def joined (values : List String) : String := String.intercalate " " values

/-- Each plugin instance as `ref=status`, in the host's own order. -/
def refs (secrets : Sekreto) : IO String := do
  return joined ((← secrets.instances).map (fun entry => entry.1 ++ "=" ++ entry.2))

def sorted (values : List String) : List String :=
  values.mergeSort (fun left right => left ≤ right)

def PLUGINS : List String := [
  "awsparams", "awssecrets", "azuresecrets", "boru", "doppler", "gcpsecrets",
  "hashicorp", "infisical", "minivault", "onepassword", "secretspec"]

def EVERY : List String :=
  sorted (["dotenv", "env", "file", "memory"] ++ PLUGINS)

/-- The import lines of one source file, in order. -/
def importsof (path : String) : IO (List String) := do
  let text ← IO.FS.readFile path
  return ((text.splitOn "\n").filter (fun line => line.startsWith "import ")).map
    (fun line => (line.drop 7).trim.toString)

-- The full set holds every kind, and the core's own list of what ships as
-- a plugin says the same. That list is what tells a typo from a plugin
-- nobody passed in, so a kind added on one side and not the other would
-- give the wrong advice.
def seamFullSet : IO Fault := do
  return firstfault [
    wants "allplugins" (joined PLUGINS) (joined (sorted (allplugins.map (·.name)))),
    wants "PLUGINKINDS" (joined PLUGINS) (joined (sorted PLUGINKINDS)),
    wants "BUILTINS" (joined BUILTINKINDS) (joined (BUILTINS.map (·.name)))]

-- Naming a kind is not enough: a kind can be in the catalog and still
-- fail to build. Construction is what the CLI does before any network.
def seamEveryKind : IO Fault := do
  let secrets ← sekreto {
    plugins := allplugins,
    providers := EVERY.map (fun kind =>
      { kind := kind, addr := "http://127.0.0.1:8200", token := "t",
        dir := "/tmp", file := "/tmp/.env", passphrase := "p" }) }

  return firstfault [
    wants "stores" (joined EVERY) (joined (← secrets.stores)),
    wants "kinds" (joined EVERY) (joined (← secrets.kinds)),
    wants "instances" (joined (EVERY.map (fun kind => kind ++ "=live"))) (← refs secrets)]

-- THE CONSUMER'S LIST IS THE BLIND SPOT THE CORPUS CANNOT SEE: a CLI that
-- passes one plugin instead of eleven leaves all fourteen groups green and
-- fails nine integration checks. Matched through the NEXT FIELD, so that
-- `plugins := allplugins.take 1` cannot satisfy a prefix of it.
def seamCli : IO Fault := do
  let source ← IO.FS.readFile "cli/Cli.lean"
  let lines := (source.splitOn "\n").map String.trim
  return firstfault [
    wants "cli imports the full set" "true" (toString (lines.contains "import SekretoPlugins")),
    wants "cli passes the full set" "true"
      (toString (hasText source "{ plugins := allplugins, providers := ← chainfor source,"))]

-- One plugin is enough for a chain that names only it - and a kind that
-- was not passed in is refused with a message that names the fix.
def seamOnePlugin : IO Fault := do
  let secrets ← sekreto {
    plugins := [hashicorp],
    providers := [
      { kind := "memory", values := [("API_TOKEN", "tok01")] },
      { kind := "hashicorp", name := "prod", addr := "https://vault.example.com", token := "t" }] }

  let notpassed ← refusal (sekreto {
    plugins := [hashicorp],
    providers := [{ kind := "doppler", token := "t" }] })

  -- A kind nobody ships is a typo, and gets no such hint.
  let typo ← refusal (sekreto { providers := [{ kind := "vualt" }] })

  return firstfault [
    wants "stores" "memory prod" (joined (← secrets.stores)),
    wants "sources" "memory hashicorp:https://vault.example.com/secret"
      (joined (← secrets.sources)),
    wants "get" "tok01" (← secrets.get "api.token"),
    wants "instances" "hashicorp$prod=live memory=live" (← refs secrets),
    wants "kinds" "dotenv env file hashicorp memory" (joined (← secrets.kinds)),
    wants "a kind nobody passed in"
      ("sekreto: unknown provider kind: doppler (available: dotenv, env, file, hashicorp, memory)"
        ++ " - doppler is a sekreto plugin, not built in: pass it in the plugins option")
      notpassed,
    wants "a typo"
      "sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)"
      typo]

-- Two providers MAY share a store name - a directed read walks both, and
-- the spec pins it - but an instance ref may not, so the second gets a
-- numbered tag from the host and keeps its store name. A store name is
-- therefore also a plugin tag, and one that is not is refused.
def seamStoreNames : IO Fault := do
  let secrets ← sekreto { providers := [
    { kind := "memory" },
    { kind := "memory", values := [("API_TOKEN", "second")] },
    { kind := "memory", name := "pair" },
    { kind := "memory", name := "pair", values := [("API_TOKEN", "pair2")] }] }

  let bad ← refusal (sekreto { providers := [{ kind := "memory", name := "my store" }] })

  return firstfault [
    wants "stores" "memory pair" (joined (← secrets.stores)),
    wants "instances" "memory=live memory$1=live memory$2=live memory$pair=live"
      (← refs secrets),
    wants "getfrom memory" "second" (← secrets.getfrom "memory" "api.token"),
    wants "getfrom pair" "pair2" (← secrets.getfrom "pair" "api.token"),
    wants "an unusable store name" "sekreto: invalid store name: my store" bad]

-- A document's `iterations` is none given, a count a stretch runs, or
-- 4294967295, which the vault refuses.
def seamRoundCount : IO Fault := do
  let cases : List (Plugin.Value × String × Option Nat) := [
    (.null, "null", none), (.num 0, "0", none), (.str "", "\"\"", none),
    (.bool false, "false", none), (.num 1, "1", some 1), (.num 1000, "1000", some 1000),
    (.num 2147483647, "2147483647", some 2147483647), (.num 1.5, "1.5", some 4294967295),
    (.str "5", "\"5\"", some 4294967295), (.str "five", "\"five\"", some 4294967295),
    (.bool true, "true", some 4294967295), (.list [.num 1000], "[1000]", some 4294967295),
    (.map [("a", .num 1)], "{\"a\":1}", some 4294967295), (.num (-1), "-1", some 4294967295),
    (.num 2147483648, "2147483648", some 4294967295),
    (.num 4294967297, "4294967297", some 4294967295), (.num 1e21, "1e21", some 4294967295)]
  let base : ProviderSpec := { kind := "minivault" }
  let absent := (Sekreto.specof (optionsof base)).iterations
  let mut faults : List Fault := [
    wants "no iterations" (toString (none : Option Nat)) (toString absent)]
  for (held, written, wanted) in cases do
    let read := Sekreto.specof ((optionsof base).set "iterations" held)
    faults := faults ++
      [wants ("iterations: " ++ written) (toString wanted) (toString read.iterations)]
  return firstfault faults

-- A document's kv reaches the store's check as it was written, by
-- `specof` and by `kvjson` alike. Read as a Nat on the way, "two" passed
-- for none given and 1.5 for version 1.
def seamKvWritten : IO Fault := do
  let cases : List (Plugin.Value × String × String) := [
    (.num 1, "1", ""), (.num 2, "2", ""), (.num 1.0, "1.0", ""), (.null, "null", ""),
    (.num 0, "0", ""), (.str "", "\"\"", ""), (.bool false, "false", ""),
    (.num 3, "3", "3"), (.num 1.5, "1.5", "1.5"), (.str "two", "\"two\"", "two"),
    (.str "1", "\"1\"", "1"), (.bool true, "true", "true"), (.num (-1), "-1", "-1"),
    (.num 4294967297, "4294967297", "4294967297"), (.list [.num 1], "[1]", "[1]"),
    (.map [("a", .num 1)], "{\"a\":1}", "{\"a\":1}")]
  let base : ProviderSpec := { kind := "hashicorp", addr := "https://v", token := "t" }
  let mut faults : List Fault := []
  for (held, written, refused) in cases do
    let wanted :=
      if refused.isEmpty then "<accepted>"
      else "sekreto: hashicorp: unsupported kv version: " ++ refused
    let read := Sekreto.specof ((optionsof base).set "kv" held)
    for spec in [read, { base with kvjson := written }] do
      let got ← refusal (sekreto { plugins := allplugins, providers := [spec] })
      faults := faults ++ [wants ("kv: " ++ written) wanted got]
  return firstfault faults

-- Options can hold a number that JSON has no text for. An infinite kv is
-- no version, and NaN is none given, as the address asked shows.
def seamKvInfinite : IO Fault := do
  let inf : Float := 1.0 / 0.0
  let cases : List (Float × String) := [
    (inf, "sekreto: hashicorp: unsupported kv version: Infinity"),
    (-inf, "sekreto: hashicorp: unsupported kv version: -Infinity"),
    (0.0 / 0.0, "asked http://127.0.0.1:1/v1/secret/data/api")]
  let base : ProviderSpec := { kind := "hashicorp", addr := "http://127.0.0.1:1", token := "t" }
  let asked : Sekreto.Refuse := fun _ url => pure (some (Sekreto.sekretoError ("asked " ++ url)))
  let mut faults : List Fault := []
  for (held, wanted) in cases do
    let read := Sekreto.specof ((optionsof base).set "kv" (.num held))
    let got ← refusal (do
      let secrets ← sekreto { plugins := allplugins, providers := [read], refuse := some asked }
      secrets.get "api.token")
    faults := faults ++ [wants s!"kv: {held}" wanted got]
  return firstfault faults

-- A provider that refuses its own configuration raises a SekretoError
-- from inside the plugin's `define`. The spec pins that message byte for
-- byte, so it must come back out of the host as itself - not wrapped as
-- plugin_define_failed, and not as the host's wording of it.
def seamRefusal : IO Fault := do
  let kv ← refusal (sekreto {
    plugins := allplugins,
    providers := [{ kind := "hashicorp", addr := "https://v", token := "t", kv := some 3 }] })

  -- ...and any other error is not sekreto's to rewrite: it surfaces as
  -- the host reports it, naming the instance and the cause. A
  -- `SekretoError` is `IO.userError` and nothing else is, which is how
  -- the two are told apart.
  let broken := providerplugin "broken" (fun _ => throw (IO.Error.otherError 7 "boom"))
  let other ← refusal (sekreto {
    plugins := [broken],
    providers := [{ kind := "broken" }] })

  return firstfault [
    wants "a sekreto refusal" "sekreto: hashicorp: unsupported kv version: 3" kv,
    wants "any other error names the host's code" "true"
      (toString (hasText other "plugin_define_failed")),
    wants "any other error names the instance" "true" (toString (hasText other "broken")),
    wants "any other error keeps the cause" "true" (toString (hasText other "boom"))]

/-- A custom kind is one `providerplugin` call: a provider that answers to
SHOUTED names, and refuses a spec with no values. -/
def shouty : Plugin.Definition := providerplugin "shouty" (fun spec => do
  if spec.values.isEmpty then fail "sekreto: shouty: no values"
  return {
    lookup := fun name => pure (Pairs.find? spec.values (asciiupper name)),
    describe := "shouty" })

def seamCustom : IO Fault := do
  let secrets ← sekreto {
    plugins := [shouty],
    providers := [{ kind := "shouty", values := [("API.TOKEN", "loud")] }] }

  let empty ← refusal (sekreto { plugins := [shouty], providers := [{ kind := "shouty" }] })

  -- A definition Lean's types cannot reject - a name that is not a legal
  -- plugin name - is refused by the host rather than half-loaded. It is
  -- what the dynamic ports guard by refusing a module passed as a plugin.
  let unnamed ← refusal (sekreto { plugins := [providerplugin "" (fun _ => fail "never")] })

  return firstfault [
    wants "get" "loud" (← secrets.get "api.token"),
    wants "instances" "shouty=live" (← refs secrets),
    wants "a custom refusal" "sekreto: shouty: no values" empty,
    wants "an unusable definition name" "true"
      (toString (hasText unnamed "plugin_definition_name"))]

-- A plugin that names a built-in kind replaces it - how a host
-- substitutes an implementation, and never an accident, because the four
-- names are documented. The catalog still holds four kinds.
def loudmemory : Plugin.Definition := providerplugin "memory" (fun _ =>
  pure { lookup := fun _ => pure (some "replaced"), describe := "memory" })

def seamReplace : IO Fault := do
  let secrets ← sekreto {
    plugins := [loudmemory],
    providers := [{ kind := "memory", values := [("API_TOKEN", "original")] }] }

  -- ...and the replacement belongs to that chain alone: `allplugins` and
  -- BUILTINS are data, and each Sekreto copies them into a catalog of its
  -- own rather than sharing one.
  let plain ← sekreto { providers := [{ kind := "memory", values := [("API_TOKEN", "original")] }] }

  return firstfault [
    wants "replaced" "replaced" (← secrets.get "api.token"),
    wants "kinds" "dotenv env file memory" (joined (← secrets.kinds)),
    wants "the next chain is unaffected" "original" (← plain.get "api.token")]

-- `close` tears the chain down - the host empties, every read reports the
-- secret unknown - and keeps redaction, which must outlive the chain
-- because the log it protects does.
def seamClose : IO Fault := do
  let secrets ← sekreto {
    providers := [{ kind := "memory", values := [("API_TOKEN", "tok01secret")] }] }
  let before ← secrets.get "api.token"

  secrets.close

  return firstfault [
    wants "get" "tok01secret" before,
    wants "instances after close" "" (← refs secrets),
    wants "stores after close" "" (joined (← secrets.stores)),
    wants "tryget after close" "none" (toString (← secrets.tryget "api.token")),
    wants "get after close" "sekreto: unknown secret: api.token"
      (← refusal (secrets.get "api.token")),
    wants "redaction survives close" "token=[redacted]"
      (← secrets.redactText "token=tok01secret")]

-- THE CORE IMPORTS NO PLUGIN, and one plugin imports only itself.
--
-- This reads the sources, which fails faster and names the file. The
-- AUTHORITATIVE proof is `make check-core`, which reads the compiled
-- objects: `lean` emits one `initialize_<Module>` symbol per import, so
-- the core's import graph is in its object files under exact names, and
-- the core is linked there with no libcurl and no `ffi/` at all.
def COREFILES : List String := [
  "src/Sekreto.lean", "src/Sekreto/Text.lean", "src/Sekreto/Json.lean",
  "src/Sekreto/Core.lean", "src/Sekreto/Addr.lean", "src/Sekreto/Provider.lean",
  "src/Sekreto/Builtin.lean", "src/Sekreto/Chain.lean"]

def seamCoreImports : IO Fault := do
  let mut reached : List String := []
  for path in COREFILES do
    for named in ← importsof path do
      if named == "SekretoPlugins" || named.startsWith "SekretoPlugins." then
        reached := reached ++ [path ++ " -> " ++ named]
  return firstfault [
    wants "core files read" (toString COREFILES.length)
      (toString (← COREFILES.filterM (fun path =>
        System.FilePath.pathExists (System.FilePath.mk path))).length),
    wants "the core reaches no plugin" "" (joined reached)]

-- One plugin imports itself, the core it is built on, and - only if it
-- dials one - the shared HTTP client. It never imports another plugin
-- kind. secretspec reads its own CLI and nothing else, so it takes no
-- HTTP client and therefore no TLS anywhere in its closure; if that ever
-- stops being true it is a real change, not a tidy-up.
def seamPluginImports : IO Fault := do
  return firstfault [
    wants "hashicorp"
      "Sekreto.Text Sekreto.Json Sekreto.Core Sekreto.Provider Sekreto.Addr SekretoPlugins.Httpjson"
      (joined (← importsof "plugins/SekretoPlugins/Hashicorp.lean")),
    wants "secretspec"
      "Sekreto.Text Sekreto.Json Sekreto.Core Sekreto.Provider SekretoPlugins.Proc"
      (joined (← importsof "plugins/SekretoPlugins/Secretspec.lean")),
    wants "every kind has a module of its own" (joined (sorted PLUGINS))
      (joined (sorted (← PLUGINS.filterM (fun kind => do
        let module := if kind.startsWith "aws" then "Aws"
                      else asciiupper (kind.take 1).toString ++ kind.drop 1
        System.FilePath.pathExists
          (System.FilePath.mk ("plugins/SekretoPlugins/" ++ module ++ ".lean"))))))]

-- No spec case reaches the JSON reader, so it is asked here.
/-- What a chain answers whose first store is in `folder`, with a weaker
one behind it: the secret, or what it refused with. -/
def answer (kind folder : String) : IO String := do
  let first : ProviderSpec :=
    if kind == "file" then { kind := "file", dir := folder }
    else { kind := "dotenv", file := folder ++ "/.env" }

  let secrets ← sekreto {
    cache := false,
    providers := [first, { kind := "memory", values := [("API_TOKEN", "weaker")] }] }

  let got ← tryCatch (do return ((← secrets.tryget "api.token").getD "<none>"))
    (fun err => return "refused: " ++ Sekreto.why err)
  secrets.close

  return got

-- A store the system would not let the port reach could not answer, and
-- that is a failure however far above the file the refusal was. A store
-- under a plain file is absent, and so is one in a folder that is not there.
def seamUnreached : IO Fault :=
  IO.FS.withTempDir fun scratch => do
    let dir := scratch.toString
    let shut := dir ++ "/shut"
    let kinds := ["file", "dotenv"]

    IO.FS.createDirAll (shut ++ "/inner")
    IO.FS.writeFile (shut ++ "/inner/API_TOKEN") "stronger\n"
    IO.FS.writeFile (shut ++ "/inner/.env") "API_TOKEN=stronger\n"
    IO.FS.writeFile (dir ++ "/plain") "a file\n"
    let _ ← IO.Process.output { cmd := "ln", args := #["-s", "loop", dir ++ "/loop"] }

    let mut faults : List Fault := []

    for kind in kinds do
      faults := faults ++ [wants s!"{kind}, in a folder that can be entered" "stronger"
        (← answer kind (shut ++ "/inner"))]

      for under in ["/plain", "/plain/inner", "/absent", "/absent/inner"] do
        faults := faults ++ [wants s!"{kind}, in {under}" "weaker" (← answer kind (dir ++ under))]

    try
      -- Root enters a folder of any mode, so only another user can ask this.
      IO.setAccessRights shut {}
      let entered ← tryCatch (do let _ ← System.FilePath.readDir shut; return true)
        (fun _ => return false)

      for under in ["/loop", "/loop/inner"] ++ (if entered then [] else ["/shut/inner"]) do
        for kind in kinds do
          let got ← answer kind (dir ++ under)

          if !got.startsWith s!"refused: sekreto: {kind} provider cannot read {dir}{under}/" then
            faults := faults ++ [some s!"{kind}, in {under}: {got}"]
    finally
      IO.setAccessRights shut { user := { read := true, write := true, execution := true } }

    return firstfault faults

/-- What a secret holds after `tok-`, and the text the canonical port reads. -/
def TEXTS : List (String × List UInt8 × String) := [
  ("good", [0xC3, 0xA9, 0xE2, 0x98, 0x83, 0xF0, 0x9F, 0x98, 0x80], "é☃😀"),
  ("good, then a lone FF", [0xC3, 0xA9, 0xE2, 0x98, 0x83, 0xF0, 0x9F, 0x98, 0x80, 0xFF], "é☃😀\uFFFD"),
  ("the edges", [0xC2, 0x80, 0xED, 0x9F, 0xBF, 0xEE, 0x80, 0x80, 0xFF], "\u0080\uD7FF\uE000\uFFFD"),
  ("the last", [0xF0, 0x90, 0x80, 0x80, 0xF4, 0x8F, 0xBF, 0xBF, 0xFF],
    String.mk [Char.ofNat 0x10000, Char.ofNat 0x10FFFF, '\uFFFD']),
  ("a letter of Latin-1", [0xE9, 0x61], "\uFFFDa"),
  ("cut at its end", [0xE2, 0x98], "\uFFFD"),
  ("cut in the middle", [0xE2, 0x98, 0x61], "\uFFFDa"),
  ("cut by another", [0xE2, 0xC3, 0xA9], "\uFFFDé"),
  ("four bytes, cut at three", [0xF0, 0x9F, 0x98], "\uFFFD"),
  ("no lead byte", [0x80], "\uFFFD"),
  ("overlong, two bytes", [0xC0, 0xAF], "\uFFFD\uFFFD"),
  ("overlong, three bytes", [0xE0, 0x80, 0xAF], "\uFFFD\uFFFD\uFFFD"),
  ("a surrogate", [0xED, 0xA0, 0x80], "\uFFFD\uFFFD\uFFFD"),
  ("past the last", [0xF4, 0x90, 0x80, 0x80], "\uFFFD\uFFFD\uFFFD\uFFFD"),
  ("a lead byte of no sequence", [0xF5, 0x80, 0x80, 0x80], "\uFFFD\uFFFD\uFFFD\uFFFD")]

-- A weaker store is behind each, so a text taken for an absent one shows.
def seamTexts : IO Fault :=
  IO.FS.withTempDir fun scratch => do
    let dir := scratch.toString
    let tool := dir ++ "/tool"
    IO.FS.writeFile tool "#!/bin/sh\ncat \"$(dirname \"$0\")/API_TOKEN\"\n"
    IO.setAccessRights tool { user := { read := true, execution := true } }

    let mut faults : List Fault := []

    for (label, raw, text) in TEXTS do
      let token := "tok-".toUTF8 ++ ByteArray.mk raw.toArray ++ "\n".toUTF8
      IO.FS.writeBinFile (dir ++ "/API_TOKEN") token
      -- The byte in the comment must not cost the file its key.
      IO.FS.writeBinFile (dir ++ "/.env")
        ("#".toUTF8 ++ ByteArray.mk #[0xE9] ++ "\nAPI_TOKEN=".toUTF8 ++ token)

      for kind in ["file", "dotenv"] do
        faults := faults ++ [wants s!"{kind}, {label}" ("tok-" ++ text) (← answer kind dir)]

      for kind in ["boru", "secretspec"] do
        let secrets ← Sekreto.sekreto {
          plugins := Sekreto.allplugins, providers := [{ kind := kind, command := tool }] }
        let got ← tryCatch (secrets.get "api.token") (fun err => return Sekreto.why err)
        secrets.close
        faults := faults ++ [wants s!"{kind}, {label}" ("tok-" ++ text) got]

    return firstfault faults

def seamSurrogates : IO Fault := do
  let reads := fun (escaped wanted : String) =>
    wants escaped wanted (match Sekreto.Json.parse ("\"" ++ escaped ++ "\"") with
      | some (.str read) => read
      | _ => "<refused>")

  return firstfault [
    reads "\\ud83d\\ude00" "😀",
    reads "\\ud83d" "\uFFFD",
    reads "\\ude00" "\uFFFD",
    reads "\\ud83d\\n" "\uFFFD\n",
    reads "\\ud83d\\u0041" "\uFFFDA",
    reads "\\ud83dA" "\uFFFDA",
    reads "\\ud83d\\ud83d\\ude00" "\uFFFD😀",
    reads "\\ud83d\\u00" "<refused>"]

/-- What JSON.parse refuses is refused, alone and inside a store's answer. -/
def seamJsonNumbers : IO Fault := do
  let refused := fun (text : String) =>
    match Sekreto.Json.parse text with
    | none => none
    | some _ => some s!"{text} was read"

  let reads := fun (text : String) (wanted : Float) =>
    match Sekreto.Json.parse text with
    | some (.num value) => if value == wanted then none else some s!"{text} was read as {value}"
    | _ => some s!"{text} was not read as a number"

  return firstfault ([
    "+1", "01", "-01", "00", "1.", "-1.", ".5", "-.5", "+.5", "1.e2", "1e", "1e+", "-", "+",
    ".", "0x10", "[01]", "[1.]", "[.5]", "[+1]", "[1,]", "[-]", "{\"a\":01}",
    "{\"data\":{\"data\":{\"token\":01}}}", "NaN", "Infinity", "-Infinity",
    "{\"a\":1,}"].map refused ++ [
    reads "0" 0.0, reads "-0" 0.0, reads "10" 10.0, reads "-1" (-1.0), reads "0.5" 0.5,
    reads "-0.5" (-0.5), reads "1e2" 100.0, reads "1E+2" 100.0, reads "1.5e-3" 0.0015,
    reads "0e0" 0.0])

/-- Texts that JSON.parse refuses, and texts that it reads, each with what it
holds under `a`. -/
def seamJsonTexts : IO Fault := do
  let refused := fun (text : String) =>
    (Sekreto.Json.parse text).map (fun _ => s!"{Sekreto.Json.quote text} was read")
  let reads := fun (row : String × String) =>
    wants row.1 row.2 (((Sekreto.Json.parse row.1).bind (·.get? "a")).bind
      Sekreto.Json.asstr |>.getD "<nothing>")

  return firstfault ([
    "{\"a\":1} x", "{\"a\":1}{\"a\":2}", "{\"a\":1}}", "{\"a\":1},", "1 2", "[1]]", "truex",
    "nullx", "{\"a\":1 \"b\":2}", "[1 2]", "{\"a\":1]", "[1}", "{\"a\":1,}", "[1,]", "{,\"a\":1}",
    "[,1]", "{\"a\":1,,\"b\":2}", "[1,,2]", "{\"a\"}", "{\"a\" 1}", "{\"a\"=1}", "{\"a\":}",
    "{\"a\"::1}", "{a:1}", "{'a':1}", "'a'", "tru", "True", "undefined", "\"\\q\"", "\"\\'\"",
    "\"\\x41\"", "\"\\U0041\"", "\"\\0\"", "\"\\\n\"", "/* c */{\"a\":1}", "{\"a\":1/* c */}",
    "{\"a\":1}//c", "{\"a\":1//c\n}", "#c\n{\"a\":1}", "\"x\x01y\"", "\"x\ty\"", "\"x\ny\"",
    "\"x\ry\"", "\"x\x1fy\"", "\"x\x00y\"", "{\"x\ty\":1}", "[\x0c1]", "[\x0b1]", "[\x001]",
    "[\x1c1]", "[\x851]", "[\xa01]", "[\u16801]", "[\u20001]", "[\u20281]", "[\u202f1]",
    "[\u205f1]", "[\u30001]", "\x0c1", "1\x0c", "1\x00", "{\"a\":\"b", "{\"a\":\"b\"", "{\"a\":",
    "{\"a\"", "{\"a", "{", "[1", "[", "\"a", "\"a\\", "\"a\\u00", "", " "].map refused ++ [
    (" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", "x"),
    ("{\"b\":{},\"c\":null,\"d\":true,\"e\":false,\"f\":-0.5e+1,\"a\":\"x\"}", "x"),
    ("{\"a\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC\"}", "\"\\/\x08\x0c\n\r\tA\xe9\u20ac"),
    ("{\"a\":\"\\\\q\"}", "\\q"), ("{\"a\":\"// \\\"/* \\\\\"}", "// \"/* \\"),
    ("{\"a\":\"\x7f\x85\u2028\"}", "\x7f\x85\u2028"), ("{\"a\":\"x\",\"a\":\"y\"}", "y"),
    ("{\"a\":\"x\",\"b\":1,\"a\":{\"a\":\"z\"},\"a\":\"y\"}", "y"),
    ("{\"\":\"x\",\"a\":\"y\"}", "y")].map reads)

/-- Each number that is read is one JSON.parse reads, as its double's bits.
Digits and an exponent may be as many as a store sends, so none of them may
end the process or take its time. -/
def seamJsonNumberSizes : IO Fault := do
  let many := fun (count : Nat) (digit : Char) => "".pushn digit count
  let reads := fun (row : String × UInt64) =>
    let label := s!"{row.1.take 24} ({row.1.length})"
    match Sekreto.Json.parse row.1 with
    | some (.num value) =>
      if value.toBits == row.2 then none else some s!"{label}: {row.2}, not {value.toBits}"
    | _ => some s!"{label} was not read as a number"
  let refused := fun (text : String) =>
    (Sekreto.Json.parse text).map (fun _ => s!"{text} was read")

  return firstfault ([
    ("0e9999999999", 0),
    ("-0e9999999999", 0x8000000000000000),
    ("0.000e" ++ many 20 '9', 0),
    ("1e-9999999999", 0),
    ("-1e-" ++ many 20 '9', 0x8000000000000000),
    ("1" ++ many 400 '0' ++ "e-400", 0x3ff0000000000000),
    ("0." ++ many 400 '0' ++ "1e401", 0x3ff0000000000000),
    ("5e-324", 1),
    ("2.5e-324", 1),
    ("2.4e-324", 0),
    ("1.7976931348623157e308", 0x7fefffffffffffff),
    ("9007199254740993", 0x4340000000000000),
    ("0." ++ many 400000 '3', 0x3fd5555555555555)].map reads ++ [
    "1.7976931348623159e308", "1e400", "1e9999999999", "-1e9999999999",
    "1e" ++ many 20 '9'].map refused)

/-- Each row is a text and the seconds from now to its renew time in the
canonical port: never, a count, or 1e30 for a time past any process. -/
def EXPIRIES : List (String × String × String) := [
  ("plain", "3600", "3540"),
  ("spaces", " 3600 ", "3540"),
  ("tabnl", "\t3600\n", "3540"),
  ("lead-nbsp", "\u00a03600", "3540"),
  ("trail-ideosp", "3600\u3000", "3540"),
  ("lead-feff", "\ufeff3600", "3540"),
  ("lead-ls", "\u20283600", "3540"),
  ("lead-nel", "\u00853600", "never"),
  ("trail-nel", "3600\u0085", "never"),
  ("lead-zwsp", "\u200b3600", "never"),
  ("hex", "0x10", "1"),
  ("hex-upper", "0X1F4", "440"),
  ("hex-spaces", " 0x1F4 ", "440"),
  ("octal", "0o1750", "940"),
  ("binary", "0b1111101000", "940"),
  ("hex-neg", "-0x10", "never"),
  ("hex-plus", "+0x10", "never"),
  ("hex-empty", "0x", "never"),
  ("hex-float", "0x1p10", "never"),
  ("octal-bad", "0o8", "never"),
  ("binary-bad", "0b2", "never"),
  ("exp", "1e3", "940"),
  ("exp-upper", "1E3", "940"),
  ("exp-plus", "1e+3", "940"),
  ("exp-neg", "1e-3", "1"),
  ("exp-empty", "1e", "never"),
  ("exp-only", "e3", "never"),
  ("point-lead", ".5e4", "4940"),
  ("point-trail", "5000.", "4940"),
  ("point-trail-exp", "5.e3", "4940"),
  ("point-only", ".", "never"),
  ("half", "0.5", "1"),
  ("plus", "+3600", "3540"),
  ("minus", "-3600", "never"),
  ("plus-only", "+", "never"),
  ("plus-space", "+ 3600", "never"),
  ("two-signs", "--3600", "never"),
  ("infinity", "Infinity", "never"),
  ("plus-infinity", "+Infinity", "never"),
  ("minus-infinity", "-Infinity", "never"),
  ("infinity-lower", "infinity", "never"),
  ("inf", "inf", "never"),
  ("nan-lower", "nan", "never"),
  ("nan", "NaN", "never"),
  ("underscore", "1_000", "never"),
  ("suffix-d", "1000d", "never"),
  ("suffix-f", "1000f", "never"),
  ("suffix-n", "1000n", "never"),
  ("suffix-l", "1000L", "never"),
  ("arabic-digits", "\u0661\u0660\u0660\u0660", "never"),
  ("fullwidth-digits", "\uff11\uff10\uff10\uff10", "never"),
  ("empty", "", "never"),
  ("blank", "   ", "never"),
  ("comma-group", "1,000", "never"),
  ("comma-point", "1000,5", "never"),
  ("trailing-text", "3600abc", "never"),
  ("inner-space", "36 00", "never"),
  ("huge-exp", "1e400", "never"),
  ("big", "1e30", "1e30"),
  ("big-digits", "1000000000000000000000000000000", "1e30"),
  ("lead-zeros", "00500", "440"),
  ("zero", "0", "never"),
  ("neg-zero", "-0", "never"),
  ("true-text", "true", "never"),
  ("null-text", "null", "never")]

/-- The renew time of an expiry, as the rows write it. -/
def leadof (value : Sekreto.Json) : IO String := do
  let due ← renewat (expiryof (some value))
  let now ← IO.monoMsNow
  if NEVER ≤ due then return "never"
  if due ≤ now then return "past"
  return if 1000000000000 ≤ due - now then "1e30" else toString ((due - now + 500) / 1000)

/-- An expiry is read as the canonical's Number() reads it. -/
def seamExpiry : IO Fault := do
  let run := fun (ch : Char) => "".pushn ch 1000
  let edges := [
    ("a thousand digits", run '9', "never"),
    ("a thousand digits below zero", "-" ++ run '9', "never"),
    ("a thousand hex digits", "0x" ++ run 'f', "never"),
    ("256 hex digits", "0x" ++ "".pushn 'f' 256, "never"),
    ("255 hex digits", "0x" ++ "".pushn 'f' 255, "never"),
    ("a thousand zeros in hex", "0x" ++ run '0' ++ "1f4", "440"),
    ("an exponent of a thousand digits", "1e" ++ run '9', "never"),
    ("an exponent of a thousand digits below zero", "1e-" ++ run '9', "never"),
    ("no number with an exponent of a thousand digits", "0e" ++ run '9', "never"),
    ("an exponent of a thousand million", "1e1000000000", "never"),
    ("an exponent of a thousand million below zero", "1e-1000000000", "never"),
    ("a thousand zeros after the point", "0." ++ run '0' ++ "36e1004", "3540"),
    ("a thousand zeros before it", "36" ++ run '0' ++ "e-998", "3540"),
    ("the largest double", "1.7976931348623157e308", "never"),
    ("past the largest double", "1.7976931348623159e308", "never"),
    ("the least double", "4.9e-324", "1"),
    ("below the least double", "2e-324", "never"),
    ("the largest UInt64", "18446744073709551615", "1e30"),
    ("past the largest UInt64", "18446744073709551616", "1e30"),
    ("a byte that was not UTF-8", "3600\uFFFD", "never"),
    ("a NUL", "3600\x00", "never")]
  let infinite := 1.0 / 0.0
  let numbers := [
    (3600.0, "3540"), (1.5, "1"), (60.25, "1"), (1e30, "1e30"), (0.0, "never"), (-0.0, "never"),
    (-5.0, "never"), (0.0 / 0.0, "never"), (infinite, "never"), (-infinite, "never"),
    (1e308, "never"), (Float.ofBits 1, "1")]

  let apart := fun (label : String) (value : Sekreto.Json) (want : String) => do
    let got ← leadof value
    -- A clock of whole milliseconds in 64 bits holds 1e30 as never.
    return if want == got || ("1e30" == want && "never" == got) then none
      else some s!"{label}: {want}, not {got}"
  let texts ← (EXPIRIES ++ edges).mapM (fun (label, text, want) => apart label (.str text) want)
  let counts ← numbers.mapM (fun (held, want) => apart (toString held) (.num held) want)
  return wants "the rows apart from the canonical" ""
    (String.intercalate "\n          " ((texts ++ counts).filterMap id))

/-- A number is rounded once, half to even, where the language's own
conversions drop bits first. Each row is a text and its double's bits. -/
def seamRounding : IO Fault := do
  let zeros := fun (count : Nat) => "".pushn '0' count
  let reads := fun (row : String × UInt64) =>
    let got := (textnumber row.1).map Float.toBits
    if got == some row.2 then none else some s!"{row.1}: {row.2}, not {got}"
  let refused := fun (text : String) =>
    (textnumber text).map (fun value => s!"{text} was read as {value}")

  return firstfault ([
    ("0x1fffffffffffff", 0x433fffffffffffff),
    ("0x20000000000001", 0x4340000000000000),
    ("0x20000000000003", 0x4340000000000002),
    ("0x3fffffffffffff", 0x4350000000000000),
    ("0x8000000000000400", 0x43e0000000000000),
    ("0x8000000000000401", 0x43e0000000000001),
    ("0x800000000000040000000000", 0x45e0000000000000),
    ("0x800000000000040000000001", 0x45e0000000000001),
    ("0o400000000000000001", 0x4340000000000000),
    ("0o400000000000000003", 0x4340000000000002),
    ("0xfffffffffffff8" ++ zeros 242, 0x7fefffffffffffff),
    ("0xfffffffffffffc" ++ zeros 242, 0x7ff0000000000000),
    ("0b" ++ "".pushn '1' 1024, 0x7ff0000000000000),
    ("9007199254740993", 0x4340000000000000),
    ("9007199254740993." ++ zeros 900, 0x4340000000000000),
    ("9007199254740993." ++ zeros 900 ++ "1", 0x4340000000000001),
    ("0.1", 0x3fb999999999999a),
    ("1.7976931348623158e308", 0x7fefffffffffffff),
    ("1.7976931348623159e308", 0x7ff0000000000000),
    ("2.4703282292062328e-324", 1),
    ("2.4703282292062327e-324", 0)].map reads ++ [
    "0x", "0x-1", "-0x10", "+0x10", "0x1g", "0b102", "0o8", "0x\uFF11", ".", "+", "e5", "1e", "1e+",
    "1 2"].map refused)

structure Seam where
  name : String
  check : IO Fault

def SEAMS : List Seam := [
  { name := "plugins/fullset", check := seamFullSet },
  { name := "plugins/everykind", check := seamEveryKind },
  { name := "plugins/cli", check := seamCli },
  { name := "plugins/oneplugin", check := seamOnePlugin },
  { name := "plugins/storenames", check := seamStoreNames },
  { name := "plugins/refusal", check := seamRefusal },
  { name := "plugins/kvjson", check := seamKvWritten },
  { name := "plugins/kvinfinite", check := seamKvInfinite },
  { name := "plugins/rounds", check := seamRoundCount },
  { name := "plugins/custom", check := seamCustom },
  { name := "plugins/replace", check := seamReplace },
  { name := "plugins/close", check := seamClose },
  { name := "plugins/coreimports", check := seamCoreImports },
  { name := "plugins/pluginimports", check := seamPluginImports },
  { name := "json/surrogates", check := seamSurrogates },
  { name := "json/numbers", check := seamJsonNumbers },
  { name := "json/texts", check := seamJsonTexts },
  { name := "json/numbersizes", check := seamJsonNumberSizes },
  { name := "plugins/expiry", check := seamExpiry },
  { name := "plugins/rounding", check := seamRounding },
  { name := "stores/unreached", check := seamUnreached },
  { name := "stores/texts", check := seamTexts }]

end Seam


-- ------------------------------------------------------------ the runner

structure Counts where
  pass : Nat := 0
  fail : Nat := 0

def testcase (only : Option String) (counts : IO.Ref Counts) (name : String)
    (body : Except String Unit) : IO Unit := do
  match only with
  | some wanted => if wanted != name then return ()
  | none => pure ()

  match body with
  | .ok () =>
    counts.modify (fun held => { held with pass := held.pass + 1 })
    IO.println s!"ok   - {name}"
  | .error message =>
    counts.modify (fun held => { held with fail := held.fail + 1 })
    IO.println s!"FAIL - {name}"
    IO.println message

/-- One seam check, reported like a corpus group. A seam check that
raises is a failure, not a crash: the message is what it says. -/
def seamcase (only : Option String) (counts : IO.Ref Counts) (seam : Seam) : IO Unit := do
  match only with
  | some wanted => if wanted != seam.name then return ()
  | none => pure ()

  let outcome ← tryCatch seam.check (fun err => return some ("raised: " ++ Sekreto.why err))

  match outcome with
  | none =>
    counts.modify (fun held => { held with pass := held.pass + 1 })
    IO.println s!"ok   - {seam.name}"
  | some message =>
    counts.modify (fun held => { held with fail := held.fail + 1 })
    IO.println s!"FAIL - {seam.name}"
    IO.println message

def main (argv : List String) : IO UInt32 := do
  let only := (argv.head?).filter (fun given => !given.isEmpty)
  let counts ← IO.mkRef ({} : Counts)
  let run := testcase only counts

  let R ← makeRunner (← specfile "sekreto.json") emptyProvider "sekreto"

  run "validname" (R.runsetflags (R.set "validname") Flags.nonull (some VALIDNAME))
  run "envkey" (R.runset (R.set "envkey") (some ENVKEY))
  run "vaultref" (R.runset (R.set "vaultref") (some VAULTREF))
  run "flatname" (R.runset (R.set "flatname") (some FLATNAME))
  run "awsparam" (R.runset (R.set "awsparam") (some AWSPARAM))
  run "parsedotenv" (R.runset (R.set "parsedotenv") (some PARSEDOTENV))
  run "resolve" (R.runset (R.set "resolve") (some RESOLVE))
  run "nulloption" (R.runsetflags (R.set "nulloption") Flags.nonull (some RESOLVE))
  run "trysecret" (R.runset (R.set "trysecret") (some TRYSECRET))
  run "sources" (R.runset (R.set "sources") (some SOURCES))
  run "stores" (R.runset (R.set "stores") (some STORES))
  run "getfrom" (R.runset (R.set "getfrom") (some GETFROM))
  run "tryfrom" (R.runset (R.set "tryfrom") (some TRYFROM))
  run "sigv4" (R.runset (R.set "sigv4") (some SIGV4))
  run "redact" (R.runset (R.set "redact") (some REDACT))

  -- ...and the plugin seam, which is this port's own.
  for seam in SEAMS do
    seamcase only counts seam

  let final ← counts.get
  IO.println s!"\n{final.pass} passed, {final.fail} failed"

  return (if 0 == final.fail then 0 else 1)
