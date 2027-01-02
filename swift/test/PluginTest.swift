// RUN: make test
// RUN-SOME: ./build/sekreto-plugintest fullset
//
// THE PLUGIN SEAM, from both sides.
//
// Moving the provider kinds that open sockets and spawn processes out of
// the core made a consumer's PLUGIN LIST load-bearing: a kind nobody
// passed in is not in the catalog, and a chain naming it is refused. That
// is the intended behaviour, and it means a consumer can be broken without
// a single conformance test noticing - the conformance suite hands every
// plugin to every chain it builds, so it can never see a missing one.
//
// This file is compiled as its own binary rather than folded into
// SekretoTest.swift, because it needs no omni: a checkout with no omni
// beside it can still run the seam.
//
// No third-party test framework, for the same reason the conformance suite
// has none: `make test` stays dependency-free.

import Foundation
import Sekreto
import SekretoPlugins
import VoxgigPlugin

// A SCOPED import beside the whole one: plugin exports a `Json` too, and
// this names the reader under test.
import enum Sekreto.Json

let PLUGINKINDS = [
  "awsparams", "awssecrets", "azuresecrets", "boru", "doppler", "gcpsecrets",
  "hashicorp", "infisical", "onepassword", "secretspec",
]

let BUILTINKINDS = ["dotenv", "env", "file", "memory"]

let EVERYKIND = (BUILTINKINDS + PLUGINKINDS).sorted()

// The port directory, found from this binary rather than from the working
// directory, so `./build/sekreto-plugintest` works from anywhere.
let HERE: String = {
  var dir = URL(fileURLWithPath: CommandLine.arguments[0])
    .deletingLastPathComponent().path

  if !dir.hasPrefix("/") {
    dir = FileManager.default.currentDirectoryPath + "/" + dir
  }

  for _ in 0..<8 {
    if FileManager.default.fileExists(atPath: dir + "/plugins/All.swift") { return dir }
    let parent = (dir as NSString).deletingLastPathComponent
    if parent == dir || parent.isEmpty { break }
    dir = parent
  }

  return FileManager.default.currentDirectoryPath
}()

// --------------------------------------------------------- the harness

var ONLY: String? = nil
var passcount = 0
var failcount = 0

struct Failed: Error, CustomStringConvertible {
  let description: String
}

func fail(_ text: String) -> Failed { return Failed(description: text) }

func same<T: Equatable>(_ got: T, _ want: T, _ what: String) throws {
  if got != want { throw fail("\(what): got \(got), want \(want)") }
}

func truth(_ got: Bool, _ what: String) throws {
  if !got { throw fail(what) }
}

/// What an error says, however it says it. A SekretoError is its message;
/// a PluginError is the host's formatted line.
func said(_ err: Error) -> String {
  if let err = err as? SekretoError { return err.message }
  if let err = err as? PluginError { return err.message }
  return String(describing: err)
}

/// The SekretoError this threw, or a failure naming what it threw instead.
func refusal(_ what: String, _ body: () throws -> Void) throws -> String {
  do {
    try body()
  } catch let err as SekretoError {
    return err.message
  } catch {
    throw fail("\(what): not a SekretoError: \(type(of: error)): \(said(error))")
  }

  throw fail("\(what): nothing was refused")
}

func testcase(_ name: String, _ body: () throws -> Void) {
  if let only = ONLY, name != only { return }

  do {
    try body()
    passcount += 1
    print("ok   - \(name)")
  } catch {
    failcount += 1
    print("FAIL - \(name)")
    print("       \(said(error))")
  }
}

/// A file of this port, read whole.
func source(_ path: String) throws -> String {
  guard let data = FileManager.default.contents(atPath: HERE + "/" + path) else {
    throw fail("cannot read \(path)")
  }
  return String(decoding: data, as: UTF8.self)
}

/// A folder of the test's own, removed once `body` is done with it.
func scratch(_ body: (String) throws -> Void) throws {
  let dir = (NSTemporaryDirectory() as NSString)
    .appendingPathComponent("sekreto-swift-" + UUID().uuidString)

  try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(atPath: dir) }

  try body(dir)
}

func write(_ path: String, _ body: String) throws {
  if !FileManager.default.createFile(atPath: path, contents: Data(body.utf8)) {
    throw fail("cannot write \(path)")
  }
}

/// Run a command, and say whether it succeeded and what it printed.
@discardableResult
func run(_ argv: [String]) throws -> (Bool, String) {
  let process = Process()
  process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
  process.arguments = argv
  process.currentDirectoryURL = URL(fileURLWithPath: HERE)

  let pipe = Pipe()
  process.standardOutput = pipe
  process.standardError = pipe

  try process.run()
  let out = pipe.fileHandleForReading.readDataToEndOfFile()
  process.waitUntilExit()

  return (0 == process.terminationStatus, String(decoding: out, as: UTF8.self))
}

// ------------------------------------------- what the full set holds

func thefullsetholdseverykind() throws {
  try same(allplugins.map { $0.name }.sorted(), PLUGINKINDS, "allplugins")
  try same(KINDS.plugin.sorted(), PLUGINKINDS, "KINDS.plugin")
  try same(KINDS.builtin.sorted(), BUILTINKINDS, "KINDS.builtin")
  try same(BUILTINS.map { $0.name }, KINDS.builtin, "BUILTINS")

  // The individually exported names ARE the members of the full set: a
  // consumer that imports one gets the same definition the CLI does.
  let one = [
    hashicorp, boru, awssecrets, awsparams, gcpsecrets, azuresecrets,
    onepassword, doppler, infisical, secretspec,
  ]
  try same(one.map { $0.name }, allplugins.map { $0.name }, "the named ten")
}

// Naming a kind is not enough: a kind can be in the catalog and still fail
// to build. Construction is what the CLI does before any network.
func everykindbuildsfromaspec() throws {
  let chain = EVERYKIND.map {
    ProviderSpec(
      kind: $0, file: "/tmp/.env", values: Ordered<String>(), dir: "/tmp",
      addr: "http://127.0.0.1:8200", token: "t")
  }

  let secrets = try makesekreto(chain, plugins: allplugins)

  try same(secrets.stores(), EVERYKIND, "stores")
  try same(secrets.host.list().keys, EVERYKIND, "host refs")

  for ref in secrets.host.list().keys {
    try same(secrets.host.list().at(ref).asString ?? "", "live", ref)
  }

  try secrets.close()
}

func theclipassesthefullset() throws {
  let text = try source("cli/Cli.swift")
  try truth(text.contains("import SekretoPlugins"), "the CLI does not import the plugins")
  try truth(text.contains("plugins: allplugins"), "the CLI does not pass the full set")
}

// ------------------------------------------------ what a consumer sees

// A chain of built-ins works with NO plugin loaded at all. That is the
// whole point of the four: an app that reads its secrets from options, the
// environment, a `.env` and a mounted directory links no vault client.
func builtinsneednoplugin() throws {
  var values = Ordered<String>()
  values["API_TOKEN"] = "tok01"

  let secrets = try makesekreto([
    ProviderSpec(kind: "memory", values: values),
    ProviderSpec(kind: "env"),
    ProviderSpec(kind: "dotenv", file: "/nonexistent-sekreto-test/.env"),
    ProviderSpec(kind: "file", dir: "/nonexistent-sekreto-test"),
  ])

  try same(try secrets.get("api.token"), "tok01", "get")
  try same(secrets.stores(), ["memory", "env", "dotenv", "file"], "stores")
  try same(secrets.catalog.names(), BUILTINKINDS, "catalog")

  for ref in secrets.host.list().keys {
    try same(secrets.host.list().at(ref).asString ?? "", "live", ref)
  }

  try secrets.close()
}

func onepluginisenoughforachainthatnamesonlyit() throws {
  var values = Ordered<String>()
  values["API_TOKEN"] = "tok01"

  let secrets = try makesekreto(
    [
      ProviderSpec(kind: "memory", values: values),
      ProviderSpec(
        kind: "hashicorp", name: "prod", addr: "https://vault.example.com", token: "t"),
    ], plugins: [hashicorp])

  try same(secrets.stores(), ["memory", "prod"], "stores")
  try same(
    secrets.sources(), ["memory", "hashicorp:https://vault.example.com/secret"], "sources")
  try same(try secrets.get("api.token"), "tok01", "get")

  // The plugin host is what the chain is made of, and it reads like the
  // chain: the kind, or kind$store for a named store.
  try same(secrets.host.list().keys, ["hashicorp$prod", "memory"], "host refs")
  try same(
    secrets.catalog.names(), ["dotenv", "env", "file", "hashicorp", "memory"], "catalog")

  try secrets.close()
}

func akindthatwasnotpassedinisrefusednamingthefix() throws {
  try same(
    try refusal("doppler") {
      _ = try makesekreto(
        [ProviderSpec(kind: "doppler", token: "t")], plugins: [hashicorp])
    },
    "sekreto: unknown provider kind: doppler"
      + " (available: dotenv, env, file, hashicorp, memory)"
      + " - doppler is a sekreto plugin, not built in: pass it in the plugins option",
    "the fix")

  // A kind nobody ships is a typo, and gets no such hint.
  try same(
    try refusal("vualt") { _ = try makesekreto([ProviderSpec(kind: "vualt")]) },
    "sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)",
    "a typo")
}

// Two providers MAY share a store name - a directed read walks both, and
// the spec pins it - but an instance ref may not, so the second gets a
// numbered tag from the host and keeps its store name.
func arepeatedstorenamekeepsthestoreandnumberstheinstance() throws {
  var second = Ordered<String>()
  second["API_TOKEN"] = "second"
  var pair2 = Ordered<String>()
  pair2["API_TOKEN"] = "pair2"

  let secrets = try makesekreto([
    ProviderSpec(kind: "memory", values: Ordered<String>()),
    ProviderSpec(kind: "memory", values: second),
    ProviderSpec(kind: "memory", name: "pair", values: Ordered<String>()),
    ProviderSpec(kind: "memory", name: "pair", values: pair2),
  ])

  try same(secrets.stores(), ["memory", "pair"], "stores")
  try same(
    secrets.host.list().keys, ["memory", "memory$1", "memory$2", "memory$pair"], "host refs")
  try same(try secrets.getfrom("memory", "api.token"), "second", "memory")
  try same(try secrets.getfrom("pair", "api.token"), "pair2", "pair")

  try secrets.close()
}

func astorenamemustbeavalidtag() throws {
  try same(
    try refusal("my store") {
      _ = try makesekreto([ProviderSpec(kind: "memory", name: "my store")])
    },
    "sekreto: invalid store name: my store", "an invalid tag")
}

// A provider that refuses its own configuration throws a SekretoError from
// inside the plugin's `define`. The spec pins that message byte for byte,
// so it must come back out of the host as itself - not wrapped as
// plugin_define_failed, and not as a PluginError.
func asekretoerrorthrownindefinecomesbackoutasitself() throws {
  try same(
    try refusal("kv: 3") {
      _ = try makesekreto(
        [ProviderSpec(kind: "hashicorp", addr: "http://127.0.0.1:1", token: "t", kv: 3)],
        plugins: [hashicorp])
    },
    "sekreto: hashicorp: unsupported kv version: 3", "the refusal")
}

// A document's `kv` reaches the provider's check as it was written. Read
// as an Int on the way, a fraction or a text passed for none given, and
// the store opened as version 2, where a 404 is a miss.
func akvthatisnoversionisrefused() throws {
  func open(_ kv: Value) throws {
    let spec = specof(
      .map([
        "kind": .str("hashicorp"), "addr": .str("http://127.0.0.1:1"),
        "token": .str("t"), "kv": kv,
      ]))
    try makesekreto([spec], plugins: [hashicorp]).close()
  }

  // None given, and what the canonical's `kv || 2` takes for it.
  for kv: Value in [.num(1), .num(2), .null, .num(0), .str(""), .bool(false)] { try open(kv) }

  let refused: [(Value, String)] = [
    (.num(3), "3"), (.num(-1), "-1"), (.num(1.5), "1.5"), (.str("1"), "1"),
    (.bool(true), "true"), (.num(1e300), "1e+300"), (.list([.num(1)]), "[1]"),
  ]

  for (kv, text) in refused {
    try same(
      try refusal("kv: \(text)") { try open(kv) },
      "sekreto: hashicorp: unsupported kv version: \(text)", "kv: \(text)")
  }
}

private final class Odd {}

// Options can hold a number that JSON has no text for. An infinite kv is no
// version, and NaN is none given, as the address asked shows.
func aninfinitekvisnoversion() throws {
  let unsupported = "sekreto: hashicorp: unsupported kv version: "
  let cases: [(Value, String)] = [
    (.num(.infinity), unsupported + "Infinity"), (.num(-.infinity), unsupported + "-Infinity"),
    (.num(.nan), "asked http://127.0.0.1:1/v1/secret/data/api"),
    (.opaque(Odd()), unsupported + "Odd"),
  ]

  for (kv, want) in cases {
    var spec = ProviderSpec(kind: "hashicorp", addr: "http://127.0.0.1:1", token: "t")
    spec.kv = kv
    let got = try refusal("kv: \(want)") {
      _ = try makesekreto(
        [spec], plugins: [hashicorp], refuse: { _, url in SekretoError("asked " + url) }
      ).get("api.token")
    }
    try same(got, want, "kv: \(want)")
  }
}

// A null among a memory store's values is a miss. Read as an empty text,
// it answered ahead of the next store, with an empty credential.
func anullvalueinadocumentisamiss() throws {
  let first = specof(
    .map([
      "kind": .str("memory"),
      "values": .map([
        "API_TOKEN": .null, "API_COUNT": .num(5), "API_RATE": .num(1.5),
        "API_FLAG": .bool(false), "API_EMPTY": .str(""),
        "API_LIST": .list([.num(1), .str("a"), .null]),
        "API_MAP": .map(["a": .num(1)]),
      ]),
    ]))
  let second = specof(
    .map([
      "kind": .str("memory"), "name": .str("second"),
      "values": .map(["API_TOKEN": .str("from-second")]),
    ]))

  try same(first.values?.pairs.map { $0.0 }.contains("API_TOKEN"), false, "the spec")

  let secrets = try makesekreto([first, second])

  try same(try secrets.tryget("api.token"), "from-second", "a null")
  try same(try secrets.tryget("api.count"), "5", "a whole number")
  try same(try secrets.tryget("api.rate"), "1.5", "a fraction")
  try same(try secrets.tryget("api.flag"), "false", "a boolean")
  try same(try secrets.tryget("api.empty"), "", "an empty text")
  try same(try secrets.tryget("api.list"), "[1,\"a\",null]", "a list")
  try same(try secrets.tryget("api.map"), "{\"a\":1}", "a map")

  try secrets.close()
}

// ...and any other error is not sekreto's to rewrite: it surfaces as the
// host reports it, naming the instance and the cause.
//
// `providerplugin` cannot produce one - it catches SekretoError and
// nothing else - so the case is reachable only for a definition written by
// hand, which is exactly the definition sekreto did not write.
func anyothererrorthrownindefineisthehostsreportofit() throws {
  struct Boom: Error, CustomStringConvertible {
    var description: String { return "boom" }
  }

  let broken = Definition(name: "broken", define: { _ in throw Boom() })

  do {
    _ = try makesekreto([ProviderSpec(kind: "broken")], plugins: [broken])
  } catch let err as PluginError {
    try same(err.code, "plugin_define_failed", "code")
    try truth(err.message.contains("boom"), "the cause is not in \(err.message)")
    return
  }

  throw fail("nothing was reported")
}

// A custom kind is one providerplugin call.
final class Shouty: Provider {
  let values: Ordered<String>
  init(_ values: Ordered<String>) { self.values = values }
  func lookup(_ name: String) throws -> String? { return values[asciiupper(name)] }
  func describe() -> String { return "shouty" }
}

func acustomkindisoneproviderplugincall() throws {
  let shouty = providerplugin("shouty") { spec in
    guard let values = spec.values else {
      throw SekretoError("sekreto: shouty: no values")
    }
    return Shouty(values)
  }

  var values = Ordered<String>()
  values["API.TOKEN"] = "loud"

  let secrets = try makesekreto(
    [ProviderSpec(kind: "shouty", values: values)], plugins: [shouty])

  try same(try secrets.get("api.token"), "loud", "get")
  try same(secrets.host.list().keys, ["shouty"], "host refs")
  try secrets.close()

  // ...and its own refusal crosses the boundary as itself, exactly as a
  // shipped plugin's does.
  try same(
    try refusal("no values") {
      _ = try makesekreto([ProviderSpec(kind: "shouty")], plugins: [shouty])
    },
    "sekreto: shouty: no values", "the custom refusal")
}

// A plugin that names a built-in kind replaces it: that is how a host
// substitutes an implementation, and never an accident, because the four
// names are documented.
func apluginmayreplaceabuiltinkind() throws {
  final class Replaced: Provider {
    func lookup(_ name: String) throws -> String? { return "replaced" }
    func describe() -> String { return "memory" }
  }

  var values = Ordered<String>()
  values["API_TOKEN"] = "original"

  let secrets = try makesekreto(
    [ProviderSpec(kind: "memory", values: values)],
    plugins: [providerplugin("memory") { _ in Replaced() }])

  try same(try secrets.get("api.token"), "replaced", "get")
  try same(secrets.catalog.names(), BUILTINKINDS, "catalog")
  try secrets.close()
}

// A provider already built joins the chain as it is, under its own store
// name, backed by no instance.
func aliveproviderjoinsthechain() throws {
  var values = Ordered<String>()
  values["API.TOKEN"] = "loud"

  let secrets = Sekreto(
    providers: [Shouty(values), Shouty(Ordered<String>())], names: [nil, "quiet"])

  try same(secrets.stores(), ["shouty", "quiet"], "stores")
  try same(secrets.host.list().keys, [], "host refs")
  try same(secrets.catalog.names(), BUILTINKINDS, "catalog")
  try same(try secrets.get("api.token"), "loud", "get")
}

// A definition that is not a provider plugin at all - it loads, it
// activates, it exports nothing - is refused by name. Python's twin of this
// test passes a MODULE where a definition belongs; swift's type system
// refuses that outright, and what remains checkable is a definition that is
// not one of ours.
func adefinitionthatisnotaproviderpluginisrefused() throws {
  try same(
    try refusal("empty") {
      _ = try makesekreto(
        [ProviderSpec(kind: "hollow")], plugins: [Definition(name: "hollow")])
    },
    "sekreto: plugin hollow exported no provider", "the refusal")
}

func closetearsthechaindownandkeepsredaction() throws {
  var values = Ordered<String>()
  values["API_TOKEN"] = "tok01"

  let secrets = try makesekreto([ProviderSpec(kind: "memory", values: values)])
  try same(try secrets.get("api.token"), "tok01", "get")

  try secrets.close()

  try same(secrets.host.list().keys, [], "host refs")
  try same(secrets.stores(), [], "stores")
  try truth(nil == (try secrets.tryget("api.token")), "still resolving after close")
  try same(secrets.redact("token=tok01"), "token=[redacted]", "redaction")
}

// The full set is a VALUE, not a side effect. Naming it builds no
// provider, declares no instance and opens nothing: a Sekreto handed all
// ten kinds and no specs has an empty host and an empty chain.
func thefullsetisinert() throws {
  let secrets = try makesekreto([], plugins: allplugins)

  try same(secrets.host.list().keys, [], "host refs")
  try same(secrets.stores(), [], "stores")
  try same(secrets.catalog.names(), EVERYKIND, "catalog")
  try secrets.close()
}

// EVERY SPEC FIELD SURVIVES THE ROUND TRIP through the host's options.
//
// A ProviderSpec goes out as a plugin instance's options and comes back as
// a ProviderSpec, and only sixteen of its thirty-four fields appear in the
// shared spec at all. A field dropped on the way through would therefore
// be invisible to the conformance suite, and would surface as a vault that
// quietly ignored its `mount` or an AWS provider that lost its session
// token - at run time, against a real store.
let WHOLESPEC = [
  "addr", "apiversion", "auth", "backend", "clientid", "clientsecret",
  "command", "config", "dir", "environment", "file", "home", "imdsaddr",
  "keyid", "kind", "kv", "loginaddr", "metadataaddr", "mount", "name",
  "namespace", "path", "prefix", "profile", "project", "reason", "refuse",
  "region", "secret", "session", "tenant", "token", "values", "vault",
  "vaultnamespace",
].sorted()

let WHOLEAUTH = ["jwt", "jwtfile", "method", "mount", "role", "roleid", "secretid"]

func everyspecfieldsurvivestheroundtrip() throws {
  var values = Ordered<String>()
  values["API_TOKEN"] = "v"

  let spec = ProviderSpec(
    kind: "hashicorp", name: "n", prefix: "P_", file: "f", values: values, dir: "d",
    addr: "a", token: "t", mount: "m", kv: 1, vaultnamespace: "vn",
    auth: AuthSpec(
      method: "approle", mount: "am", role: "r", jwt: "j", jwtfile: "jf",
      roleid: "ri", secretid: "si"),
    command: "c", profile: "pr", backend: "b", reason: "rs", namespace: "ns",
    home: "h", region: "rg", keyid: "ki", secret: "sc", session: "ss",
    project: "pj", vault: "vl", tenant: "tn", clientid: "ci", clientsecret: "cs",
    loginaddr: "la", imdsaddr: "ia", metadataaddr: "ma", apiversion: "av",
    config: "cf", environment: "ev", path: "p", refuse: { _, _ in nil })

  let there = optionsof(spec)

  try same(there.json, optionsof(specof(there)).json, "the round trip")

  // ...and `optionsof` writes them all, so that a field BOTH halves forgot
  // cannot pass the comparison above by agreeing on its absence.
  try same(there.keys, WHOLESPEC, "the options map")
  try same(there.at("auth").keys, WHOLEAUTH.sorted(), "the auth map")

  // ...and the list above is the STRUCT's, read off it rather than kept in
  // step by hand. A thirty-fifth field that nobody taught `optionsof`,
  // `specof` or this list about would otherwise be carried by none of the
  // three and noticed by none of them either - a provider quietly losing
  // an option it was configured with, at run time, against a real store.
  try same(
    Mirror(reflecting: spec).children.compactMap { $0.label }.sorted(), WHOLESPEC,
    "ProviderSpec's own fields")
  try same(
    Mirror(reflecting: spec.auth!).children.compactMap { $0.label }.sorted(),
    WHOLEAUTH.sorted(), "AuthSpec's own fields")

  // An absent field stays absent: an omitted key and an authored empty
  // string are not the same thing to a provider that defaults on
  // emptiness - `mount` defaults to `secret`, and "" must not become it.
  let bare = optionsof(ProviderSpec(kind: "memory"))
  try same(bare.keys, ["kind"], "a bare spec")
  try same(specof(bare).mount, nil, "an absent mount")
}

// ------------------------------------------------------ the JSON reader

// No spec case reaches the reader, so it is asked here.
func asurrogatepairisonecharacter() throws {
  let cases = [
    ("\\ud83d\\ude00", "\u{1F600}"),
    ("\\ud83d", "\u{FFFD}"),
    ("\\ude00", "\u{FFFD}"),
    ("\\ud83d\\n", "\u{FFFD}\n"),
    ("\\ud83d\\u0041", "\u{FFFD}A"),
    ("\\ud83dA", "\u{FFFD}A"),
    ("\\ud83d\\ud83d\\ude00", "\u{FFFD}\u{1F600}"),
  ]

  for (escaped, want) in cases {
    try same(Json.parse("\"" + escaped + "\"").asstr, want, escaped)
  }

  try same(Json.parse("\"\\ud83d\\u00\"").asstr, nil, "a cut-off escape after a high half")
}

/// A JSON text read and written back, or nil for one the reader refuses.
func rewritten(_ text: String) -> String? {
  guard let value = Json.parse(text) else { return nil }
  return Json.stringify(value)
}

// The reader goes by Unicode scalar. By Character, CR LF between two
// tokens is one that is neither, and so is a quote with a combining mark
// after it, so a body that any JSON reader takes was refused.
func thereadergoesbyscalar() throws {
  try same(
    rewritten("{\r\n  \"a\": [1,\r\n 2]\r\n}\r\n"), "{\"a\":[1,2]}", "CR LF between tokens")
  try same(Json.parse("\"\u{301}\"").asstr, "\u{301}", "a combining mark after the quote")
  try same(Json.parse("\"e\u{301}\"").asstr, "e\u{301}", "a combining mark inside")
  try same(Json.parse("[\"a\"\u{301}]").asstr, nil, "a combining mark between tokens")
}

// ...and by JSON's grammar, so that what it reads is what `JSON.parse`
// reads. Swift's own `Double` takes `+1`, `01`, `1.` and `.5`.
func thereadertakesjsonsgrammar() throws {
  let read = [
    ("0", "0"), ("-0", "0"), ("1.5", "1.5"), ("1e3", "1000"), ("1E-2", "0.01"),
    ("-12.5e+2", "-1250"), ("[10,0.5]", "[10,0.5]"), ("\"\\u00e9\\t\"", "\"\u{e9}\\t\""),
  ]

  for (text, want) in read {
    try same(rewritten(text), want, text)
  }

  let refused = [
    "+1", "01", "-01", "1.", ".5", "-.5", "-", "1e", "1e+", "1.e1", "0x10", "1_000",
    "\u{661}", "[1 2]", "\"a\tb\"", "\"a\nb\"", "\"a\u{0}b\"", "\"\\u+1ab\"",
    "\"\\u 1ab\"", "1e999",
  ]

  for text in refused {
    try truth(nil == Json.parse(text), "read, where JSON.parse refuses it: \(text.debugDescription)")
  }
}

// Texts that JSON.parse refuses, and texts that it reads, each with what it
// holds under `a`.
func atextisreadasjsonparsereadsit() throws {
  let refused = [
    "{\"a\":1} x", "{\"a\":1}{\"a\":2}", "{\"a\":1}}", "{\"a\":1},", "1 2", "[1]]", "truex",
    "nullx", "{\"a\":1 \"b\":2}", "[1 2]", "{\"a\":1]", "[1}", "{\"a\":1,}", "[1,]", "{,\"a\":1}",
    "[,1]", "{\"a\":1,,\"b\":2}", "[1,,2]", "{\"a\"}", "{\"a\" 1}", "{\"a\"=1}", "{\"a\":}",
    "{\"a\"::1}", "{a:1}", "{'a':1}", "'a'", "tru", "True", "undefined", "\"\\q\"", "\"\\'\"",
    "\"\\x41\"", "\"\\U0041\"", "\"\\0\"", "\"\\\n\"", "/* c */{\"a\":1}", "{\"a\":1/* c */}",
    "{\"a\":1}//c", "{\"a\":1//c\n}", "#c\n{\"a\":1}", "\"x\u{1}y\"", "\"x\ty\"", "\"x\ny\"",
    "\"x\ry\"", "\"x\u{1f}y\"", "\"x\u{0}y\"", "{\"x\ty\":1}", "[\u{c}1]", "[\u{b}1]", "[\u{0}1]",
    "[\u{1c}1]", "[\u{85}1]", "[\u{a0}1]", "[\u{1680}1]", "[\u{2000}1]", "[\u{2028}1]",
    "[\u{202f}1]", "[\u{205f}1]", "[\u{3000}1]", "\u{c}1", "1\u{c}", "1\u{0}", "{\"a\":\"b",
    "{\"a\":\"b\"", "{\"a\":", "{\"a\"", "{\"a", "{", "[1", "[", "\"a", "\"a\\", "\"a\\u00", "",
    " ",
  ]
  let read = [
    (" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", "x"),
    ("{\"b\":{},\"c\":null,\"d\":true,\"e\":false,\"f\":-0.5e+1,\"a\":\"x\"}", "x"),
    ("{\"a\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC\"}", "\"\\/\u{8}\u{c}\n\r\tA\u{e9}\u{20ac}"),
    ("{\"a\":\"\\\\q\"}", "\\q"), ("{\"a\":\"// \\\"/* \\\\\"}", "// \"/* \\"),
    ("{\"a\":\"\u{7f}\u{85}\u{2028}\"}", "\u{7f}\u{85}\u{2028}"),
    ("{\"a\":\"x\",\"a\":\"y\"}", "y"),
    ("{\"a\":\"x\",\"b\":1,\"a\":{\"a\":\"z\"},\"a\":\"y\"}", "y"),
    ("{\"\":\"x\",\"a\":\"y\"}", "y"),
  ]

  for text in refused {
    try truth(nil == Json.parse(text), "read, where JSON.parse refuses it: \(text.debugDescription)")
  }

  for (text, want) in read {
    try same(Json.parse(text).dig("a").asstr, want, text)
  }
}

// ------------------------------------------------------ the file stores

// A `file` store drops one line end from its secret, of either kind.
// "\r\n" is one Character, so dropping two took the secret's last one.
func afilestoredropsonelineend() throws {
  let cases = [
    ("lf", "secret-value\n", "secret-value"),
    ("crlf", "secret-value\r\n", "secret-value"),
    ("short", "se\r\n", "se"),
    ("none", "secret-value", "secret-value"),
    ("two", "secret-value\n\n", "secret-value\n"),
    ("cr", "secret-value\r", "secret-value\r"),
  ]

  try scratch { dir in
    for (name, body, _) in cases {
      try write(dir + "/API_" + name.uppercased(), body)
    }

    let secrets = try makesekreto([ProviderSpec(kind: "file", dir: dir)], cache: false)

    for (name, _, want) in cases {
      try same(try secrets.tryget("api." + name), want, name)
    }

    try secrets.close()
  }
}

// A store the system would not let the port reach could not answer, and
// that is a failure however far above the file the refusal was. A store
// under a plain file is absent, and so is one in a folder that is not there.
func astorethatcannotbereachedfails() throws {
  var weaker = Ordered<String>()
  weaker["API_TOKEN"] = "weaker"

  func answer(_ first: ProviderSpec) throws -> String? {
    let secrets = try makesekreto(
      [first, ProviderSpec(kind: "memory", values: weaker)], cache: false)
    defer { try? secrets.close() }

    return try secrets.tryget("api.token")
  }

  func stores(_ dir: String) -> [(String, ProviderSpec)] {
    return [
      ("file", ProviderSpec(kind: "file", dir: dir)),
      ("dotenv", ProviderSpec(kind: "dotenv", file: dir + "/.env")),
    ]
  }

  try scratch { dir in
    let files = FileManager.default

    try files.createDirectory(atPath: dir + "/shut/inner", withIntermediateDirectories: true)
    try write(dir + "/shut/inner/API_TOKEN", "stronger\n")
    try write(dir + "/shut/inner/.env", "API_TOKEN=stronger\n")
    try files.createSymbolicLink(atPath: dir + "/loop", withDestinationPath: "loop")
    try write(dir + "/plain", "a file\n")

    for (kind, spec) in stores(dir + "/shut/inner") {
      try same(try answer(spec), "stronger", "\(kind), in a folder that can be entered")
    }

    for under in ["/plain", "/plain/inner", "/absent", "/absent/inner"] {
      for (kind, spec) in stores(dir + under) {
        try same(try answer(spec), "weaker", "\(kind), in \(under)")
      }
    }

    var refused = ["/loop", "/loop/inner"]

    // Root enters a folder of any mode, so only another user can ask this.
    if 0 != getuid() {
      try files.setAttributes([.posixPermissions: 0], ofItemAtPath: dir + "/shut")
      refused.append("/shut/inner")
    }
    defer { try? files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir + "/shut") }

    for under in refused {
      for (kind, spec) in stores(dir + under) {
        let message = try refusal("\(kind), in \(under)") { _ = try answer(spec) }
        let want = "sekreto: \(kind) provider cannot read \(dir + under)/"

        try truth(message.hasPrefix(want), "\(kind), in \(under): \(message)")
      }
    }
  }
}

// ------------------------------------------- the core reaches no plugin

// THE MODULE BOUNDARY IS THE COMPILER'S, and the Makefile is where it is
// drawn: `Sekreto` is compiled from src/*.swift alone, so a core source
// naming `SekretoPlugins` names a module that does not exist when the core
// is built - and would be a cycle if it did.
func thecoreisbuiltfromsrcalone() throws {
  // Continuations folded first: a shell recipe's logical line is what
  // decides what gets compiled, and it spans three physical ones here.
  let makefile = try source("Makefile")
    .replacingOccurrences(of: "\\\n", with: " ")

  guard let at = makefile.range(of: "-module-name Sekreto ") else {
    throw fail("the Makefile does not build a Sekreto module")
  }

  let line = String(makefile[at.upperBound...].prefix(while: { "\n" != $0 }))

  try truth(line.contains("src/*.swift"), "the core's build line: \(line)")
  try truth(!line.contains("plugins/"), "the core's build line names plugins/: \(line)")

  // ...and the plugins are built from plugins/ - which is what makes the
  // line above a boundary rather than an omission.
  guard let pat = makefile.range(of: "-module-name SekretoPlugins ") else {
    throw fail("the Makefile does not build a SekretoPlugins module")
  }

  let pline = String(makefile[pat.upperBound...].prefix(while: { "\n" != $0 }))
  try truth(pline.contains("plugins/*.swift"), "the plugins' build line: \(pline)")
}

// ...and what the SOURCE says, because what the compiler cannot see is
// most of it: URLSession, Process and a hash function are all one `import
// Foundation` away in every core file.
//
// CODE, not prose: the comments in src/ point at the plugins on purpose -
// that is how a reader finds them - and a scan that could not tell an
// expression from a sentence would have to choose between being wrong and
// being useless.
func thecorenamesnopluginandreachesnoplatform() throws {
  let banned = [
    "URLSession", "FoundationNetworking", "Process(", "Pipe(", "sha256",
    "hmacsha256", "sigv4", "SekretoPlugins",
  ]

  var files = 0

  for name in try FileManager.default.contentsOfDirectory(atPath: HERE + "/src").sorted() {
    guard name.hasSuffix(".swift") else { continue }
    files += 1

    let code = try source("src/" + name)
      .components(separatedBy: "\n")
      .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
      .joined(separator: "\n")

    for word in banned where code.contains(word) {
      throw fail("src/\(name) names \(word) - it belongs in a plugin")
    }
  }

  try truth(3 < files, "read only \(files) core sources")
}

// The POSIX spellings of the same two capabilities, which Foundation's
// names are only the polite form of. `import Foundation` re-exports Glibc
// on Linux, so `socket`, `connect` and `posix_spawn` are in scope in every
// core file with NO IMPORT to give them away - a core could open a socket
// and spawn a child without naming one word a source scan looks for. The
// archive's own list of what it needs from outside is the half that cannot
// be talked around, so the list is read for these too.
let PLATFORMSYMBOLS: Set<String> = [
  "socket", "connect", "bind", "listen", "accept", "accept4",
  "getaddrinfo", "gethostbyname", "gethostbyname2",
  "posix_spawn", "posix_spawnp", "fork", "vfork",
  "execv", "execve", "execvp", "execl", "execlp", "popen", "system",
  "dlopen", "dlsym",
]

/// The name of each symbol `nm -u` printed: "                 U socket"
/// is one field once the padding is gone. An EXACT name, because these are
/// C symbols and a substring test on them would fire on any mangled swift
/// symbol that happened to spell `system` or `connect` inside itself.
func neededby(_ out: String) -> Set<String> {
  return Set(out.components(separatedBy: "\n").compactMap {
    $0.split(separator: " ").last.map(String.init)
  })
}

// ...and what the ARTIFACT says, which is the claim itself rather than a
// proxy for it. A static archive records every symbol it needs from
// outside; the core's list holds no URLSession, no Process and nothing
// from the plugins module.
func thecorearchivelinksnoplugin() throws {
  let (ok, out) = try run(["nm", "-u", "build/libSekreto.a"])
  try truth(ok, "nm: \(out)")

  for symbol in out.components(separatedBy: "\n") {
    for word in ["URLSession", "SekretoPlugins", "sha256", "hmacsha256", "10FoundationP7ProcessC"]
    where symbol.contains(word) {
      throw fail("the core archive needs \(word): \(symbol)")
    }
  }

  let needed = neededby(out)

  // The control for the read itself: the core needs libc for memory, so a
  // list with none of these in it is a list that was not parsed, and an
  // empty intersection below would mean nothing.
  try truth(
    !needed.intersection(["malloc", "free", "memcpy", "memset"]).isEmpty,
    "no libc name came out of nm - the symbol read has no teeth")

  let reached = needed.intersection(PLATFORMSYMBOLS).sorted()

  try truth(
    reached.isEmpty,
    "the core archive needs \(reached.joined(separator: ", ")) - a socket or a child process")

  // ...and the same read of the plugins archive finds the socket, which is
  // what makes the first half a measurement rather than a tautology.
  let (okp, outp) = try run(["nm", "-u", "build/libSekretoPlugins.a"])
  try truth(okp, "nm: \(outp)")
  try truth(outp.contains("URLSession"), "the plugins archive has no socket in it")
}

// ONE PLUGIN NEEDS ONLY ITSELF. A swift module is compiled whole, so a
// plugin file that reached into a neighbour would still build as part of
// SekretoPlugins with no import to give it away. The check is to build it
// the way a lean consumer would - beside the shared helpers and nothing
// else - and the negative control is what gives that teeth: the aws plugin
// needs its signing, and compiling it without Sigv4.swift must FAIL.
func onepluginneedsonlyitself() throws {
  let swiftc = ProcessInfo.processInfo.environment["SEKRETO_SWIFTC"] ?? "swiftc"

  func compile(_ files: [String]) throws -> (Bool, String) {
    return try run(
      [swiftc, "-I", "build", "-emit-module", "-emit-library", "-static",
       "-module-name", "SekretoPlugins",
       "-emit-module-path", "build/one.swiftmodule", "-o", "build/libone.a"] + files)
  }

  let (lean, leanout) = try compile(
    ["plugins/Hashicorp.swift", "plugins/Httpjson.swift"])
  try truth(lean, "hashicorp does not build on its own: \(leanout)")

  let (partial, _) = try compile(["plugins/Aws.swift", "plugins/Httpjson.swift"])
  try truth(!partial, "aws built without its signing - the check has no teeth")
}

// ---------------------------------------------------------- the runner

func main() -> Int32 {
  let args = Array(CommandLine.arguments.dropFirst())
  if !args.isEmpty { ONLY = args[0] }

  testcase("fullset", thefullsetholdseverykind)
  testcase("everykind", everykindbuildsfromaspec)
  testcase("cli", theclipassesthefullset)
  testcase("builtinsalone", builtinsneednoplugin)
  testcase("oneplugin", onepluginisenoughforachainthatnamesonlyit)
  testcase("unknownkind", akindthatwasnotpassedinisrefusednamingthefix)
  testcase("repeatedstore", arepeatedstorenamekeepsthestoreandnumberstheinstance)
  testcase("storename", astorenamemustbeavalidtag)
  testcase("sekretoerror", asekretoerrorthrownindefinecomesbackoutasitself)
  testcase("kvasgiven", akvthatisnoversionisrefused)
  testcase("kvinfinite", aninfinitekvisnoversion)
  testcase("nullvalue", anullvalueinadocumentisamiss)
  testcase("othererror", anyothererrorthrownindefineisthehostsreportofit)
  testcase("customkind", acustomkindisoneproviderplugincall)
  testcase("replacebuiltin", apluginmayreplaceabuiltinkind)
  testcase("liveprovider", aliveproviderjoinsthechain)
  testcase("notaplugin", adefinitionthatisnotaproviderpluginisrefused)
  testcase("close", closetearsthechaindownandkeepsredaction)
  testcase("fullsetinert", thefullsetisinert)
  testcase("specroundtrip", everyspecfieldsurvivestheroundtrip)
  testcase("surrogates", asurrogatepairisonecharacter)
  testcase("readerscalars", thereadergoesbyscalar)
  testcase("readergrammar", thereadertakesjsonsgrammar)
  testcase("readertexts", atextisreadasjsonparsereadsit)
  testcase("lineend", afilestoredropsonelineend)
  testcase("unreachedstore", astorethatcannotbereachedfails)
  testcase("corebuild", thecoreisbuiltfromsrcalone)
  testcase("coresource", thecorenamesnopluginandreachesnoplatform)
  testcase("corearchive", thecorearchivelinksnoplugin)
  testcase("leanplugin", onepluginneedsonlyitself)

  print("\n\(passcount) passed, \(failcount) failed")

  return 0 == failcount ? 0 : 1
}

exit(main())
