// The `hashicorp` provider kind: HashiCorp Vault over its HTTP API.
//
// A plugin, not a built-in: it opens a socket. Import it and hand it to
// the Sekreto that needs it -
//
//     try makesekreto(chain, plugins: [hashicorp])
//
// A port of typescript/plugins/hashicorp.ts, which is canonical.

import Foundation

import Sekreto

// SCOPED imports: plugin exports a `Json` of its own, and the only names
// this file wants from it are `Definition` and a spec's `Value`.
import struct VoxgigPlugin.Definition
import enum VoxgigPlugin.Value

/// HashiCorp Vault.
///
/// KV v2 (the default): `api.token` reads `{addr}/v1/{mount}/data/api` and
/// takes the `token` field of `data.data`. KV v1 (`kv: 1`) reads
/// `{addr}/v1/{mount}/api` and takes the field of `data`. A 404 means "not
/// here" - a miss - so a vault can sit in a chain with fallbacks.
///
/// A Vault Enterprise namespace rides the X-Vault-Namespace header, on
/// logins as well as reads.
///
/// Instead of being handed a token, the provider can log in: Kubernetes
/// auth (the pod's service-account JWT, from its conventional path) or
/// AppRole. A failed login is an error, never a miss - it means this store
/// could not answer at all.
public final class HashicorpProvider: Provider {

  private let addr: String
  private let mount: String
  private let kv: Int
  private let vaultnamespace: String?
  private let auth: AuthSpec?
  private let refuse: Refuse?

  // The working token: a configured token is kept forever, a logged-in
  // token is renewed shortly before its lease runs out - a long-running
  // process must not keep presenting a token the vault already expired.
  private var livetoken: String?
  private var renewat: Double = Double.greatestFiniteMagnitude

  public init(
    addr: String,
    token: String? = nil,
    mount: String? = nil,
    kv: Int? = nil,
    vaultnamespace: String? = nil,
    auth: AuthSpec? = nil,
    refuse: Refuse? = nil
  ) throws {
    self.addr = addr
    self.mount = first(mount, "secret")
    self.kv = kv ?? 2
    self.vaultnamespace = vaultnamespace
    self.auth = auth
    self.refuse = refuse
    self.livetoken = (token?.isEmpty ?? true) ? nil : token

    // A version typo like kv: 3 must not quietly behave as v2 and turn its
    // 404s into misses; there is nothing safe to assume it meant.
    if 1 != self.kv && 2 != self.kv {
      throw SekretoError("sekreto: hashicorp: unsupported kv version: \(self.kv)")
    }
  }

  private func baseheaders() -> Ordered<String> {
    var out = Ordered<String>()

    if let space = vaultnamespace, !space.isEmpty {
      out["X-Vault-Namespace"] = space
    }

    return out
  }

  private func login() throws -> String {
    guard let use = auth else {
      throw SekretoError("sekreto: hashicorp: no token and no auth method")
    }

    let authmount = first(use.mount, use.method)
    let url = trimslash(addr) + "/v1/auth/" + authmount + "/login"

    var payload: Json

    switch use.method {
    case "kubernetes":
      var jwt = use.jwt ?? ""

      if jwt.isEmpty {
        let file = first(use.jwtfile, "/var/run/secrets/kubernetes.io/serviceaccount/token")

        guard case .text(let body) = readfile(file) else {
          throw SekretoError("sekreto: hashicorp: cannot read jwt file \(file)")
        }

        jwt = body.trimmingCharacters(in: .whitespacesAndNewlines)
      }

      payload = Json.obj([("role", .str(use.role ?? "")), ("jwt", .str(jwt))])

    case "approle":
      payload = Json.obj([
        ("role_id", .str(use.roleid ?? "")),
        ("secret_id", .str(use.secretid ?? "")),
      ])

    default:
      throw SekretoError("sekreto: hashicorp: unknown auth method: \(use.method)")
    }

    let res = try fetchjson("POST", url, baseheaders(), Json.stringify(payload), refuse)

    let got = res.body.dig("auth", "client_token").text

    if 200 != res.status || (got?.isEmpty ?? true) {
      throw SekretoError("sekreto: hashicorp login failed: \(res.status): \(url)")
    }

    renewat = renewtime(res.body.dig("auth", "lease_duration"))

    return got!
  }

  public func lookup(_ name: String) throws -> String? {
    try checkaddr(addr)

    if nil == livetoken || nowms() >= renewat {
      livetoken = try login()
    }

    let ref = try vaultref(name)
    let base = trimslash(addr) + "/v1/" + mount
    let url = 1 == kv ? "\(base)/\(ref.path)" : "\(base)/data/\(ref.path)"

    var headers = baseheaders()
    headers["X-Vault-Token"] = livetoken ?? ""

    let res = try fetchjson("GET", url, headers, nil, refuse)

    // A 404 is this vault saying it does not hold the secret, so the chain
    // carries on. Anything else it refuses is a store that could not
    // answer.
    if 404 == res.status { return nil }

    if 200 != res.status {
      throw SekretoError("sekreto: hashicorp error: \(res.status): \(url)")
    }

    let data = 1 == kv ? res.body.dig("data") : res.body.dig("data", "data")

    return data.dig(ref.field).text
  }

  public func describe() -> String {
    return "hashicorp:\(addr)/\(mount)"
  }
}

/// A spec's `kv` as the Int the provider takes. A fraction, a text or a
/// number past an Int is no version, and no Int either, so each is refused
/// here in the provider's words. JavaScript's falsy values are none given,
/// as in the canonical's `kv || 2`.
func kvof(_ given: Value?) throws -> Int? {
  guard let given = given, !given.isNull else { return nil }

  var text = textof(given)
  switch given {
  case .bool(false), .num(0), .str(""): return nil
  case .num(let num) where num.isNaN: return nil
  case .num(let num) where num.isInfinite: text = 0 < num ? "Infinity" : "-Infinity"
  case .opaque(let held): text = "\(type(of: held))"
  default: break
  }

  if case .num(let num) = given, let whole = Int(exactly: num) { return whole }

  throw SekretoError("sekreto: hashicorp: unsupported kv version: \(text ?? "null")")
}

/// The kind, as a voxgig/plugin definition.
public let hashicorp: Definition = providerplugin("hashicorp") { spec in
  try HashicorpProvider(
    addr: spec.addr ?? "",
    token: spec.token,
    mount: spec.mount,
    kv: try kvof(spec.kv),
    vaultnamespace: spec.vaultnamespace,
    auth: spec.auth,
    refuse: spec.refuse
  )
}
