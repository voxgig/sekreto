#include "Hashicorp.hpp"

#include "Httpjson.hpp"
#include "Providers.hpp"
#include "Sekreto.hpp"

namespace sekreto {

namespace {

// ------------------------------------------------------------- hashicorp

// The version a spec names. None given is 2, as are JavaScript's other
// falsy values, and of the rest the numbers 1 and 2 alone are versions.
// What a document wrote is judged as written, from its JSON: the int
// beside it cannot say that a kv was "1", 1.5 or true.
//
// A version typo like kv: 3 must not quietly behave as v2 and turn its
// 404s into misses; there is nothing safe to assume it meant.
int kvof(const ProviderSpec& spec) {
  const std::string refused = "sekreto: hashicorp: unsupported kv version: ";

  if (spec.kvjson.empty()) {
    int kv = spec.kv.value_or(0);
    if (0 == kv) return 2;
    if (1 == kv || 2 == kv) return kv;
    throw SekretoError(refused + std::to_string(kv));
  }

  Json given;
  if (!Json::parse(spec.kvjson, given)) throw SekretoError(refused + spec.kvjson);

  double num = given.isnum() ? given.numval : -1;

  if (given.isnull() || (given.isbool() && !given.boolval) ||
      (given.isstr() && given.strval.empty()) || 0 == num) {
    return 2;
  }

  if (1 == num || 2 == num) return static_cast<int>(num);

  std::string text;
  if (!given.text(text) || given.isarr() || given.isobj()) text = Json::stringify(given);

  throw SekretoError(refused + text);
}

/// HashiCorp Vault.
///
/// KV v2 (the default): `api.token` reads `{addr}/v1/{mount}/data/api` and
/// takes the `token` field of `data.data`. KV v1 reads
/// `{addr}/v1/{mount}/api` and takes the field of `data`. A 404 means "not
/// here" - a miss - so a vault can sit in a chain with fallbacks.
///
/// A Vault Enterprise namespace rides X-Vault-Namespace, on logins as well
/// as reads. Instead of being handed a token the provider can log in:
/// Kubernetes auth or AppRole. A failed login is an error, never a miss.
class HashicorpProvider : public Provider {
 public:
  HashicorpProvider(const std::string& addr, const std::string& token,
                    const std::string& mount, int kv,
                    const std::string& vaultnamespace, const std::optional<AuthSpec>& auth,
                    const Refuse& refuse)
      : addr_(addr),
        mount_(first(mount, "secret")),
        kv_(kv),
        vaultnamespace_(vaultnamespace),
        auth_(auth),
        refuse_(refuse) {
    if (!token.empty()) livetoken_ = token;
  }

  std::optional<std::string> lookup(const std::string& name) override {
    checkaddr(addr_);

    if (!livetoken_.has_value() || nowms() >= renewat_) {
      livetoken_ = login();
    }

    VaultRef ref = vaultref(name);
    std::string base = trimslash(addr_) + "/v1/" + mount_;
    std::string url = (1 == kv_) ? base + "/" + ref.path : base + "/data/" + ref.path;

    Ordered headers = baseheaders();
    headers.set("X-Vault-Token", livetoken_.value_or(""));

    Answer res = fetchjson("GET", url, headers, std::nullopt, refuse_);

    // A 404 is this vault saying it does not hold the secret, so the chain
    // carries on. Anything else it refuses is a store that could not
    // answer.
    if (404 == res.status) return std::nullopt;

    if (200 != res.status) {
      throw SekretoError("sekreto: hashicorp error: " + std::to_string(res.status) + ": " + url);
    }

    Json data = (1 == kv_) ? res.body.get("data") : res.body.get("data").get("data");

    return textof(data.get(ref.field));
  }

  std::string describe() const override { return "hashicorp:" + addr_ + "/" + mount_; }

 private:
  Ordered baseheaders() const {
    Ordered out;
    if (!vaultnamespace_.empty()) out.set("X-Vault-Namespace", vaultnamespace_);
    return out;
  }

  std::string login() {
    if (!auth_.has_value()) {
      throw SekretoError("sekreto: hashicorp: no token and no auth method");
    }

    const AuthSpec& use = auth_.value();
    std::string url = trimslash(addr_) + "/v1/auth/" + first(use.mount, use.method) + "/login";

    Json payload;

    if ("kubernetes" == use.method) {
      std::string jwt = use.jwt;

      if (jwt.empty()) {
        std::string file =
            first(use.jwtfile, "/var/run/secrets/kubernetes.io/serviceaccount/token");

        Readout got = readfile(file);
        if (Readstate::Text != got.state) {
          throw SekretoError("sekreto: hashicorp: cannot read jwt file " + file);
        }

        jwt = trimtext(got.text);
      }

      payload = Json::obj({{"role", Json::str(use.role)}, {"jwt", Json::str(jwt)}});
    } else if ("approle" == use.method) {
      payload = Json::obj({{"role_id", Json::str(use.roleid)},
                           {"secret_id", Json::str(use.secretid)}});
    } else {
      throw SekretoError("sekreto: hashicorp: unknown auth method: " + use.method);
    }

    Answer res = fetchjson("POST", url, baseheaders(), Json::stringify(payload), refuse_);

    std::optional<std::string> got = textof(res.body.get("auth").get("client_token"));

    if (200 != res.status || !got.has_value() || got.value().empty()) {
      throw SekretoError("sekreto: hashicorp login failed: " + std::to_string(res.status) +
                         ": " + url);
    }

    renewat_ = renewtime(res.body.get("auth").get("lease_duration"));

    return got.value();
  }

  std::string addr_;
  std::string mount_;
  int kv_;
  std::string vaultnamespace_;
  std::optional<AuthSpec> auth_;
  Refuse refuse_;

  // The working token: a configured token is kept forever, a logged-in one
  // is renewed shortly before its lease runs out.
  std::optional<std::string> livetoken_;
  double renewat_ = NEVER;
};

}  // namespace

Definition hashicorp() {
  return providerplugin("hashicorp", [](const ProviderSpec& spec) -> std::shared_ptr<Provider> {
    return std::make_shared<HashicorpProvider>(spec.addr, spec.token, spec.mount, kvof(spec),
                                                 spec.vaultnamespace, spec.auth, spec.refuse);
  });
}

}  // namespace sekreto
