//! The HashiCorp Vault provider, as a voxgig/plugin definition.
//!
//! It is a plugin because it opens a socket: the core reads at most a
//! local file. Depend on this crate to put `hashicorp` in a chain, and on
//! nothing else you do not configure.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::rc::Rc;
use std::time::Instant;

use voxgig_plugin::catalog::Definition;
use voxgig_sekreto::{
    checkaddr, providerplugin, vaultref, Answer, AuthSpec, Provider, ProviderSpec, Refuse,
    SekretoError,
};
use voxgig_sekreto_httpjson::json::{self, Json};
use voxgig_sekreto_httpjson::{
    expiryseconds, fetchjson, headerrefs, renewdue, renewtime, textat, trimslash,
};

#[derive(Default)]
pub struct HashicorpProvider {
    pub addr: String,
    pub token: String,
    pub mount: String,
    /// KV engine version, 1 or 2.
    pub kv: u32,
    pub vaultnamespace: String,
    pub auth: Option<AuthSpec>,
    // The working token: a configured token is kept forever, a logged-in
    // token is renewed shortly before its lease runs out - a long-running
    // process must not keep presenting a token the vault already expired.
    livetoken: RefCell<Option<String>>,
    renewat: RefCell<Option<Instant>>,
    pub refuse: Option<Refuse>,
}

impl HashicorpProvider {
    fn baseheaders(&self) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        if !self.vaultnamespace.is_empty() {
            headers.push((
                "X-Vault-Namespace".to_string(),
                self.vaultnamespace.clone(),
            ));
        }
        headers
    }

    fn login(&self) -> Answer<String> {
        let auth = match &self.auth {
            Some(auth) => auth,
            None => {
                return Err(SekretoError::new(
                    "sekreto: hashicorp: no token and no auth method",
                ))
            }
        };

        let mount = if auth.mount.is_empty() {
            &auth.method
        } else {
            &auth.mount
        };
        let url = format!(
            "{}/v1/auth/{}/login",
            trimslash(&self.addr),
            mount
        );

        let body = match auth.method.as_str() {
            "kubernetes" => {
                let jwt = match &auth.jwt {
                    Some(jwt) => jwt.clone(),
                    None => {
                        let file = if auth.jwtfile.is_empty() {
                            "/var/run/secrets/kubernetes.io/serviceaccount/token"
                        } else {
                            &auth.jwtfile
                        };
                        fs::read(file)
                            .map(|raw| String::from_utf8_lossy(&raw).trim().to_string())
                            .map_err(|_| {
                                SekretoError::new(format!(
                                    "sekreto: hashicorp: cannot read jwt file {}",
                                    file
                                ))
                            })?
                    }
                };
                Json::Map(BTreeMap::from([
                    ("role".to_string(), Json::Str(auth.role.clone())),
                    ("jwt".to_string(), Json::Str(jwt)),
                ]))
            }
            "approle" => Json::Map(BTreeMap::from([
                ("role_id".to_string(), Json::Str(auth.roleid.clone())),
                ("secret_id".to_string(), Json::Str(auth.secretid.clone())),
            ])),
            _ => {
                return Err(SekretoError::new(format!(
                    "sekreto: hashicorp: unknown auth method: {}",
                    auth.method
                )))
            }
        };

        let headers = self.baseheaders();
        let response = fetchjson(
            "POST",
            &url,
            &headerrefs(&headers),
            Some(&json::stringify(&body)),
            self.refuse.as_ref(),
        )?;

        let got = textat(&response.body, &["auth", "client_token"]).unwrap_or_default();

        if 200 != response.status || got.is_empty() {
            return Err(SekretoError::new(format!(
                "sekreto: hashicorp login failed: {}: {}",
                response.status, url
            )));
        }

        let lease = expiryseconds(&response.body, &["auth", "lease_duration"]);
        *self.renewat.borrow_mut() = renewtime(lease);

        Ok(got)
    }
}

impl Provider for HashicorpProvider {
    fn lookup(&self, name: &str) -> Answer<Option<String>> {
        checkaddr(&self.addr)?;

        if self.livetoken.borrow().is_none() || renewdue(&self.renewat) {
            let token = if self.token.is_empty() {
                self.login()?
            } else {
                self.token.clone()
            };
            *self.livetoken.borrow_mut() = Some(token);
        }
        let livetoken = self.livetoken.borrow().clone().unwrap_or_default();

        let reference = vaultref(name)?;
        let base = format!("{}/v1/{}", trimslash(&self.addr), self.mount);
        let url = if 1 == self.kv {
            format!("{}/{}", base, reference.path)
        } else {
            format!("{}/data/{}", base, reference.path)
        };

        let mut headers = self.baseheaders();
        headers.push(("X-Vault-Token".to_string(), livetoken));

        let response = fetchjson("GET", &url, &headerrefs(&headers), None, self.refuse.as_ref())?;

        if 404 == response.status {
            return Ok(None);
        }

        if 200 != response.status {
            return Err(SekretoError::new(format!(
                "sekreto: hashicorp error: {}: {}",
                response.status, url
            )));
        }

        if 1 == self.kv {
            return Ok(textat(&response.body, &["data", reference.field.as_str()]));
        }
        Ok(textat(
            &response.body,
            &["data", "data", reference.field.as_str()],
        ))
    }

    fn describe(&self) -> String {
        format!("hashicorp:{}/{}", self.addr, self.mount)
    }
}

/// The version a spec names. None given is version 2, as are JavaScript's
/// other falsy values. Any other kv is the number 1 or the number 2, or it
/// is refused: a typo must not quietly behave as v2. A document's kv is
/// judged as written, from its JSON, which says what the u32 beside it
/// cannot: that it was "1", 1.5 or true.
fn kvof(spec: &ProviderSpec) -> Result<u32, SekretoError> {
    let refused = |text: String| {
        SekretoError::new(format!(
            "sekreto: hashicorp: unsupported kv version: {}",
            text
        ))
    };

    if spec.kvjson.is_empty() {
        return match spec.kv {
            0 => Ok(2),
            1 | 2 => Ok(spec.kv),
            other => Err(refused(other.to_string())),
        };
    }

    match json::parse(&spec.kvjson) {
        Some(Json::Null) | Some(Json::Bool(false)) => Ok(2),
        Some(Json::Str(text)) if text.is_empty() => Ok(2),
        Some(Json::Num(num)) if 0.0 == num => Ok(2),
        Some(Json::Num(num)) if 1.0 == num || 2.0 == num => Ok(num as u32),
        Some(given) => Err(refused(given.text())),
        None => Err(refused(spec.kvjson.clone())),
    }
}

/// The `hashicorp` kind, as a plugin definition.
pub fn plugin() -> Definition {
    providerplugin("hashicorp", |spec| {
        let kv = kvof(spec)?;

        Ok(Rc::new(HashicorpProvider {
            refuse: spec.refuse.clone(),
            addr: spec.addr.clone(),
            token: spec.token.clone(),
            mount: if spec.mount.is_empty() {
                "secret".to_string()
            } else {
                spec.mount.clone()
            },
            kv,
            vaultnamespace: spec.vaultnamespace.clone(),
            auth: spec.auth.clone(),
            ..Default::default()
        }) as Rc<dyn Provider>)
    })
}
