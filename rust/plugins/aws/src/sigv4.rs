
use std::collections::BTreeMap;

use crate::crypto;
use voxgig_sekreto::addr::splitaddr;
use voxgig_sekreto::{Answer, SekretoError};

/// One request to sign. Absent optional fields are empty strings.
#[derive(Clone, Debug, Default)]
pub struct Sigv4Input {
    pub method: String,
    /// Full request URL; the host, path and query are signed.
    pub url: String,
    /// Extra headers to sign, e.g. content-type and x-amz-target.
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub service: String,
    pub region: String,
    pub keyid: String,
    pub secret: String,
    /// STS session token; signed as x-amz-security-token when non-empty.
    pub session: String,
    pub datetime: String,
}

/// The headers to attach to the request: authorization, x-amz-date, and
/// x-amz-security-token when a session token was given.
pub type Sigv4Output = BTreeMap<String, String>;

/// RFC 3986 escaping, which is stricter than the usual form-encoding: AWS
/// wants `!`, `'`, `(`, `)` and `*` escaped too, so only the unreserved
/// characters survive.
fn uriescape(bytes: &[u8]) -> String {
    let mut out = String::new();

    for byte in bytes {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }

    out
}

/// Undo percent-encoding: the canonical form re-escapes from a clean slate,
/// so what arrived encoded must not be encoded twice. `None` is a malformed
/// escape, or bytes that are not UTF-8.
fn percentdecode(text: &str) -> Option<String> {
    let digit = |byte: u8| (byte as char).to_digit(16);
    let mut out = Vec::new();
    let mut bytes = text.bytes();

    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'%' => (16 * digit(bytes.next()?)? + digit(bytes.next()?)?) as u8,
            _ => byte,
        });
    }

    String::from_utf8(out).ok()
}

/// The canonical query string: each pair RFC 3986-escaped, sorted by
/// escaped key then escaped value.
fn canonicalquery(query: &str) -> Option<String> {
    if query.is_empty() {
        return Some(String::new());
    }

    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .map(|pair| {
            let (key, value) = match pair.find('=') {
                Some(at) => (&pair[..at], &pair[at + 1..]),
                None => (pair, ""),
            };
            Some((
                uriescape(percentdecode(key)?.as_bytes()),
                uriescape(percentdecode(value)?.as_bytes()),
            ))
        })
        .collect::<Option<_>>()?;

    pairs.sort();

    let parts: Vec<String> = pairs
        .iter()
        .map(|(key, value)| format!("{}={}", key, value))
        .collect();

    Some(parts.join("&"))
}

fn cutaddr(addr: &str) -> (&str, &str, &str) {
    let mark = addr.find("://").map_or(0, |at| at + 3);
    let stop = addr[mark..]
        .find(['/', '?', '#'])
        .map_or(addr.len(), |at| mark + at);

    (&addr[..mark], &addr[mark..stop], &addr[stop..])
}

/// The address with its host as it is signed: in lower case, the port a
/// plain number, and the scheme's own left out.
pub(crate) fn plainaddr(addr: &str) -> Answer<String> {
    let (scheme, authority, rest) = cutaddr(addr);
    let scheme = scheme.to_ascii_lowercase();
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let path = rest.split('?').next().unwrap_or(rest);

    let (host, port) = splitaddr(&format!("{}{}{}", scheme, authority, path))?;
    let own = if "https://" == scheme { 443 } else { 80 };

    Ok(if own == port {
        format!("{}{}{}", scheme, host, rest)
    } else {
        format!("{}{}:{}{}", scheme, host, port, rest)
    })
}

/// Sign one request. Returns the headers to attach.
pub fn sigv4(input: &Sigv4Input) -> Answer<Sigv4Output> {
    let addr = plainaddr(&input.url)?;
    let (_, host, rest) = cutaddr(&addr);
    let rest = rest.split('#').next().unwrap_or(rest);
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let path = if path.is_empty() { "/" } else { path };
    let query = canonicalquery(query).ok_or_else(|| {
        SekretoError::new("sekreto: sigv4: malformed escape in the query")
    })?;

    let date = input.datetime.get(..8).unwrap_or(&input.datetime);

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for (key, value) in &input.headers {
        headers.insert(
            key.to_lowercase(),
            value.split_whitespace().collect::<Vec<&str>>().join(" "),
        );
    }
    headers.insert("host".to_string(), host.to_string());
    headers.insert("x-amz-date".to_string(), input.datetime.clone());
    if !input.session.is_empty() {
        headers.insert("x-amz-security-token".to_string(), input.session.clone());
    }

    let canonicalheaders: String = headers
        .iter()
        .map(|(name, value)| format!("{}:{}\n", name, value))
        .collect();
    let signedheaders = headers.keys().cloned().collect::<Vec<String>>().join(";");

    let canonicalrequest = [
        input.method.to_uppercase(),
        path.to_string(),
        query,
        canonicalheaders,
        signedheaders.clone(),
        crypto::sha256hex(input.body.as_bytes()),
    ]
    .join("\n");

    let scope = format!("{}/{}/{}/aws4_request", date, input.region, input.service);

    let stringtosign = [
        "AWS4-HMAC-SHA256".to_string(),
        input.datetime.clone(),
        scope.clone(),
        crypto::sha256hex(canonicalrequest.as_bytes()),
    ]
    .join("\n");

    let kdate = crypto::hmac(format!("AWS4{}", input.secret).as_bytes(), date.as_bytes());
    let kregion = crypto::hmac(&kdate, input.region.as_bytes());
    let kservice = crypto::hmac(&kregion, input.service.as_bytes());
    let ksigning = crypto::hmac(&kservice, b"aws4_request");
    let signature = crypto::hex(&crypto::hmac(&ksigning, stringtosign.as_bytes()));

    let mut out = Sigv4Output::new();
    out.insert(
        "authorization".to_string(),
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            input.keyid, scope, signedheaders, signature
        ),
    );
    out.insert("x-amz-date".to_string(), input.datetime.clone());

    if !input.session.is_empty() {
        out.insert("x-amz-security-token".to_string(), input.session.clone());
    }

    Ok(out)
}
