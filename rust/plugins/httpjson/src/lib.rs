
pub mod http;
pub mod json;

use std::cell::RefCell;
use std::env;
use std::time::{Duration, Instant};

use voxgig_sekreto::{Answer, Refuse, SekretoError};

pub use crate::json::Json;

pub fn trimslash(addr: &str) -> &str {
    addr.strip_suffix('/').unwrap_or(addr)
}

pub fn firstof(config: &str, envnames: &[&str]) -> String {
    if !config.is_empty() {
        return config.to_string();
    }

    for name in envnames {
        if let Some(value) = env::var_os(name) {
            if !value.is_empty() {
                return value.to_string_lossy().into_owned();
            }
        }
    }

    String::new()
}

pub fn headerrefs(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

pub struct JsonResponse {
    pub status: u16,
    pub body: Option<Json>,
}

/// One JSON round-trip. Network failure is always an error - an
/// unreachable store is a store that could not answer.
/// `refuse` is asked first; its error is answered as it is, before
/// anything is opened.
pub fn fetchjson(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    refuse: Option<&Refuse>,
) -> Answer<JsonResponse> {
    if let Some(refuse) = refuse {
        refuse(method, url)?;
    }

    let response = crate::http::request(method, url, headers, body)?;

    let parsed = crate::json::parse(&response.body);

    if 200 == response.status && parsed.is_none() {
        return Err(SekretoError::new(format!(
            "sekreto: malformed response from {}",
            url.split('?').next().unwrap_or(url)
        )));
    }

    Ok(JsonResponse {
        status: response.status,
        body: parsed,
    })
}

/// When a token obtained by a login should be renewed: shortly before
/// the expiry the login response named, or never (None) when it named
/// none - a store that does not say when a token dies cannot have it
/// renewed on a guess.
pub fn renewtime(seconds: f64) -> Option<Instant> {
    if 0.0 < seconds && seconds.is_finite() {
        let bounded = (seconds - 60.0).max(1.0).min(3_153_600_000.0);
        Some(Instant::now() + Duration::from_secs_f64(bounded))
    } else {
        None
    }
}

/// JavaScript's white space, which Number() trims. U+FEFF is in it, and
/// U+0085 is not. The port's own tool reads VAULT_KV with it.
#[doc(hidden)]
pub fn jsspace(ch: char) -> bool {
    matches!(
        ch,
        '\t'..='\r'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

fn isdecimal(literal: &str) -> bool {
    let bytes = literal.as_bytes();
    let run = |from: usize| {
        from + bytes[from..].iter().take_while(|byte| byte.is_ascii_digit()).count()
    };

    let mut at = run(0);
    let mut digits = at;
    if Some(&b'.') == bytes.get(at) {
        let end = run(at + 1);
        digits += end - (at + 1);
        at = end;
    }

    if 0 == digits {
        return false;
    }

    if matches!(bytes.get(at), Some(b'e' | b'E')) {
        let from = at + 1 + usize::from(matches!(bytes.get(at + 1), Some(b'+' | b'-')));
        at = run(from);
        if at == from {
            return false;
        }
    }

    at == bytes.len()
}

// Rounded once: the leading bits a u64 holds, with one more that says
// whether any bit after them was set, times a power of two.
fn radixed(digits: &str, bits: u32) -> f64 {
    let mut kept: u64 = 0;
    let mut dropped: i32 = 0;
    let mut sticky = false;

    for ch in digits.chars() {
        let digit = match ch.to_digit(1 << bits) {
            Some(digit) => digit,
            None => return f64::NAN,
        };

        for bit in (0..bits).rev() {
            let set = 1 == (digit >> bit) & 1;
            if 0 == kept >> 63 {
                kept = (kept << 1) | u64::from(set);
            } else {
                dropped = dropped.saturating_add(1);
                sticky |= set;
            }
        }
    }

    (kept | u64::from(sticky)) as f64 * 2f64.powi(dropped)
}

/// Text as the canonical's Number() reads it: NaN where it is no number
/// there.
pub fn textnumber(text: &str) -> f64 {
    let literal = text.trim_matches(jsspace);
    if literal.is_empty() {
        return 0.0;
    }

    let bits = match literal.as_bytes() {
        [b'0', b'x' | b'X', _, ..] => 4,
        [b'0', b'o' | b'O', _, ..] => 3,
        [b'0', b'b' | b'B', _, ..] => 1,
        _ => 0,
    };
    if 0 != bits {
        return radixed(&literal[2..], bits);
    }

    let (sign, rest) = match literal.as_bytes()[0] {
        b'-' => (-1.0, &literal[1..]),
        b'+' => (1.0, &literal[1..]),
        _ => (1.0, literal),
    };

    if "Infinity" == rest {
        return sign * f64::INFINITY;
    }

    if !isdecimal(rest) {
        return f64::NAN;
    }

    sign * rest.parse::<f64>().unwrap_or(f64::NAN)
}

/// An expiry in seconds: a JSON number, or a string as Azure IMDS sends
/// it, read as the canonical's Number() reads it.
pub fn expiryseconds(body: &Option<Json>, path: &[&str]) -> f64 {
    let mut at = match body {
        Some(value) => value,
        None => return 0.0,
    };

    for key in path {
        at = match at.get(key) {
            Some(value) => value,
            None => return 0.0,
        };
    }

    match at {
        Json::Num(value) => *value,
        Json::Str(text) => textnumber(text),
        _ => 0.0,
    }
}

pub fn renewdue(renewat: &RefCell<Option<Instant>>) -> bool {
    renewat.borrow().map_or(false, |at| Instant::now() >= at)
}

pub fn textat(body: &Option<Json>, path: &[&str]) -> Option<String> {
    let mut at = body.as_ref()?;

    for key in path {
        at = at.get(key)?;
    }

    if matches!(at, Json::Null) {
        return None;
    }

    Some(at.text())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Instant;

    use super::{expiryseconds, renewtime, textnumber, Json};

    // Each row is a text and the seconds from now to its renew time in the
    // canonical port: never, a count, or 1e30 for a time past any process.
    const EXPIRIES: [(&str, &str, &str); 65] = [
        ("plain", "3600", "3540"),
        ("spaces", " 3600 ", "3540"),
        ("tabnl", "\t3600\n", "3540"),
        ("lead-nbsp", "\u{a0}3600", "3540"),
        ("trail-ideosp", "3600\u{3000}", "3540"),
        ("lead-feff", "\u{feff}3600", "3540"),
        ("lead-ls", "\u{2028}3600", "3540"),
        ("lead-nel", "\u{85}3600", "never"),
        ("trail-nel", "3600\u{85}", "never"),
        ("lead-zwsp", "\u{200b}3600", "never"),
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
        ("arabic-digits", "\u{661}\u{660}\u{660}\u{660}", "never"),
        ("fullwidth-digits", "\u{ff11}\u{ff10}\u{ff10}\u{ff10}", "never"),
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
        ("null-text", "null", "never"),
    ];

    fn lead(value: Json) -> String {
        let body = Some(Json::Map(BTreeMap::from([("expires_in".to_string(), value)])));
        let at = match renewtime(expiryseconds(&body, &["expires_in"])) {
            Some(at) => at,
            None => return "never".to_string(),
        };

        match at.checked_duration_since(Instant::now()) {
            None => "past".to_string(),
            Some(ahead) if 1e9 <= ahead.as_secs_f64() => "1e30".to_string(),
            Some(ahead) => format!("{}", ahead.as_secs_f64().round()),
        }
    }

    #[test]
    fn an_expiry_is_read_as_number_reads_it() {
        let nines = "9".repeat(1000);
        let zeros = "0".repeat(1000);
        let mut rows: Vec<(String, Json, &str)> = EXPIRIES
            .iter()
            .map(|(label, text, wanted)| (label.to_string(), Json::Str(text.to_string()), *wanted))
            .collect();

        // The canonical's clock is past its range at the largest double,
        // where this port's wait is held, so either answer stands there.
        let numbers = [
            ("num-3600", 3600.0, "3540"),
            ("num-1.5", 1.5, "1"),
            ("num-1e30", 1e30, "1e30"),
            ("num-0", 0.0, "never"),
            ("num-neg", -5.0, "never"),
            ("num-inf", f64::INFINITY, "never"),
            ("num-neginf", f64::NEG_INFINITY, "never"),
            ("num-nan", f64::NAN, "never"),
            ("num-negzero", -0.0, "never"),
            ("num-max", f64::MAX, "never|1e30"),
            ("num-least", 5e-324, "1"),
            ("num-u64", u64::MAX as f64, "1e30"),
            ("num-i64", i64::MAX as f64, "1e30"),
            ("num-past-u64", 1.9e19, "1e30"),
        ];
        for (label, number, wanted) in numbers {
            rows.push((label.to_string(), Json::Num(number), wanted));
        }

        let edges = [
            ("a thousand digits", nines.clone(), "never"),
            ("a thousand digits below zero", format!("-{}", nines), "never"),
            ("a thousand hex digits", format!("0x{}", "f".repeat(1000)), "never"),
            ("256 hex digits", format!("0x{}", "f".repeat(256)), "never"),
            ("255 hex digits", format!("0x{}", "f".repeat(255)), "never|1e30"),
            ("an exponent of a thousand digits", format!("1e{}", nines), "never"),
            ("an exponent of a thousand digits below zero", format!("1e-{}", nines), "never"),
            ("a thousand zeros after the point", format!("0.{}36e1004", zeros), "3540"),
            ("a thousand zeros before it", format!("36{}e-998", zeros), "3540"),
            ("the largest double", "1.7976931348623157e308".to_string(), "never|1e30"),
            ("past the largest double", "1.7976931348623159e308".to_string(), "never"),
            ("the least double", "4.9e-324".to_string(), "1"),
            ("below the least double", "2e-324".to_string(), "never"),
        ];
        for (label, text, wanted) in edges {
            rows.push((label.to_string(), Json::Str(text), wanted));
        }

        let apart: Vec<String> = rows
            .into_iter()
            .filter_map(|(label, value, wanted)| {
                let got = lead(value);
                let agrees = wanted.split('|').any(|one| one == got);
                (!agrees).then(|| format!("{}: {}, not {}", label, wanted, got))
            })
            .collect();

        assert_eq!(apart, Vec::<String>::new());
    }

    #[test]
    fn a_literal_in_another_radix_is_rounded_once() {
        let rows = [
            ("0x1fffffffffffff", 0x433fffffffffffff_u64),
            ("0x20000000000001", 0x4340000000000000),
            ("0x20000000000003", 0x4340000000000002),
            ("0x3fffffffffffff", 0x4350000000000000),
            ("0x8000000000000400", 0x43e0000000000000),
            ("0x8000000000000401", 0x43e0000000000001),
            ("0x800000000000040000000000", 0x45e0000000000000),
            ("0x800000000000040000000001", 0x45e0000000000001),
            ("0o400000000000000001", 0x4340000000000000),
            ("0o400000000000000003", 0x4340000000000002),
        ];
        for (text, bits) in rows {
            assert_eq!(textnumber(text).to_bits(), bits, "{}", text);
        }

        let built = [
            (format!("0x{}", "f".repeat(255)), f64::from_bits(0x7fb0000000000000)),
            (format!("0x{}", "f".repeat(256)), f64::INFINITY),
            (format!("0x{}10", "0".repeat(300)), 16.0),
            (format!("0xfffffffffffff8{}", "0".repeat(242)), f64::MAX),
            (format!("0xfffffffffffffc{}", "0".repeat(242)), f64::INFINITY),
            (format!("0b{}", "1".repeat(1024)), f64::INFINITY),
        ];
        for (text, wanted) in built {
            assert_eq!(textnumber(&text), wanted, "{}", text);
        }

        for text in ["0x", "0x-1", "-0x10", "+0x10", "0x1g", "0b102", "0o8", "0x\u{ff11}"] {
            assert!(textnumber(text).is_nan(), "{}", text);
        }
    }
}
