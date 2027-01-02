
use crate::sekreto::{Answer, SekretoError};

pub fn safeaddr(addr: &str) -> String {
    let mark = match addr.find("://") {
        Some(at) => at,
        None => return addr.to_string(),
    };

    let rest = &addr[mark + 3..];
    let authority = match rest.find(['/', '?', '#']) {
        Some(at) => &rest[..at],
        None => rest,
    };

    match authority.rfind('@') {
        Some(at) => format!("{}[redacted]{}", &addr[..mark + 3], &addr[mark + 3 + at..]),
        None => addr.to_string(),
    }
}


pub fn checkaddr(addr: &str) -> Answer<()> {
    let (host, _) = splitaddr(addr)?;

    if addr.starts_with("https://") {
        return Ok(());
    }

    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]") {
        return Ok(());
    }

    Err(SekretoError::new(format!(
        "sekreto: refusing to send a token in plaintext to {} (use https)",
        safeaddr(addr)
    )))
}

/// The host in lower case, brackets and all, and the port: the scheme's own
/// where the address names none.
pub fn splitaddr(addr: &str) -> Answer<(String, u16)> {
    let scheme = if addr.starts_with("https://") {
        "https://"
    } else if addr.starts_with("http://") {
        "http://"
    } else {
        return Err(SekretoError::new(format!(
            "sekreto: not an http(s) address: {}",
            safeaddr(addr)
        )));
    };

    let rest = &addr[scheme.len()..];
    let authority = match rest.find(['/', '?', '#']) {
        Some(at) => &rest[..at],
        None => rest,
    };

    if authority.contains('@') {
        return Err(SekretoError::new(format!(
            "sekreto: refusing an address with embedded credentials: {}",
            safeaddr(addr)
        )));
    }

    // A bracketed IPv6 literal keeps its brackets. Splitting the authority
    // on the first colon yields `[`, so `http://[::1]:8200` could never
    // match - which made the `[::1]` entry above unreachable, and refused a
    // legitimate local vault.
    let mark = if authority.starts_with('[') {
        authority.find(']').map_or(0, |close| close + 1)
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let (host, port) = authority.split_at(mark);

    let number = match port {
        "" | ":" if "https://" == scheme => Some(443),
        "" | ":" => Some(80),
        // `parse` alone would take a plus sign.
        _ => port
            .strip_prefix(':')
            .filter(|digits| digits.bytes().all(|digit| digit.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u16>().ok())
            .filter(|number| 0 != *number),
    };

    match number {
        Some(number) => Ok((host.to_ascii_lowercase(), number)),
        None => Err(SekretoError::new(format!(
            "sekreto: not a valid http(s) address: {}",
            safeaddr(addr)
        ))),
    }
}

