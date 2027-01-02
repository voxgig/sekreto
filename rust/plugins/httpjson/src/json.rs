
use std::collections::BTreeMap;

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    List(Vec<Json>),
    Map(BTreeMap<String, Json>),
}

impl Json {
    /// The named entry of a map, if this is a map that has it.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Map(entries) => entries.get(key),
            _ => None,
        }
    }

    /// This value as a string, the way the canonical port's String() renders
    /// it: strings verbatim, scalars as text, containers as JSON.
    pub fn text(&self) -> String {
        match self {
            Json::Null => "null".to_string(),
            Json::Bool(value) => value.to_string(),
            Json::Num(value) => numstr(*value),
            Json::Str(value) => value.clone(),
            _ => stringify(self),
        }
    }
}

pub fn numstr(value: f64) -> String {
    if value.is_finite() && value == value.trunc() && value.abs() < 1e15 {
        return format!("{}", value as i64);
    }
    format!("{}", value)
}

/// Render a value as compact JSON.
pub fn stringify(value: &Json) -> String {
    match value {
        Json::Null => "null".to_string(),
        Json::Bool(entry) => entry.to_string(),
        Json::Num(entry) => numstr(*entry),
        Json::Str(entry) => quote(entry),
        Json::List(entries) => {
            let parts: Vec<String> = entries.iter().map(stringify).collect();
            format!("[{}]", parts.join(","))
        }
        Json::Map(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(key, entry)| format!("{}:{}", quote(key), stringify(entry)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

/// Quote a string as JSON.
pub fn quote(text: &str) -> String {
    let mut out = String::from("\"");

    for head in text.chars() {
        match head {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if (head as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", head as u32)),
            _ => out.push(head),
        }
    }

    out.push('"');
    out
}

/// The deepest nesting the parser will follow. A response is trusted only
/// as far as its status; the body arrives before any check, so a hostile
/// or buggy upstream must not be able to overflow the stack with `[[[...`.
const MAX_DEPTH: usize = 128;

/// Parse JSON text, answering None for anything unreadable.
pub fn parse(text: &str) -> Option<Json> {
    let chars: Vec<char> = text.chars().collect();
    let mut at = 0usize;
    let value = value(&chars, &mut at, 0)?;
    skip(&chars, &mut at);
    (chars.len() == at).then_some(value)
}

fn skip(chars: &[char], at: &mut usize) {
    while *at < chars.len() && matches!(chars[*at], ' ' | '\t' | '\n' | '\r') {
        *at += 1;
    }
}

fn value(chars: &[char], at: &mut usize, depth: usize) -> Option<Json> {
    if depth > MAX_DEPTH {
        return None;
    }

    skip(chars, at);

    if *at >= chars.len() {
        return None;
    }

    match chars[*at] {
        '{' => map(chars, at, depth),
        '[' => list(chars, at, depth),
        '"' => string(chars, at).map(Json::Str),
        't' => literal(chars, at, "true", Json::Bool(true)),
        'f' => literal(chars, at, "false", Json::Bool(false)),
        'n' => literal(chars, at, "null", Json::Null),
        _ => number(chars, at),
    }
}

fn literal(chars: &[char], at: &mut usize, word: &str, value: Json) -> Option<Json> {
    for (offset, head) in word.chars().enumerate() {
        if *at + offset >= chars.len() || chars[*at + offset] != head {
            return None;
        }
    }
    *at += word.len();
    Some(value)
}

fn map(chars: &[char], at: &mut usize, depth: usize) -> Option<Json> {
    let mut out = BTreeMap::new();
    *at += 1; // {
    skip(chars, at);

    if *at < chars.len() && '}' == chars[*at] {
        *at += 1;
        return Some(Json::Map(out));
    }

    loop {
        skip(chars, at);
        let key = string(chars, at)?;
        skip(chars, at);

        if *at >= chars.len() || ':' != chars[*at] {
            return None;
        }
        *at += 1;

        out.insert(key, value(chars, at, depth + 1)?);
        skip(chars, at);

        let next = chars.get(*at)?;
        *at += 1;
        match next {
            ',' => continue,
            '}' => return Some(Json::Map(out)),
            _ => return None,
        }
    }
}

fn list(chars: &[char], at: &mut usize, depth: usize) -> Option<Json> {
    let mut out = Vec::new();
    *at += 1; // [
    skip(chars, at);

    if *at < chars.len() && ']' == chars[*at] {
        *at += 1;
        return Some(Json::List(out));
    }

    loop {
        out.push(value(chars, at, depth + 1)?);
        skip(chars, at);

        let next = chars.get(*at)?;
        *at += 1;
        match next {
            ',' => continue,
            ']' => return Some(Json::List(out)),
            _ => return None,
        }
    }
}

fn string(chars: &[char], at: &mut usize) -> Option<String> {
    if *at >= chars.len() || '"' != chars[*at] {
        return None;
    }

    let mut out = String::new();
    *at += 1;

    while *at < chars.len() {
        let head = chars[*at];
        *at += 1;

        if '"' == head {
            return Some(out);
        }

        if ' ' > head {
            return None;
        }

        if '\\' != head {
            out.push(head);
            continue;
        }

        if *at >= chars.len() {
            return None;
        }

        let next = chars[*at];
        *at += 1;

        match next {
            '"' | '\\' | '/' => out.push(next),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000c}'),
            'u' => out.push(unicode(chars, at)?),
            _ => return None,
        }
    }

    None
}

/// The rest of a `\u` escape as one character. A high surrogate joins the
/// low one escaped after it; a half on its own is U+FFFD.
fn unicode(chars: &[char], at: &mut usize) -> Option<char> {
    let mut code = hexunit(chars, *at)?;
    *at += 4;

    if (0xd800..=0xdbff).contains(&code) && chars[*at..].starts_with(&['\\', 'u']) {
        if let Some(low @ 0xdc00..=0xdfff) = hexunit(chars, *at + 2) {
            *at += 6;
            code = 0x10000 + (code - 0xd800) * 0x400 + (low - 0xdc00);
        }
    }

    Some(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER))
}

/// The hex digits of one UTF-16 code unit. `from_str_radix` takes a sign
/// before them.
fn hexunit(chars: &[char], at: usize) -> Option<u32> {
    let digits = chars.get(at..at + 4)?;
    digits.iter().try_fold(0, |code, digit| Some(code * 16 + digit.to_digit(16)?))
}

/// JSON's own grammar for a number. `str::parse` reads more: "+1", "01",
/// "1." and ".5".
fn isnumber(text: &str) -> bool {
    let bytes = text.as_bytes();
    let digits = |from: usize| bytes[from..].iter().take_while(|byte| byte.is_ascii_digit()).count();
    let mut at = usize::from(Some(&b'-') == bytes.first());

    let whole = digits(at);
    if 0 == whole || (1 < whole && b'0' == bytes[at]) {
        return false;
    }
    at += whole;

    if Some(&b'.') == bytes.get(at) {
        let part = digits(at + 1);
        if 0 == part {
            return false;
        }
        at += 1 + part;
    }

    if matches!(bytes.get(at), Some(b'e' | b'E')) {
        at += 1 + usize::from(matches!(bytes.get(at + 1), Some(b'+' | b'-')));
        let power = digits(at);
        if 0 == power {
            return false;
        }
        at += power;
    }

    bytes.len() == at
}

fn number(chars: &[char], at: &mut usize) -> Option<Json> {
    let start = *at;

    while *at < chars.len() && !",]}\r\n\t ".contains(chars[*at]) {
        *at += 1;
    }

    let text: String = chars[start..*at].iter().collect();

    if !isnumber(&text) {
        return None;
    }

    // Reject non-finite results: `1e999` parses to f64::INFINITY, which
    // later panics Duration::from_secs_f64 when it lands in a token-expiry
    // field. JSON has no infinity, so this is also stricter-correct.
    match text.parse::<f64>() {
        Ok(value) if value.is_finite() => Some(Json::Num(value)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{parse, Json};

    #[test]
    fn deep_nesting_does_not_overflow() {
        // A hostile/buggy upstream must not crash the client with `[[[...`.
        let deep = "[".repeat(100_000) + &"]".repeat(100_000);
        assert!(parse(&deep).is_none());
    }

    #[test]
    fn non_finite_numbers_are_rejected() {
        // 1e999 -> f64::INFINITY would later panic Duration::from_secs_f64.
        assert!(parse("1e999").is_none());
        assert!(parse("[1e999]").is_none());
        assert!(parse("5").is_some());
    }

    #[test]
    fn a_surrogate_pair_is_one_character() {
        let cases = [
            (r"\ud83d\ude00", "\u{1f600}"),
            (r"\ud83d", "\u{fffd}"),
            (r"\ude00", "\u{fffd}"),
            (r"\ud83d\n", "\u{fffd}\n"),
            (r"\ud83d\u0041", "\u{fffd}A"),
            (r"\ud83dA", "\u{fffd}A"),
            (r"\ud83d\ud83d\ude00", "\u{fffd}\u{1f600}"),
        ];

        for (escaped, want) in cases {
            let read = parse(&format!("\"{}\"", escaped));
            assert_eq!(read, Some(Json::Str(want.to_string())), "{}", escaped);
        }

        assert!(parse(r#""\ud83d\u00""#).is_none());
    }

    #[test]
    fn a_number_that_is_not_jsons_is_refused() {
        let refused = [
            "+1", "01", "-01", "00", "1.", "-1.", ".5", "-.5", "+.5", "1.e2", "1e", "1e+", "-",
            "+", ".", "0x10", "[01]", "[1.]", "[.5]", "[+1]", "[1,]", "[-]", "{\"a\":01}",
            "{\"data\":{\"data\":{\"token\":01}}}", "NaN", "Infinity", "-Infinity",
        ];
        let read = [
            ("0", 0.0), ("-0", 0.0), ("10", 10.0), ("-1", -1.0), ("0.5", 0.5), ("-0.5", -0.5),
            ("1e2", 100.0), ("1E+2", 100.0), ("1.5e-3", 0.0015), ("0e0", 0.0),
        ];

        for text in refused {
            assert!(parse(text).is_none(), "{} was read", text);
        }

        for (text, want) in read {
            assert_eq!(parse(text), Some(Json::Num(want)), "{}", text);
        }

        assert!(parse("[0,10,0.5]").is_some());
    }

    #[test]
    fn a_text_is_read_as_json_parse_reads_it() {
        let refused = [
            r#"{"a":1} x"#, r#"{"a":1}{"a":2}"#, r#"{"a":1}}"#, r#"{"a":1},"#, "1 2", "[1]]",
            "truex", "nullx", r#"{"a":1 "b":2}"#, "[1 2]", r#"{"a":1]"#, "[1}", r#"{"a":1,}"#,
            "[1,]", r#"{,"a":1}"#, "[,1]", r#"{"a":1,,"b":2}"#, "[1,,2]", r#"{"a"}"#, r#"{"a" 1}"#,
            r#"{"a"=1}"#, r#"{"a":}"#, r#"{"a"::1}"#, "{a:1}", "{'a':1}", "'a'", "tru", "True",
            "undefined", r#""\q""#, r#""\'""#, r#""\x41""#, r#""\U0041""#, r#""\0""#, "\"\\\n\"",
            r#"/* c */{"a":1}"#, r#"{"a":1/* c */}"#, r#"{"a":1}//c"#, "{\"a\":1//c\n}",
            "#c\n{\"a\":1}", "\"x\x01y\"", "\"x\ty\"", "\"x\ny\"", "\"x\ry\"", "\"x\x1fy\"",
            "\"x\x00y\"", "{\"x\ty\":1}", "[\x0c1]", "[\x0b1]", "[\x001]", "[\x1c1]", "[\u{85}1]",
            "[\u{a0}1]", "[\u{1680}1]", "[\u{2000}1]", "[\u{2028}1]", "[\u{202f}1]", "[\u{205f}1]",
            "[\u{3000}1]", "\x0c1", "1\x0c", "1\x00", r#"{"a":"b"#, r#"{"a":"b""#, r#"{"a":"#,
            r#"{"a""#, r#"{"a"#, "{", "[1", "[", r#""a"#, r#""a\"#, r#""a\u00"#, "", " ",
        ];
        let read = [
            (" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", "x"),
            (r#"{"b":{},"c":null,"d":true,"e":false,"f":-0.5e+1,"a":"x"}"#, "x"),
            (r#"{"a":"\"\\\/\b\f\n\r\t\u0041\u00e9\u20AC"}"#, "\"\\/\x08\x0c\n\r\tA\u{e9}\u{20ac}"),
            (r#"{"a":"\\q"}"#, r#"\q"#), (r#"{"a":"// \"/* \\"}"#, r#"// "/* \"#),
            ("{\"a\":\"\x7f\u{85}\u{2028}\"}", "\x7f\u{85}\u{2028}"), (r#"{"a":"x","a":"y"}"#, "y"),
            (r#"{"a":"x","b":1,"a":{"a":"z"},"a":"y"}"#, "y"), (r#"{"":"x","a":"y"}"#, "y"),
        ];

        for text in refused {
            assert!(parse(text).is_none(), "{:?} was read", text);
        }

        for (text, want) in read {
            let held = parse(text).and_then(|held| held.get("a").cloned());
            assert_eq!(held, Some(Json::Str(want.to_string())), "{:?}", text);
        }
    }

    #[test]
    fn an_escape_is_four_hex_digits() {
        let refused = [
            r#""\u+041""#, r#""\u-041""#, r#""\u 041""#, r#""\u00_1""#, r#""\u0x41""#, r#""\u004""#,
            "\"\\u004\u{ff11}\"", "\"\\u\u{660}\u{660}\u{664}\u{661}\"", r#""\u004"#,
        ];

        for text in refused {
            assert!(parse(text).is_none(), "{} was read", text);
        }

        let read = parse(r#""\u0041\u0061\u005A\u00fc\uAbCd""#);
        assert_eq!(read, Some(Json::Str("AaZ\u{fc}\u{abcd}".to_string())));
    }
}
