// Refusing to send a secret-bearing credential in the clear.
//
// This is CORE, not plugin, even though only the plugins ever dial an
// address. The rule is sekreto's rather than any one store's, the shared
// spec pins its three messages byte for byte, and a check that ten
// plugins each carried their own copy of would drift between them - which
// is precisely how a check stops being one.
//
// A port of typescript/src/provider/addr.ts, which is canonical.

import Foundation

/// An address with any userinfo replaced by `[redacted]`, for messages.
///
/// Every refusal below names the address it refused, and one of them fires
/// precisely because the address carries a credential - so printing it
/// verbatim would write the password to stderr and into the logs. It
/// cannot be cleaned up afterwards either: that password was never
/// resolved as a secret, so redact() has never seen it and never will. The
/// host is what a reader needs to identify which chain entry is at fault;
/// the userinfo is not.
public func safeaddr(_ addr: String) -> String {
  let bytes = Array(addr.utf8)
  guard let mark = bytes.indices.first(where: { bytes[$0...].starts(with: "://".utf8) }) else {
    return addr
  }

  let authority = bytes[(mark + 3)...].prefix { !"/?#".utf8.contains($0) }
  guard let at = authority.lastIndex(of: UInt8(ascii: "@")) else { return addr }

  return String(decoding: bytes[..<(mark + 3)], as: UTF8.self) + "[redacted]"
    + String(decoding: bytes[at...], as: UTF8.self)
}

/// Refuse to send a secret-bearing credential in the clear.
///
/// A vault API is HTTPS in any real deployment; plaintext is a dev-mode
/// convenience. Sending a token over http to anything but the local
/// machine puts both the token and the secret it fetches on the wire for
/// anyone on the path, so sekreto will not do it. Loopback stays allowed:
/// that is `vault server -dev`, `boru vault serve`, and this repo's own
/// test harness.
///
/// The address is read by hand, in the same handful of steps in every
/// port, rather than by each platform's URL parser. That is deliberate. A
/// dozen parsers disagree about malformed input - where userinfo ends,
/// whether `0177.0.0.1` is loopback, what an unclosed bracket means - and
/// a check that answers differently in different ports is not a check.
///
/// The rule this parse obeys, and the reason it can be trusted: it is
/// never more permissive than the HTTP client that will dial the address.
/// It ends the authority at `/`, `?` or `#` only, so a client that also
/// breaks on `\` (WHATWG does) can only ever see a SHORTER host than this
/// does. It refuses userinfo outright rather than locating its end. It
/// compares the host literally, so a numeric form no parser here agrees on
/// is refused rather than guessed at.
public func checkaddr(_ addr: String) throws {
  let host = try splitaddr(addr).host

  if addr.utf8.starts(with: "https://".utf8) { return }

  // Literal, and exactly these four. Nothing is normalised: `0177.0.0.1`,
  // `2130706433` and `[::ffff:127.0.0.1]` are all refused, because no two
  // URL parsers agree on what they mean.
  if "localhost" != host && "127.0.0.1" != host && "::1" != host && "[::1]" != host {
    throw SekretoError(
      "sekreto: refusing to send a token in plaintext to \(safeaddr(addr)) (use https)")
  }
}

/// The host in lower case, brackets and all, and the port: the scheme's own
/// where the address names none. Refuses all that `checkaddr` does but
/// plaintext, for the metadata servers that are asked over http.
///
/// Bytes, not Characters: a `@` or a `:` with a combining mark behind it is
/// another Character, and a client still splits there.
public func splitaddr(_ addr: String) throws -> (host: String, port: Int) {
  let https = addr.utf8.starts(with: "https://".utf8)

  // Literal and case-sensitive: `HTTP://localhost` is refused rather than
  // normalised, because normalising is where parsers start to disagree.
  if !https && !addr.utf8.starts(with: "http://".utf8) {
    throw SekretoError("sekreto: not an http(s) address: \(safeaddr(addr))")
  }

  let authority = Array(addr.utf8.dropFirst(https ? 8 : 7).prefix { !"/?#".utf8.contains($0) })

  // Userinfo is refused outright rather than parsed around, and on https
  // as well as http. No store this library speaks authenticates by
  // userinfo - they take a token or a signature - so an address carrying
  // one is a mistake at best. At worst it is the attack this whole
  // function exists to stop: `http://localhost:8200@evil.example.com/` is
  // a request to evil.example.com that reads, to anything that splits the
  // authority on ':', as loopback.
  if authority.contains(UInt8(ascii: "@")) {
    throw SekretoError(
      "sekreto: refusing an address with embedded credentials: \(safeaddr(addr))")
  }

  // A bracketed IPv6 literal keeps its brackets. Splitting the authority
  // on the first colon yields '[', so `http://[::1]:8200` could never
  // match - which made the '[::1]' entry above unreachable, and refused a
  // legitimate local vault.
  let mark =
    UInt8(ascii: "[") == authority.first
    ? (authority.firstIndex(of: UInt8(ascii: "]")) ?? -1) + 1
    : authority.firstIndex(of: UInt8(ascii: ":")) ?? authority.count

  let port = authority[mark...]
  let digits = port.dropFirst().drop { UInt8(ascii: "0") == $0 }
  var number = https ? 443 : 80

  if 1 < port.count {
    let isnumber = 5 >= digits.count && digits.allSatisfy { (0x30...0x39).contains($0) }
    number = isnumber ? digits.reduce(0) { $0 * 10 + Int($1 - 0x30) } : 0
  }

  // An opening bracket with no closing one is not an address at all, nor
  // is a port that no client can dial.
  if !port.isEmpty && UInt8(ascii: ":") != port.first || !(1...65535).contains(number) {
    throw SekretoError("sekreto: not a valid http(s) address: \(safeaddr(addr))")
  }

  return (asciilower(String(decoding: authority[..<mark], as: UTF8.self)), number)
}
