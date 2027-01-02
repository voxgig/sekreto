/-
Address checking: CORE, never a plugin.

Two pure functions over a string, called by every network kind before it
opens anything. Hand-parsed, and never with a platform URL type: a dozen
parsers disagree about malformed input - where userinfo ends, whether
`0177.0.0.1` is loopback, what an unclosed bracket means - and a check
that answers differently in different ports is not a check.

The rule this parse obeys, and the reason it can be trusted: it is never
MORE PERMISSIVE than the HTTP client that will dial the address. It ends
the authority at `/`, `?` or `#` only, so a client that also breaks on
`\` (WHATWG does) can only ever see a SHORTER host than this does. It
refuses userinfo outright rather than locating its end. It compares the
host literally, so a numeric form no parser here agrees on is refused
rather than guessed at.
-/

import Sekreto.Text

namespace Sekreto

/-- An address with any userinfo replaced by `[redacted]`, for messages.

Every refusal below names the address it refused, and one of them fires
precisely because the address carries a credential - so printing it
verbatim would write the password to stderr and into the logs. It cannot
be cleaned up afterwards either: that password was never resolved as a
secret, so `redact` has never seen it and never will. -/
def safeaddr (addr : String) : String :=
  match indexOfText addr "://" with
  | none => addr
  | some mark =>
    let rest := (addr.drop (mark + 3)).toString
    let stop := (indexWhere rest (fun ch => '/' == ch || '?' == ch || '#' == ch)).getD rest.length
    let authority := (rest.take stop).toString
    match lastIndexOfChar authority '@' with
    | none => addr
    | some at' => (addr.take (mark + 3)).toString ++ "[redacted]" ++ (addr.drop (mark + 3 + at')).toString

/-- The four literal spellings of the local machine. Nothing is
normalised: `0177.0.0.1`, `2130706433`, `127.0.0.2` and
`[::ffff:127.0.0.1]` are all refused rather than guessed at. -/
private def LOOPBACK : List String := ["localhost", "127.0.0.1", "::1", "[::1]"]

/-- What follows a host, colon and all, as a port: `own` where it names
none. `String.toNat?` alone would take underscores. -/
private def portof (text : String) (own : Nat) : Option Nat :=
  if text.isEmpty || ":" == text then some own
  else if !text.startsWith ":" then none
  else
    let digits := (text.drop 1).toString
    let worth := digits.foldl (fun worth ch => min 65536 (worth * 10 + (ch.toNat - 48))) 0
    if digits.all Char.isDigit && 0 < worth && worth < 65536 then some worth else none

/-- The host in lower case, brackets and all, and the port: the scheme's
own where the address names none. Refuses all that `checkaddr` does but
plaintext, for the metadata servers that are asked over http. -/
def splitaddr (addr : String) : Except String (String × Nat) := do
  let scheme :=
    if addr.startsWith "https://" then "https://"
    else if addr.startsWith "http://" then "http://"
    else ""

  if scheme.isEmpty then
    throw ("sekreto: not an http(s) address: " ++ safeaddr addr)

  let rest := (addr.drop scheme.length).toString
  let stop := (indexWhere rest (fun ch => '/' == ch || '?' == ch || '#' == ch)).getD rest.length
  let authority := (rest.take stop).toString

  -- Userinfo is refused outright rather than parsed around, and on https
  -- as well as http. No store this library speaks authenticates by
  -- userinfo, so an address carrying one is a mistake at best. At worst
  -- it is the attack this whole function exists to stop:
  -- `http://localhost:8200@evil.example.com/` is a request to
  -- evil.example.com that reads, to anything that splits the authority
  -- on ':', as loopback.
  if hasText authority "@" then
    throw ("sekreto: refusing an address with embedded credentials: " ++ safeaddr addr)

  -- A bracketed IPv6 literal keeps its brackets. Splitting the authority
  -- on the first colon yields `[`, which could never match the `[::1]`
  -- entry above - and so refused a legitimate local vault.
  let mark :=
    if authority.startsWith "[" then
      match indexOfChar authority ']' with
      | some close => close + 1
      | none => 0
    else (takeWhile authority (fun ch => ':' != ch)).length
  let port := (authority.drop mark).toString

  -- An opening bracket with no closing one is not an address at all, nor
  -- is a port that no client can dial.
  match portof port (if "https://" == scheme then 443 else 80) with
  | some port => return (asciilower (authority.take mark).toString, port)
  | none => throw ("sekreto: not a valid http(s) address: " ++ safeaddr addr)

/-- Refuse to send a secret-bearing credential in the clear.

A vault API is HTTPS in any real deployment; plaintext is a dev-mode
convenience. Sending a token over http to anything but the local machine
puts both the token and the secret it fetches on the wire for anyone on
the path, so sekreto will not do it. Loopback stays allowed: that is
`vault server -dev`, `boru vault serve`, and this repo's own test
harness. -/
def checkaddr (addr : String) : Except String Unit := do
  let (host, _) ← splitaddr addr

  if !addr.startsWith "https://" && !LOOPBACK.contains host then
    throw ("sekreto: refusing to send a token in plaintext to " ++ safeaddr addr ++ " (use https)")

/-- A URL without its query string, for a message that must not leak
one. -/
def bareurl (url : String) : String := takeWhile url (fun ch => '?' != ch)

end Sekreto
