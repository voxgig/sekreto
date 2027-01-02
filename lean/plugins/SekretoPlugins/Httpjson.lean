/-
THE SHARED PLUGIN SUPPORT: one HTTP round-trip, and the handful of
helpers that every store which dials one needs.

This module and ffi/sekreto_curl.c are the whole of this port's contact
with the network, and they are UNDER `plugins/`: a chain of the four
built-in kinds links neither, which is the point of the split. Everything
above them - JSON, the ten plugin kinds, SigV4 - is in-tree Lean, and
everything below them is libcurl.

What the binding guarantees, and why, is written out in
ffi/sekreto_curl.c: chain verification against the system store,
HOSTNAME verification (the separate half), SNI, and SEKRETO_CA_BUNDLE as
an ADDITIVE source of extra roots. What this file adds is the contract
the rest of the library depends on: a 10 s bound, an 8 MiB cap, no
redirects, no proxies, HTTP/1.1 - and the rule that a store that could
not answer RAISES rather than missing.

Base64 decoding, percent-escaping and token renewal are here for the same
reason they are in the rust port's `httpjson` crate: several plugins need
them, no plugin should reach into another, and the core needs none of
them.

A port of typescript/plugins/httpjson.ts, which is canonical.
-/

import Sekreto.Text
import Sekreto.Json
import Sekreto.Core
import Sekreto.Provider
import Sekreto.Addr

namespace Sekreto

/-- Drop one trailing `/` from a base address. -/
def trimslash (text : String) : String := dropsuffix text "/"

/-- RFC 3986 escaping, which is stricter than the usual URL encoder: AWS
wants everything but the unreserved set escaped, byte by byte over UTF-8,
with UPPERCASE hex. `!'()*` are escaped too - that is the gap against
JavaScript's `encodeURIComponent`. Every store that puts a project name
or a scope into a query string uses it too, so it lives here rather than
in the aws plugin that needs it strictest. -/
def uriescape (text : String) : String :=
  text.toUTF8.toList.foldl (fun out byte =>
    let ch := Char.ofNat byte.toNat
    if ('A' ≤ ch && ch ≤ 'Z') || ('a' ≤ ch && ch ≤ 'z') || ('0' ≤ ch && ch ≤ '9') ||
        '-' == ch || '_' == ch || '.' == ch || '~' == ch then
      out.push ch
    else out ++ "%" ++ hexbyteupper byte) ""

/-- The libcurl round-trip. See the framing note in ffi/sekreto_curl.c:
one tag byte, four status bytes, then the payload.

`@&` on every string: the arguments are BORROWED, so the C side reads
them and does not release them. Without it Lean would hand ownership
over and the binding would have to drop each one by hand. -/
@[extern "sekreto_curl_fetch"]
opaque curlfetch (method : @& String) (url : @& String) (headers : @& String)
    (body : @& String) (hasbody : Bool) (cabundle : @& String) : IO ByteArray

/-- One JSON round-trip's result: the status, and the parsed body. -/
structure Answer where
  status : Nat
  body : Option Json
  deriving Inhabited

/-- A header's value as it is sent, without the blanks at its ends. Refused
where it is not printable ASCII. -/
private def headervalue (url name value : String) : IO String := do
  let blank (ch : Char) : Bool := "\t\n\r ".contains ch
  let sent := ((value.toList.dropWhile blank).reverse.dropWhile blank).reverse

  if !sent.all (fun ch => '\t' == ch || (' ' ≤ ch && ch ≤ '~')) then
    fail ("sekreto: cannot send the " ++ name ++ " header to " ++ bareurl url ++
      ": it holds a character that no header can carry")

  return String.mk sent

/-- Extra trust roots, from the one variable every port in this
repository agrees on. Empty means unset, and an unreadable or unusable
file adds nothing and raises nothing - it fails OPEN, silently, exactly
as rust/src/http.rs does. -/
private def cabundle : IO String := do
  return ((← IO.getEnv "SEKRETO_CA_BUNDLE").getD "")

/-- One JSON round-trip.

Network failure is ALWAYS an error - an unreachable store is a store
that could not answer, and returning a miss there would fall through to
a weaker store on an attacker's cue. So is an oversized body, and so is
a 200 whose body does not parse. A non-200 with an unreadable body is
fine: error statuses are decided on status alone. `refuse` is asked
first, and its error thrown as it is. -/
def fetchjson (method url : String) (headers : Pairs String := [])
    (body : Option String := none) (refuse : Option Refuse := none) : IO Answer := do
  match refuse with
  | some ask =>
    match ← ask method url with
    | some refused => throw refused
    | none => pure ()
  | none => pure ()

  let _ ← ofResult (splitaddr (bareurl url))

  let lines ← headers.mapM (fun kv => do
    return kv.1 ++ ": " ++ (← headervalue url kv.1 kv.2))

  let raw ← curlfetch method url (String.intercalate "\n" lines) (body.getD "") body.isSome
    (← cabundle)

  if 5 > raw.size then
    fail ("sekreto: cannot reach " ++ bareurl url ++ ": no answer")

  let tag := raw.get! 0
  let status :=
    (raw.get! 1).toNat * 16777216 + (raw.get! 2).toNat * 65536 +
    (raw.get! 3).toNat * 256 + (raw.get! 4).toNat
  let payload := raw.extract 5 raw.size

  if 'Z'.toNat.toUInt8 == tag then
    fail ("sekreto: oversized response from " ++ bareurl url)

  if 'M'.toNat.toUInt8 == tag then
    fail ("sekreto: malformed response from " ++ bareurl url)

  if 'E'.toNat.toUInt8 == tag then
    let why := (String.fromUTF8? payload).getD "transport failure"
    fail ("sekreto: cannot reach " ++ bareurl url ++ ": " ++ why)

  -- A body that is not UTF-8 cannot be JSON either, so it takes the same
  -- path a body that is text but not JSON takes.
  let parsed := (String.fromUTF8? payload).bind Json.parse

  if 200 == status && parsed.isNone then
    fail ("sekreto: malformed response from " ++ bareurl url)

  return { status := status, body := parsed }

private def B64ALPHABET : String :=
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

private def b64value (ch : Char) : Option Nat :=
  indexOfChar B64ALPHABET ch

/-- Decode standard (not URL-safe) base64, STRICTLY.

Whitespace is stripped first - the callers accept payloads wrapped across
lines - and then anything outside the alphabet, a run of more than two
`=`, or a length that is not a multiple of four is REFUSED. A lenient
decoder silently skips the bytes it does not recognise and hands back
plausible-looking bytes for a corrupted payload, which then get returned
as the secret; refusing is the only safe answer, and every caller turns a
refusal into an error rather than a miss. -/
def unbase64 (text : String) : Option ByteArray := Id.run do
  let chars := text.toList.filter (fun ch => !ch.isWhitespace)

  let body := chars.takeWhile (fun ch => '=' != ch)
  let tail := chars.drop body.length

  if tail.length > 2 || !tail.all (fun ch => '=' == ch) then return none
  if 0 != chars.length % 4 then return none
  if chars.isEmpty then return some ByteArray.empty

  let mut out := ByteArray.empty
  let mut acc : Nat := 0
  let mut bits : Nat := 0

  for ch in body do
    match b64value ch with
    | none => return none
    | some value =>
      acc := acc * 64 + value
      bits := bits + 6
      if 8 ≤ bits then
        out := out.push (UInt8.ofNat ((acc >>> (bits - 8)) % 256))
        bits := bits - 8
        acc := acc % (2 ^ bits)

  return some out

/-- Decode base64 to text. Nothing when the payload is not strict base64,
or is not UTF-8 once decoded. -/
def unbase64text (text : String) : Option String :=
  (unbase64 text).bind String.fromUTF8?

/-- JavaScript's white space, which is not Unicode's: U+FEFF is in it, and
U+0085 is not.

INTERNAL: the port's own tool reads VAULT_KV with it. -/
def jsspace (ch : Char) : Bool :=
  let code := ch.toNat
  (0x09 ≤ code && code ≤ 0x0D) || (0x2000 ≤ code && code ≤ 0x200A) ||
    [0x20, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF].contains code

private def isdigitof (base : Nat) (ch : Char) : Bool := (hexdigit ch).any (· < base)

/-- Digits of `base` times a power of it, rounded once, half to even: the
language's own conversions drop the bits past 64 before they round.

Only the leading 800 digits are read, with one more that says whether any
after them is not 0: the midpoint of two doubles has fewer. So the time a
text takes grows with its length and no faster, whatever a store sends. -/
private def rounded (base : Nat) (digits : List Char) (power : Int) : Float :=
  let digits := digits.dropWhile ('0' == ·)
  let size := Int.ofNat digits.length + power
  if digits.isEmpty || size < -1100 then 0.0 else
  if 1100 < size then 1.0 / 0.0 else

  let (lead, rest) := (digits.take 800, digits.drop 800)
  let lead := if rest.all ('0' == ·) then lead else lead ++ ['1']
  let whole := lead.foldl (fun held ch => held * base + (hexdigit ch).getD 0) 0
  let power := size - Int.ofNat lead.length
  let over := whole * base ^ power.toNat
  let under := base ^ (-power).toNat

  -- 63 bits of the quotient, and one that says whether any was dropped. A
  -- bit under 2^-1075 is dropped too, as the least double is 2^-1074.
  let shift := 64 + under.log2 - over.log2
  let quotient := (over <<< shift) / under
  let dropped := max (quotient.log2 - 62) (shift - 1075)
  let kept := quotient >>> dropped
  let sticky := if (kept <<< dropped) * under == over <<< shift then 0 else 1
  (2 * kept + sticky).toUInt64.toFloat.scaleB (Int.ofNat dropped - Int.ofNat shift - 1)

/-- A decimal number, or `Infinity`, with no sign before it, and what
follows it. -/
private def decimal (text : List Char) : Option (Float × List Char) :=
  let infinity := "Infinity".toList
  if infinity.isPrefixOf text then some (1.0 / 0.0, text.drop infinity.length) else

  let digits := fun (text : List Char) => text.span (isdigitof 10)
  let (whole, pointed) := digits text
  let (part, marked) := match pointed with
    | '.' :: rest => digits rest
    | _ => ([], pointed)
  if whole.isEmpty && part.isEmpty then none else

  let (negative, after) := match marked with
    | 'e' :: '-' :: rest | 'E' :: '-' :: rest => (true, rest)
    | 'e' :: '+' :: rest | 'E' :: '+' :: rest => (false, rest)
    | 'e' :: rest | 'E' :: rest => (false, rest)
    | _ => (false, [])
  let (power, rest) := digits after
  let size := power.foldl (fun held ch => min 1000000000 (held * 10 + (hexdigit ch).getD 0)) 0
  let exponent := (if negative then -(Int.ofNat size) else Int.ofNat size) - Int.ofNat part.length

  some (rounded 10 (whole ++ part) exponent, if power.isEmpty then marked else rest)

/-- Text as the canonical's Number() reads it: none where it is no number
there. -/
def textnumber (text : String) : Option Float :=
  let literal := fun (base : Nat) (text : List Char) =>
    let (digits, rest) := text.span (isdigitof base)
    if digits.isEmpty then none else some (rounded base digits 0, rest)

  let read := match text.toList.dropWhile jsspace with
    | [] => some (0.0, [])
    | '0' :: 'x' :: rest | '0' :: 'X' :: rest => literal 16 rest
    | '0' :: 'o' :: rest | '0' :: 'O' :: rest => literal 8 rest
    | '0' :: 'b' :: rest | '0' :: 'B' :: rest => literal 2 rest
    | '-' :: rest => (decimal rest).map (fun (value, rest) => (-value, rest))
    | '+' :: rest => decimal rest
    | rest => decimal rest

  match read with
  | some (value, rest) => if rest.all jsspace then some value else none
  | none => none

/-- An expiry in seconds, from a JSON number OR a numeric string: Azure
IMDS sends `expires_in` as `"3599"`, and a port that reads only numbers
renews a managed-identity token every request. The text is read as the
canonical's Number() reads it. Anything else is zero, which means never
renew. -/
def expiryof (value : Option Json) : Float :=
  match value with
  | some (.num held) => held
  | some (.str held) => (textnumber held).getD 0.0
  | _ => 0.0

/-- Never renew. -/
def NEVER : Nat := 0xffffffffffffffff

/-- When a logged-in token must be renewed, from its expiry in seconds:
now + max(seconds - 60, 1). A missing or zero expiry means never renew,
so a CONFIGURED token is kept for the life of the process.

Monotonic milliseconds, not the wall clock: a machine whose clock steps
backwards must not stop renewing. -/
def renewat (seconds : Float) : IO Nat := do
  if seconds.isNaN || 0.0 ≥ seconds then return NEVER
  let ahead := if seconds - 60.0 < 1.0 then 1.0 else seconds - 60.0
  return (← IO.monoMsNow) + (ahead * 1000.0).toUInt64.toNat

end Sekreto
