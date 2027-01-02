/-
AWS Signature Version 4, hand-rolled.

The AWS providers need exactly one thing from the AWS SDK - request
signing - and taking the SDK for it would break the no-dependency rule
that keeps the ports honest. SigV4 is a stable, published algorithm built
from HMAC-SHA256, which SekretoPlugins.Crypto supplies.

`sigv4` is pure: the caller passes the timestamp, so the same input
yields the same signature everywhere. That is what lets the shared spec
carry known-answer cases that all ports must reproduce bit for bit, and
lets the integration mock recompute the signature server-side. Nothing
here samples the clock.

A port of typescript/plugins/sigv4.ts, which is canonical.
-/

import Sekreto.Text
import Sekreto.Json
import SekretoPlugins.Crypto
import SekretoPlugins.Httpjson

namespace Sekreto

/-- One request to sign - the same declarative shape the shared spec
uses. `datetime` is `YYYYMMDDTHHMMSSZ`, and it is the caller's. -/
structure Signing where
  method : String
  url : String
  service : String
  region : String
  keyid : String
  secret : String
  datetime : String
  headers : Pairs String := []
  body : String := ""
  session : String := ""
  deriving Inhabited

/-- Percent-decode, and nothing else: `+` stays `+`, as it is on the
wire. -/
def uridecode (text : String) : Except String String :=
  let rec scan (chars : List Char) (out : ByteArray) : Option ByteArray :=
    match chars with
    | [] => some out
    | '%' :: high :: low :: rest =>
      match hexdigit high, hexdigit low with
      | some hi, some lo => scan rest (out.push (UInt8.ofNat (hi * 16 + lo)))
      | _, _ => none
    | '%' :: _ => none
    | ch :: rest => scan rest (out ++ (String.singleton ch).toUTF8)
  match (scan text.toList ByteArray.empty).bind String.fromUTF8? with
  | some decoded => .ok decoded
  | none => .error "sekreto: sigv4: malformed escape in the query"

/-- The canonical query string: each pair RFC 3986-escaped, sorted by
escaped key then escaped value. `?b=2&a=1` signs as `a=1&b=2`. -/
def canonicalquery (query : String) : Except String String := do
  if query.isEmpty then
    return ""
  let pairs ← (query.splitOn "&").mapM (fun pair => do
    let eq := (indexOfChar pair '=').getD pair.length
    return (uriescape (← uridecode (pair.take eq).toString),
      uriescape (← uridecode (pair.drop (eq + 1)).toString)))
  let ordered := pairs.mergeSort (fun left right =>
    left.1 < right.1 || (left.1 == right.1 && left.2 ≤ right.2))
  return String.intercalate "&" (ordered.map (fun pair => pair.1 ++ "=" ++ pair.2))

/-- A URL cut where its authority begins and where it ends. -/
private def cuturl (url : String) : String × String × String :=
  let mark := match indexOfText url "://" with
    | some mark => mark + 3
    | none => 0
  let rest := (url.drop mark).toString
  let stop := (indexWhere rest (fun ch => '/' == ch || '?' == ch || '#' == ch)).getD rest.length
  ((url.take mark).toString, (rest.take stop).toString, (rest.drop stop).toString)

/-- The address with its host as it is signed: in lower case, the port a
plain number, and the scheme's own left out. Hand-split, and never through
a platform URL type. -/
def plainaddr (addr : String) : Except String String := do
  let (mark, authority, tail) := cuturl addr
  let scheme := asciilower mark

  -- Userinfo is not part of the host, and never part of a signature.
  let naked := match lastIndexOfChar authority '@' with
    | some mark => (authority.drop (mark + 1)).toString
    | none => authority

  let (host, port) ← splitaddr (scheme ++ naked ++ bareurl tail)
  let own := if "https://" == scheme then 443 else 80
  return scheme ++ host ++ (if own == port then "" else ":" ++ toString port) ++ tail

/-- The three parts of a `plainaddr` that signing needs: the `host`
header, the raw already-encoded path, and the raw query. -/
def splitsigurl (url : String) : String × String × String :=
  let (_, host, tail) := cuturl url

  let hashless := match indexOfChar tail '#' with
    | some mark => (tail.take mark).toString
    | none => tail
  let (path, query) := match indexOfChar hashless '?' with
    | some mark => ((hashless.take mark).toString, (hashless.drop (mark + 1)).toString)
    | none => (hashless, "")

  (host, if path.isEmpty then "/" else path, query)

/-- Trim, then collapse every internal run of spaces and tabs to one
space. AWS folds sequential whitespace before signing, so `a  b\tc` must
sign as `a b c` or the service refuses the request. -/
private def foldvalue (value : String) : String :=
  let rec scan (chars : List Char) (out : String) (gap : Bool) : String :=
    match chars with
    | [] => out
    | ch :: rest =>
      if ' ' == ch || '\t' == ch then scan rest out true
      else scan rest ((if gap && !out.isEmpty then out.push ' ' else out).push ch) false
  scan value.trim.toList "" false

/-- Sign one request. Answers the headers to attach: `authorization`,
`x-amz-date`, and `x-amz-security-token` when a session token was given,
in that order - the spec compares the result as a JSON object, and
callers print it field by field. -/
def sigv4 (input : Signing) : Except String (Pairs String) := do
  let (host, path, rawquery) := splitsigurl (← plainaddr input.url)
  let query ← canonicalquery rawquery
  let date := (input.datetime.take 8).toString

  -- Every header that will be signed: the caller's extras first, then
  -- host and x-amz-date (and the session token when present) OVER them,
  -- then sorted by name, ASCII ascending, which is the canonical order.
  let folded := input.headers.foldl
    (fun out kv => Pairs.put out (asciilower kv.1) (foldvalue kv.2)) ([] : Pairs String)
  let withhost := Pairs.put (Pairs.put folded "host" host) "x-amz-date" input.datetime
  let all := if input.session.isEmpty then withhost
    else Pairs.put withhost "x-amz-security-token" input.session
  let headers := all.mergeSort (fun left right => left.1 ≤ right.1)

  let canonicalheaders :=
    headers.foldl (fun out kv => out ++ kv.1 ++ ":" ++ kv.2 ++ "\n") ""
  let signedheaders := String.intercalate ";" (Pairs.keys headers)

  -- Six lines. `canonicalheaders` already ends in a newline, which is
  -- what produces the blank line before `signedheaders`.
  let canonicalrequest := String.intercalate "\n" [
    asciiupper input.method,
    path,
    query,
    canonicalheaders,
    signedheaders,
    sha256hex input.body]

  let scope := date ++ "/" ++ input.region ++ "/" ++ input.service ++ "/aws4_request"

  let stringtosign := String.intercalate "\n" [
    "AWS4-HMAC-SHA256",
    input.datetime,
    scope,
    sha256hex canonicalrequest]

  let kdate := hmac ("AWS4" ++ input.secret).toUTF8 date
  let kregion := hmac kdate input.region
  let kservice := hmac kregion input.service
  let ksigning := hmac kservice "aws4_request"
  let signature := hexlower (hmac ksigning stringtosign)

  let out : Pairs String := [
    ("authorization",
      "AWS4-HMAC-SHA256 Credential=" ++ input.keyid ++ "/" ++ scope ++
      ", SignedHeaders=" ++ signedheaders ++
      ", Signature=" ++ signature),
    ("x-amz-date", input.datetime)]

  return if input.session.isEmpty then out else out ++ [("x-amz-security-token", input.session)]

end Sekreto
