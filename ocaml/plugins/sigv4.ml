(* AWS Signature Version 4, hand-rolled.

   The AWS providers need exactly one thing from the AWS SDK - request
   signing - and taking the SDK for it would break the no-dependency rule
   that keeps the ports honest. SigV4 is a stable, published algorithm built
   from HMAC-SHA256, which plugins/crypto.ml carries.

   `sigv4` is pure: the caller passes the timestamp, so the same input
   yields the same signature everywhere. That is what lets the shared spec
   carry known-answer cases that all ports must reproduce bit for bit, and
   lets the integration mock recompute the signature server-side. Nothing
   here samples the clock.

   A port of typescript/src/Sigv4.ts, which is canonical. *)

open Secret

(* One request to sign - the same declarative shape the shared spec uses.
   `datetime` is `YYYYMMDDTHHMMSSZ`, and it is the caller's. *)
type signing = {
  smethod : string;
  url : string;
  service : string;
  region : string;
  keyid : string;
  secret : string;
  datetime : string;
  headers : (string * string) list;
  body : string;
  session : string;
}

let nosigning =
  {
    smethod = "";
    url = "";
    service = "";
    region = "";
    keyid = "";
    secret = "";
    datetime = "";
    headers = [];
    body = "";
    session = "";
  }

(* RFC 3986 escaping, which is stricter than the usual URL encoder: AWS
   wants everything but the unreserved set escaped, byte by byte over UTF-8,
   with UPPERCASE hex. `!'()*` are escaped here and are not by the encoders
   most standard libraries offer. *)
let uriescape (text : string) : string =
  let out = Buffer.create (String.length text) in
  String.iter
    (fun ch ->
      let code = Char.code ch in
      if
        ('A' <= ch && ch <= 'Z')
        || ('a' <= ch && ch <= 'z')
        || ('0' <= ch && ch <= '9')
        || '-' = ch || '_' = ch || '.' = ch || '~' = ch
      then Buffer.add_char out ch
      else Buffer.add_string out (Printf.sprintf "%%%02X" code))
    text;
  Buffer.contents out

let hexvalue (ch : char) : int option =
  match ch with
  | '0' .. '9' -> Some (Char.code ch - Char.code '0')
  | 'a' .. 'f' -> Some (Char.code ch - Char.code 'a' + 10)
  | 'A' .. 'F' -> Some (Char.code ch - Char.code 'A' + 10)
  | _ -> None

let isutf8 (text : string) : bool =
  let at index = if index < String.length text then text.[index] else 'x' in
  let more index = match at index with '\x80' .. '\xBF' -> true | _ -> false in

  let rec walk index =
    index >= String.length text
    ||
    match (at index, at (index + 1)) with
    | '\x00' .. '\x7F', _ -> walk (index + 1)
    | '\xC2' .. '\xDF', '\x80' .. '\xBF' -> walk (index + 2)
    | '\xE0', '\xA0' .. '\xBF'
    | '\xED', '\x80' .. '\x9F'
    | ('\xE1' .. '\xEC' | '\xEE' | '\xEF'), '\x80' .. '\xBF' ->
      more (index + 2) && walk (index + 3)
    | '\xF0', '\x90' .. '\xBF' | '\xF1' .. '\xF3', '\x80' .. '\xBF' | '\xF4', '\x80' .. '\x8F' ->
      more (index + 2) && more (index + 3) && walk (index + 4)
    | _ -> false
  in
  walk 0

(* Percent-decode, and nothing else: `+` stays `+`, as on the wire. *)
let uridecode (text : string) : string =
  let refused () = fail "sekreto: sigv4: malformed escape in the query" in
  let out = Buffer.create (String.length text) in
  let len = String.length text in

  let rec walk index =
    if index < len then
      if '%' <> text.[index] then begin
        Buffer.add_char out text.[index];
        walk (index + 1)
      end
      else if index + 2 >= len then refused ()
      else
        match (hexvalue text.[index + 1], hexvalue text.[index + 2]) with
        | Some high, Some low ->
          Buffer.add_char out (Char.chr ((high * 16) + low));
          walk (index + 3)
        | _ -> refused ()
  in
  walk 0;

  let decoded = Buffer.contents out in
  if isutf8 decoded then decoded else refused ()

(* Split a query into pairs on `&`, then each on its FIRST `=`. A pair with
   no `=` keeps an empty value and is still emitted with one. *)
let canonicalquery (query : string) : string =
  if "" = query then ""
  else
    let pairs =
      List.map
        (fun pair ->
          match String.index_opt pair '=' with
          | None -> (uriescape (uridecode pair), "")
          | Some eq ->
            ( uriescape (uridecode (String.sub pair 0 eq)),
              uriescape (uridecode (String.sub pair (eq + 1) (String.length pair - eq - 1))) ))
        (String.split_on_char '&' query)
    in
    let sorted =
      List.stable_sort
        (fun (lk, lv) (rk, rv) -> if lk = rk then compare lv rv else compare lk rk)
        pairs
    in
    String.concat "&" (List.map (fun (key, value) -> key ^ "=" ^ value) sorted)

(* The url, hand-split into the four parts signing needs.

   Hand-split, not handed to a URL type: twelve URL parsers disagree about
   malformed input, and the signature covers `host` and the raw path, so a
   parser that normalises either of them signs something the server will not
   recompute. *)
type parts = { scheme : string; authority : string; tail : string }

let urlparts (url : string) : parts =
  let after at = String.sub url at (String.length url - at) in
  let mark = match findsub url "://" with Some at -> at + 3 | None -> 0 in
  let rest = after mark in
  let stop = match splitfirst rest "/?#" with Some at -> at | None -> String.length rest in
  { scheme = String.sub url 0 mark; authority = String.sub rest 0 stop; tail = after (mark + stop) }

let before (mark : char) (text : string) : string = List.hd (String.split_on_char mark text)

(* The address with its host as it is signed: in lower case, the port a
   plain number, and the scheme's own left out. *)
let plainaddr (addr : string) : string =
  let parts = urlparts addr in
  let scheme = String.lowercase_ascii parts.scheme in
  let naked = List.hd (List.rev (String.split_on_char '@' parts.authority)) in
  let host, port = Provider.splitaddr (scheme ^ naked ^ before '?' parts.tail) in
  let own = if "https://" = scheme then 443 else 80 in
  scheme ^ host ^ (if own = port then "" else ":" ^ string_of_int port) ^ parts.tail

(* Collapse every internal whitespace run - spaces AND tabs - to one space,
   after trimming. AWS folds header values before signing, so `a  b\tc`
   must sign as `a b c` or the service refuses the request. *)
let foldvalue (value : string) : string =
  let trimmed = trim value in
  let out = Buffer.create (String.length trimmed) in
  let inrun = ref false in
  String.iter
    (fun ch ->
      if ' ' = ch || '\t' = ch || '\n' = ch || '\r' = ch then inrun := true
      else begin
        if !inrun then Buffer.add_char out ' ';
        inrun := false;
        Buffer.add_char out ch
      end)
    trimmed;
  Buffer.contents out

(* Sign one request. Answers the headers to attach: authorization,
   x-amz-date, and x-amz-security-token when a session token was given, in
   that order - the spec compares the result as a whole JSON object, so the
   order is contract. *)
let sigv4 (input : signing) : (string * string) list =
  let parts = urlparts (plainaddr input.url) in
  let whole = before '#' parts.tail in
  let path = before '?' whole in
  let skip = min (String.length whole) (String.length path + 1) in
  let query = String.sub whole skip (String.length whole - skip) in
  let date = String.sub input.datetime 0 (min 8 (String.length input.datetime)) in

  (* The caller's headers first, then host, x-amz-date and the session
     token, so that those three win over anything the caller passed. *)
  let headers = ref [] in
  List.iter
    (fun (key, value) -> headers := assocset !headers (String.lowercase_ascii key) (foldvalue value))
    input.headers;
  headers := assocset !headers "host" parts.authority;
  headers := assocset !headers "x-amz-date" input.datetime;
  if "" <> input.session then headers := assocset !headers "x-amz-security-token" input.session;

  let sorted = List.stable_sort (fun (l, _) (r, _) -> compare l r) !headers in

  let canonicalheaders =
    String.concat "" (List.map (fun (key, value) -> key ^ ":" ^ value ^ "\n") sorted)
  in
  let signedheaders = String.concat ";" (List.map fst sorted) in

  let canonicalrequest =
    String.concat "\n"
      [
        String.uppercase_ascii input.smethod;
        (if "" = path then "/" else path);
        canonicalquery query;
        canonicalheaders;
        signedheaders;
        Crypto.sha256hex input.body;
      ]
  in

  let scope = date ^ "/" ^ input.region ^ "/" ^ input.service ^ "/aws4_request" in

  let stringtosign =
    String.concat "\n"
      [ "AWS4-HMAC-SHA256"; input.datetime; scope; Crypto.sha256hex canonicalrequest ]
  in

  let kdate = Crypto.hmac ("AWS4" ^ input.secret) date in
  let kregion = Crypto.hmac kdate input.region in
  let kservice = Crypto.hmac kregion input.service in
  let ksigning = Crypto.hmac kservice "aws4_request" in
  let signature = Crypto.hex (Crypto.hmac ksigning stringtosign) in

  let out =
    [
      ( "authorization",
        "AWS4-HMAC-SHA256 Credential=" ^ input.keyid ^ "/" ^ scope ^ ", SignedHeaders="
        ^ signedheaders ^ ", Signature=" ^ signature );
      ("x-amz-date", input.datetime);
    ]
  in

  if "" = input.session then out else out @ [ ("x-amz-security-token", input.session) ]
