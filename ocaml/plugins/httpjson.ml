(* One JSON round-trip, and the reads a response body needs.

   THE SHARED HTTP-JSON HELPER, AND IT LIVES UNDER plugins/ BECAUSE OF
   THAT. Seven of the ten plugin kinds dial a store over HTTPS; the four
   built-in kinds dial nothing, so a chain of built-ins must never link
   this module, the framing under it or the TLS binding under that. *)

open Secret

(* A url without its query string, for a message that must not leak one. *)
let bare = Http.bare

(* One JSON round-trip's result: the status, and the parsed body. *)
type answer = { status : int; jbody : Json.t option }

(* One JSON round-trip. Network failure is always an error - an unreachable
   store is a store that could not answer, never a store without the
   secret. `refuse` is asked first, and its exception raised as it is. *)
let fetchjson ?(headers = []) ?body ?refuse (meth : string) (url : string) : answer =
  (match refuse with
   | Some ask -> ( match ask meth url with Some refused -> raise refused | None -> ())
   | None -> ());
  let res = Http.request meth url headers body in
  let parsed = Json.parse res.Http.body in

  (* A success status promised JSON; a body that does not parse means the
     store could not answer coherently, and treating it as a miss would fall
     through to a weaker store. Error statuses may carry any body - they are
     decided on status alone. *)
  if 200 = res.Http.status && None = parsed then
    fail ("sekreto: malformed response from " ^ bare url);

  { status = res.Http.status; jbody = parsed }

(* The length of the JavaScript white space character at `at` in `text`, in
   UTF-8, or 0. JavaScript's set is not Unicode's: U+FEFF is in it, and
   U+0085 is not. *)
let jsspace (text : string) (at : int) : int =
  let byte (offset : int) : int =
    if at + offset < String.length text then Char.code text.[at + offset] else -1
  in
  match (byte 0, byte 1, byte 2) with
  | (0x20 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D), _, _ -> 1
  | 0xC2, 0xA0, _ -> 2
  | 0xE1, 0x9A, 0x80 | 0xE2, 0x81, 0x9F | 0xE3, 0x80, 0x80 | 0xEF, 0xBB, 0xBF -> 3
  | 0xE2, 0x80, third
    when (0x80 <= third && third <= 0x8A) || 0xA8 = third || 0xA9 = third || 0xAF = third ->
      3
  | _ -> 0

(* INTERNAL: the port's own tool reads VAULT_KV with it. *)
let rec pastspace (text : string) (at : int) : int =
  match jsspace text at with 0 -> at | size -> pastspace text (at + size)

let rec pastdigits (text : string) (radix : int) (at : int) : int =
  if Json.hexdigit text at < radix then pastdigits text radix (at + 1) else at

(* Whether the character at `at` is one of `any`. *)
let isat (text : string) (at : int) (any : string) : bool =
  at < String.length text && String.contains any text.[at]

(* Where the decimal number at `at` stops, which is `at` where there is
   none. *)
let pastdecimal (text : string) (at : int) : int =
  let whole = pastdigits text 10 at in
  let part = if isat text whole "." then pastdigits text 10 (whole + 1) else whole in
  if whole = at && part <= at + 1 then at
  else if not (isat text part "eE") then part
  else
    let power = if isat text (part + 1) "+-" then part + 2 else part + 1 in
    let stop = pastdigits text 10 power in
    if power = stop then part else stop

(* Rounded once: the leading bits an int holds, with one more that says
   whether any bit after them was set, times a power of two. *)
let radixed (text : string) (bits : int) (from : int) (stop : int) : float =
  let kept = ref 0 and sticky = ref 0 and dropped = ref 0 in
  for at = from to stop - 1 do
    for bit = bits - 1 downto 0 do
      let set = (Json.hexdigit text at lsr bit) land 1 in
      if 0 = !kept lsr 61 then kept := (!kept lsl 1) lor set
      else begin
        incr dropped;
        sticky := !sticky lor set
      end
    done
  done;
  (* A power this large is past a double whatever it multiplies. *)
  ldexp (float_of_int (!kept lor !sticky)) (min !dropped 4096)

(* Text as the canonical's Number() reads it: nan where it is no number
   there. *)
let textnumber (text : string) : float =
  let size = String.length text in
  let from = pastspace text 0 in
  let alone (start : int) (stop : int) : bool = start < stop && size = pastspace text stop in
  let bits =
    if not (isat text from "0") then 0
    else if isat text (from + 1) "xX" then 4
    else if isat text (from + 1) "oO" then 3
    else if isat text (from + 1) "bB" then 1
    else 0
  in

  if size = from then 0.0
  else if 0 < bits then
    let start = from + 2 in
    let stop = pastdigits text (1 lsl bits) start in
    if alone start stop then radixed text bits start stop else nan
  else
    let start = if isat text from "+-" then from + 1 else from in
    let word = start + 8 <= size && "Infinity" = String.sub text start 8 in
    let stop = if word then start + 8 else pastdecimal text start in
    if alone start stop then float_of_string (String.sub text from (stop - from)) else nan

(* When a logged-in token must be renewed, from its expiry in seconds (a
   JSON number, or a string as Azure IMDS sends it, read as the canonical's
   Number() reads it): now + max(seconds - 60, 1). A missing or zero expiry
   means never renew. *)
let never = infinity

let renewtime (expires : Json.t option) : float =
  let seconds =
    match expires with
    | Some (Json.Num value) -> value
    | Some (Json.Str value) -> textnumber value
    | _ -> 0.0
  in
  if Float.is_nan seconds || 0.0 >= seconds then never
  else (Unix.gettimeofday () *. 1000.0) +. (Float.max (seconds -. 60.0) 1.0 *. 1000.0)

let nowms () : float = Unix.gettimeofday () *. 1000.0

(* ---- reading a response ---------------------------------------------- *)

(* The text at a path in a response body, or nothing. A JSON null is nothing
   - a null field is a miss, never the string `null`. *)
let digtext (body : Json.t option) (keys : string list) : string option =
  Json.otext (Json.odig body keys)

(* The string at a path, insisting it really is a string: `__type` must be
   one, a 1Password vault list must be an array, a Doppler config an
   object. *)
let digstr (body : Json.t option) (keys : string list) : string option =
  Json.oasstr (Json.odig body keys)

let isset (value : string option) : bool =
  match value with Some text -> "" <> text | None -> false
