(* RUN: make test
   RUN-SOME: ./build/plugintest

   THE PLUGIN SEAM, WHICH THE CORPUS CANNOT SEE.

   Moving the provider kinds that open sockets, sign requests and spawn
   processes out of the core made a consumer's PLUGIN LIST decide what a
   chain can build: a kind nobody passed in is not in the catalog, and a
   chain naming it is refused. That is the intended behaviour, and it means
   a consumer can be broken without a single conformance case noticing -
   `test/sekreto_test.ml` hands the full set to every chain it builds, so
   it can never see a chain that is missing a kind, and it never reads
   `cli/cli.ml` at all.

   Two of the checks below read BUILT ARTIFACTS rather than sources,
   because that is where the boundary actually is: `nm build/coreonly`
   names every compilation unit the core-only program links, and
   `ocamlobjinfo` names every implementation each module imports. Both are
   compared by EXACT unit name, and both carry a control - a check whose
   inputs came back empty passes vacuously, and would have been a green
   suite over an unread binary. *)

module V = Value

let passcount = ref 0
let failcount = ref 0

let check (label : string) (ok : bool) : unit =
  if ok then incr passcount
  else begin
    incr failcount;
    print_endline ("FAIL - " ^ label)
  end

let same (label : string) (want : 'a) (got : 'a) : unit =
  if want = got then incr passcount
  else begin
    incr failcount;
    print_endline ("FAIL - " ^ label)
  end

let samelist (label : string) (want : string list) (got : string list) : unit =
  if want = got then incr passcount
  else begin
    incr failcount;
    print_endline ("FAIL - " ^ label);
    print_endline ("  want: " ^ String.concat " " want);
    print_endline ("  got:  " ^ String.concat " " got)
  end

(* The refusal a call raises, or the empty string when it did not raise. *)
let refusal (body : unit -> unit) : string =
  match body () with
  | () -> ""
  | exception Sekreto.Sekreto_error message -> message

let sorted (names : string list) : string list = List.sort compare names

let spec (kind : string) : Provider.spec = { Provider.nospec with kind }

let refsof (secrets : Sekreto.t) : string list =
  V.keys (Host.list (Sekreto.host secrets))

let statusof (secrets : Sekreto.t) (r : string) : string =
  V.as_str (V.get (Host.list (Sekreto.host secrets)) r)

let names (catalog : Defs.catalog) : string list =
  List.map V.as_str (V.items (Catalog.names catalog))

(* Everything a command wrote to stdout, as lines. *)
let lines (command : string) : string list =
  let channel = Unix.open_process_in command in
  let out = ref [] in
  (try
     while true do
       out := input_line channel :: !out
     done
   with End_of_file -> ());
  ignore (Unix.close_process_in channel);
  List.rev !out

let readfile (path : string) : string =
  let channel = open_in_bin path in
  Fun.protect
    ~finally:(fun () -> close_in_noerr channel)
    (fun () -> really_input_string channel (in_channel_length channel))

(* ---- the full set ----------------------------------------------------- *)

let () =
  let full = Allplugins.all () in

  samelist "the full set holds every kind"
    (sorted Provider.pluginkinds)
    (sorted (List.map (fun d -> d.Defs.dname) full));

  (* ...and the core's list of what ships as a plugin says the same. It is
     what tells a typo from a plugin nobody passed in, so a kind added on
     one side and not the other would give the wrong advice. *)
  same "eleven plugin kinds" 11 (List.length Provider.pluginkinds);
  samelist "four built-in kinds"
    [ "dotenv"; "env"; "file"; "memory" ]
    (sorted Provider.builtinkinds);

  (* Built, not held: `all` is a function returning fresh definitions, so
     two chains never share one and nothing is constructed at load time. *)
  let again = Allplugins.all () in
  same "the full set is built on demand" 11 (List.length again);
  check "two calls share no definition"
    (List.for_all2 (fun l r -> l != r) full again)

(* Naming a kind is not enough: a kind can be in the catalog and still fail
   to build. Construction is what the CLI does before any network. *)
let () =
  let every = Provider.builtinkinds @ Provider.pluginkinds in

  let secrets =
    Sekreto.sekreto ~plugins:(Allplugins.all ())
      (List.map
         (fun kind ->
           (* minivault refuses a chain entry with no passphrase, at
              construction. Nothing here reaches a file: every provider is
              lazy, and this case only builds the chain. *)
           { (spec kind) with addr = "http://127.0.0.1:8200"; token = "t"; dir = "/tmp";
             file = "/tmp/.env"; passphrase = "p" })
         every)
  in

  samelist "every kind builds from a spec" every (Sekreto.stores secrets);
  samelist "the host reads like the chain" (sorted every) (refsof secrets);
  check "every instance is live"
    (List.for_all (fun r -> "live" = statusof secrets r) (refsof secrets));
  Sekreto.close secrets

(* THE CONSUMER'S LIST IS THE BLIND SPOT THAT BITES. A CLI passing one
   plugin instead of ten leaves all fourteen conformance groups green and
   fails nine integration checks, because every corpus chain is handed the
   full set.

   Matched with the closing bracket, because a prefix is not the same
   claim: `~plugins:(Allplugins.all ())` is still a substring of
   `~plugins:(List.filteri ... (Allplugins.all ()))` if the bracket is left
   off the pattern. *)
let () =
  let source = readfile "cli/cli.ml" in

  check "the CLI source was read" (1000 < String.length source);
  check "the CLI passes the full set"
    (None
    <> Sekreto.findsub source
         "Sekreto.sekreto ~plugins:(Allplugins.all ()) ?refuse:(refusing ()) (chainfor source)")

(* ---- what a consumer sees --------------------------------------------- *)

let () =
  let secrets =
    Sekreto.sekreto
      ~plugins:[ Hashicorp.plugin () ]
      [
        { (spec "memory") with values = [ ("API_TOKEN", "tok01") ] };
        { (spec "hashicorp") with name = "prod"; addr = "https://vault.example.com"; token = "t" };
      ]
  in

  samelist "one plugin is enough" [ "memory"; "prod" ] (Sekreto.stores secrets);
  samelist "one plugin: sources"
    [ "memory"; "hashicorp:https://vault.example.com/secret" ]
    (Sekreto.sources secrets);
  same "one plugin: the chain answers" "tok01" (Sekreto.get secrets "api.token");

  (* The plugin host is what the chain is made of, and it reads like the
     chain: the kind, or kind$store for a named store. *)
  samelist "one plugin: the refs" [ "hashicorp$prod"; "memory" ] (refsof secrets);
  samelist "one plugin: the catalog"
    [ "dotenv"; "env"; "file"; "hashicorp"; "memory" ]
    (names (Sekreto.catalog secrets));

  Sekreto.close secrets;

  (* ...and a kind that was not passed in is refused, naming the fix. *)
  same "a kind that was not passed in is refused, naming the fix"
    ("sekreto: unknown provider kind: doppler (available: dotenv, env, file, hashicorp, memory)"
   ^ " - doppler is a sekreto plugin, not built in: pass it in the plugins option")
    (refusal (fun () ->
         ignore
           (Sekreto.sekreto ~plugins:[ Hashicorp.plugin () ]
              [ { (spec "doppler") with token = "t" } ])));

  (* A kind nobody ships is a typo, and gets no such hint. *)
  same "a typo gets no plugin hint"
    "sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)"
    (refusal (fun () -> ignore (Sekreto.sekreto [ spec "vualt" ])))

(* Two providers MAY share a store name - a directed read walks both, and
   the spec pins it - but an instance ref may not, so the second gets a
   numbered tag from the host and keeps its store name. *)
let () =
  let secrets =
    Sekreto.sekreto
      [
        spec "memory";
        { (spec "memory") with values = [ ("API_TOKEN", "second") ] };
        { (spec "memory") with name = "pair" };
        { (spec "memory") with name = "pair"; values = [ ("API_TOKEN", "pair2") ] };
      ]
  in

  samelist "a repeat keeps the store" [ "memory"; "pair" ] (Sekreto.stores secrets);
  samelist "a repeat numbers the instance"
    [ "memory"; "memory$1"; "memory$2"; "memory$pair" ]
    (refsof secrets);
  same "a directed read walks both" "second" (Sekreto.getfrom secrets "memory" "api.token");
  same "a directed read walks both, named" "pair2" (Sekreto.getfrom secrets "pair" "api.token");
  Sekreto.close secrets

let () =
  same "a store name must be a valid tag" "sekreto: invalid store name: my store"
    (refusal (fun () ->
         ignore (Sekreto.sekreto [ { (spec "memory") with name = "my store" } ])))

(* ---- custom kinds, and what crosses the boundary ---------------------- *)

let shouty (values : (string * string) list) : Sekreto.provider =
  {
    Sekreto.lookup = (fun name -> List.assoc_opt (String.uppercase_ascii name) values);
    describe = (fun () -> "shouty");
  }

let () =
  let secrets =
    Sekreto.sekreto
      ~plugins:[ Provider.providerplugin "shouty" (fun spec -> shouty spec.Provider.values) ]
      [ { (spec "shouty") with values = [ ("API.TOKEN", "loud") ] } ]
  in

  same "a custom kind is one providerplugin call" "loud" (Sekreto.get secrets "api.token");
  samelist "a custom kind is an instance like any other" [ "shouty" ] (refsof secrets);
  Sekreto.close secrets

(* A provider that refuses its own configuration raises a Sekreto_error from
   inside the plugin's `define`. The spec pins that message byte for byte,
   so it must come back out of the host as itself - not wrapped as
   plugin_define_failed, and not as a plugin error. *)
let () =
  let picky =
    Provider.providerplugin "picky" (fun spec ->
        if [] = spec.Provider.values then Sekreto.fail "sekreto: picky: no values"
        else shouty spec.Provider.values)
  in

  same "a Sekreto_error raised in define comes back out as itself"
    "sekreto: picky: no values"
    (refusal (fun () -> ignore (Sekreto.sekreto ~plugins:[ picky ] [ spec "picky" ])));

  (* The real one, from a shipped plugin, through the same door. *)
  same "a plugin's own refusal crosses intact"
    "sekreto: hashicorp: unsupported kv version: 3"
    (refusal (fun () ->
         ignore
           (Sekreto.sekreto ~plugins:(Allplugins.all ())
              [ { (spec "hashicorp") with addr = "http://127.0.0.1:1"; token = "t"; kv = 3 } ])));

  (* A document's `iterations` is none given, a count a stretch runs, or
     -1, which the vault refuses. *)
  List.iter
    (fun (held, written, want) ->
      let options = Provider.optionsof (spec "minivault") in
      Value.set options "iterations" held;
      same ("iterations: " ^ written) (string_of_int want)
        (string_of_int (Provider.specof options).iterations))
    [
      (Value.Null, "null", 0);
      (Value.Num 0.0, "0", 0);
      (Value.Str "", "\"\"", 0);
      (Value.Bool false, "false", 0);
      (Value.Num 1.0, "1", 1);
      (Value.Num 1000.0, "1000", 1000);
      (Value.Num 2147483647.0, "2147483647", 2147483647);
      (Value.Num 1.5, "1.5", -1);
      (Value.Str "5", "\"5\"", -1);
      (Value.Str "five", "\"five\"", -1);
      (Value.Bool true, "true", -1);
      (Value.List (ref [ Value.Num 1000.0 ]), "[1000]", -1);
      (Value.Map (ref [ ("a", Value.Num 1.0) ]), "{\"a\":1}", -1);
      (Value.Num (-1.0), "-1", -1);
      (Value.Num 2147483648.0, "2147483648", -1);
      (Value.Num 4294967297.0, "4294967297", -1);
      (Value.Num 1e21, "1e21", -1);
    ];
  same "no iterations" "0"
    (string_of_int (Provider.specof (Provider.optionsof (spec "minivault"))).iterations);

  (* Options can hold a number that JSON has no text for. An infinite kv
     is no version, and NaN is none given, as the address asked shows. *)
  List.iter
    (fun (held, wanted) ->
      let options =
        Provider.optionsof { (spec "hashicorp") with addr = "http://127.0.0.1:1"; token = "t" }
      in
      Value.set options "kv" (Value.Num held);
      same
        ("kv: " ^ string_of_float held)
        wanted
        (refusal (fun () ->
             let asked _ url = Some (Sekreto.Sekreto_error ("asked " ^ url)) in
             let secrets =
               Sekreto.sekreto ~plugins:(Allplugins.all ()) ~refuse:asked [ Provider.specof options ]
             in
             ignore (Sekreto.get secrets "api.token"))))
    [
      (infinity, "sekreto: hashicorp: unsupported kv version: Infinity");
      (neg_infinity, "sekreto: hashicorp: unsupported kv version: -Infinity");
      (nan, "asked http://127.0.0.1:1/v1/secret/data/api");
    ];

  (* A document's kv reaches the store's check as it was written, by
     `specof` and by `kvjson` alike. Read as an int on the way, "two" passed
     for none given and 1.5 for version 1. *)
  List.iter
    (fun (held, written, refused) ->
      let wanted = if "" = refused then "" else "sekreto: hashicorp: unsupported kv version: " ^ refused in
      let base = { (spec "hashicorp") with addr = "http://127.0.0.1:1"; token = "t" } in
      let options = Provider.optionsof base in
      Value.set options "kv" held;
      List.iter
        (fun given ->
          same ("kv: " ^ written) wanted
            (refusal (fun () -> ignore (Sekreto.sekreto ~plugins:(Allplugins.all ()) [ given ]))))
        [ Provider.specof options; { base with kvjson = written } ])
    [
      (Value.Num 1.0, "1", "");
      (Value.Num 2.0, "2", "");
      (Value.Null, "null", "");
      (Value.Num 0.0, "0", "");
      (Value.Str "", "\"\"", "");
      (Value.Bool false, "false", "");
      (Value.Num 3.0, "3", "3");
      (Value.Num 1.5, "1.5", "1.5");
      (Value.Str "two", "\"two\"", "two");
      (Value.Str "1", "\"1\"", "1");
      (Value.Bool true, "true", "true");
      (Value.Num (-1.0), "-1", "-1");
      (Value.Num 4294967297.0, "4294967297", "4294967297");
      (Value.List (ref [ Value.Num 1.0 ]), "[1]", "[1]");
      (Value.Map (ref [ ("a", Value.Num 1.0) ]), "{\"a\":1}", "{\"a\":1}");
    ]

(* ---- an expiry ---------------------------------------------------------- *)

(* Each row is a text and the seconds from now to its renew time in the
   canonical port: never, a count, or 1e30 for a time past any process. *)
let expiries =
  [
    ("plain", "3600", "3540");
    ("spaces", " 3600 ", "3540");
    ("tabnl", "\t3600\n", "3540");
    ("lead-nbsp", "\xc2\xa03600", "3540");
    ("trail-ideosp", "3600\xe3\x80\x80", "3540");
    ("lead-feff", "\xef\xbb\xbf3600", "3540");
    ("lead-ls", "\xe2\x80\xa83600", "3540");
    ("lead-nel", "\xc2\x853600", "never");
    ("trail-nel", "3600\xc2\x85", "never");
    ("lead-zwsp", "\xe2\x80\x8b3600", "never");
    ("hex", "0x10", "1");
    ("hex-upper", "0X1F4", "440");
    ("hex-spaces", " 0x1F4 ", "440");
    ("octal", "0o1750", "940");
    ("binary", "0b1111101000", "940");
    ("hex-neg", "-0x10", "never");
    ("hex-plus", "+0x10", "never");
    ("hex-empty", "0x", "never");
    ("hex-float", "0x1p10", "never");
    ("octal-bad", "0o8", "never");
    ("binary-bad", "0b2", "never");
    ("exp", "1e3", "940");
    ("exp-upper", "1E3", "940");
    ("exp-plus", "1e+3", "940");
    ("exp-neg", "1e-3", "1");
    ("exp-empty", "1e", "never");
    ("exp-only", "e3", "never");
    ("point-lead", ".5e4", "4940");
    ("point-trail", "5000.", "4940");
    ("point-trail-exp", "5.e3", "4940");
    ("point-only", ".", "never");
    ("half", "0.5", "1");
    ("plus", "+3600", "3540");
    ("minus", "-3600", "never");
    ("plus-only", "+", "never");
    ("plus-space", "+ 3600", "never");
    ("two-signs", "--3600", "never");
    ("infinity", "Infinity", "never");
    ("plus-infinity", "+Infinity", "never");
    ("minus-infinity", "-Infinity", "never");
    ("infinity-lower", "infinity", "never");
    ("inf", "inf", "never");
    ("nan-lower", "nan", "never");
    ("nan", "NaN", "never");
    ("underscore", "1_000", "never");
    ("suffix-d", "1000d", "never");
    ("suffix-f", "1000f", "never");
    ("suffix-n", "1000n", "never");
    ("suffix-l", "1000L", "never");
    ("arabic-digits", "\xd9\xa1\xd9\xa0\xd9\xa0\xd9\xa0", "never");
    ("fullwidth-digits", "\xef\xbc\x91\xef\xbc\x90\xef\xbc\x90\xef\xbc\x90", "never");
    ("empty", "", "never");
    ("blank", "   ", "never");
    ("comma-group", "1,000", "never");
    ("comma-point", "1000,5", "never");
    ("trailing-text", "3600abc", "never");
    ("inner-space", "36 00", "never");
    ("huge-exp", "1e400", "never");
    ("big", "1e30", "1e30");
    ("big-digits", "1000000000000000000000000000000", "1e30");
    ("lead-zeros", "00500", "440");
    ("zero", "0", "never");
    ("neg-zero", "-0", "never");
    ("true-text", "true", "never");
    ("null-text", "null", "never");
  ]

let leadof (value : Json.t) : string =
  let at = Httpjson.renewtime (Some value) in
  let ahead = (at -. Httpjson.nowms ()) /. 1000.0 in
  if Httpjson.never = at then "never"
  else if not (0.0 < ahead) then "past"
  else if 1e9 <= ahead then "1e30"
  else Printf.sprintf "%.0f" ahead

(* An expiry is read as the canonical's Number() reads it. *)
let () =
  let run (ch : char) (count : int) : string = String.make count ch in
  let texts =
    expiries
    @ [
        ("a thousand digits", run '9' 1000, "never");
        ("a thousand digits below zero", "-" ^ run '9' 1000, "never");
        ("a thousand hex digits", "0x" ^ run 'f' 1000, "never");
        ("256 hex digits", "0x" ^ run 'f' 256, "never");
        ("255 hex digits", "0x" ^ run 'f' 255, "never");
        ("a thousand zeros in hex", "0x" ^ run '0' 1000 ^ "1f4", "440");
        ("an exponent of a thousand digits", "1e" ^ run '9' 1000, "never");
        ("an exponent of a thousand digits below zero", "1e-" ^ run '9' 1000, "never");
        ("a thousand zeros after the point", "0." ^ run '0' 1000 ^ "36e1004", "3540");
        ("a thousand zeros before it", "36" ^ run '0' 1000 ^ "e-998", "3540");
        ("the largest double", "1.7976931348623157e308", "never");
        ("past the largest double", "1.7976931348623159e308", "never");
        ("the least double", "4.9e-324", "1");
        ("below the least double", "2e-324", "never");
        ("the largest int", "4611686018427387903", "1e30");
        ("past the largest int", "4611686018427387904", "1e30");
        ("a byte that is not UTF-8", "3600\xff", "never");
        ("a cut character", "3600\xe3\x80", "never");
        ("a NUL", "3600\000", "never");
      ]
  in
  let numbers =
    [
      (3600.0, "3540"); (1.5, "1"); (60.25, "1"); (1e30, "1e30"); (0.0, "never");
      (-0.0, "never"); (-5.0, "never"); (nan, "never"); (infinity, "never");
      (neg_infinity, "never"); (max_float, "never"); (4.9e-324, "1");
    ]
  in
  let apart (label : string) (value : Json.t) (want : string) : string option =
    let got = leadof value in
    if want = got then None else Some (Printf.sprintf "%s: %s, not %s;" label want got)
  in
  samelist "an expiry is read as Number() reads it" []
    (List.filter_map (fun (label, text, want) -> apart label (Json.Str text) want) texts
    @ List.filter_map
        (fun (held, want) -> apart (Printf.sprintf "%g" held) (Json.Num held) want)
        numbers);

  (* The language has no whole number of any size, so the port rounds a
     literal in another radix itself: once, half to even. *)
  let rounded (text, want) =
    let got = Httpjson.textnumber text in
    if want = got then None else Some (Printf.sprintf "%s: %h, not %h;" text want got)
  in
  samelist "a literal in another radix is rounded once" []
    (List.filter_map rounded
       [
         ("0x1fffffffffffff", 9007199254740991.0);
         ("0x20000000000001", 9007199254740992.0);
         ("0x20000000000003", 9007199254740996.0);
         ("0x3fffffffffffff", 18014398509481984.0);
         ("0x8000000000000400", 9223372036854775808.0);
         ("0x8000000000000401", 9223372036854777856.0);
         ("0x800000000000040000000000", 39614081257132168796771975168.0);
         ("0x800000000000040000000001", 39614081257132177592864997376.0);
         ("0o400000000000000001", 9007199254740992.0);
         ("0o400000000000000003", 9007199254740996.0);
         ("0xfffffffffffff8" ^ run '0' 242, max_float);
         ("0xfffffffffffffc" ^ run '0' 242, infinity);
         ("0b" ^ run '1' 1024, infinity);
       ]);
  samelist "text that is no such literal is no number" []
    (List.filter
       (fun text -> not (Float.is_nan (Httpjson.textnumber text)))
       [ "0x"; "0x-1"; "-0x10"; "+0x10"; "0x1g"; "0x_1"; "0b102"; "0o8"; "0x\xef\xbc\x91" ])

(* ...and any other error is not sekreto's to rewrite: it surfaces as the
   host reports it, naming the instance and the cause.

   `providerplugin` cannot produce one - its `make` raises a Sekreto_error
   or nothing - so the case is reachable only for a definition built by
   hand, which is exactly the definition sekreto did not write. *)
let () =
  let broken =
    {
      Defs.dname = "broken";
      shape = V.vnull;
      define = Some (fun _inst -> Types.fail "plugin_bare" "boom");
      activate = None;
      deactivate = None;
      close = None;
      reconfigure = None;
    }
  in

  match Sekreto.sekreto ~plugins:[ broken ] [ spec "broken" ] with
  | _ -> check "a definition that raises does not build" false
  | exception Types.Plugin_error err ->
    same "any other error raised in define is the host's report of it" "plugin_define_failed"
      err.Types.code;
    check "the host's report names the cause"
      (None <> Sekreto.findsub err.Types.message "boom");
    check "the host's report names the instance"
      (None <> Sekreto.findsub err.Types.message "broken")
  | exception Sekreto.Sekreto_error message ->
    check ("sekreto rewrote an error that was not its own: " ^ message) false

(* A definition that is not a provider plugin at all - it loads, it
   activates, it exports nothing - is refused by name. Python's twin of
   this test passes a MODULE where a definition belongs; OCaml's type
   system refuses that outright, and what remains checkable is a definition
   that is not one of sekreto's. *)
let () =
  let hollow =
    {
      Defs.dname = "hollow";
      shape = V.vnull;
      define = None;
      activate = None;
      deactivate = None;
      close = None;
      reconfigure = None;
    }
  in

  same "a definition that is not a provider plugin is refused"
    "sekreto: plugin hollow exported no provider"
    (refusal (fun () -> ignore (Sekreto.sekreto ~plugins:[ hollow ] [ spec "hollow" ])))

(* A plugin that names a built-in kind replaces it: that is how a host
   substitutes an implementation, and never an accident, because the four
   names are documented. *)
let () =
  let replaced =
    Provider.providerplugin "memory" (fun _spec ->
        { Sekreto.lookup = (fun _name -> Some "replaced"); describe = (fun () -> "memory") })
  in

  let secrets =
    Sekreto.sekreto ~plugins:[ replaced ]
      [ { (spec "memory") with values = [ ("API_TOKEN", "original") ] } ]
  in

  same "a plugin may replace a built-in kind" "replaced" (Sekreto.get secrets "api.token");
  samelist "replacing adds no kind"
    [ "dotenv"; "env"; "file"; "memory" ]
    (names (Sekreto.catalog secrets));
  Sekreto.close secrets

(* A provider already built joins the chain as it is, under its own store
   name, backed by no instance. *)
let () =
  let secrets =
    Sekreto.make ~names:[ ""; "quiet" ]
      [ shouty [ ("API.TOKEN", "loud") ]; shouty [] ]
  in

  samelist "a live provider joins the chain" [ "shouty"; "quiet" ] (Sekreto.stores secrets);
  samelist "a live provider is backed by no instance" [] (refsof secrets);
  same "a live provider answers" "loud" (Sekreto.get secrets "api.token")

let () =
  (* The provider table is module-global, so a chain that has been closed
     and one that was refused must both leave it where they found it. *)
  let before = Provider.stashed () in

  let secrets =
    Sekreto.sekreto [ { (spec "memory") with values = [ ("API_TOKEN", "tok01") ] } ]
  in

  same "one built-in is a chain" "tok01" (Sekreto.get secrets "api.token");
  same "a live chain holds its provider" (before + 1) (Provider.stashed ());
  Sekreto.close secrets;

  samelist "close unloads every instance" [] (refsof secrets);
  samelist "close empties the chain" [] (Sekreto.stores secrets);
  same "close makes a read miss" None (Sekreto.tryget secrets "api.token");
  same "close keeps redaction" "token=[redacted]" (Sekreto.redacttext secrets "token=tok01");
  same "close hands every handle back" before (Provider.stashed ());

  (* A construction that fails partway leaves nothing behind either: the
     first entry was built before the second was refused. *)
  ignore
    (refusal (fun () ->
         ignore
           (Sekreto.sekreto
              [ { (spec "memory") with values = [ ("API_TOKEN", "tok01") ] }; spec "doppler" ])));
  same "a refused chain leaves nothing behind" before (Provider.stashed ())

(* ---- the core reaches no plugin --------------------------------------- *)

(* THE UNIT NAMES, TAKEN FROM THE SOURCE TREE rather than written out, so a
   plugin module added tomorrow is covered today. `plugins/http.ml` is the
   compilation unit `Http`; nothing here matches on a substring. *)
let pluginunits : string list =
  sorted
    (List.filter_map
       (fun entry ->
         if Filename.check_suffix entry ".ml" then Some (String.capitalize_ascii (Filename.remove_extension entry))
         else None)
       (Array.to_list (Sys.readdir "plugins")))

(* Every compilation unit linked into a native binary has exactly one entry
   symbol: `caml<Unit>__entry` up to OCaml 5.0, `caml<Unit>.entry` from 5.1
   (`$entry` on macOS and Windows). Read them back by exact name. *)
let unitsof (binary : string) : string list =
  let entryof symbol =
    List.find_map
      (fun wanted ->
        if String.starts_with ~prefix:"caml" symbol && String.ends_with ~suffix:wanted symbol
        then Some (String.sub symbol 4 (String.length symbol - 4 - String.length wanted))
        else None)
      [ "__entry"; ".entry"; "$entry" ]
  in
  sorted
    (List.filter_map
       (fun line ->
         match String.rindex_opt line ' ' with
         | None -> None
         | Some at -> entryof (String.sub line (at + 1) (String.length line - at - 1)))
       (lines ("nm " ^ Filename.quote binary)))

let () =
  (* THE CONTROL COMES FIRST. Sixteen modules live under plugins/, and if
     the listing came back short the intersection below would be empty for
     the wrong reason. *)
  check "the plugin modules were listed" (15 < List.length pluginunits);
  check "the plugin modules include Hashicorp" (List.mem "Hashicorp" pluginunits);

  let core = unitsof "build/coreonly" in
  let cli = unitsof "build/sekreto-cli" in

  (* AND THE SECOND CONTROL: the same extraction, run over a binary that
     DOES link every plugin, finds every one of them. An extraction that
     read nothing, or that read the wrong symbols, fails here rather than
     passing the check it is meant to police. *)
  check "nm read the core-only binary" (20 < List.length core);
  check "nm read the CLI binary" (20 < List.length cli);
  List.iter
    (fun unit ->
      check ("the CLI links " ^ unit) (List.mem unit cli))
    pluginunits;

  (* The claim itself, unit by unit and by exact name. *)
  List.iter
    (fun unit ->
      check ("the core links no " ^ unit) (not (List.mem unit core)))
    pluginunits;

  (* ...and it linked the core, so the absence above is absence and not an
     empty read. *)
  List.iter
    (fun unit -> check ("the core links " ^ unit) (List.mem unit core))
    [ "Sekreto"; "Provider"; "Secret"; "Json"; "Host"; "Catalog"; "Value"; "Defs" ];

  (* A LIST THAT IS NOT THE DIRECTORY LISTING, because the listing answers
     the wrong question if a module MOVES. `plugins/http.ml` dragged back
     into `src/` would leave the check above with nothing to find; these
     names may not be in a core-only binary wherever their source sits. *)
  List.iter
    (fun unit -> check ("the core links no " ^ unit ^ " under any name") (not (List.mem unit core)))
    ([ "Http"; "Httpjson"; "Tls"; "Sigv4"; "Crypto"; "Runcmd"; "Allplugins" ]
    @ List.map String.capitalize_ascii Provider.pluginkinds);

  (* And the general form of the same question: every unit in the binary
     that is not the OCaml runtime was compiled against build/core, the
     staging directory that holds the core's interfaces and voxgig/plugin's
     and no interface from `plugins/`. A unit with no interface there got
     in by a route nobody intended. *)
  let runtime unit =
    String.starts_with ~prefix:"Stdlib" unit
    || String.starts_with ~prefix:"Camlinternal" unit
    || List.mem unit [ "Unix"; "UnixLabels"; "Std_exit" ]
  in
  let own = List.filter (fun unit -> not (runtime unit)) core in

  check "the core-only binary has units of its own" (5 < List.length own);
  List.iter
    (fun unit ->
      check
        ("the core was compiled against " ^ unit)
        (Sys.file_exists ("build/core/" ^ String.uncapitalize_ascii unit ^ ".cmi")))
    own;

  (* The C side says the same thing louder: the TLS binding is a plugin
     concern, so a core-only program loads no OpenSSL at all. *)
  let names binary =
    String.concat " " (lines ("ldd " ^ Filename.quote binary))
  in
  let corelibs = names "build/coreonly" and clilibs = names "build/sekreto-cli" in

  check "ldd read the core-only binary" (None <> Sekreto.findsub corelibs "libc.so");
  check "ldd read the CLI binary" (None <> Sekreto.findsub clilibs "libc.so");
  check "the CLI loads libssl" (None <> Sekreto.findsub clilibs "libssl");
  check "the CLI loads libcrypto" (None <> Sekreto.findsub clilibs "libcrypto");
  check "the core loads no libssl" (None = Sekreto.findsub corelibs "libssl");
  check "the core loads no libcrypto" (None = Sekreto.findsub corelibs "libcrypto");

  (* ...AND IT RUNS. A core-only consumer that LINKS is not the same claim
     as one that WORKS, and nothing else in this port ever executes a
     binary built without the plugin archive: build/coreonly was compiled,
     read by nm and ldd, and never started. *)
  let ran = lines "./build/coreonly" in
  let line index = match List.nth_opt ran index with Some text -> text | None -> "" in

  check "the core-only consumer ran" (3 = List.length ran);
  same "the core-only chain answers" "secret: tok01" (line 0);
  same "the core-only chain names its stores" "stores: memory env dotenv file" (line 1);
  List.iter
    (fun r ->
      check ("the core-only host has " ^ r ^ " live")
        (None <> Sekreto.findsub (line 2) (r ^ "=live")))
    [ "memory"; "env"; "dotenv"; "file" ]

(* WHAT EACH MODULE IMPORTS, from the compiled unit rather than from a
   `open` line: ocamlobjinfo's "Implementations imported" is the linker's
   own answer, and it names a module reached through a re-export as readily
   as one named outright.

   It names what the unit imports ITSELF, and nothing further. So a list
   read off one unit answers "does this module NAME transport", never "does
   this module REACH it" - see `reaches` below, which walks the difference,
   because a helper that grew an edge would leave the first answer right
   and the second one wrong. *)
let importsof (unit : string) : string list =
  let out = ref [] in
  let inside = ref false in

  List.iter
    (fun line ->
      let trimmed = String.trim line in
      if String.starts_with ~prefix:"Implementations imported" trimmed then inside := true
      else if "" <> trimmed && not (String.starts_with ~prefix:"\t" line) then inside := false
      else if !inside then
        match String.rindex_opt trimmed '\t' with
        | Some at -> out := String.sub trimmed (at + 1) (String.length trimmed - at - 1) :: !out
        | None -> out := trimmed :: !out)
    (lines ("ocamlobjinfo " ^ Filename.quote unit));

  sorted !out

(* THE WHOLE CLOSURE of a unit, walked one `Implementations imported` list
   at a time over the compiled units this port built.

   A DIRECT list is not the claim "reaches no transport" makes. Adding one
   line to `plugins/runcmd.ml` that calls `Http.request` leaves every
   direct list in this file unchanged - secretspec still imports exactly
   `Provider Runcmd Secret Stdlib Unix` - while a consumer whose only
   plugin is secretspec starts linking `Http` and `Tls` and loading
   libssl. This walk is what sees that; an audit found it by making
   exactly that edit. *)
let cmxof (unit : string) : string option =
  let named dir = dir ^ "/" ^ String.uncapitalize_ascii unit ^ ".cmx" in
  if Sys.file_exists (named "build/plugins") then Some (named "build/plugins")
  else if Sys.file_exists (named "build/core") then Some (named "build/core")
  else None

let reaches (unit : string) : string list =
  let seen = ref [] in
  let rec walk name =
    if not (List.mem name !seen) then begin
      seen := name :: !seen;
      match cmxof name with None -> () | Some file -> List.iter walk (importsof file)
    end
  in
  walk unit;
  sorted (List.filter (fun name -> unit <> name) !seen)

let () =
  let coremodules = [ "json"; "secret"; "provider"; "sekreto" ] in

  List.iter
    (fun name ->
      let imported = importsof ("build/core/" ^ name ^ ".cmx") in
      check ("ocamlobjinfo read " ^ name) (2 < List.length imported);
      List.iter
        (fun unit ->
          check ("src/" ^ name ^ ".ml imports no " ^ unit) (not (List.mem unit imported)))
        pluginunits)
    coremodules;

  (* The control for the reader itself: the core's own graph is there to be
     read, so a parser that answered nothing would fail here. *)
  check "the facade imports the built-ins"
    (List.mem "Provider" (importsof "build/core/sekreto.cmx"));
  check "the facade imports the plugin host"
    (List.mem "Host" (importsof "build/core/sekreto.cmx"));

  (* One plugin imports itself, the core, and - only if it dials one - the
     shared HTTP-JSON helper. It never imports another provider kind, and
     it never imports the full set. *)
  let hashicorp = importsof "build/plugins/hashicorp.cmx" in
  samelist "one plugin imports only what it needs"
    [ "Httpjson"; "Json"; "Provider"; "Secret"; "Stdlib"; "Stdlib__Option"; "Unix" ]
    hashicorp;

  (* secretspec reads its own CLI and nothing else, so it NAMES no HTTP
     client. If that ever stops being true it is a real change, not a
     tidy-up. *)
  samelist "secretspec names no transport"
    [ "Provider"; "Runcmd"; "Secret"; "Stdlib"; "Unix" ]
    (importsof "build/plugins/secretspec.cmx");

  (* ...and it REACHES none either, which is the claim that matters and a
     different question: a consumer whose only plugin is secretspec links
     no HTTP client, no TLS binding and no OpenSSL. Walked, not read off
     one unit - `Runcmd` is in the list above, so an HTTP edge inside it
     would be invisible there. *)
  let secretspecreach = reaches "Secretspec" in
  check "the secretspec closure was walked" (3 < List.length secretspecreach);
  List.iter
    (fun unit -> check ("secretspec reaches no " ^ unit) (not (List.mem unit secretspecreach)))
    [ "Http"; "Httpjson"; "Tls"; "Sigv4"; "Crypto" ];

  (* THE CONTROL FOR THE WALK: the same walk over a plugin that DOES dial
     finds the transport under it, so a walk that came back short fails
     here rather than passing the check above vacuously. *)
  let hashicorpreach = reaches "Hashicorp" in
  List.iter
    (fun unit -> check ("the hashicorp closure reaches " ^ unit) (List.mem unit hashicorpreach))
    [ "Http"; "Httpjson"; "Tls" ];

  (* ...and no plugin reaches the full set, which is what makes naming one
     kind cost one kind. *)
  List.iter
    (fun unit ->
      let file = "build/plugins/" ^ String.uncapitalize_ascii unit ^ ".cmx" in
      if "Allplugins" <> unit && Sys.file_exists file then
        check (unit ^ " imports no full set") (not (List.mem "Allplugins" (importsof file))))
    pluginunits

let () =
  Printf.printf "\n%d passed, %d failed\n" !passcount !failcount;
  exit (if 0 = !failcount then 0 else 1)
