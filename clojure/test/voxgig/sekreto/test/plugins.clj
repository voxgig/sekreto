;; RUN: make test
;; RUN-SOME: java -cp "$(clojure -Spath):$PLUGIN/clojure/src:test" \
;;             clojure.main -m voxgig.sekreto.test.plugins unknownkind
;;
;; THE PLUGIN SEAM, from both sides.
;;
;; Moving the provider kinds that open sockets and spawn processes out of
;; the core made a consumer's PLUGIN LIST load-bearing: a kind nobody passed
;; in is not in the catalog, and a chain naming it is refused. That is the
;; intended behaviour, and it means a consumer can be broken without a
;; single conformance test noticing - the conformance suite passes every
;; plugin to every chain it builds, so it can never see a missing one. So
;; the full set is pinned here: it holds every kind, every kind builds, and
;; the CLI passes it.
;;
;; The other half is the boundary itself, and in Clojure that is the
;; classpath and the require graph. These tests read both in a FRESH JVM,
;; which no assertion inside this one could fake: a JVM whose classpath is
;; this one minus `plugins/` builds a chain of built-ins and cannot so much
;; as find a plugin namespace, and `loaded-libs` after a require is the
;; whole truth about what the process has read.
;;
;; A translation of python/tests/test_plugins.py, which is the model.

(ns voxgig.sekreto.test.plugins
  (:require [clojure.java.io :as io]
            [clojure.string :as string]
            [voxgig.plugin.catalog :as catalog]
            [voxgig.plugin.host :as host]
            [voxgig.plugin.types :as plugintypes]
            [voxgig.sekreto :as sekreto]
            [voxgig.sekreto.json :as json]
            [voxgig.sekreto.provider :as provider]
            [voxgig.sekreto.plugins :as plugins]
            [voxgig.sekreto.plugins.hashicorp :refer [hashicorp]]
            [voxgig.sekreto.plugins.httpjson :as httpjson]
            [voxgig.sekreto.plugins.proc :as proc])
  (:import [java.io File]
           [java.nio.file Files OpenOption Paths]
           [java.nio.file.attribute FileAttribute PosixFilePermissions])
  (:gen-class))

(def PLUGINS
  ["awsparams" "awssecrets" "azuresecrets" "boru" "doppler" "gcpsecrets"
   "hashicorp" "infisical" "minivault" "onepassword" "secretspec"])

(def EVERY (vec (sort (concat ["dotenv" "env" "file" "memory"] PLUGINS))))

(def ONLY (atom nil))
(def PASSCOUNT (atom 0))
(def FAILCOUNT (atom 0))

;; --------------------------------------------------------------- the checks

(defn same [want got what]
  (when-not (= want got)
    (throw (ex-info (str what ":\n  want: " (pr-str want) "\n  got:  " (pr-str got)) {}))))

(defn holds [got want what]
  (when-not (and (string? got) (string/includes? got want))
    (throw (ex-info (str what ":\n  want to contain: " want "\n  got: " (pr-str got)) {}))))

(defn refused
  "The message a sekreto error refused a construction with."
  [body]
  (try
    (body)
    (throw (ex-info "nothing refused" {}))
    (catch clojure.lang.ExceptionInfo err
      (when-not (sekreto/sekretoerror? err)
        (throw (ex-info (str "not a sekreto error: " (ex-message err)) {})))
      (ex-message err))))

(defn here
  "This port's own directory, wherever the suite was started from."
  []
  (loop [dir (.getAbsoluteFile (File. (System/getProperty "user.dir")))
         step 0]
    (cond
      (or (nil? dir) (<= 8 step)) (throw (ex-info "sekreto: clojure port directory not found" {}))
      (.exists (File. dir "cli/sekreto/cli.clj")) dir
      :else (recur (.getParentFile dir) (inc step)))))

;; --------------------------------------------------------------- the full set

(defn thefullsetholdseverykind []
  (same PLUGINS (vec (sort (map (fn [d] (get d "name")) plugins/ALL))) "ALL")

  ;; Two kinds, one plugin: aws ships both stores because they share a
  ;; signer, so the list is ten definitions from nine namespaces.
  (same 11 (count plugins/ALL) "(count ALL)")

  (same (:builtin sekreto/KINDS) (mapv (fn [d] (get d "name")) sekreto/BUILTINS) "BUILTINS")
  (same PLUGINS (vec (sort (:plugin sekreto/KINDS))) "KINDS"))

;; Naming a kind is not enough: a kind can be in the catalog and still fail
;; to build. Construction is what the CLI does before any network.
(defn everykindbuildsfromaspec []
  ;; One spec that satisfies every kind's configuration check. The vault's
  ;; file is not opened here: its handle is lazy, and nothing reaches a
  ;; store until a lookup.
  (let [chain (mapv (fn [kind] {:kind kind :addr "http://127.0.0.1:8200" :token "t"
                                :dir "/tmp" :file "/tmp/.env" :values {}
                                :passphrase "p"})
                    EVERY)
        secrets (sekreto/sekreto chain {:plugins plugins/ALL})]

    (same EVERY (sekreto/stores secrets) "stores")
    (same EVERY (vec (sort (keys (host/list (:host secrets))))) "host list")
    (same #{"live"} (set (vals (host/list (:host secrets)))) "instance statuses")
    (same EVERY (catalog/definition-names (:catalog secrets)) "catalog names")))

(defn theclipassesthefullset []
  (let [src (slurp (io/file (here) "cli/sekreto/cli.clj"))]
    (holds src "[voxgig.sekreto.plugins :as plugins]" "cli.clj")
    (holds src "{:plugins plugins/ALL}" "cli.clj")))

;; ------------------------------------------------------- what a consumer sees

(defn onepluginisenoughforachainthatnamesonlyit []
  (let [secrets (sekreto/sekreto
                 [{:kind "memory" :values {"API_TOKEN" "tok01"}}
                  {:kind "hashicorp" :name "prod" :addr "https://vault.example.com" :token "t"}]
                 {:plugins [hashicorp]})]

    (same ["memory" "prod"] (sekreto/stores secrets) "stores")
    (same ["memory" "hashicorp:https://vault.example.com/secret"]
          (sekreto/sources secrets) "sources")
    (same "tok01" (sekreto/get secrets "api.token") "get")

    ;; The plugin host is what the chain is made of, and it reads like the
    ;; chain: the kind, or kind$store for a named store.
    (same {"memory" "live" "hashicorp$prod" "live"} (host/list (:host secrets)) "host list")
    (same ["dotenv" "env" "file" "hashicorp" "memory"]
          (catalog/definition-names (:catalog secrets)) "catalog names")))

(defn akindthatwasnotpassedinisrefusednamingthefix []
  (same (str "sekreto: unknown provider kind: doppler"
             " (available: dotenv, env, file, hashicorp, memory)"
             " - doppler is a sekreto plugin, not built in: pass it in the plugins option")
        (refused #(sekreto/sekreto [{:kind "doppler" :token "t"}] {:plugins [hashicorp]}))
        "a plugin that was not passed in")

  ;; A kind nobody ships is a typo, and gets no such hint.
  (same "sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)"
        (refused #(sekreto/sekreto [{:kind "vualt"}]))
        "a kind nobody ships"))

;; Two providers MAY share a store name - a directed read walks both, and
;; the spec pins it - but an instance ref may not, so the second gets a
;; numbered tag from the host and keeps its store name.
(defn arepeatedstorenamekeepsthestoreandnumberstheinstance []
  (let [secrets (sekreto/sekreto [{:kind "memory" :values {}}
                                  {:kind "memory" :values {"API_TOKEN" "second"}}
                                  {:kind "memory" :name "pair" :values {}}
                                  {:kind "memory" :name "pair" :values {"API_TOKEN" "pair2"}}])]

    (same ["memory" "pair"] (sekreto/stores secrets) "stores")
    (same ["memory" "memory$1" "memory$2" "memory$pair"]
          (vec (sort (keys (host/list (:host secrets))))) "host list")
    (same "second" (sekreto/getfrom secrets "memory" "api.token") "getfrom memory")
    (same "pair2" (sekreto/getfrom secrets "pair" "api.token") "getfrom pair")))

(defn astorenamemustbeavalidtag []
  (same "sekreto: invalid store name: my store"
        (refused #(sekreto/sekreto [{:kind "memory" :name "my store" :values {}}]))
        "an invalid store name"))

;; A provider that refuses its own configuration raises a sekreto error from
;; inside the plugin's `define`. The spec pins that message byte for byte,
;; so it must come back out of the host as itself - not wrapped as
;; plugin_define_failed, and not as a plugin error.
(defn asekretoerrorraisedindefinecomesbackoutasitself []
  (same "sekreto: hashicorp: unsupported kv version: 3"
        (refused #(sekreto/sekreto
                   [{:kind "hashicorp" :addr "http://127.0.0.1:1" :token "t" :kv 3}]
                   {:plugins [hashicorp]}))
        "a provider refusing its own configuration"))

;; Options can hold a number that JSON has no text for. An infinite kv is no
;; version, and NaN is none given, as the address asked shows.
(defn aninfinitekvisnoversion []
  (doseq [[held want] [[##Inf "sekreto: hashicorp: unsupported kv version: Infinity"]
                       [##-Inf "sekreto: hashicorp: unsupported kv version: -Infinity"]
                       [##NaN "asked http://127.0.0.1:1/v1/secret/data/api"]]
          kv [held (Float/valueOf (str held))]]
    (same want
          (refused #(sekreto/get
                     (sekreto/sekreto
                      [{:kind "hashicorp" :addr "http://127.0.0.1:1" :token "t" :kv kv}]
                      {:plugins [hashicorp]
                       :refuse (fn [_method url] (sekreto/sekretoerror (str "asked " url)))})
                     "api.token"))
          (str "a kv of " kv))))

;; ...and any other error is not sekreto's to rewrite: it surfaces as the
;; host reports it, naming the instance and the cause.
(defn anyothererrorraisedindefineisthehostsreportofit []
  (let [broken (sekreto/providerplugin "broken" (fn [_spec] (throw (RuntimeException. "boom"))))
        caught (try
                 (sekreto/sekreto [{:kind "broken"}] {:plugins [broken]})
                 nil
                 (catch Exception err err))]

    (when (nil? caught) (throw (ex-info "nothing raised" {})))
    (when (sekreto/sekretoerror? caught)
      (throw (ex-info (str "rewritten as a sekreto error: " (ex-message caught)) {})))
    (same "plugin_define_failed" (plugintypes/code-of caught) "the host's code")
    (holds (ex-message caught) "boom" "the host's report")))

(defrecord Shouty [values]
  provider/Provider
  (lookup [_ name] (get values (.toUpperCase ^String name)))
  (describe [_] "shouty"))

(defn acustomkindisoneproviderplugincall []
  (let [shouty (sekreto/providerplugin "shouty" (fn [spec] (->Shouty (or (:values spec) {}))))
        secrets (sekreto/sekreto [{:kind "shouty" :values {"API.TOKEN" "loud"}}]
                                 {:plugins [shouty]})]

    (same "loud" (sekreto/get secrets "api.token") "a custom kind")
    (same {"shouty" "live"} (host/list (:host secrets)) "host list")))

(defrecord Replaced []
  provider/Provider
  (lookup [_ _name] "replaced")
  (describe [_] "memory"))

;; A plugin that names a built-in kind replaces it: that is how a host
;; substitutes an implementation, and never an accident, because the four
;; names are documented.
(defn apluginmayreplaceabuiltinkind []
  (let [secrets (sekreto/sekreto
                 [{:kind "memory" :values {"API_TOKEN" "original"}}]
                 {:plugins [(sekreto/providerplugin "memory" (fn [_spec] (->Replaced)))]})]

    (same "replaced" (sekreto/get secrets "api.token") "the replacement")
    (same ["dotenv" "env" "file" "memory"]
          (catalog/definition-names (:catalog secrets)) "catalog names")))

(defn closetearsthechaindownandkeepsredaction []
  (let [secrets (sekreto/sekreto [{:kind "memory" :values {"API_TOKEN" "tok01"}}])]
    (same "tok01" (sekreto/get secrets "api.token") "get")

    (sekreto/close secrets)

    (same {} (host/list (:host secrets)) "host list")
    (same [] (sekreto/stores secrets) "stores")
    (same nil (sekreto/tryget secrets "api.token") "tryget after close")
    (same "token=[redacted]" (sekreto/redactall secrets "token=tok01") "redact after close")))

;; ---------------------------------------------------------- the boundary

(defn classpath
  "This suite's own classpath, entry by entry."
  []
  (vec (string/split (System/getProperty "java.class.path") (re-pattern File/pathSeparator))))

(defn corepath
  "The same classpath MINUS the plugins source root, so a JVM started on it
  can reach the core and voxgig/plugin and no plugin at all."
  []
  (string/join File/pathSeparator
               (remove (fn [entry] (or (= "plugins" entry)
                                       (string/ends-with? entry "/plugins")))
                       (classpath))))

(defn fresh
  "Run one form in a FRESH JVM and answer what it printed on stdout.
  Measured in a new process because this one has required everything
  (above) on purpose.

  Through the port's own child-process helper, which drains both streams:
  stderr is kept apart rather than folded in, because a JVM writes its own
  notices there and a probe that read them as its answer would be measuring
  the launcher."
  [path code]
  (let [java (str (System/getProperty "java.home") "/bin/java")
        ran (proc/runcmd (proc/command [java "-cp" path "clojure.main" "-e" code]) java)]
    (when-not (zero? (:status ran))
      (throw (ex-info (str "sekreto: probe failed:\n" (:why ran) "\n" (:out ran)) {})))
    (string/trim (:out ran))))

(defn loaded
  "The sekreto namespaces a require pulled into a fresh JVM."
  [path code]
  (fresh path (str code
                   " (println (clojure.string/join \" \""
                   " (sort (filter (fn [n] (clojure.string/starts-with? (str n) \"voxgig.sekreto\"))"
                   " (loaded-libs)))))")))

;; THE CORE REQUIRES NO PLUGIN. Requiring voxgig.sekreto brings in the
;; chain, the built-ins, the address guard and voxgig/plugin, and not one
;; namespace under plugins/ - and a JVM whose classpath does not carry
;; plugins/ at all proves it, because a core namespace that required one
;; could not have loaded.
(defn thecorerequiresnoplugin []
  (let [path (corepath)]
    (same (str "voxgig.sekreto voxgig.sekreto.addr voxgig.sekreto.chain"
               " voxgig.sekreto.core voxgig.sekreto.json"
               " voxgig.sekreto.provider voxgig.sekreto.providers")
          (loaded path "(require 'voxgig.sekreto)")
          "what requiring the core loads")

    ;; ...and the core alone still answers, with no plugin on the classpath.
    (same "tok01"
          (fresh path (str "(require 'voxgig.sekreto)"
                           " (print (voxgig.sekreto/get"
                           " (voxgig.sekreto/sekreto [{:kind \"memory\""
                           " :values {\"API_TOKEN\" \"tok01\"}} {:kind \"env\"}"
                           " {:kind \"dotenv\" :file \"/nonexistent-sekreto-test/.env\"}"
                           " {:kind \"file\" :dir \"/nonexistent-sekreto-test\"}])"
                           " \"api.token\"))"))
          "a chain of built-ins, with no plugin on the classpath")

    ;; ...and it cannot so much as find one.
    (holds (fresh path (str "(try (require 'voxgig.sekreto.plugins.hashicorp)"
                            " (print \"REACHED\")"
                            " (catch java.io.FileNotFoundException _ (print \"absent\")))"))
           "absent"
           "a plugin namespace, from a core-only classpath")))

;; ...and one plugin requires only itself and the shared edges it needs.
;; Python's plugins package had to arrange this deliberately - its
;; initializer once imported all ten so it could re-export them, which made
;; a single-plugin import load every network client behind it. Clojure has
;; no package initializer, so a directory of namespaces gets it for free;
;; this pins that it stays true.
(defn onepluginrequiresonlyitself []
  (same (str "voxgig.sekreto.addr voxgig.sekreto.core voxgig.sekreto.json"
             " voxgig.sekreto.plugins.hashicorp voxgig.sekreto.plugins.httpjson"
             " voxgig.sekreto.provider voxgig.sekreto.providers")
        (loaded (string/join File/pathSeparator (classpath))
                "(require 'voxgig.sekreto.plugins.hashicorp)")
        "what requiring one plugin loads")

  ;; ...and secretspec, the one kind that reaches no socket, requires no
  ;; HTTP helper either. It needs the child-process helper and nothing
  ;; else, and reaching `httpjson` for a one-line default would load
  ;; `java.net.http` into a process that only ever spawns a child.
  (same (str "voxgig.sekreto.core voxgig.sekreto.json"
             " voxgig.sekreto.plugins.proc voxgig.sekreto.plugins.secretspec"
             " voxgig.sekreto.provider voxgig.sekreto.providers")
        (loaded (string/join File/pathSeparator (classpath))
                "(require 'voxgig.sekreto.plugins.secretspec)")
        "what requiring the one socketless plugin loads"))

;; The full set is loaded on demand, and reaching it loads everything.
(defn thefullsetisloadedondemand []
  (let [path (string/join File/pathSeparator (classpath))
        before (loaded path "(require 'voxgig.sekreto.plugins.hashicorp)")
        after (loaded path "(require 'voxgig.sekreto.plugins)")]

    (when (string/includes? before "plugins.doppler")
      (throw (ex-info "one plugin reached another" {})))
    (when (string/includes? before "plugins.sigv4")
      (throw (ex-info "one plugin reached the signer" {})))

    (doseq [name ["hashicorp" "boru" "aws" "gcpsecrets" "azuresecrets" "onepassword"
                  "doppler" "infisical" "secretspec" "sigv4" "httpjson" "proc"]]
      (holds after (str "voxgig.sekreto.plugins." name) "the full set"))))

;; A namespace is the container, not the thing inside it, and both it and a
;; symbol naming it are refused by name, saying what to pass instead.
(defn anamespacepassedasapluginisrefused []
  (same (str "sekreto: not a plugin definition:"
             " the namespace voxgig.sekreto.plugins.hashicorp"
             " - a plugin is a definition in it, such as"
             " voxgig.sekreto.plugins.hashicorp/hashicorp,"
             " or voxgig.sekreto.plugins/ALL for every one")
        (refused #(sekreto/sekreto [] {:plugins [(find-ns 'voxgig.sekreto.plugins.hashicorp)]}))
        "a namespace")

  (holds (refused #(sekreto/sekreto [] {:plugins ['voxgig.sekreto.plugins.doppler]}))
         "voxgig.sekreto.plugins.doppler/doppler"
         "a symbol naming a namespace")

  (holds (refused #(sekreto/sekreto [] {:plugins [true]}))
         "sekreto: not a plugin definition: true"
         "a value that is not a definition")

  ;; A definition that exports no provider is a definition all the same,
  ;; and voxgig/plugin has no opinion about it - so this port does.
  (holds (refused #(sekreto/sekreto [{:kind "bare"}]
                                    {:plugins [{"name" "bare" "define" (fn [_i] nil)}]}))
         "sekreto: not a provider plugin: bare"
         "a definition that exports no provider"))

;; ---------------------------------------------------------- the file stores

(defn answer
  "What a chain answers whose first store is in `at`, with a weaker one
  behind it."
  [kind at]
  (let [first-store (if (= "file" kind)
                      {:kind "file" :dir at}
                      {:kind "dotenv" :file (str at "/.env")})
        secrets (sekreto/sekreto
                 [first-store {:kind "memory" :values {"API_TOKEN" "weaker"}}]
                 {:cache false})]
    (try
      (sekreto/tryget secrets "api.token")
      (finally (sekreto/close secrets)))))

;; No spec case reaches the JSON reader, so it is asked here. What
;; JSON.parse refuses is refused, alone and inside a store's answer.
(defn anumberthatisnotjsonsisrefused []
  (doseq [text ["+1" "01" "-01" "00" "1." "-1." ".5" "-.5" "+.5" "1.e2" "1e" "1e+" "-" "+" "."
                "0x10" "[01]" "[1.]" "[.5]" "[+1]" "[1,]" "[-]" "{\"a\":01}"
                "{\"data\":{\"data\":{\"token\":01}}}" "NaN" "Infinity" "-Infinity"]]
    (same true (json/none? (json/parse text)) text))

  (doseq [[text want] [["0" 0.0] ["-0" 0.0] ["10" 10.0] ["-1" -1.0] ["0.5" 0.5] ["-0.5" -0.5]
                       ["1e2" 100.0] ["1E+2" 100.0] ["1.5e-3" 0.0015] ["0e0" 0.0]]]
    (let [got (json/parse text)]
      (same true (and (number? got) (== want got)) (str text ", read as " (pr-str got)))))

  (same [0.0 10.0 0.5] (json/parse "[0,10,0.5]") "[0,10,0.5]"))

;; Texts that JSON.parse refuses, and texts that it reads, each with what it
;; holds under `a`.
(def NOTJSON
  [
    "{\"a\":1} x" "{\"a\":1}{\"a\":2}" "{\"a\":1}}" "{\"a\":1}," "1 2" "[1]]" "truex" "nullx"
    "{\"a\":1 \"b\":2}" "[1 2]" "{\"a\":1]" "[1}" "{\"a\":1,}" "[1,]" "{,\"a\":1}" "[,1]"
    "{\"a\":1,,\"b\":2}" "[1,,2]" "{\"a\"}" "{\"a\" 1}" "{\"a\"=1}" "{\"a\":}" "{\"a\"::1}" "{a:1}"
    "{'a':1}" "'a'" "tru" "True" "undefined" "\"\\q\"" "\"\\'\"" "\"\\x41\"" "\"\\U0041\"" "\"\\0\""
    "\"\\\n\"" "/* c */{\"a\":1}" "{\"a\":1/* c */}" "{\"a\":1}//c" "{\"a\":1//c\n}" "#c\n{\"a\":1}"
    "\"x\u0001y\"" "\"x\ty\"" "\"x\ny\"" "\"x\ry\"" "\"x\u001fy\"" "\"x\u0000y\"" "{\"x\ty\":1}"
    "[\f1]" "[\u000b1]" "[\u00001]" "[\u001c1]" "[\u00851]" "[\u00a01]" "[\u16801]" "[\u20001]"
    "[\u20281]" "[\u202f1]" "[\u205f1]" "[\u30001]" "\f1" "1\f" "1\u0000" "{\"a\":\"b"
    "{\"a\":\"b\"" "{\"a\":" "{\"a\"" "{\"a" "{" "[1" "[" "\"a" "\"a\\" "\"a\\u00" "" " "])

(def ISJSON
  [
    [" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n" "x"]
    ["{\"b\":{},\"c\":null,\"d\":true,\"e\":false,\"f\":-0.5e+1,\"a\":\"x\"}" "x"]
    ["{\"a\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC\"}" "\"\\/\b\f\n\r\tA\u00e9\u20ac"]
    ["{\"a\":\"\\\\q\"}" "\\q"] ["{\"a\":\"// \\\"/* \\\\\"}" "// \"/* \\"]
    ["{\"a\":\"\u007f\u0085\u2028\"}" "\u007f\u0085\u2028"] ["{\"a\":\"x\",\"a\":\"y\"}" "y"]
    ["{\"a\":\"x\",\"b\":1,\"a\":{\"a\":\"z\"},\"a\":\"y\"}" "y"] ["{\"\":\"x\",\"a\":\"y\"}" "y"]])

(defn atextisreadasjsonparsereadsit []
  (doseq [text NOTJSON]
    (same true (json/none? (json/parse text)) text))

  (doseq [[text want] ISJSON]
    (same want (json/dig (json/parse text) "a") text)))

;; A store's answer arrives before any trust check, so one without end must
;; not overflow the stack.
(defn nestinghasalimit []
  (doseq [[open held close] [["[" "" "]"] ["{\"a\":" "1" "}"]]
          depth [1 128 129 100000]
          :let [many (fn [text] (apply str (repeat depth text)))]]
    (same (>= 128 depth) (not (json/none? (json/parse (str (many open) held (many close)))))
          (str depth " levels of " open))
    (same true (json/none? (json/parse (many open))) (str depth " levels cut off"))))

;; An expiry is read as the canonical's Number() reads it. Each row is a
;; text and the seconds from now to its renew time there: never, a count,
;; or 1e30 for a time past any process, which a clock of whole milliseconds
;; holds as never.
(def EXPIRIES
  [["plain" "3600" "3540"]
   ["spaces" " 3600 " "3540"]
   ["tabnl" "\t3600\n" "3540"]
   ["lead-nbsp" "\u00a03600" "3540"]
   ["trail-ideosp" "3600\u3000" "3540"]
   ["lead-feff" "\ufeff3600" "3540"]
   ["lead-ls" "\u20283600" "3540"]
   ["lead-nel" "\u00853600" "never"]
   ["trail-nel" "3600\u0085" "never"]
   ["lead-zwsp" "\u200b3600" "never"]
   ["hex" "0x10" "1"]
   ["hex-upper" "0X1F4" "440"]
   ["hex-spaces" " 0x1F4 " "440"]
   ["octal" "0o1750" "940"]
   ["binary" "0b1111101000" "940"]
   ["hex-neg" "-0x10" "never"]
   ["hex-plus" "+0x10" "never"]
   ["hex-empty" "0x" "never"]
   ["hex-float" "0x1p10" "never"]
   ["octal-bad" "0o8" "never"]
   ["binary-bad" "0b2" "never"]
   ["exp" "1e3" "940"]
   ["exp-upper" "1E3" "940"]
   ["exp-plus" "1e+3" "940"]
   ["exp-neg" "1e-3" "1"]
   ["exp-empty" "1e" "never"]
   ["exp-only" "e3" "never"]
   ["point-lead" ".5e4" "4940"]
   ["point-trail" "5000." "4940"]
   ["point-trail-exp" "5.e3" "4940"]
   ["point-only" "." "never"]
   ["half" "0.5" "1"]
   ["plus" "+3600" "3540"]
   ["minus" "-3600" "never"]
   ["plus-only" "+" "never"]
   ["plus-space" "+ 3600" "never"]
   ["two-signs" "--3600" "never"]
   ["infinity" "Infinity" "never"]
   ["plus-infinity" "+Infinity" "never"]
   ["minus-infinity" "-Infinity" "never"]
   ["infinity-lower" "infinity" "never"]
   ["inf" "inf" "never"]
   ["nan-lower" "nan" "never"]
   ["nan" "NaN" "never"]
   ["underscore" "1_000" "never"]
   ["suffix-d" "1000d" "never"]
   ["suffix-f" "1000f" "never"]
   ["suffix-n" "1000n" "never"]
   ["suffix-l" "1000L" "never"]
   ["arabic-digits" "\u0661\u0660\u0660\u0660" "never"]
   ["fullwidth-digits" "\uff11\uff10\uff10\uff10" "never"]
   ["empty" "" "never"]
   ["blank" "   " "never"]
   ["comma-group" "1,000" "never"]
   ["comma-point" "1000,5" "never"]
   ["trailing-text" "3600abc" "never"]
   ["inner-space" "36 00" "never"]
   ["huge-exp" "1e400" "never"]
   ["big" "1e30" "1e30"]
   ["big-digits" "1000000000000000000000000000000" "1e30"]
   ["lead-zeros" "00500" "440"]
   ["zero" "0" "never"]
   ["neg-zero" "-0" "never"]
   ["true-text" "true" "never"]
   ["null-text" "null" "never"]])

(defn leadof [value]
  (let [at (httpjson/renewtime value)
        ahead (/ (- (double at) (double (System/currentTimeMillis))) 1000.0)]
    (cond
      (= Long/MAX_VALUE at) "never"
      (not (< 0 ahead)) "past"
      (<= 1e9 ahead) "1e30"
      :else (str (Math/round ahead)))))

(defn agrees? [wanted got]
  (or (= wanted got) (and (= "1e30" wanted) (= "never" got))))

(defn anexpiryisreadasnumberreadsit []
  (let [nines (apply str (repeat 1000 "9"))
        zeros (apply str (repeat 1000 "0"))
        effs #(apply str (repeat % "f"))
        rows (concat
              EXPIRIES
              [["num-3600" 3600.0 "3540"] ["num-1.5" 1.5 "1"] ["num-1e30" 1e30 "1e30"]
               ["num-0" 0.0 "never"] ["num-neg" -5.0 "never"]
               ["num-inf" Double/POSITIVE_INFINITY "never"]
               ["num-neginf" Double/NEGATIVE_INFINITY "never"]
               ["num-nan" Double/NaN "never"] ["num-negzero" -0.0 "never"]
               ["num-max" Double/MAX_VALUE "1e30"] ["num-least" Double/MIN_VALUE "1"]
               ["num-long" (double Long/MAX_VALUE) "1e30"] ["num-past-long" 9.3e18 "1e30"]
               ["num-long-ms" 9.223372036854775e15 "1e30"] ["num-past-long-ms" 9.3e15 "1e30"]
               ["num-int" (double Integer/MAX_VALUE) "1e30"]
               ["num-whole" 3600 "3540"] ["num-whole-long" Long/MAX_VALUE "1e30"]
               ["num-whole-least" Long/MIN_VALUE "never"]
               ["num-big" (bigint (str "1" zeros)) "never"]
               ["num-big-below" (bigint (str "-1" zeros)) "never"]
               ["num-ratio" 14401/4 "3540"] ["num-decimal" 3600.25M "3540"]
               ["a thousand digits" nines "never"]
               ["a thousand digits below zero" (str "-" nines) "never"]
               ["a thousand hex digits" (str "0x" (effs 1000)) "never"]
               ["256 hex digits" (str "0x" (effs 256)) "never"]
               ["255 hex digits" (str "0x" (effs 255)) "1e30"]
               ["an exponent of a thousand digits" (str "1e" nines) "never"]
               ["an exponent of a thousand digits below zero" (str "1e-" nines) "never"]
               ["a thousand zeros after the point" (str "0." zeros "36e1004") "3540"]
               ["a thousand zeros before it" (str "36" zeros "e-998") "3540"]
               ["the largest double" "1.7976931348623157e308" "1e30"]
               ["past the largest double" "1.7976931348623159e308" "never"]
               ["the least double" "4.9e-324" "1"]
               ["below the least double" "2e-324" "never"]
               ["a lone surrogate" (str "3600" (char 0xD800)) "never"]])
        lead #(try (leadof %) (catch Throwable err (str "raised " (.getSimpleName (class err)))))
        apart (for [[label value wanted] rows
                    :let [got (lead value)]
                    :when (not (agrees? wanted got))]
                (str label ": " wanted ", not " got))]
    (same [] (vec apart) "the rows apart from the canonical")))

;; An escape is four hex digits: a sign, a space, an underscore or a digit
;; of another script is none.
(defn anescapeisfourhexdigits []
  (doseq [text ["\"\\u+041\"" "\"\\u-041\"" "\"\\u 041\"" "\"\\u00_1\"" "\"\\u0x41\"" "\"\\u004\""
                "\"\\u004\uff11\"" "\"\\u\u0660\u0660\u0664\u0661\"" "\"\\u004"]]
    (same true (json/none? (json/parse text)) text))

  (same "AaZ\u00fc\uabcd"
        (json/parse "\"\\u0041\\u0061\\u005A\\u00fc\\uAbCd\"")
        "hex in both cases"))

;; A store the system would not let the port reach could not answer, and
;; that is a failure however far above the file the refusal was. A store
;; under a plain file is absent, and so is one in a folder that is not there.
(defn astorethatcannotbereachedfails []
  (let [none (make-array FileAttribute 0)
        dir (Files/createTempDirectory "sekreto-clojure-" none)
        shut (.resolve dir "shut")
        mode #(Files/setPosixFilePermissions shut (PosixFilePermissions/fromString %))
        write #(Files/writeString (.resolve dir ^String %1) %2 (make-array OpenOption 0))]
    (try
      (Files/createDirectories (.resolve shut "inner") none)
      (write "shut/inner/API_TOKEN" "stronger\n")
      (write "shut/inner/.env" "API_TOKEN=stronger\n")
      (Files/createSymbolicLink (.resolve dir "loop") (Paths/get "loop" (make-array String 0)) none)
      (write "plain" "a file\n")

      (doseq [kind ["file" "dotenv"]]
        (same "stronger" (answer kind (str dir "/shut/inner"))
              (str kind ", in a folder that can be entered"))

        (doseq [under ["/plain" "/plain/inner" "/absent" "/absent/inner"]]
          (same "weaker" (answer kind (str dir under)) (str kind ", in " under))))

      ;; Root enters a folder of any mode, so only another user can ask this.
      (mode "---------")

      (doseq [under (cond-> ["/loop" "/loop/inner"]
                      (not (Files/isExecutable shut)) (conj "/shut/inner"))
              kind ["file" "dotenv"]]
        (let [at (str dir under)
              message (refused #(answer kind at))]
          (when-not (string/starts-with? message (str "sekreto: " kind " provider cannot read " at "/"))
            (throw (ex-info (str kind ", in " under ": " message) {})))))

      (finally
        (mode "rwx------")
        (doseq [^File at (reverse (file-seq (.toFile dir)))]
          (.delete at))))))

;; ------------------------------------------------------------- the runner

(defn testcase [name body]
  (when (or (nil? @ONLY) (= @ONLY name))
    (try
      (body)
      (swap! PASSCOUNT inc)
      (println (str "ok   - " name))
      (catch Throwable err
        (swap! FAILCOUNT inc)
        (println (str "FAIL - " name))
        (println (str "  " (ex-message err)))))))

(defn -main [& args]
  (when (seq args) (reset! ONLY (first args)))

  (testcase "fullset" thefullsetholdseverykind)
  (testcase "everykindbuilds" everykindbuildsfromaspec)
  (testcase "clipassesfullset" theclipassesthefullset)
  (testcase "oneplugin" onepluginisenoughforachainthatnamesonlyit)
  (testcase "unknownkind" akindthatwasnotpassedinisrefusednamingthefix)
  (testcase "repeatedstore" arepeatedstorenamekeepsthestoreandnumberstheinstance)
  (testcase "storenametag" astorenamemustbeavalidtag)
  (testcase "sekretoerror" asekretoerrorraisedindefinecomesbackoutasitself)
  (testcase "kvinfinite" aninfinitekvisnoversion)
  (testcase "othererror" anyothererrorraisedindefineisthehostsreportofit)
  (testcase "customkind" acustomkindisoneproviderplugincall)
  (testcase "replacebuiltin" apluginmayreplaceabuiltinkind)
  (testcase "close" closetearsthechaindownandkeepsredaction)
  (testcase "corerequiresnoplugin" thecorerequiresnoplugin)
  (testcase "onepluginrequiresitself" onepluginrequiresonlyitself)
  (testcase "fullsetondemand" thefullsetisloadedondemand)
  (testcase "namespaceasplugin" anamespacepassedasapluginisrefused)
  (testcase "unreachedstore" astorethatcannotbereachedfails)
  (testcase "jsonnumber" anumberthatisnotjsonsisrefused)
  (testcase "jsontext" atextisreadasjsonparsereadsit)
  (testcase "nesting" nestinghasalimit)
  (testcase "numberexpiry" anexpiryisreadasnumberreadsit)
  (testcase "escapedigits" anescapeisfourhexdigits)

  (println (str "\n" @PASSCOUNT " passed, " @FAILCOUNT " failed"))

  (System/exit (if (zero? @FAILCOUNT) 0 1)))
