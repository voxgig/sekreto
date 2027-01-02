;; The environment is read as UTF-8 whatever the locale, and a path and a
;; child's text are handed over as UTF-8.
;;
;; A JVM's environment is fixed when it starts, so each setting is a child
;; JVM, started through `sh` with variables given as bytes, in a folder that
;; test/paths.sh made. The child asks a store for each row and prints what
;; came back as code points, and the ones this file expects are written out
;; in it.
;;
;; Run with: make test

(ns voxgig.sekreto.test.env
  (:require [clojure.string :as string]
            [voxgig.sekreto :as sekreto]
            [voxgig.sekreto.core :as core]
            [voxgig.sekreto.plugins :as plugins]
            [voxgig.sekreto.plugins.minivault :as minivault])
  (:import [java.io File]
           [java.nio.charset StandardCharsets]
           [java.util.concurrent TimeUnit]))

;; The child's variables in order, a byte to a character: name, value.
;; A name another begins with comes after it, where a loose match shows.
(def ENTRIES
  [["API_TOKEN_2" "second"]
   ["API_TOKEN" "tok-\u00c3\u00a9\u00e2\u0098\u0083\u00f0\u009f\u0098\u0080"]
   ["API" "short"]
   ["EQ_TOKEN" "a=b=="]
   ["EMPTY_TOKEN" ""]
   ["\u00c3\u0089_API_TOKEN" "named-\u00c3\u00a9"]
   ["BAD_FF" "tok-\u00ff"]
   ["BAD_CUT" "a\u00e2\u0098"]])

;; A label, the store's prefix, the secret's name, and the answer's code
;; points in hex, or `miss`. They are the canonical's in every setting.
(def ROWS
  [["value" "" "api.token" "74 6F 6B 2D E9 2603 1F600"]
   ["longer" "" "api.token.2" "73 65 63 6F 6E 64"]
   ["shorter" "" "api" "73 68 6F 72 74"]
   ["equals" "" "eq.token" "61 3D 62 3D 3D"]
   ["empty" "" "empty.token" ""]
   ["name" "\u00c9_" "api.token" "6E 61 6D 65 64 2D E9"]
   ["unset" "" "api.toke" "miss"]
   ["badff" "" "bad.ff" "74 6F 6B 2D FFFD"]
   ["badcut" "" "bad.cut" "61 FFFD"]])

;; Names no variable has. The reader answers them as the JVM does.
(def ODD ["" "EQ_TOKEN=a" "API_TOKEN=" "API_TOKEN\u0000" "API_TOKEN\ud800" "=" "API_TOKE"])

;; BIG_TOKEN is this many of `x` and then U+00E9. Linux takes no variable
;; of a megabyte, so the largest size that starts is the one read, and the
;; test says which.
(def BIGSIZES [1048576 100000])

(def SETTINGS
  [["no locale" ""]
   ["LC_ALL=C" "LC_ALL=C"]
   ["LC_ALL=POSIX" "LC_ALL=POSIX"]
   ["LC_ALL=C.UTF-8" "LC_ALL=C.UTF-8"]
   ["LANG=C.UTF-8" "LANG=C.UTF-8"]])

;; A locale that is neither C nor UTF-8, where the machine has one.
(def OTHERS ["en_US.ISO-8859-1" "de_DE.ISO-8859-1" "en_US.iso88591" "fr_FR.ISO-8859-1"])

(def PASSCOUNT (atom 0))
(def FAILCOUNT (atom 0))
(def BIGSIZE (atom 0))

(defn codepoints [^String text]
  (if (nil? text)
    "miss"
    (string/join " " (map #(string/upper-case (Integer/toHexString %))
                          (.toArray (.codePoints text))))))

(defn ask [prefix name]
  (let [spec (if (= "" prefix) {:kind "env"} {:kind "env" :prefix prefix})]
    (sekreto/tryget (sekreto/sekreto [spec]) name)))

;; The folder's name, and what each store there answers in every setting.
;; The folder in `both` is there by its UTF-8 and by its Latin-1 name, and
;; the one in `latin1` by the latter alone, as a JVM writes it there.
(def NAME "\u00e9\u2603")
(def PATHS
  [["dotenv" "from-dotenv"]
   ["relative" "from-dotenv"]
   ["file" "from-file"]
   ["prefix" "from-prefix"]
   ["absent" "weaker"]
   ["both" "from-utf8"]
   ["latin1" "weaker"]
   ["jwt" "read"]
   ["vault" "fixture-token"]
   ["made" "from-made"]
   ["boru" (str NAME ":api.token|" NAME "|" NAME)]
   ["secretspec" (str NAME "|API_TOKEN|" NAME)]])

(defn refused
  "With a JVM that reads by ASCII there is no way to give a child more."
  [tool]
  (str "sekreto: cannot run <dir>/" NAME "/" tool ": the JVM hands over no text past ASCII"
       " in this locale (use a UTF-8 one)"))

(defn answer
  "A weaker store is behind the one under test, so that a file taken for an
  absent one shows."
  [spec]
  (sekreto/get (sekreto/sekreto [spec {:kind "memory" :name "weaker"
                                       :values {"API_TOKEN" "weaker"}}]
                                {:plugins plugins/ALL})
               "api.token"))

(defn path [row dir]
  (let [there (str dir "/" NAME)]
    (case row
      "dotenv" (answer {:kind "dotenv" :file (str there "/.env")})
      "relative" (answer {:kind "dotenv" :file (str NAME "/.env")})
      "file" (answer {:kind "file" :dir there})
      "prefix" (answer {:kind "file" :dir (str dir "/plain") :prefix (str NAME "_")})
      "absent" (answer {:kind "file" :dir (str there "/none")})
      "both" (answer {:kind "dotenv" :file (str dir "/\u00e9/.env")})
      "latin1" (answer {:kind "dotenv" :file (str dir "/\u00e8/.env")})
      "jwt" (try
              (answer {:kind "hashicorp" :addr "http://127.0.0.1:1"
                       :auth {:method "kubernetes" :role "r" :jwtfile (str there "/jwt")}})
              (catch clojure.lang.ExceptionInfo err
                ;; The file was read, and nothing listens there.
                (if (string/starts-with? (ex-message err) "sekreto: cannot reach ")
                  "read"
                  (throw err))))
      "vault" (answer {:kind "minivault" :file (str there "/vault.skmv")
                       :passphrase "fixture-master"})
      "made" (let [file (str there "/" NAME ".skmv")
                   vault (minivault/createvault {:file file :passphrase "made" :iterations 1000})]
               (minivault/vaultset vault "api.token" "from-made")
               (answer {:kind "minivault" :file file :passphrase "made"}))
      "boru" (answer {:kind "boru" :command (str there "/boru") :namespace NAME :home there})
      "secretspec" (answer {:kind "secretspec" :command (str there "/secretspec")
                            :file there :profile NAME}))))

(defn child
  "What a child prints: the encoding the JVM took, a line a row, the big
  value by its counts, and how many odd names the reader answers apart."
  [dir]
  (let [out (StringBuilder.)]
    (.append out (str "encoding\t" (System/getProperty "sun.jnu.encoding") "\n"))

    (doseq [[label prefix name] ROWS]
      (let [got (try
                  (codepoints (ask prefix name))
                  (catch RuntimeException err
                    (str "raised " (.getName (class err)))))]
        (.append out (str label "\t" got "\n"))))

    (let [^String big (ask "" "big.token")]
      (if (nil? big)
        (.append out "big\tmiss\n")
        (.append out (str "big\tn=" (.codePointCount big 0 (.length big))
                          " x=" (count (filter #(= \x %) big))
                          " last=" (string/upper-case
                                    (Integer/toHexString
                                     (if (= "" big) -1 (.codePointBefore big (.length big)))))
                          "\n"))))

    (.append out (str "odd\t"
                      (count (remove #(= (core/getenv %) (System/getenv ^String %)) ODD))
                      "\n"))

    (doseq [[row] PATHS]
      (let [got (try
                  (path row dir)
                  (catch RuntimeException err
                    (string/replace (str (ex-message err)) dir "<dir>")))]
        (.append out (str row "\t" (codepoints got) "\n"))))

    (.write System/out (.getBytes (str out) StandardCharsets/US_ASCII))
    (.flush System/out)))

(defn octal [^String bytes]
  (apply str (map #(let [digits (Integer/toOctalString (int %))]
                     (str "\\" (subs "000" (count digits)) digits))
                  bytes)))

(defn script
  "The script is ASCII: `printf` makes each variable's bytes, so nothing
  here passes through the parent's own encoding."
  [setting]
  (str "dir=$(mktemp -d) && sh \"$4\" make \"$dir\" && cd \"$dir\" && "
       "env -i \"PATH=$PATH\" ${LOCPATH:+\"LOCPATH=$LOCPATH\"}"
       (if (= "" setting) "" (str " " setting))
       (apply str (map (fn [[name value]]
                         (str " \"$(printf '" (octal name) "=" (octal value) "')\""))
                       ENTRIES))
       " \"BIG_TOKEN=$(head -c \"$3\" /dev/zero | tr '\\0' x)$(printf '\\303\\251')\""
       " \"$1\" -cp \"$2\" clojure.main -m voxgig.sekreto.test.env child \"$dir\"; ended=$?"
       "; sh \"$4\" look \"$dir\"; rm -rf \"$dir\"; exit $ended"))

(defn run
  "A child's lines by label, or nil where the system would not start it."
  [setting size]
  (let [java (str (System/getProperty "java.home") "/bin/java")
        classes (string/join File/pathSeparator
                             (map #(.getAbsolutePath (File. ^String %))
                                  (string/split (System/getProperty "java.class.path")
                                                (re-pattern File/pathSeparator))))
        shared (.getAbsolutePath (File. "../test/paths.sh"))
        ^"[Ljava.lang.String;" words (into-array String ["sh" "-c" (script setting) "sh" java
                                                          classes (str size) shared])
        child (.start (.redirectErrorStream (ProcessBuilder. words) true))]
    (.close (.getOutputStream child))
    (let [text (try
                 (let [said (String. (.readAllBytes (.getInputStream child))
                                     StandardCharsets/UTF_8)]
                   (when-not (.waitFor child 300 TimeUnit/SECONDS)
                     (throw (ex-info "the child did not end" {})))
                   said)
                 (finally (.destroyForcibly child)))]
      (cond
        (and (= 126 (.exitValue child)) (string/includes? text "too long")) nil
        (not= 0 (.exitValue child))
        (throw (ex-info (str "the child ended with " (.exitValue child) ": " text) {}))
        :else (into {} (keep (fn [^String line]
                               (let [tab (.indexOf line "\t")]
                                 (when (< 0 tab) [(subs line 0 tab) (subs line (inc tab))])))
                             (string/split text #"\n")))))))

(defn same [label got want]
  (when-not (= want got)
    (throw (ex-info (str label ": got " got ", want " want) {}))))

(defn utf8? [^String encoding]
  (or (.equalsIgnoreCase "UTF-8" encoding) (.equalsIgnoreCase "UTF8" encoding)))

(defn ascii? [^String encoding]
  (or (= "ANSI_X3.4-1968" encoding) (.equalsIgnoreCase "US-ASCII" encoding)))

(defn check
  "One setting: every row, whatever encoding the JVM took there."
  [setting]
  (let [lines (if (zero? @BIGSIZE)
                (some (fn [size]
                        (let [lines (run setting size)]
                          (if (nil? lines)
                            (println (str "skip - a value of " size " bytes: the system starts"
                                          " no process with a variable that long"))
                            (reset! BIGSIZE size))
                          lines))
                      BIGSIZES)
                (run setting @BIGSIZE))]
    (when (nil? lines)
      (throw (ex-info (str "the system starts no child with a value of " @BIGSIZE) {})))

    (doseq [[label _ _ want] ROWS]
      (same label (get lines label) want))
    (same "big" (get lines "big") (str "n=" (inc @BIGSIZE) " x=" @BIGSIZE " last=E9"))
    (same "odd" (get lines "odd") "0")

    (let [encoding (str (get lines "encoding"))]
      (doseq [[row want] PATHS]
        (same row (get lines row)
              (codepoints
               (cond
                 (and (ascii? encoding) (contains? #{"boru" "secretspec"} row)) (refused row)
                 (and (= "latin1" row) (not (ascii? encoding)) (not (utf8? encoding))
                      (contains? lines "latin1 there")) "from-latin1"
                 :else want))))
      (same "the name of the vault made" (get lines "named") "yes")

      encoding)))

(defn testcase [name setting]
  (try
    (let [encoding (check setting)]
      (swap! PASSCOUNT inc)
      (println (str "ok   - " name " (the JVM read by " encoding ")"))
      (when (and (string/includes? setting "UTF-8") (not (utf8? encoding)))
        (println (str "note - " name ": this machine has no such locale,"
                      " so no JVM here read by UTF-8 for it"))))
    (catch Throwable err
      (swap! FAILCOUNT inc)
      (println (str "FAIL - " name))
      (println (str "       " (or (ex-message err) (str err)))))))

(defn -main [& args]
  (cond
    (= "child" (first args)) (child (second args))

    (not (.exists (File. "/bin/sh")))
    (println "skip - the environment by locale: no sh here to start a child with")

    :else
    (do
      (doseq [[name setting] SETTINGS]
        (testcase name setting))

      ;; The first of these the machine has, by trying each.
      (let [had (some (fn [other]
                        (try
                          (let [encoding (check (str "LC_ALL=" other))]
                            (when-not (or (utf8? encoding) (ascii? encoding))
                              (swap! PASSCOUNT inc)
                              (println (str "ok   - LC_ALL=" other
                                            " (the JVM read by " encoding ")"))
                              other))
                          (catch Throwable err
                            (swap! FAILCOUNT inc)
                            (println (str "FAIL - LC_ALL=" other))
                            (println (str "       " (or (ex-message err) (str err))))
                            nil)))
                      OTHERS)]
        (when (nil? had)
          (println (str "skip - a locale that is neither C nor UTF-8: this machine has none of "
                        (string/join ", " OTHERS)))))

      (println)
      (println (str @PASSCOUNT " passed, " @FAILCOUNT " failed"))
      (flush)
      (System/exit (if (zero? @FAILCOUNT) 0 1)))))
