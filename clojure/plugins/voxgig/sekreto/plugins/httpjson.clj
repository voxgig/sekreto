;; The HTTP-JSON edge every plugin that speaks to a store shares - and
;; NOTHING IN THE CORE REACHES IT.
;;
;; A chain of the four built-in kinds never loads this namespace, so it
;; never loads `java.net.http` either. That is the whole point of the
;; core/plugin split: an app whose chain is `[dotenv env]` carries no
;; HTTP client at all (docs/design/plugin-providers.md).
;;
;; `uriescape` lives here rather than with sigv4 because four plugins
;; that sign nothing need it to build a query string, and reaching it
;; through sigv4 would make them load a hash function to escape a
;; parameter.
;;
;; A port of typescript/plugins/httpjson.ts, which is canonical.

(ns voxgig.sekreto.plugins.httpjson
  (:require [clojure.string :as string]
            [voxgig.sekreto.addr :as addr]
            [voxgig.sekreto.core :as core]
            [voxgig.sekreto.json :as json])
  (:import [java.io ByteArrayOutputStream IOException]
           [java.net SocketException URI]
           [java.net.http HttpClient HttpClient$Redirect HttpClient$Version
            HttpHeaders HttpRequest HttpRequest$BodyPublishers HttpRequest$Builder
            HttpResponse HttpResponse$BodyHandlers HttpTimeoutException]
           [java.nio ByteBuffer]
           [java.nio.charset CharacterCodingException StandardCharsets]
           [java.time Duration]
           [javax.net.ssl SSLException]))

;; How long any single vault round-trip may take before it is treated as
;; unreachable. Ports carry the same bound.
(def ^:private TIMEOUT (Duration/ofSeconds 10))

;; How much of a response body will be read before the store is treated as
;; having answered incoherently. Ports carry the same bound.
;;
;; Far above anything real - the largest legitimate payload this library
;; fetches is Doppler's whole-config download, measured in kilobytes. A
;; bound is needed because the TIMEOUT is not one: ten seconds on a loopback
;; or datacentre link is gigabytes, and the body is accumulated in memory
;; before it is parsed. This runs on an application's startup path, so the
;; failure is the application never starting.
(def ^:private MAXBODY (* 8 1024 1024))

(defn firstof
  "The first candidate that is set and non-empty, or the empty string.
  Config first, then the environment variable the store's own ecosystem
  already uses, is how every plugin here reads its settings."
  [& candidates]
  (or (some core/notempty candidates) ""))

(defn trimslash [text] (core/dropsuffix text "/"))

;; HTTP/1.1, explicitly.
;;
;; java.net.http defaults to HTTP_2, and over cleartext that means an h2c
;; upgrade: the first request goes out with `Upgrade: h2c`, the declared
;; Content-Length, and NO BODY, and the body follows only after the server
;; declines. A server that checks the two against each other - Fastify does,
;; and Infisical is Fastify - rejects that request outright with "Request
;; body size did not match Content-Length", so every POST this port makes to
;; such a server fails before it is even read.
;;
;; The mocks in test/ are Node's own http module, which does not object,
;; which is why this survived until the same code met a real Infisical. No
;; vault API this library speaks needs HTTP/2.
;;
;; Redirects are never followed: a vault API does not legitimately redirect,
;; and a followed redirect would carry X-Vault-Token to the redirect's host
;; (and could downgrade https to http), which checkaddr - it only validates
;; the configured address - cannot see.
;;
;; A delay, so that requiring this namespace opens no resources: the client
;; is built by the first fetch, in a process that has one to make.
(def ^:private CLIENT
  (delay (-> (HttpClient/newBuilder)
             (.version HttpClient$Version/HTTP_1_1)
             (.followRedirects HttpClient$Redirect/NEVER)
             (.connectTimeout TIMEOUT)
             (.build))))

(defn- why
  "The client's words where no answer had begun. Behind that they repeat the
  answer, so the error is named alone. So is one that has no words, as a
  refused connection has none."
  [^Throwable err]
  (or (when (or (instance? SocketException err)
                (instance? HttpTimeoutException err)
                (instance? SSLException err))
        (core/notempty (.getMessage err)))
      (.getName (class err))))

(defn- framed?
  "One length of digits alone, and none beside a transfer-encoding. The
  client takes a sign, and the first of two."
  [^HttpHeaders headers]
  (let [lengths (.allValues headers "content-length")]
    (or (empty? lengths)
        (and (= 1 (count lengths))
             (re-matches #"[0-9]+" (first lengths))
             (empty? (.allValues headers "transfer-encoding"))))))

(defn bare
  "A URL without its query string, for a message that must not leak one."
  [url]
  (apply str (take-while (fn [ch] (not= \? ch)) url)))

(defn headervalue
  "A header's value as it is sent, without the blanks at its ends. Refused
  where it is not printable ASCII: the client sends past it as `?`, and its
  own refusal quotes the value.

  Internal: the port's own tool sends its token so."
  [name value url]
  (let [^String text (str value)
        blank? (fn [at] (contains? #{\tab \newline \return \space} (.charAt text (int at))))
        from (loop [at 0] (if (and (< at (count text)) (blank? at)) (recur (inc at)) at))
        upto (loop [at (count text)] (if (and (< from at) (blank? (dec at))) (recur (dec at)) at))
        sent (subs text from upto)]
    (when-not (every? (fn [ch] (or (= \tab ch) (<= 0x20 (int ch) 0x7E))) sent)
      (throw (core/sekretoerror
              (str "sekreto: cannot send the " name " header to " (bare url)
                   ": it holds a character that no header can carry"))))
    sent))

(defn uriescape
  "RFC 3986 escaping, which is stricter than the usual URL encoder: AWS
  wants everything but unreserved characters escaped, with uppercase hex."
  [^String text]
  (let [out (StringBuilder.)]
    (doseq [byte (.getBytes text StandardCharsets/UTF_8)]
      (let [ch (bit-and (int byte) 0xff)]
        (if (or (<= (int \A) ch (int \Z))
                (<= (int \a) ch (int \z))
                (<= (int \0) ch (int \9))
                (= (int \-) ch) (= (int \_) ch) (= (int \.) ch) (= (int \~) ch))
          (.append out (char ch))
          (.append out (format "%%%02X" ch)))))
    (.toString out)))

(defn uridecode
  "Percent-decode, and nothing else: `+` stays `+`, as on the wire."
  [^String text]
  (let [refused (fn [] (core/sekretoerror "sekreto: sigv4: malformed escape in the query"))
        bytes (.getBytes text StandardCharsets/UTF_8)
        digit (fn [at] (Character/digit (int (aget bytes at)) 16))
        out (ByteArrayOutputStream.)]
    (when (re-find #"%(?![0-9A-Fa-f]{2})" text)
      (throw (refused)))
    (loop [index 0]
      (when (< index (alength bytes))
        (if (= (int \%) (aget bytes index))
          (do (.write out (int (+ (* 16 (digit (+ index 1))) (digit (+ index 2)))))
              (recur (+ index 3)))
          (do (.write out (int (aget bytes index)))
              (recur (inc index))))))
    (try (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap (.toByteArray out))))
         (catch CharacterCodingException _ (throw (refused))))))

(defn fetchjson
  "One JSON round-trip: `{:status <int> :body <json>}`, where the body is
  `json/NONE` when there was nothing readable. Network failure is always an
  error - an unreachable store is a store that could not answer. `refuse`
  is asked first: what it returns is thrown as it is, before anything is
  opened, and nil lets the request go."
  ([method url] (fetchjson method url {} nil nil))
  ([method url headers] (fetchjson method url headers nil nil))
  ([method url headers body] (fetchjson method url headers body nil))
  ([method url headers body refuse]
   (when-let [refused (when refuse (refuse method url))]
     (throw refused))
   (addr/splitaddr (bare url))
   (let [^HttpRequest$Builder builder
         (try (HttpRequest/newBuilder (URI/create url))
              (catch IllegalArgumentException _
                (throw (core/sekretoerror
                        (str "sekreto: not a valid http(s) address: " (bare url))))))

         _ (doto builder
             (.timeout TIMEOUT)
             (.method method (if (nil? body)
                               (HttpRequest$BodyPublishers/noBody)
                               (HttpRequest$BodyPublishers/ofString
                                body StandardCharsets/UTF_8))))

         _ (doseq [[key value] headers] (.header builder key (headervalue key value url)))

         ;; ofInputStream, not ofString: ofString buffers whatever arrives,
         ;; so an endless body would be accumulated in memory until the
         ;; deadline - which on a loopback or datacentre link is gigabytes.
         response (try
                    (.send ^HttpClient @CLIENT (.build builder)
                           (HttpResponse$BodyHandlers/ofInputStream))
                    (catch InterruptedException _
                      (.interrupt (Thread/currentThread))
                      (throw (core/sekretoerror
                              (str "sekreto: cannot reach " (bare url) ": interrupted"))))
                    (catch Exception err
                      (throw (core/sekretoerror
                              (str "sekreto: cannot reach " (bare url) ": " (why err))))))

         ^java.io.InputStream stream (.body ^HttpResponse response)

         ;; One byte over the bound is enough to know it was exceeded. An
         ;; endless body is a store that could not answer, so this raises
         ;; rather than returning a miss - the latter would fall through to
         ;; a weaker store on an attacker's cue.
         text (try
                (when-not (framed? (.headers ^HttpResponse response))
                  (throw (core/sekretoerror (str "sekreto: malformed response from " (bare url)))))
                (let [raw (.readNBytes stream (inc MAXBODY))]
                  (when (< MAXBODY (alength raw))
                    (throw (core/sekretoerror (str "sekreto: oversized response from " (bare url)))))
                  (String. raw StandardCharsets/UTF_8))
                (catch IOException err
                  (throw (core/sekretoerror
                          (str "sekreto: cannot reach " (bare url) ": " (why err)))))
                (finally (.close stream)))

         parsed (json/parse text)]

     ;; A success status promised JSON; a body that does not parse means the
     ;; store could not answer coherently, and treating it as a miss would
     ;; fall through to a weaker store. Error statuses may carry any body -
     ;; they are decided on status alone.
     (when (and (= 200 (.statusCode ^HttpResponse response)) (json/none? parsed))
       (throw (core/sekretoerror (str "sekreto: malformed response from " (bare url)))))

     {:status (.statusCode ^HttpResponse response) :body parsed})))

(defn jsspace?
  "Internal: JavaScript's white space, which Number() trims. U+FEFF is in
  it, and U+0085 is not. The port's own tool reads VAULT_KV with it."
  [ch]
  (let [code (int ch)]
    (or (<= 0x09 code 0x0D)
        (<= 0x2000 code 0x200A)
        (contains? #{0x20 0xA0 0x1680 0x2028 0x2029 0x202F 0x205F 0x3000 0xFEFF} code))))

;; Possessive, so that a long run of digits before a character that ends
;; the match is read once.
(def ^:private DECIMAL #"(?:[0-9]++(?:\.[0-9]*+)?+|\.[0-9]++)(?:[eE][+-]?+[0-9]++)?+")

(def ^:private RADIXES {\x 16 \X 16 \o 8 \O 8 \b 2 \B 2})

(def ^:private RADIXED {16 #"[0-9a-fA-F]++" 8 #"[0-7]++" 2 #"[01]++"})

(defn- radixed [^String digits radix]
  (let [kept (string/replace-first digits #"^0++" "")]
    (cond
      (not (re-matches (RADIXED radix) digits)) Double/NaN
      (= "" kept) 0.0
      ;; A run this long is past a double in any radix.
      (< 1100 (count kept)) Double/POSITIVE_INFINITY
      :else (.doubleValue (BigInteger. kept (int radix))))))

(defn textnumber
  "Text as the canonical's Number() reads it: NaN where it is no number
  there."
  [^String text]
  (let [from (loop [at 0]
               (if (and (< at (.length text)) (jsspace? (.charAt text at))) (recur (inc at)) at))
        upto (loop [at (.length text)]
               (if (and (< from at) (jsspace? (.charAt text (dec at)))) (recur (dec at)) at))
        literal (subs text from upto)
        radix (when (and (< 2 (count literal)) (= \0 (.charAt literal 0)))
                (RADIXES (.charAt literal 1)))
        sign (if (string/starts-with? literal "-") -1.0 1.0)
        unsigned (if (re-find #"^[+-]" literal) (subs literal 1) literal)]
    (cond
      (= "" literal) 0.0
      radix (radixed (subs literal 2) radix)
      (= "Infinity" unsigned) (* sign Double/POSITIVE_INFINITY)
      (re-matches DECIMAL unsigned) (* sign (Double/parseDouble unsigned))
      :else Double/NaN)))

(defn renewtime
  "When a logged-in token must be renewed, from its expiry in seconds (a
  JSON number, or a string as Azure IMDS sends it, read as the canonical's
  Number() reads it): now + max(seconds - 60, 1). A missing or zero expiry
  means never renew, and so does a time past the clock."
  [expires]
  (let [seconds (cond
                  (json/asnum expires) (double expires)
                  (string? expires) (textnumber expires)
                  :else 0.0)]
    (if-not (< 0 seconds)
      Long/MAX_VALUE
      (let [now (System/currentTimeMillis)
            ;; `long` raises past a long, where this holds at the largest.
            wait (unchecked-long (* 1000 (max (- seconds 60) 1.0)))]
        (if (< (- Long/MAX_VALUE now) wait) Long/MAX_VALUE (+ now wait))))))

(defn withtoken
  "The working token. `state` is an atom holding `{:token :renewat}`: a
  configured token is kept forever, a logged-in one is renewed shortly
  before its lease runs out - a long-running process must not keep
  presenting a token the vault already expired. `login` answers
  `[token renewat]`."
  [state login]
  (let [{:keys [token renewat]} @state]
    (if (and (some? token) (> (or renewat Long/MAX_VALUE) (System/currentTimeMillis)))
      token
      (let [[fresh until] (login)]
        (reset! state {:token fresh :renewat until})
        fresh))))
