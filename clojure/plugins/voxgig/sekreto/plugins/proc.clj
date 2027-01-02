;; Running a child to completion, for the two kinds that read a secret
;; through somebody else's CLI - boru and secretspec.
;;
;; OUTSIDE THE CORE, because spawning a process is one of the three things
;; that make a kind a plugin. A chain of built-ins never loads this
;; namespace and so never reaches `ProcessBuilder`
;; (docs/design/plugin-providers.md).
;;
;; A port of java/plugins/com/voxgig/sekreto/plugins/Proc.java, which
;; carries the same two-stream rule.

(ns voxgig.sekreto.plugins.proc
  (:require [clojure.string :as string]
            [voxgig.sekreto.core :as core]
            [voxgig.sekreto.providers :as providers])
  (:import [java.io ByteArrayOutputStream File IOException]
           [java.nio.charset Charset StandardCharsets]
           [java.util Arrays]))

(defn runcmd
  "Run a child to completion and collect both its streams.

  The two streams are drained CONCURRENTLY. Reading stdout to EOF and only
  then reading stderr deadlocks the moment the child writes more than one
  pipe buffer (64 KiB on Linux) to stderr: the parent is blocked waiting for
  stdout, the child is blocked waiting for room on stderr, and neither can
  move. Nothing in this library sets a timeout, so that hang is permanent -
  `get` simply never returns. secretspec's diagnostics are box-drawn and
  reach that size easily.

  The child's stdin is closed rather than left open on a pipe nobody writes
  to, so a CLI that reads it - one prompting for a passphrase when its
  environment variable is absent - sees EOF and gives up instead of waiting
  forever."
  [^ProcessBuilder builder command]
  (try
    (let [process (.start builder)]
      (.close (.getOutputStream process))

      (let [errbuf (ByteArrayOutputStream.)
            pump (fn []
                   (try
                     (.transferTo (.getErrorStream process) errbuf)
                     ;; The child went away mid-write; waitFor reports how.
                     (catch IOException _ nil)))
            drain (doto (Thread. ^Runnable pump) (.setDaemon true) (.start))
            out (String. (.readAllBytes (.getInputStream process)) StandardCharsets/UTF_8)
            status (.waitFor process)]
        (.join drain)
        {:out out
         :why (string/trim (String. (.toByteArray errbuf) StandardCharsets/UTF_8))
         :status status}))
    (catch IOException err
      (throw (core/sekretoerror (str "sekreto: cannot run " command ": " (.getMessage err)))))
    (catch InterruptedException _
      (.interrupt (Thread/currentThread))
      (throw (core/sekretoerror (str "sekreto: interrupted running " command))))))

(defn- shaped [^bytes raw command]
  ;; An older JVM writes a child's text in the default encoding.
  (let [older (and (= \/ File/separatorChar) (> 19 (.feature (Runtime/version))))
        ^Charset read (if older (Charset/defaultCharset) (providers/written))
        text (String. raw read)]
    (when-not (Arrays/equals raw (.getBytes text read))
      (throw (core/sekretoerror (str "sekreto: cannot run " command
                                     ": the JVM hands over no text past ASCII"
                                     " in this locale (use a UTF-8 one)"))))
    text))

(defn childtext
  "An argument or a variable of a child, as the text whose bytes the JVM
  writes as the UTF-8 of `text`. Written by the locale it would hold `?` for
  a character, and so ask for another secret."
  [^String text command]
  (shaped (.getBytes text StandardCharsets/UTF_8) command))

(defn childpath
  "A path for a child, by the rule of `providers/pathof`."
  [^String text command]
  (let [^Charset named (if (providers/ownname? text) (providers/written) StandardCharsets/UTF_8)]
    (shaped (.getBytes text named) command)))

(defn command
  "A ProcessBuilder for an argument vector."
  ^ProcessBuilder [args]
  (ProcessBuilder. ^"[Ljava.lang.String;" (into-array String args)))
