-- RUN: make test-plugins
-- RUN-SOME: ./build/sekreto-plugins "a store name must be a valid tag"
--
-- THE PLUGIN SEAM, from both sides.
--
-- Moving the provider kinds that open sockets and spawn processes out of
-- the core made a consumer's plugin list decide what a chain may name: a
-- kind nobody passed in is not in the catalog, and a chain naming it is
-- refused. That is the intended behaviour, and it means a consumer can be
-- broken without a single conformance entry noticing - the conformance
-- suite passes every plugin to every chain it builds, so it can never see
-- a missing one. So the full set is pinned here: it holds every kind,
-- every kind builds, and the CLI passes it.
--
-- The two claims that can only be read out of a BUILT ARTIFACT - the core
-- carries no plugin, and one plugin links one - are test/checkcore.py,
-- which this suite runs. `nm` is the authority there, not a grep of the
-- source: three other ports were audited with a source-level check and
-- found cores that could open a socket and spawn a child without naming
-- one word on its list.

module Main (main) where

import AllPlugins (allplugins)
import Bytes (utf8decode)
import Catalog (catalogNames)
import Control.Exception (Exception, IOException, SomeException, displayException, finally, fromException, throwIO, toException, try)
import Control.Monad (forM_, when)
import qualified Data.ByteString as B
import Data.IORef (IORef, modifyIORef', newIORef, readIORef)
import Data.Char (ord)
import Data.Either (isLeft)
import Data.List (isInfixOf, isPrefixOf, nub, sort)
import Data.Maybe (catMaybes, isJust)
import Data.Word (Word8)
import Defs (Definition (..))
import Hashicorp (hashicorp)
import qualified Host as Plugin
import Httpjson (never, nowms, renewtime, textnumber)
import Json (Json (..), dig, parse)
import Provider (Provider (..), SekretoError (..))
import Providers
  ( ProviderSpec (..),
    builtinkinds,
    builtins,
    emptyspec,
    optionsof,
    pluginkinds,
    providerplugin,
    specof,
    takeprovider,
  )
import Sekreto
  ( Options (..),
    Sekreto,
    catalog,
    close,
    emptyoptions,
    get,
    getfrom,
    host,
    redactall,
    sekreto,
    sources,
    stores,
    tryget,
  )
import System.Directory
  ( createDirectoryIfMissing,
    createFileLink,
    emptyPermissions,
    getTemporaryDirectory,
    listDirectory,
    removeFile,
    removePathForcibly,
    setOwnerExecutable,
    setOwnerReadable,
    setOwnerSearchable,
    setOwnerWritable,
    setPermissions,
  )
import System.Environment (getArgs)
import System.Exit (ExitCode (..), exitFailure, exitSuccess)
import System.FilePath ((</>))
import System.IO (hClose, hFlush, hPutStrLn, openTempFile, stderr, stdout)
import System.Process (proc, readCreateProcessWithExitCode)
import Types (PluginError (..), raise)
import Value (Value (..), asStr, parseJson, vget, vkeys, vset)

-- ------------------------------------------------------------ assertions

newtype Failed = Failed String

instance Show Failed where
  show (Failed message) = message

instance Exception Failed

same :: (Eq a, Show a) => String -> a -> a -> IO ()
same what wanted got =
  when (wanted /= got) $
    throwIO (Failed (what ++ "\n  wanted " ++ show wanted ++ "\n  got    " ++ show got))

-- | The message a chain refused with, AS A 'SekretoError'. Catching that
-- type and no other is the assertion: a 'PluginError' that reached here
-- would escape uncaught and fail the entry, which is what pins the
-- @sekreto_error@ bridge.
refusal :: IO Sekreto -> IO String
refusal build = do
  outcome <- try build
  case outcome of
    Left (SekretoError message) -> pure message
    Right _ -> throwIO (Failed "the chain built, and it should not have")

-- | The same for anything else a definition raised, which sekreto must
-- hand back untouched.
raised :: IO Sekreto -> IO SomeException
raised build = do
  outcome <- try build
  case outcome of
    Left err -> pure err
    Right _ -> throwIO (Failed "the chain built, and it should not have")

refs :: Sekreto -> IO [String]
refs secrets = vkeys <$> Plugin.hostList (host secrets)

statuses :: Sekreto -> IO [String]
statuses secrets = do
  listed <- Plugin.hostList (host secrets)
  pure (nub [asStr (vget listed ref) | ref <- vkeys listed])

names :: Sekreto -> IO [String]
names secrets = do
  listed <- catalogNames (catalog secrets)
  pure (map asStr (case listed of VList held -> held; _ -> []))

memoryspec :: [(String, String)] -> ProviderSpec
memoryspec values = emptyspec {speckind = "memory", specvalues = values}

-- ------------------------------------------------------------- the seam

thefullsetholdseverykind :: IO ()
thefullsetholdseverykind = do
  same "the full set" (sort pluginkinds) (sort (map dName allplugins))
  same "no kind twice" (length pluginkinds) (length allplugins)
  same "the built-in definitions" builtinkinds (map dName builtins)

-- Naming a kind is not enough: a kind can be in the catalog and still
-- fail to build. Construction is what the CLI does before any network.
everykindbuildsfromaspec :: IO ()
everykindbuildsfromaspec = do
  let every = sort (builtinkinds ++ pluginkinds)
      chain =
        [ emptyspec
            { speckind = kind,
              specaddr = "http://127.0.0.1:8200",
              spectoken = "t",
              specdir = "/tmp",
              specfile = "/tmp/.env",
              -- minivault refuses a chain entry with no passphrase, at
              -- construction. Nothing here reaches a file: every provider
              -- is lazy, and this case only builds the chain.
              specpassphrase = "p"
            }
          | kind <- every
        ]

  secrets <- sekreto emptyoptions {optplugins = allplugins, optproviders = chain}

  same "stores" every =<< stores secrets
  same "instance refs" every =<< refs secrets
  same "every instance live" ["live"] =<< statuses secrets

-- THE CONSUMER'S LIST is what no conformance run can see: a CLI passing
-- one plugin instead of eleven leaves all fourteen groups green and fails
-- nine integration checks. The whole expression is pinned, closing brace
-- included, so that `take 1 allplugins` cannot satisfy it.
theclipassesthefullset :: IO ()
theclipassesthefullset = do
  body <- utf8decode <$> B.readFile "cli/Main.hs"

  let wanted =
        [ "import AllPlugins (allplugins)",
          "sekreto emptyoptions {optplugins = allplugins, optproviders = specs,"
        ]

  mapM_
    (\line -> when (not (line `isInfixOf` body)) $ throwIO (Failed ("cli/Main.hs has no " ++ show line)))
    wanted

onepluginisenough :: IO ()
onepluginisenough = do
  secrets <-
    sekreto
      emptyoptions
        { optplugins = [hashicorp],
          optproviders =
            [ memoryspec [("API_TOKEN", "tok01")],
              emptyspec
                { speckind = "hashicorp",
                  specname = "prod",
                  specaddr = "https://vault.example.com",
                  spectoken = "t"
                }
            ]
        }

  same "stores" ["memory", "prod"] =<< stores secrets
  same "sources" ["memory", "hashicorp:https://vault.example.com/secret"] =<< sources secrets
  same "get" "tok01" =<< get secrets "api.token"

  -- The plugin host is what the chain is made of, and it reads like the
  -- chain: the kind, or kind$store for a named store.
  same "instance refs" ["hashicorp$prod", "memory"] =<< refs secrets
  same "catalog" ["dotenv", "env", "file", "hashicorp", "memory"] =<< names secrets

akindnotpassedinisrefused :: IO ()
akindnotpassedinisrefused = do
  message <-
    refusal
      ( sekreto
          emptyoptions
            { optplugins = [hashicorp],
              optproviders = [emptyspec {speckind = "doppler", spectoken = "t"}]
            }
      )

  same
    "the refusal names the fix"
    ( "sekreto: unknown provider kind: doppler (available: dotenv, env, file, hashicorp, memory)"
        ++ " - doppler is a sekreto plugin, not built in: pass it in the plugins option"
    )
    message

  -- A kind nobody ships is a typo, and gets no such hint.
  typo <- refusal (sekreto emptyoptions {optproviders = [emptyspec {speckind = "vualt"}]})

  same
    "a typo gets no hint"
    "sekreto: unknown provider kind: vualt (available: dotenv, env, file, memory)"
    typo

-- Two providers MAY share a store name - a directed read walks both, and
-- the spec pins it - but an instance ref may not, so the second gets a
-- numbered tag from the host and keeps its store name.
arepeatedstorenamenumberstheinstance :: IO ()
arepeatedstorenamenumberstheinstance = do
  secrets <-
    sekreto
      emptyoptions
        { optproviders =
            [ memoryspec [],
              memoryspec [("API_TOKEN", "second")],
              (memoryspec []) {specname = "pair"},
              (memoryspec [("API_TOKEN", "pair2")]) {specname = "pair"}
            ]
        }

  same "stores" ["memory", "pair"] =<< stores secrets
  same "instance refs" ["memory", "memory$1", "memory$2", "memory$pair"] =<< refs secrets
  same "memory" "second" =<< getfrom secrets "memory" "api.token"
  same "pair" "pair2" =<< getfrom secrets "pair" "api.token"

astorenamemustbeavalidtag :: IO ()
astorenamemustbeavalidtag = do
  message <- refusal (sekreto emptyoptions {optproviders = [(memoryspec []) {specname = "my store"}]})
  same "the refusal" "sekreto: invalid store name: my store" message

-- A provider that refuses its own configuration raises a SekretoError
-- from inside the plugin's `define`. The spec pins that message byte for
-- byte, so it must come back out of the host as itself - not wrapped as
-- plugin_define_failed, and not as a PluginError.
asekretoerrorcomesbackoutasitself :: IO ()
asekretoerrorcomesbackoutasitself = do
  message <-
    refusal
      ( sekreto
          emptyoptions
            { optplugins = [hashicorp],
              optproviders =
                [ emptyspec
                    { speckind = "hashicorp",
                      specaddr = "http://127.0.0.1:1",
                      spectoken = "t",
                      speckv = Just 3
                    }
                ]
            }
      )

  same "the refusal" "sekreto: hashicorp: unsupported kv version: 3" message

-- A document's @iterations@ is none given, a count a stretch runs, or -1,
-- which the vault refuses.
adocumentsroundcountisacountornone :: IO ()
adocumentsroundcountisacountornone = do
  absent <- either (throwIO . Failed) pure (parseJson "{\"kind\":\"minivault\"}")
  same "no iterations" (show (Nothing :: Maybe Int)) (show (speciterations (specof absent)))

  forM_ cases $ \(written, wanted) -> do
    document <-
      either (throwIO . Failed) pure $
        parseJson ("{\"kind\":\"minivault\",\"iterations\":" ++ written ++ "}")
    same ("iterations: " ++ written) (show wanted) (show (speciterations (specof document)))
  where
    cases :: [(String, Maybe Int)]
    cases =
      [ ("null", Nothing),
        ("0", Nothing),
        ("\"\"", Nothing),
        ("false", Nothing),
        ("1", Just 1),
        ("1000", Just 1000),
        ("1000.0", Just 1000),
        ("2147483647", Just 2147483647),
        ("1.5", Just (-1)),
        ("\"5\"", Just (-1)),
        ("\"five\"", Just (-1)),
        ("true", Just (-1)),
        ("[1000]", Just (-1)),
        ("{\"a\":1}", Just (-1)),
        ("-1", Just (-1)),
        ("2147483648", Just (-1)),
        ("4294967297", Just (-1)),
        ("1e21", Just (-1))
      ]

-- A document's kv reaches the store's check as it was written, by 'specof'
-- and by 'speckvjson' alike. Read as an Int on the way, "two" passed for
-- none given and 1.5 for version 2.
adocumentskvisjudgedaswritten :: IO ()
adocumentskvisjudgedaswritten =
  forM_ cases $ \(written, refused) -> do
    document <-
      either (throwIO . Failed) pure $
        parseJson ("{\"kind\":\"hashicorp\",\"addr\":\"http://127.0.0.1:1\",\"token\":\"t\",\"kv\":" ++ written ++ "}")

    let set =
          emptyspec
            { speckind = "hashicorp",
              specaddr = "http://127.0.0.1:1",
              spectoken = "t",
              speckvjson = written
            }
        wanted = if null refused then "" else "sekreto: hashicorp: unsupported kv version: " ++ refused

    forM_ [specof document, set] $ \spec -> do
      outcome <- try (sekreto emptyoptions {optplugins = [hashicorp], optproviders = [spec]})
      same ("kv: " ++ written) wanted $ case outcome of
        Left (SekretoError message) -> message
        Right _ -> ""
  where
    cases =
      [ ("1", ""),
        ("2", ""),
        ("1.0", ""),
        ("null", ""),
        ("0", ""),
        ("\"\"", ""),
        ("false", ""),
        ("3", "3"),
        ("1.5", "1.5"),
        ("\"two\"", "two"),
        ("\"1\"", "1"),
        ("true", "true"),
        ("-1", "-1"),
        ("4294967297", "4294967297"),
        ("[1]", "[1]"),
        ("{\"a\":1}", "{\"a\":1}")
      ]

-- Options can hold a number that JSON has no text for. An infinite kv is
-- no version, and NaN is none given, as the address asked shows.
aninfinitekvisnoversion :: IO ()
aninfinitekvisnoversion =
  forM_ cases $ \(held, wanted) -> do
    let base = emptyspec {speckind = "hashicorp", specaddr = "http://127.0.0.1:1", spectoken = "t"}
        read' = specof (vset (optionsof base) "kv" (VNum held))
        asked _ url = pure (Just (toException (SekretoError ("asked " ++ url))))

    got <- refusal $ do
      secrets <-
        sekreto emptyoptions {optplugins = [hashicorp], optproviders = [read'], optrefuse = Just asked}
      _ <- get secrets "api.token"
      pure secrets
    same ("kv: " ++ show held) wanted got
  where
    infinity = 1 / 0 :: Double
    cases =
      [ (infinity, "sekreto: hashicorp: unsupported kv version: Infinity"),
        (negate infinity, "sekreto: hashicorp: unsupported kv version: -Infinity"),
        (0 / 0, "asked http://127.0.0.1:1/v1/secret/data/api")
      ]

-- ...and any other error is not sekreto's to rewrite: it surfaces as the
-- host reports it, naming the instance and the cause.
anyothererroristhehostsreport :: IO ()
anyothererroristhehostsreport = do
  let bare = PluginError "" "boom" (VMap []) "boom"
      broken =
        Definition
          { dName = "broken",
            dShape = VNull,
            dDefine = Just (\_ -> throwIO bare),
            dActivate = Nothing,
            dDeactivate = Nothing,
            dClose = Nothing,
            dReconfigure = Nothing
          }

  err <- raised (sekreto emptyoptions {optplugins = [broken], optproviders = [emptyspec {speckind = "broken"}]})

  -- The TYPE, and the code on it - not a substring of what it renders
  -- to. The canonical reads `err.code`, which a SekretoError has not
  -- got; here that is a PluginError, which is what "the host's report"
  -- means. A rewrap into a SekretoError carrying the host's own text
  -- renders identically, so rendering it can never be the check.
  case fromException err :: Maybe PluginError of
    Just found -> same "the host's own code" "plugin_define_failed" (peCode found)
    Nothing ->
      throwIO (Failed ("sekreto rewrote an error that was not its own: " ++ displayException err))

  when (not ("boom" `isInfixOf` displayException err)) $
    throwIO (Failed ("the cause is gone: " ++ displayException err))
  when (not ("broken" `isInfixOf` displayException err)) $
    throwIO (Failed ("the instance is unnamed: " ++ displayException err))

  -- And an ordinary Haskell exception, which the host does not wrap at
  -- all, reaches the caller exactly as it was thrown.
  loud <-
    raised
      ( sekreto
          emptyoptions
            { optplugins = [providerplugin "loud" (\_ -> ioError (userError "not a plugin error"))],
              optproviders = [emptyspec {speckind = "loud"}]
            }
      )

  when (not ("not a plugin error" `isInfixOf` displayException loud)) $
    throwIO (Failed ("the exception was rewritten: " ++ displayException loud))

  case fromException loud :: Maybe SekretoError of
    Just _ -> throwIO (Failed ("sekreto rewrapped an error that was not its own as its own"))
    Nothing -> pure ()

shouty :: [(String, String)] -> Provider
shouty values =
  Provider
    { lookupsecret = \name -> pure (lookup (upper name) values),
      describe = "shouty"
    }
  where
    upper = map (\letter -> if 'a' <= letter && 'z' >= letter then toEnum (fromEnum letter - 32) else letter)

acustomkindisoneproviderplugincall :: IO ()
acustomkindisoneproviderplugincall = do
  secrets <-
    sekreto
      emptyoptions
        { optplugins = [providerplugin "shouty" (pure . shouty . specvalues)],
          optproviders = [emptyspec {speckind = "shouty", specvalues = [("API.TOKEN", "loud")]}]
        }

  same "get" "loud" =<< get secrets "api.token"
  same "instance refs" ["shouty"] =<< refs secrets

-- A plugin that names a built-in kind replaces it: that is how a host
-- substitutes an implementation, and never an accident, because the four
-- names are documented.
apluginmayreplaceabuiltinkind :: IO ()
apluginmayreplaceabuiltinkind = do
  let replaced =
        Provider {lookupsecret = \_ -> pure (Just "replaced"), describe = "memory"}

  secrets <-
    sekreto
      emptyoptions
        { optplugins = [providerplugin "memory" (\_ -> pure replaced)],
          optproviders = [memoryspec [("API_TOKEN", "original")]]
        }

  same "get" "replaced" =<< get secrets "api.token"
  same "catalog" ["dotenv", "env", "file", "memory"] =<< names secrets

closetearsthechaindown :: IO ()
closetearsthechaindown = do
  secrets <- sekreto emptyoptions {optproviders = [memoryspec [("API_TOKEN", "tok01")]]}

  same "get" "tok01" =<< get secrets "api.token"

  close secrets

  same "instance refs" [] =<< refs secrets
  same "stores" [] =<< stores secrets
  same "tryget" Nothing =<< tryget secrets "api.token"
  same "redaction survives" "token=[redacted]" =<< redactall secrets "token=tok01"

-- Handing over ten definitions constructs nothing. A definition is data:
-- a name and a set of callbacks, and the callbacks run when a chain names
-- the kind, not when the list is passed.
thefullsetisbuiltondemand :: IO ()
thefullsetisbuiltondemand = do
  secrets <- sekreto emptyoptions {optplugins = allplugins, optproviders = []}

  same "no instance" [] =<< refs secrets
  same "no store" [] =<< stores secrets
  same
    "the catalog holds all fourteen"
    (sort (builtinkinds ++ pluginkinds))
    =<< names secrets

-- Python's twin of this passes a MODULE where a definition belongs; here
-- the type system refuses that outright, and what remains checkable is a
-- definition that is not one of sekreto's: it loads, it activates, and it
-- exports no provider.
adefinitionthatisnotaproviderpluginisrefused :: IO ()
adefinitionthatisnotaproviderpluginisrefused = do
  let hollow = Definition "hollow" VNull Nothing Nothing Nothing Nothing Nothing

  message <-
    refusal
      (sekreto emptyoptions {optplugins = [hollow], optproviders = [emptyspec {speckind = "hollow"}]})

  same "the refusal" "sekreto: plugin hollow exported no provider" message

-- | How many provider slots the module-global table is still holding.
--
-- 'takeprovider' is the only window onto it, and it TAKES - which is
-- exactly right here, because anything it finds is a provider nothing
-- was coming back for. The bound is far above anything a whole run of
-- this suite reaches: a run builds under a hundred providers.
heldslots :: IO Int
heldslots =
  length . filter isJust <$> mapM (takeprovider . VNum . fromIntegral) [1 .. 4096 :: Int]

-- THE PROVIDER SLOT TABLE, which is this port's one divergence from the
-- canonical: plugin's value model carries no function, so a `define`
-- exports the SLOT NUMBER of the provider it built and the chain reads
-- it back. The invariant is that the table is EMPTY the moment a
-- construction is over, however it ended - a slot no chain took is a
-- provider held for the life of the process, and nothing else here can
-- see one. The C++ port shipped exactly that leak with its own suite
-- green against it.
theslottableisemptyafteraconstruction :: IO ()
theslottableisemptyafteraconstruction = do
  same "nothing the entries above built is still held" 0 =<< heldslots

  secrets <- sekreto emptyoptions {optproviders = [memoryspec [], memoryspec []]}
  same "a chain that built" 0 =<< heldslots

  close secrets
  same "a chain that was torn down" 0 =<< heldslots

  -- A chain that refuses PART WAY gives back what it had already built:
  -- the host goes down with it, and every instance's `close` runs.
  partway <-
    raised
      ( sekreto
          emptyoptions
            {optproviders = [memoryspec [], memoryspec [], emptyspec {speckind = "vualt"}]}
      )
  when (not ("unknown provider kind" `isInfixOf` displayException partway)) $
    throwIO (Failed ("the wrong refusal: " ++ displayException partway))
  same "a chain that refused part way" 0 =<< heldslots

  -- ...and so does the one path a chain cannot reach by refusing: a
  -- `define` that SUCCEEDED and an `activate` that did not. The slot is
  -- filled and the chain never reads it, so `close` is the only thing
  -- that gives it back.
  let refuses tag =
        (providerplugin tag (\_ -> pure (Provider (\_ -> pure Nothing) tag)))
          {dActivate = Just (\_ -> raise "boom_failed" "activate refused" (VMap []))}

  _ <- raised (sekreto emptyoptions {optplugins = [refuses "boom"],
                                     optproviders = [emptyspec {speckind = "boom"}]})
  same "a define that succeeded and an activate that did not" 0 =<< heldslots

  -- CONTROL: the probe can see a held slot. The same definition without
  -- its `close` leaks the provider its `define` built, and exactly one
  -- must be found - so the zeroes above are a check that looked.
  _ <- raised (sekreto emptyoptions {optplugins = [(refuses "leaky") {dClose = Nothing}],
                                     optproviders = [emptyspec {speckind = "leaky"}]})
  same "CONTROL: a definition with no close leaks its slot" 1 =<< heldslots

-- ------------------------------------------------------ the JSON reader

-- No spec case reaches the reader, so it is asked here.
asurrogatepairisonecharacter :: IO ()
asurrogatepairisonecharacter = do
  mapM_
    (\(escaped, want) -> same escaped (Just (JStr want)) (parse ("\"" ++ escaped ++ "\"")))
    [ ("\\ud83d\\ude00", "\x1F600"),
      ("\\ud83d", "\xFFFD"),
      ("\\ude00", "\xFFFD"),
      ("\\ud83d\\n", "\xFFFD\n"),
      ("\\ud83d\\u0041", "\xFFFD\&A"),
      ("\\ud83dA", "\xFFFD\&A"),
      ("\\ud83d\\ud83d\\ude00", "\xFFFD\x1F600")
    ]

  same "a cut-off escape after a high half" Nothing (parse "\"\\ud83d\\u00\"")

-- What JSON.parse refuses is refused, alone and inside a store's answer.
anumberthatisnotjsonsisrefused :: IO ()
anumberthatisnotjsonsisrefused = do
  mapM_
    (\text -> same text Nothing (parse text))
    [ "+1", "01", "-01", "00", "1.", "-1.", ".5", "-.5", "+.5", "1.e2", "1e", "1e+", "-", "+",
      ".", "0x10", "[01]", "[1.]", "[.5]", "[+1]", "[1,]", "[-]", "{\"a\":01}",
      "{\"data\":{\"data\":{\"token\":01}}}", "NaN", "Infinity", "-Infinity",
      "{\"a\":1,}"
    ]

  mapM_
    (\(text, want) -> same text (Just (JNum want)) (parse text))
    [ ("0", 0.0), ("-0", 0.0), ("10", 10.0), ("-1", -1.0), ("0.5", 0.5), ("-0.5", -0.5),
      ("1e2", 100.0), ("1E+2", 100.0), ("1.5e-3", 0.0015), ("0e0", 0.0)
    ]

-- Texts that JSON.parse refuses, and texts that it reads, each with what it
-- holds under `a`.
atextisreadasjsonparsereadsit :: IO ()
atextisreadasjsonparsereadsit = do
  mapM_
    (\text -> same (show text) Nothing (parse text))
    [
      "{\"a\":1} x", "{\"a\":1}{\"a\":2}", "{\"a\":1}}", "{\"a\":1},", "1 2", "[1]]", "truex",
      "nullx", "{\"a\":1 \"b\":2}", "[1 2]", "{\"a\":1]", "[1}", "{\"a\":1,}", "[1,]", "{,\"a\":1}",
      "[,1]", "{\"a\":1,,\"b\":2}", "[1,,2]", "{\"a\"}", "{\"a\" 1}", "{\"a\"=1}", "{\"a\":}",
      "{\"a\"::1}", "{a:1}", "{'a':1}", "'a'", "tru", "True", "undefined", "\"\\q\"", "\"\\'\"",
      "\"\\x41\"", "\"\\U0041\"", "\"\\0\"", "\"\\\n\"", "/* c */{\"a\":1}", "{\"a\":1/* c */}",
      "{\"a\":1}//c", "{\"a\":1//c\n}", "#c\n{\"a\":1}", "\"x\x1y\"", "\"x\ty\"", "\"x\ny\"",
      "\"x\ry\"", "\"x\x1Fy\"", "\"x\x0y\"", "{\"x\ty\":1}", "[\f1]", "[\v1]", "[\x0\&1]",
      "[\x1C\&1]", "[\x85\&1]", "[\xA0\&1]", "[\x1680\&1]", "[\x2000\&1]", "[\x2028\&1]",
      "[\x202F\&1]", "[\x205F\&1]", "[\x3000\&1]", "\f1", "1\f", "1\x0", "{\"a\":\"b",
      "{\"a\":\"b\"", "{\"a\":", "{\"a\"", "{\"a", "{", "[1", "[", "\"a", "\"a\\", "\"a\\u00", "",
      " "
    ]

  mapM_
    (\(text, want) -> same (show text) (Just (JStr want)) (dig (parse text) ["a"]))
    [
      (" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", "x"),
      ("{\"b\":{},\"c\":null,\"d\":true,\"e\":false,\"f\":-0.5e+1,\"a\":\"x\"}", "x"),
      ("{\"a\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC\"}", "\"\\/\b\f\n\r\tA\xE9\x20AC"),
      ("{\"a\":\"\\\\q\"}", "\\q"), ("{\"a\":\"// \\\"/* \\\\\"}", "// \"/* \\"),
      ("{\"a\":\"\x7F\x85\x2028\"}", "\x7F\x85\x2028"), ("{\"a\":\"x\",\"a\":\"y\"}", "y"),
      ("{\"a\":\"x\",\"b\":1,\"a\":{\"a\":\"z\"},\"a\":\"y\"}", "y"),
      ("{\"\":\"x\",\"a\":\"y\"}", "y")
    ]

-- Digits and an exponent may be as many as a store sends, and each number
-- that is read is the one JSON.parse reads.
anumberofanysizeisreadasjsonsis :: IO ()
anumberofanysizeisreadasjsonsis = do
  mapM_
    (\(text, want) -> same (take 24 text) (Just (show (want :: Double))) (held text))
    [ ("0e9999999999", 0),
      ("-0e9999999999", -0.0),
      ("0.000e" ++ nines, 0),
      ("1e-9999999999", 0),
      ("-1e-" ++ nines, -0.0),
      ("1" ++ replicate 400 '0' ++ "e-400", 1),
      ("0." ++ replicate 400 '0' ++ "1e401", 1),
      ("5e-324", 5.0e-324),
      ("2.5e-324", 5.0e-324),
      ("2.4e-324", 0),
      ("1.7976931348623157e308", 1.7976931348623157e308),
      ("9007199254740993", 9007199254740992),
      ("0." ++ replicate 400000 '3', 1 / 3)
    ]

  mapM_
    (\text -> same text Nothing (held text))
    ["1.7976931348623159e308", "1e400", "1e9999999999", "-1e9999999999", "1e" ++ nines]
  where
    nines = replicate 20 '9'
    held text = case parse text of
      Just (JNum value) -> Just (show value)
      _ -> Nothing

-- ---------------------------------------------------------- an expiry

-- | Each row is a text and the seconds from now to its renew time in the
-- canonical port: never, a count, or 1e30 for a time past any process.
expiries :: [(String, String, String)]
expiries =
  [ ("plain", "3600", "3540")
  , ("spaces", " 3600 ", "3540")
  , ("tabnl", "\t3600\n", "3540")
  , ("lead-nbsp", "\xa0\&3600", "3540")
  , ("trail-ideosp", "3600\x3000\&", "3540")
  , ("lead-feff", "\xfeff\&3600", "3540")
  , ("lead-ls", "\x2028\&3600", "3540")
  , ("lead-nel", "\x85\&3600", "never")
  , ("trail-nel", "3600\x85\&", "never")
  , ("lead-zwsp", "\x200b\&3600", "never")
  , ("hex", "0x10", "1")
  , ("hex-upper", "0X1F4", "440")
  , ("hex-spaces", " 0x1F4 ", "440")
  , ("octal", "0o1750", "940")
  , ("binary", "0b1111101000", "940")
  , ("hex-neg", "-0x10", "never")
  , ("hex-plus", "+0x10", "never")
  , ("hex-empty", "0x", "never")
  , ("hex-float", "0x1p10", "never")
  , ("octal-bad", "0o8", "never")
  , ("binary-bad", "0b2", "never")
  , ("exp", "1e3", "940")
  , ("exp-upper", "1E3", "940")
  , ("exp-plus", "1e+3", "940")
  , ("exp-neg", "1e-3", "1")
  , ("exp-empty", "1e", "never")
  , ("exp-only", "e3", "never")
  , ("point-lead", ".5e4", "4940")
  , ("point-trail", "5000.", "4940")
  , ("point-trail-exp", "5.e3", "4940")
  , ("point-only", ".", "never")
  , ("half", "0.5", "1")
  , ("plus", "+3600", "3540")
  , ("minus", "-3600", "never")
  , ("plus-only", "+", "never")
  , ("plus-space", "+ 3600", "never")
  , ("two-signs", "--3600", "never")
  , ("infinity", "Infinity", "never")
  , ("plus-infinity", "+Infinity", "never")
  , ("minus-infinity", "-Infinity", "never")
  , ("infinity-lower", "infinity", "never")
  , ("inf", "inf", "never")
  , ("nan-lower", "nan", "never")
  , ("nan", "NaN", "never")
  , ("underscore", "1_000", "never")
  , ("suffix-d", "1000d", "never")
  , ("suffix-f", "1000f", "never")
  , ("suffix-n", "1000n", "never")
  , ("suffix-l", "1000L", "never")
  , ("arabic-digits", "\x661\&\x660\&\x660\&\x660\&", "never")
  , ("fullwidth-digits", "\xff11\&\xff10\&\xff10\&\xff10\&", "never")
  , ("empty", "", "never")
  , ("blank", "   ", "never")
  , ("comma-group", "1,000", "never")
  , ("comma-point", "1000,5", "never")
  , ("trailing-text", "3600abc", "never")
  , ("inner-space", "36 00", "never")
  , ("huge-exp", "1e400", "never")
  , ("big", "1e30", "1e30")
  , ("big-digits", "1000000000000000000000000000000", "1e30")
  , ("lead-zeros", "00500", "440")
  , ("zero", "0", "never")
  , ("neg-zero", "-0", "never")
  , ("true-text", "true", "never")
  , ("null-text", "null", "never")
  ]

leadof :: Json -> IO String
leadof value = do
  due <- renewtime (Just value)
  at <- nowms
  pure (named due (due - at))
  where
    named due ahead
      | never == due = "never"
      | 0 >= ahead = "past"
      | 1000000000000 <= ahead = "1e30"
      | otherwise = show ((ahead + 500) `div` 1000)

-- | An expiry is read as the canonical's Number() reads it.
anexpiryisreadasnumberreadsit :: IO ()
anexpiryisreadasnumberreadsit = do
  texts <- mapM (\(label, text, want) -> apart label (JStr text) want) (expiries ++ edges)
  counts <- mapM (\(held, want) -> apart (show held) (JNum held) want) numbers
  same "the rows apart from the canonical" [] (catMaybes (texts ++ counts))
  where
    apart label value want = do
      got <- leadof value
      pure (if want == got then Nothing else Just (label ++ ": " ++ want ++ ", not " ++ got))

    run = replicate 1000
    edges =
      [ ("a thousand digits", run '9', "never"),
        ("a thousand digits below zero", '-' : run '9', "never"),
        ("a thousand hex digits", "0x" ++ run 'f', "never"),
        ("256 hex digits", "0x" ++ replicate 256 'f', "never"),
        ("255 hex digits", "0x" ++ replicate 255 'f', "never"),
        ("a thousand zeros in hex", "0x" ++ run '0' ++ "1f4", "440"),
        ("an exponent of a thousand digits", "1e" ++ run '9', "never"),
        ("an exponent of a thousand digits below zero", "1e-" ++ run '9', "never"),
        ("no number with an exponent of a thousand digits", "0e" ++ run '9', "never"),
        ("a thousand zeros after the point", "0." ++ run '0' ++ "36e1004", "3540"),
        ("a thousand zeros before it", "36" ++ run '0' ++ "e-998", "3540"),
        ("the largest double", "1.7976931348623157e308", "never"),
        ("past the largest double", "1.7976931348623159e308", "never"),
        ("the least double", "4.9e-324", "1"),
        ("below the least double", "2e-324", "never"),
        ("the largest Int", "9223372036854775807", "1e30"),
        ("past the largest Int", "9223372036854775808", "1e30"),
        ("a byte that is not UTF-8", "3600\xFFFD", "never"),
        ("a NUL", "3600\0", "never")
      ]
    infinite = 1 / 0
    numbers =
      [ (3600, "3540"), (1.5, "1"), (60.25, "1"), (1e30, "1e30"), (0, "never"), (-0.0, "never"),
        (-5, "never"), (0 / 0, "never"), (infinite, "never"), (-infinite, "never"),
        (1.7976931348623157e308, "never"), (4.9e-324, "1")
      ]

-- | A literal in another radix is rounded once, half to even, and a
-- decimal far past a double is what it is there: 0 or infinite by its
-- sign.
anumberisroundedonce :: IO ()
anumberisroundedonce = do
  mapM_
    (\(text, want) -> same text (Just want) (textnumber text))
    [ ("0x1fffffffffffff", 9007199254740991),
      ("0x20000000000001", 9007199254740992),
      ("0x20000000000003", 9007199254740996),
      ("0x3fffffffffffff", 18014398509481984),
      ("0x8000000000000400", 9223372036854775808),
      ("0x8000000000000401", 9223372036854777856),
      ("0x800000000000040000000000", 39614081257132168796771975168),
      ("0x800000000000040000000001", 39614081257132177592864997376),
      ("0o400000000000000001", 9007199254740992),
      ("0o400000000000000003", 9007199254740996),
      ("0xfffffffffffff8" ++ replicate 242 '0', 1.7976931348623157e308),
      ("0xfffffffffffffc" ++ replicate 242 '0', 1 / 0),
      ("0b" ++ replicate 1024 '1', 1 / 0),
      ("1e-" ++ replicate 1000 '9', 0),
      ("0e" ++ replicate 1000 '9', 0),
      ("1e" ++ replicate 1000 '9', 1 / 0)
    ]
  mapM_
    (\text -> same text Nothing (textnumber text))
    ["0x", "0x-1", "-0x10", "+0x10", "0x1g", "0b102", "0o8", "0x\xFF11", ".", "+", "e5", "1e", "1e+"]

-- --------------------------------------------------- the built artifact

-- | One claim of test/checkcore.py, which reads `nm` rather than the
-- source. A missing artifact fails here rather than passing silently,
-- which is the point: a check that read nothing must not report green.
artifact :: String -> IO ()
artifact claim = do
  (code, out, why) <- readCreateProcessWithExitCode (proc "python3" ["test/checkcore.py", claim]) ""

  when (ExitSuccess /= code) $
    throwIO (Failed (trimmed (out ++ why)))
  where
    trimmed = unlines . filter (not . null) . lines

-- ------------------------------------------------------------ the runner

-- ------------------------------------------------------ the file stores

-- | What a chain answers whose first store is in @at@, with a weaker one
-- behind it: the secret, or the message of the 'SekretoError' it raised.
answer :: String -> FilePath -> IO (Either String (Maybe String))
answer kind at = do
  let first =
        if "file" == kind
          then emptyspec {speckind = "file", specdir = at}
          else emptyspec {speckind = "dotenv", specfile = at </> ".env"}

  secrets <-
    sekreto
      emptyoptions
        { optproviders = [first, memoryspec [("API_TOKEN", "weaker")]],
          optcache = False
        }

  outcome <- try (tryget secrets "api.token")
  close secrets

  pure $ case outcome of
    Left (SekretoError message) -> Left message
    Right value -> Right value

-- A store the system would not let the port reach could not answer, and
-- that is a failure however far above the file the refusal was. A store
-- under a plain file is absent, and so is one in a folder that is not there.
astorethatcannotbereachedfails :: IO ()
astorethatcannotbereachedfails = do
  base <- getTemporaryDirectory
  (marker, held) <- openTempFile base "sekreto-haskell"
  hClose held

  let dir = marker ++ ".d"
      shut = dir </> "shut"
      kinds = ["file", "dotenv"]
      mode readable =
        setPermissions shut $
          setOwnerReadable readable $
            setOwnerWritable readable $
              setOwnerSearchable readable emptyPermissions

  flip finally (mode True >> removePathForcibly dir >> removeFile marker) $ do
    createDirectoryIfMissing True (shut </> "inner")
    writeFile (shut </> "inner" </> "API_TOKEN") "stronger\n"
    writeFile (shut </> "inner" </> ".env") "API_TOKEN=stronger\n"
    createFileLink "loop" (dir </> "loop")
    writeFile (dir </> "plain") "a file\n"

    forM_ kinds $ \kind -> do
      same (kind ++ ", in a folder that can be entered") (Right (Just "stronger"))
        =<< answer kind (shut </> "inner")

      forM_ ["plain", "plain/inner", "absent", "absent/inner"] $ \under ->
        same (kind ++ ", in " ++ under) (Right (Just "weaker")) =<< answer kind (dir </> under)

    -- Root enters a folder of any mode, so only another user can ask this.
    mode False
    entered <- try (listDirectory shut) :: IO (Either IOException [FilePath])

    forM_ (["loop", "loop/inner"] ++ ["shut/inner" | isLeft entered]) $ \under ->
      forM_ kinds $ \kind -> do
        outcome <- answer kind (dir </> under)
        let wanted = "sekreto: " ++ kind ++ " provider cannot read " ++ (dir </> under) ++ "/"

        case outcome of
          Left message | wanted `isPrefixOf` message -> pure ()
          _ -> throwIO (Failed (kind ++ ", in " ++ under ++ ": " ++ show outcome))

testcase :: IORef Int -> IORef Int -> Maybe String -> String -> IO () -> IO ()
testcase passcount failcount only name body =
  case only of
    Just wanted | wanted /= name -> pure ()
    _ -> do
      outcome <- try body :: IO (Either SomeException ())
      case outcome of
        Right () -> do
          modifyIORef' passcount (+ 1)
          putStrLn ("ok   - " ++ name)
        Left err -> do
          modifyIORef' failcount (+ 1)
          putStrLn ("FAIL - " ++ name)
          hPutStrLn stderr (displayException err)
      hFlush stdout

-- | What a secret holds after @tok-@, and the text the canonical port reads.
texts :: [(String, [Word8], String)]
texts =
  [ ("good", [0xC3, 0xA9, 0xE2, 0x98, 0x83, 0xF0, 0x9F, 0x98, 0x80], "\xE9\x2603\x1F600"),
    ("the edges", [0xC2, 0x80, 0xED, 0x9F, 0xBF, 0xEE, 0x80, 0x80], "\x80\xD7FF\xE000"),
    ("the last", [0xF0, 0x90, 0x80, 0x80, 0xF4, 0x8F, 0xBF, 0xBF], "\x10000\x10FFFF"),
    ("a byte order mark", [0xEF, 0xBB, 0xBF, 0x61], "\xFEFF\&a"),
    ("CR LF in the middle", [0x0D, 0x0A, 0x61], "\r\na"),
    ("a lone FF", [0xFF], "\xFFFD"),
    ("a letter of Latin-1", [0xE9, 0x61], "\xFFFD\&a"),
    ("cut at its end", [0xE2, 0x98], "\xFFFD"),
    ("cut in the middle", [0xE2, 0x98, 0x61], "\xFFFD\&a"),
    ("four bytes, cut at three", [0xF0, 0x9F, 0x98], "\xFFFD"),
    ("no lead byte", [0x80], "\xFFFD"),
    ("overlong, two bytes", [0xC0, 0xAF], "\xFFFD\xFFFD"),
    ("overlong, three bytes", [0xE0, 0x80, 0xAF], "\xFFFD\xFFFD\xFFFD"),
    ("a surrogate", [0xED, 0xA0, 0x80], "\xFFFD\xFFFD\xFFFD"),
    ("past the last", [0xF4, 0x90, 0x80, 0x80], "\xFFFD\xFFFD\xFFFD\xFFFD"),
    ("a lead byte of no sequence", [0xF5, 0x80, 0x80, 0x80], "\xFFFD\xFFFD\xFFFD\xFFFD")
  ]

-- | From a file, a @.env@ and a child. A weaker store is behind each, so a
-- text taken for an absent one shows.
atextthatisnotutf8isread :: IO ()
atextthatisnotutf8isread = do
  base <- getTemporaryDirectory
  (marker, held) <- openTempFile base "sekreto-haskell"
  hClose held

  let dir = marker ++ ".d"
      tool = dir </> "tool"
      answer spec = do
        secrets <-
          sekreto
            emptyoptions
              { optplugins = allplugins,
                optproviders = [spec, (memoryspec [("API_TOKEN", "weaker")]) {specname = "weaker"}]
              }
        get secrets "api.token"

  flip finally (removePathForcibly dir >> removeFile marker) $ do
    createDirectoryIfMissing True dir
    writeFile tool "#!/bin/sh\ncat \"$(dirname \"$0\")/API_TOKEN\"\n"
    setPermissions tool (setOwnerReadable True (setOwnerExecutable True emptyPermissions))

    forM_ texts $ \(label, raw, text) -> do
      let token = B.append (B.pack [0x74, 0x6F, 0x6B, 0x2D]) (B.pack raw)
          line = B.append token (B.pack [0x0A])
          wanted = "tok-" ++ text
      B.writeFile (dir </> "API_TOKEN") line
      -- The byte in the comment must not cost the file its key.
      B.writeFile (dir </> ".env") (B.concat [B.pack [0x23, 0xE9, 0x0A], keyed, line])

      same ("file: " ++ label) wanted =<< answer emptyspec {speckind = "file", specdir = dir}
      when (0x0A `notElem` raw) $
        same ("dotenv: " ++ label) wanted
          =<< answer emptyspec {speckind = "dotenv", specfile = dir </> ".env"}
      forM_ ["boru", "secretspec"] $ \kind ->
        same (kind ++ ": " ++ label) wanted =<< answer emptyspec {speckind = kind, speccommand = tool}
  where
    keyed = B.pack (map (fromIntegral . ord) "API_TOKEN=")

main :: IO ()
main = do
  args <- getArgs
  let only = case args of
        (wanted : _) -> Just wanted
        [] -> Nothing

  passcount <- newIORef 0
  failcount <- newIORef 0

  let check = testcase passcount failcount only

  check "the full set holds every kind" thefullsetholdseverykind
  check "every kind builds from a spec" everykindbuildsfromaspec
  check "the CLI passes the full set" theclipassesthefullset
  check "one plugin is enough for a chain that names only it" onepluginisenough
  check "a kind that was not passed in is refused, naming the fix" akindnotpassedinisrefused
  check "a repeated store name keeps the store and numbers the instance" arepeatedstorenamenumberstheinstance
  check "a store name must be a valid tag" astorenamemustbeavalidtag
  check "a SekretoError raised in define comes back out as itself" asekretoerrorcomesbackoutasitself
  check "a document's kv is judged as written" adocumentskvisjudgedaswritten
  check "an infinite kv is no version" aninfinitekvisnoversion
  check "a document's round count is a count or none" adocumentsroundcountisacountornone
  check "any other error raised in define is the host's report of it" anyothererroristhehostsreport
  check "a custom kind is one providerplugin call" acustomkindisoneproviderplugincall
  check "a plugin may replace a built-in kind" apluginmayreplaceabuiltinkind
  check "close tears the chain down and keeps redaction" closetearsthechaindown
  check "the full set is built on demand" thefullsetisbuiltondemand
  check "a definition that is not a provider plugin is refused" adefinitionthatisnotaproviderpluginisrefused
  check "the provider slot table is empty after a construction" theslottableisemptyafteraconstruction
  check "an escaped surrogate pair is one character" asurrogatepairisonecharacter
  check "a number that is not JSON's is refused" anumberthatisnotjsonsisrefused
  check "a text that is not UTF-8 is read as the canonical reads it" atextthatisnotutf8isread
  check "a text is read as JSON.parse reads it" atextisreadasjsonparsereadsit
  check "a number of any size is read as JSON's is" anumberofanysizeisreadasjsonsis
  check "an expiry is read as Number() reads it" anexpiryisreadasnumberreadsit
  check "a number is rounded once" anumberisroundedonce
  check "a store that cannot be reached fails" astorethatcannotbereachedfails
  check "the core imports no plugin" (artifact "core")
  check "one plugin imports only itself" (artifact "one")
  check "the core reaches no socket, no TLS and no child process" (artifact "platform")

  passed <- readIORef passcount
  failed <- readIORef failcount

  putStrLn ("\n" ++ show passed ++ " passed, " ++ show failed ++ " failed")

  if 0 == failed then exitSuccess else exitFailure
