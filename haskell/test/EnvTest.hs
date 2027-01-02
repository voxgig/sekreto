-- RUN: make test-env
--
-- The environment is read as UTF-8 whatever the locale.
--
-- A program reads its environment by the locale it starts with, so each
-- setting is a child of this same program, started through @sh@ with
-- variables given as bytes. The child asks an @env@ store for each row
-- and prints what came back as code points, and the ones this file
-- expects are written out in it.
--
-- Compiled WITHOUT @-iplugins@: the @env@ kind is built in.
module Main (main) where

import Control.Exception (SomeException, evaluate, try)
import Control.Monad (forM, forM_, unless, when)
import Data.Char (ord, toUpper)
import Data.IORef (IORef, modifyIORef', newIORef, readIORef, writeIORef)
import Data.List (intercalate, isInfixOf)
import GHC.IO.Encoding (getFileSystemEncoding)
import Numeric (showHex, showOct)
import Providers (ProviderSpec (..), emptyspec, envtext)
import Sekreto (Options (..), emptyoptions, sekreto, tryget)
import System.Directory (doesFileExist)
import System.Environment (getArgs, getExecutablePath, lookupEnv, setEnv, unsetEnv)
import System.Exit (ExitCode (..), exitFailure)
import System.IO (hFlush, stdout)
import System.Process (proc, readCreateProcessWithExitCode)

-- | The child's variables in order, a byte to a character: name, value.
-- A name another begins with comes after it, where a loose match shows.
entries :: [(String, String)]
entries =
  [ ("API_TOKEN_2", "second"),
    ("API_TOKEN", "tok-\xC3\xA9\xE2\x98\x83\xF0\x9F\x98\x80"),
    ("API", "short"),
    ("EQ_TOKEN", "a=b=="),
    ("EMPTY_TOKEN", ""),
    ("\xC3\x89_API_TOKEN", "named-\xC3\xA9"),
    ("BAD_FF", "tok-\xFF"),
    ("BAD_CUT", "a\xE2\x98"),
    ("BAD_LONE", "\xED\xA0\x80z")
  ]

-- | A label, the store's prefix, the secret's name, and the answer's code
-- points in hex, or @miss@. They are the canonical's in every setting.
rows :: [(String, String, String, String)]
rows =
  [ ("value", "", "api.token", "74 6F 6B 2D E9 2603 1F600"),
    ("longer", "", "api.token.2", "73 65 63 6F 6E 64"),
    ("shorter", "", "api", "73 68 6F 72 74"),
    ("equals", "", "eq.token", "61 3D 62 3D 3D"),
    ("empty", "", "empty.token", ""),
    ("name", "\xC9_", "api.token", "6E 61 6D 65 64 2D E9"),
    ("unset", "", "api.toke", "miss"),
    ("badff", "", "bad.ff", "74 6F 6B 2D FFFD"),
    ("badcut", "", "bad.cut", "61 FFFD"),
    ("badlone", "", "bad.lone", "FFFD FFFD FFFD 7A")
  ]

-- | Variables the child puts there itself: a label, the name, the store's
-- prefix and the secret's name. Each is given one value, and is not put
-- where the runtime has no bytes for the name.
putnames :: [(String, String, String, String)]
putnames =
  [ ("put", "PUT_TOKEN", "", "put.token"),
    ("put by a name past ASCII", "\xC9_PUT", "\xC9_", "put")
  ]

-- | Names no variable has. The reader answers them as 'lookupEnv' does.
oddnames :: [String]
oddnames = ["", "EQ_TOKEN=a", "API_TOKEN=", "API_TOKEN\0", "=", "API_TOKE"]

-- | BIG_TOKEN is this many of @x@ and then U+00E9. Linux takes no
-- variable of a megabyte, so the largest size that starts is the one
-- read, and the test says which.
bigsizes :: [Int]
bigsizes = [1048576, 100000]

settings :: [(String, String)]
settings =
  [ ("no locale", ""),
    ("LC_ALL=C", "LC_ALL=C"),
    ("LC_ALL=POSIX", "LC_ALL=POSIX"),
    ("LC_ALL=C.UTF-8", "LC_ALL=C.UTF-8"),
    ("LANG=C.UTF-8", "LANG=C.UTF-8")
  ]

-- | A locale that is neither C nor UTF-8, where the machine has one.
others :: [String]
others = ["en_US.ISO-8859-1", "de_DE.ISO-8859-1", "en_US.iso88591", "fr_FR.ISO-8859-1"]

hex :: Int -> String
hex value = map toUpper (showHex value "")

codepoints :: Maybe String -> String
codepoints Nothing = "miss"
codepoints (Just text) = unwords (map (hex . ord) text)

ask :: String -> String -> IO (Maybe String)
ask prefix name = do
  secrets <-
    sekreto emptyoptions {optproviders = [emptyspec {speckind = "env", specprefix = prefix}]}
  tryget secrets name

-- | An answer or what was raised in its place, as text to compare.
answer :: IO (Maybe String) -> IO String
answer read = do
  outcome <- try (read >>= evaluate . show) :: IO (Either SomeException String)
  pure (either (const "raised") id outcome)

-- | What a child prints: the encoding the runtime took, a line a row, the
-- big value by its counts, and how many odd names the reader answers
-- apart.
child :: IO ()
child = do
  encoding <- getFileSystemEncoding
  putStrLn ("encoding\t" ++ show encoding)

  forM_ rows $ \(label, prefix, name, _) -> do
    outcome <- try (ask prefix name >>= evaluate . codepoints) :: IO (Either SomeException String)
    putStrLn (label ++ "\t" ++ either (const "raised") id outcome)

  forM_ putnames $ \(label, variable, prefix, name) -> do
    done <- try (setEnv variable "by put") :: IO (Either SomeException ())
    got <- either (const (pure "not put")) (const (codepoints <$> ask prefix name)) done
    putStrLn (label ++ "\t" ++ got)
    either (const (pure ())) (const (unsetEnv variable)) done

  big <- ask "" "big.token"
  putStrLn $ case big of
    Nothing -> "big\tmiss"
    Just text ->
      "big\tn=" ++ show (length text) ++ " x=" ++ show (length (filter ('x' ==) text))
        ++ " last=" ++ (if null text then "none" else hex (ord (last text)))

  apart <- forM oddnames $ \name -> (/=) <$> answer (envtext name) <*> answer (lookupEnv name)
  putStrLn ("odd\t" ++ show (length (filter id apart)))
  hFlush stdout

octal :: String -> String
octal = concatMap escape
  where
    escape ch = '\\' : replicate (3 - length digits) '0' ++ digits
      where
        digits = showOct (ord ch) ""

-- | The script is ASCII: @printf@ makes each variable's bytes, so nothing
-- here passes through the parent's own encoding.
script :: String -> String
script setting =
  "exec env -i \"PATH=$PATH\" ${LOCPATH:+\"LOCPATH=$LOCPATH\"}"
    ++ (if null setting then "" else ' ' : setting)
    ++ concat
      [ " \"$(printf '" ++ octal name ++ "=" ++ octal value ++ "')\""
        | (name, value) <- entries
      ]
    ++ " \"BIG_TOKEN=$(head -c \"$2\" /dev/zero | tr '\\0' x)$(printf '\\303\\251')\""
    ++ " \"$1\" child"

-- | A child's lines by label, or Nothing where the system would not start
-- it.
run :: String -> Int -> IO (Maybe [(String, String)])
run setting size = do
  self <- getExecutablePath
  (status, out, err) <-
    readCreateProcessWithExitCode (proc "sh" ["-c", script setting, "sh", self, show size]) ""
  case status of
    ExitFailure 126 | "too long" `isInfixOf` err -> pure Nothing
    ExitFailure code -> fail ("the child ended with " ++ show code ++ ": " ++ err)
    ExitSuccess -> pure (Just (map bylabel (lines out)))
  where
    bylabel line = let (label, rest) = break ('\t' ==) line in (label, drop 1 rest)

same :: String -> Maybe String -> String -> IO ()
same label got want =
  unless (Just want == got) $
    fail (label ++ ": got " ++ maybe "no line" id got ++ ", want " ++ want)

-- | One setting: every row, whatever encoding the runtime took there.
check :: IORef Int -> String -> IO String
check bigsize setting = do
  known <- readIORef bigsize
  said <-
    if 0 /= known
      then run setting known
      else firstthatstarts bigsizes
  size <- readIORef bigsize
  case said of
    Nothing -> fail ("the system starts no child with a value of " ++ show size)
    Just held -> do
      forM_ rows $ \(label, _, _, want) -> same label (lookup label held) want
      let known = maybe "" id (lookup "encoding" held)
      forM_ putnames $ \(label, variable, _, _) ->
        same label (lookup label held) $
          if ascii known && any (> '\x7F') variable then "not put" else "62 79 20 70 75 74"
      same "big" (lookup "big" held) ("n=" ++ show (size + 1) ++ " x=" ++ show size ++ " last=E9")
      same "odd" (lookup "odd" held) "0"
      pure (maybe "" id (lookup "encoding" held))
  where
    firstthatstarts [] = pure Nothing
    firstthatstarts (size : rest) = do
      said <- run setting size
      case said of
        Nothing -> do
          putStrLn
            ( "skip - a value of " ++ show size
                ++ " bytes: the system starts no process with a variable that long"
            )
          firstthatstarts rest
        Just held -> writeIORef bigsize size >> pure (Just held)

utf8 :: String -> Bool
utf8 encoding = "UTF-8" == map toUpper encoding

ascii :: String -> Bool
ascii encoding = map toUpper encoding `elem` ["ANSI_X3.4-1968", "US-ASCII", "ASCII"]

main :: IO ()
main = do
  args <- getArgs
  shell <- doesFileExist "/bin/sh"
  case args of
    ["child"] -> child
    _ | not shell -> putStrLn "skip - the environment by locale: no sh here to start a child with"
    _ -> parent

parent :: IO ()
parent = do
  passcount <- newIORef (0 :: Int)
  failcount <- newIORef (0 :: Int)
  bigsize <- newIORef 0

  let failed name err = do
        modifyIORef' failcount (+ 1)
        putStrLn ("FAIL - " ++ name)
        putStrLn ("       " ++ show (err :: SomeException))

  forM_ settings $ \(name, setting) -> do
    outcome <- try (check bigsize setting)
    case outcome of
      Left err -> failed name err
      Right encoding -> do
        modifyIORef' passcount (+ 1)
        putStrLn ("ok   - " ++ name ++ " (the runtime read by " ++ encoding ++ ")")
        when ("UTF-8" `isInfixOf` setting && not (utf8 encoding)) $
          putStrLn
            ( "note - " ++ name
                ++ ": this machine has no such locale, so no run here read by UTF-8 for it"
            )

  -- The first of these the machine has, by trying each.
  let tryothers [] =
        putStrLn
          ( "skip - a locale that is neither C nor UTF-8: this machine has none of "
              ++ intercalate ", " others
          )
      tryothers (other : rest) = do
        outcome <- try (check bigsize ("LC_ALL=" ++ other))
        case outcome of
          Left err -> failed ("LC_ALL=" ++ other) err >> tryothers rest
          Right encoding
            | utf8 encoding || ascii encoding -> tryothers rest
            | otherwise -> do
                modifyIORef' passcount (+ 1)
                putStrLn ("ok   - LC_ALL=" ++ other ++ " (the runtime read by " ++ encoding ++ ")")
  tryothers others

  passed <- readIORef passcount
  failures <- readIORef failcount
  putStrLn ("\n" ++ show passed ++ " passed, " ++ show failures ++ " failed")
  when (0 < failures) exitFailure
