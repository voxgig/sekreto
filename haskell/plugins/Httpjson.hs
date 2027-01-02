-- | The HTTP-JSON round trip every network plugin makes, the token clock
-- three of them keep, and the small helpers they all share.
--
-- It is under @plugins/@ because it reaches "Http", which reaches "Tls",
-- which is the FFI to OpenSSL: a chain of built-in kinds must never link
-- any of it. The core keeps 'Providers.checkaddr', which decides whether
-- an address may carry a token at all, because that is a decision about
-- configuration rather than a socket.
--
-- A port of typescript/plugins/httpjson.ts, which is canonical.

module Httpjson
  ( Answer (..),
    currenttoken,
    fetchjson,
    fromenv,
    jsspace,
    nakedurl,
    never,
    nowms,
    renewtime,
    textnumber,
    uriescape,
    vaultrefof,
  )
where

import Control.Exception (throwIO)
import Control.Monad (when)
import Data.Char (digitToInt, isDigit, isHexDigit, isOctDigit)
import Data.IORef (IORef, readIORef, writeIORef)
import Data.List (stripPrefix)
import Data.Maybe (fromMaybe, isNothing)
import Data.Time.Clock.POSIX (getPOSIXTime)
import Http (Response (..), nakedurl, uriescape)
import qualified Http
import Json (Json (..))
import qualified Json
import Names (Name, VaultRef (..), vaultref)
import Numeric (readInt)
import Provider (Refuse, forced)
import Providers (envtext, fail')

fromenv :: String -> IO String
fromenv name = fromMaybe "" <$> envtext name

-- | Milliseconds since the epoch: the clock the renewal deadline uses.
nowms :: IO Integer
nowms = round . (1000 *) <$> getPOSIXTime

-- | A deadline that never arrives: a configured token never expires, and
-- neither does a login whose expiry was absent or zero. Integer is
-- unbounded, so this is a chosen far future rather than a maxBound.
never :: Integer
never = 10 ^ (18 :: Int)

-- | JavaScript's white space, which is not Unicode's: U+FEFF is in it, and
-- U+0085 is not.
--
-- INTERNAL: the port's own tool reads VAULT_KV with it.
jsspace :: Char -> Bool
jsspace ch =
  ('\t' <= ch && ch <= '\r')
    || ('\x2000' <= ch && ch <= '\x200A')
    || ch `elem` [' ', '\xA0', '\x1680', '\x2028', '\x2029', '\x202F', '\x205F', '\x3000', '\xFEFF']

-- | Text as the canonical's Number() reads it: Nothing where it is no
-- number there.
textnumber :: String -> Maybe Double
textnumber given = case dropWhile jsspace given of
  "" -> Just 0
  '0' : mark : text | Just (base, isbase) <- radixof mark ->
    case readInt base isbase digitToInt text of
      [(held, rest)] -> alone (fromRational (toRational held)) rest
      _ -> Nothing
  '-' : text -> negate <$> unsigned text
  '+' : text -> unsigned text
  text -> unsigned text
  where
    alone value rest
      | all jsspace rest = Just value
      | otherwise = Nothing

    unsigned text
      | Just rest <- stripPrefix "Infinity" text = alone (1 / 0) rest
      | null (whole ++ part) = Nothing
      | otherwise = alone (read (whole ++ part ++ "e" ++ show (power - length part))) rest
      where
        (whole, pointed) = span isDigit text
        (part, marked) = case pointed of
          '.' : after -> span isDigit after
          _ -> ("", pointed)
        (power, rest) = exponentof marked

-- | The base a literal's mark names, and the test for its digits.
radixof :: Char -> Maybe (Integer, Char -> Bool)
radixof mark
  | elem mark "xX" = Just (16, isHexDigit)
  | elem mark "oO" = Just (8, isOctDigit)
  | elem mark "bB" = Just (2, (`elem` "01"))
  | otherwise = Nothing

-- | The exponent at the start of a text, 0 where there is none, and what
-- follows it. It is held near a thousand million, since the language reads
-- one past an Int as infinity whatever its sign.
exponentof :: String -> (Int, String)
exponentof text = case text of
  mark : '-' : after | elem mark "eE" -> held negate after
  mark : '+' : after | elem mark "eE" -> held id after
  mark : after | elem mark "eE" -> held id after
  _ -> (0, text)
  where
    held signed after = case span isDigit after of
      ("", _) -> (0, text)
      (digits, rest) -> (signed (fromInteger (min 1000000000 (read digits))), rest)

-- | When a logged-in token must be renewed, from its expiry in seconds -
-- a JSON number, or a string, as Azure IMDS sends it, read as the
-- canonical's Number() reads it: now + max(seconds - 60, 1). A missing or
-- zero expiry means never renew.
renewtime :: Maybe Json -> IO Integer
renewtime expires
  | 0 < seconds && not (isInfinite wait) = (+ round wait) <$> nowms
  | otherwise = pure never
  where
    wait = 1000 * max (seconds - 60) 1
    seconds = case expires of
      Just (JNum value) -> value
      Just (JStr value) -> fromMaybe 0 (textnumber value)
      _ -> 0

-- | One JSON round-trip's result: the status, and the parsed body.
data Answer = Answer {ansstatus :: Int, ansbody :: Maybe Json}

-- | One JSON round-trip. Network failure is always an error - an
-- unreachable store is a store that could not answer. @refuse@ is asked
-- first, and its exception raised as it is.
fetchjson :: String -> String -> [(String, String)] -> Maybe String -> Maybe Refuse -> IO Answer
fetchjson method url headers body refuse = do
  refused <- maybe (pure Nothing) (\ask -> ask method url) refuse
  mapM_ throwIO refused

  res <- Http.request method url headers body

  let parsed = Json.parse (resbody res)

  -- A success status promised JSON; a body that does not parse means the
  -- store could not answer coherently, and treating it as a miss would
  -- fall through to a weaker store. Error statuses may carry any body -
  -- they are decided on status alone.
  when (200 == resstatus res && isNothing parsed) $
    fail' ("sekreto: malformed response from " ++ nakedurl url)

  pure (Answer (resstatus res) parsed)

-- | The working token: a configured token is kept forever, a logged-in
-- token is renewed shortly before its lease runs out - a long-running
-- process must not keep presenting a token the vault already expired.
currenttoken :: IORef (Maybe String) -> IORef Integer -> IO String -> IO String
currenttoken livetoken renewat login = do
  held <- readIORef livetoken
  at <- nowms
  due <- readIORef renewat

  case held of
    Just token | at < due -> pure token
    _ -> do
      fresh <- login
      writeIORef livetoken (Just fresh)
      pure fresh

-- | The name's vault location, forced here so that an invalid name is
-- refused before any request is built. Shared, because a store that maps
-- a name onto a path and a field wants the refusal at the same moment.
vaultrefof :: Name -> IO VaultRef
vaultrefof name = do
  let ref = vaultref name
  _ <- forced (refpath ref)
  _ <- forced (reffield ref)
  pure ref
