-- | Minimal JSON support for sekreto.
--
-- sekreto adds no third-party dependencies, so it carries just enough JSON
-- to read a vault's answer and write the CLI's own line of output. It is
-- deliberately not a general-purpose library.
--
-- 'parse' answers @Maybe Json@, where 'Nothing' means "this text is not
-- JSON" and @Just JNull@ means "this text is the JSON literal null" - a
-- distinction the callers of fetchjson need, since only the first is a
-- malformed response.
--
-- Objects keep their fields in the order they arrived: a payload's field
-- order is signed, and `Data.Map` orders by key.
--
-- A port of typescript/src/Json.ts, which is canonical.

module Json
  ( Json (..),
    asarr,
    asnum,
    asobj,
    asstr,
    decimal,
    dig,
    numstr,
    parse,
    quote,
    stringify,
    text,
  )
where

import Data.Char (chr, isDigit, isHexDigit, ord)
import Data.List (foldl')
import Numeric (readHex, showHex)

-- | A JSON value. Numbers are 'Double' only, as in the canonical port;
-- objects are an association list, so the order fields arrived in is the
-- order they leave in.
data Json
  = JNull
  | JBool Bool
  | JNum Double
  | JStr String
  | JArr [Json]
  | JObj [(String, Json)]
  deriving (Eq, Show)

asstr :: Maybe Json -> Maybe String
asstr (Just (JStr value)) = Just value
asstr _ = Nothing

asnum :: Maybe Json -> Maybe Double
asnum (Just (JNum value)) = Just value
asnum _ = Nothing

asarr :: Maybe Json -> Maybe [Json]
asarr (Just (JArr value)) = Just value
asarr _ = Nothing

asobj :: Maybe Json -> Maybe [(String, Json)]
asobj (Just (JObj value)) = Just value
asobj _ = Nothing

-- | Walk nested objects, stopping the moment a step is not there. The
-- argument is optional because a response body is optional: a store may
-- not have answered with JSON at all.
dig :: Maybe Json -> [String] -> Maybe Json
dig = foldl' step
  where
    step (Just (JObj entries)) key = lookup key entries
    step _ _ = Nothing

-- | This value as the text a caller would print, or nothing at all when
-- there is no value. A JSON null is "no value": every provider here treats
-- it as a miss rather than as the string @null@.
text :: Maybe Json -> Maybe String
text Nothing = Nothing
text (Just JNull) = Nothing
text (Just (JStr value)) = Just value
text (Just (JNum value)) = Just (numstr value)
text (Just (JBool value)) = Just (if value then "true" else "false")
text (Just other) = Just (stringify other)

-- | Render a number the way every other port does: a whole number has no
-- fractional tail, so a JSON @1@ read back and printed stays @1@.
numstr :: Double -> String
numstr value
  | isNaN value || isInfinite value = "null"
  | value == fromIntegral rounded && 9007199254740992.0 > abs value = show rounded
  | otherwise = show value
  where
    rounded = truncate value :: Integer

-- | Render a string as a JSON string literal, quotes included. Public,
-- because the CLI assembles its output line field by field.
quote :: String -> String
quote body = '"' : concatMap escape body ++ "\""
  where
    escape '"' = "\\\""
    escape '\\' = "\\\\"
    escape '\n' = "\\n"
    escape '\r' = "\\r"
    escape '\t' = "\\t"
    escape head
      | 0x20 > ord head = "\\u" ++ pad (showHex (ord head) "")
      | otherwise = [head]

    pad digits = replicate (4 - length digits) '0' ++ digits

-- | Render a value as compact JSON: no spaces, no newlines.
stringify :: Json -> String
stringify JNull = "null"
stringify (JBool value) = if value then "true" else "false"
stringify (JNum value) = numstr value
stringify (JStr value) = quote value
stringify (JArr entries) = "[" ++ joined (map stringify entries) ++ "]"
stringify (JObj entries) = "{" ++ joined (map field entries) ++ "}"
  where
    field (key, value) = quote key ++ ":" ++ stringify value

joined :: [String] -> String
joined [] = ""
joined [one] = one
joined (head : rest) = head ++ "," ++ joined rest

-- | Parse JSON text. 'Nothing' for anything unreadable - which the caller
-- must tell apart from a literal @null@ body, since only the first means
-- the store could not answer coherently.
--
-- No error escapes: every failure is 'Nothing'. Nesting is capped, because
-- a response body arrives before any trust check and @[[[[...@ must not
-- take the stack down.
parse :: String -> Maybe Json
parse body
  | null body = Nothing
  | otherwise = case value 0 (skip body) of
      Just (parsed, rest) | null (skip rest) -> Just parsed
      _ -> Nothing

maxdepth :: Int
maxdepth = 128

skip :: String -> String
skip = dropWhile (`elem` " \t\n\r")

value :: Int -> String -> Maybe (Json, String)
value depth body
  | maxdepth < depth = Nothing
  | otherwise = case body of
      ('{' : rest) -> object depth (skip rest) []
      ('[' : rest) -> array depth (skip rest) []
      ('"' : rest) -> fmap (\(parsed, left) -> (JStr parsed, left)) (jstring rest)
      _ -> literal body
  where
    literal text'
      | "true" == take 4 text' = Just (JBool True, drop 4 text')
      | "false" == take 5 text' = Just (JBool False, drop 5 text')
      | "null" == take 4 text' = Just (JNull, drop 4 text')
      | otherwise = number text'

object :: Int -> String -> [(String, Json)] -> Maybe (Json, String)
object _ ('}' : rest) [] = Just (JObj [], rest)
object depth body sofar = do
  (key, afterkey) <- case body of
    ('"' : rest) -> jstring rest
    _ -> Nothing

  rest <- case skip afterkey of
    (':' : left) -> Just left
    _ -> Nothing

  (entry, afterentry) <- value (depth + 1) (skip rest)

  -- A later duplicate overwrites the earlier one rather than sitting
  -- beside it, so that `lookup` cannot answer with the value the writer
  -- replaced.
  let kept = (key, entry) : filter ((key /=) . fst) sofar

  case skip afterentry of
    (',' : left) -> object depth (skip left) kept
    ('}' : left) -> Just (JObj (reverse kept), left)
    _ -> Nothing

array :: Int -> String -> [Json] -> Maybe (Json, String)
array _ (']' : rest) [] = Just (JArr [], rest)
array depth body sofar = do
  (entry, afterentry) <- value (depth + 1) body

  case skip afterentry of
    (',' : left) -> array depth (skip left) (entry : sofar)
    (']' : left) -> Just (JArr (reverse (entry : sofar)), left)
    _ -> Nothing

-- | The body of a string, the opening quote already taken.
jstring :: String -> Maybe (String, String)
jstring = walk ""
  where
    walk sofar ('"' : rest) = Just (reverse sofar, rest)
    walk _ [] = Nothing
    walk sofar ('\\' : escape : rest) = case escape of
      '"' -> walk ('"' : sofar) rest
      '\\' -> walk ('\\' : sofar) rest
      '/' -> walk ('/' : sofar) rest
      'b' -> walk ('\b' : sofar) rest
      'f' -> walk ('\f' : sofar) rest
      'n' -> walk ('\n' : sofar) rest
      'r' -> walk ('\r' : sofar) rest
      't' -> walk ('\t' : sofar) rest
      'u' -> do
        (char, left) <- unicode rest
        walk (char : sofar) left
      _ -> Nothing
    walk sofar (head : rest)
      | ' ' > head = Nothing
      | otherwise = walk (head : sofar) rest

-- | The rest of a @\\u@ escape as one character. A high surrogate joins the
-- low one escaped after it; a half on its own is U+FFFD.
unicode :: String -> Maybe (Char, String)
unicode body = do
  (code, rest) <- hexunit body
  case rest of
    ('\\' : 'u' : more)
      | 0xD800 <= code && 0xDBFF >= code,
        Just (low, left) <- hexunit more,
        0xDC00 <= low && 0xDFFF >= low ->
          Just (chr (0x10000 + (code - 0xD800) * 0x400 + (low - 0xDC00)), left)
    _
      | 0xD800 <= code && 0xDFFF >= code -> Just ('\xFFFD', rest)
      | otherwise -> Just (chr code, rest)

-- | Four hex digits as one UTF-16 code unit.
hexunit :: String -> Maybe (Int, String)
hexunit body
  | 4 == length digits && all isHexDigit digits,
    [(code, "")] <- readHex digits =
      Just (code, rest)
  | otherwise = Nothing
  where
    (digits, rest) = splitAt 4 body

-- | A number. One past the largest double - @1e999@ is - is refused: JSON
-- has no infinity, and one reaching a token-expiry computation blows it up
-- later.
number :: String -> Maybe (Json, String)
number body
  | isnumber span', Just (size, _) <- decimal digits, not (isInfinite size) = Just (JNum (signed size), rest)
  | otherwise = Nothing
  where
    (span', rest) = Prelude.span numeric body
    numeric head = isDigit head || elem head "+-.eE"

    (signed, digits) = case span' of
      '-' : left -> (negate, left)
      left -> (id, left)

-- | A decimal number with no sign, and what follows it, in a time that
-- grows with its length and no faster.
--
-- INTERNAL: an expiry that arrives as text is read with it too.
decimal :: String -> Maybe (Double, String)
decimal given
  | null (whole ++ part) = Nothing
  | otherwise = Just (read (whole ++ part ++ "e" ++ show (power - length part)), rest)
  where
    (whole, pointed) = Prelude.span isDigit given
    (part, marked) = case pointed of
      '.' : after -> Prelude.span isDigit after
      _ -> ("", pointed)
    (power, rest) = exponentof marked

-- | The exponent at the start of a text, 0 where there is none, and what
-- follows it. It is held near a thousand million, since the language reads
-- one past an Int as infinity whatever its sign.
exponentof :: String -> (Int, String)
exponentof given = case given of
  mark : '-' : after | elem mark "eE" -> held negate after
  mark : '+' : after | elem mark "eE" -> held id after
  mark : after | elem mark "eE" -> held id after
  _ -> (0, given)
  where
    held signed after = case Prelude.span isDigit after of
      ("", _) -> (0, given)
      (digits, rest) -> (signed (fromInteger (min 1000000000 (read digits))), rest)

-- | JSON's own grammar for a number. 'decimal' takes more: "01" is one.
isnumber :: String -> Bool
isnumber given = maybe False null (power =<< part =<< whole (unsigned given))
  where
    unsigned ('-' : left) = left
    unsigned left = left

    whole left = case Prelude.span isDigit left of
      ("", _) -> Nothing
      ('0' : _ : _, _) -> Nothing
      (_, after) -> Just after

    part ('.' : left) = digits left
    part left = Just left

    power (mark : left) | elem mark "eE" = digits (unmarked left)
    power left = Just left

    unmarked (mark : left) | elem mark "+-" = left
    unmarked left = left

    digits left = case Prelude.span isDigit left of
      ("", _) -> Nothing
      (_, after) -> Just after
