-- | AWS Signature Version 4, hand-rolled.
--
-- The AWS providers need exactly one thing from the AWS SDK - request
-- signing - and taking the SDK for it would break the no-dependency rule
-- that keeps the ports honest. SigV4 is a stable, published algorithm
-- built from HMAC-SHA256, which "Crypto" supplies in-tree.
--
-- 'sigv4' is pure: the caller passes the timestamp, so the same input
-- yields the same signature everywhere. That is what lets the shared spec
-- carry known-answer cases all ports must reproduce bit for bit, and lets
-- the integration mock recompute the signature server-side. Nothing here
-- samples the clock.
--
-- A port of typescript/plugins/sigv4.ts, which is canonical.

module Sigv4
  ( Signing (..),
    canonicalquery,
    emptysigning,
    plainaddr,
    sigv4,
    uridecode,
  )
where

import Bytes (hex, utf8decode, utf8encode)
import Control.Exception (throw)
import qualified Data.ByteString as B
import Crypto (hmacsha256, sha256hex)
import Http (nakedurl, uriescape)
import Data.Char (chr, digitToInt, isHexDigit, ord, toLower)
import Data.List (intercalate, sortBy)
import Data.Ord (comparing)
import Data.Word (Word8)
import Provider (SekretoError (..))
import Providers (placeof)

-- | One request to sign - the same declarative shape the shared spec uses.
-- @datetime@ is @YYYYMMDDTHHMMSSZ@, and it is the caller's.
data Signing = Signing
  { signmethod :: String,
    signurl :: String,
    signservice :: String,
    signregion :: String,
    signkeyid :: String,
    signsecret :: String,
    signdatetime :: String,
    signheaders :: [(String, String)],
    signbody :: String,
    signsession :: String
  }

emptysigning :: Signing
emptysigning =
  Signing
    { signmethod = "",
      signurl = "",
      signservice = "",
      signregion = "",
      signkeyid = "",
      signsecret = "",
      signdatetime = "",
      signheaders = [],
      signbody = "",
      signsession = ""
    }

-- | Percent-decode, and nothing else: @+@ stays @+@, as on the wire.
--
-- 'utf8decode' repairs what is not UTF-8, so the text then encodes to other
-- bytes; but it takes a surrogate as it stands.
uridecode :: String -> String
uridecode text = case B.pack <$> walk text of
  Just raw
    | raw == utf8encode decoded && not (any surrogate decoded) -> decoded
    where
      decoded = utf8decode raw
  _ -> throw (SekretoError "sekreto: sigv4: malformed escape in the query")
  where
    walk [] = Just []
    walk ('%' : first : second : rest)
      | isHexDigit first && isHexDigit second =
          ((fromIntegral (16 * digitToInt first + digitToInt second) :: Word8) :) <$> walk rest
    walk ('%' : _) = Nothing
    walk (head : rest) = (B.unpack (utf8encode [head]) ++) <$> walk rest

    surrogate head = '\xd800' <= head && '\xdfff' >= head

-- | The canonical query string: each half decoded then RFC 3986-escaped,
-- sorted by escaped key then escaped value.
canonicalquery :: String -> String
canonicalquery query
  | null query = ""
  | otherwise = intercalate "&" (map render (sortBy (comparing id) (map pair (spliton '&' query))))
  where
    pair text = case break ('=' ==) text of
      (key, []) -> (uriescape (uridecode key), "")
      (key, _ : value) -> (uriescape (uridecode key), uriescape (uridecode value))

    render (key, value) = key ++ "=" ++ value

spliton :: Char -> String -> [String]
spliton sep body = case break (sep ==) body of
  (piece, []) -> [piece]
  (piece, _ : rest) -> piece : spliton sep rest

-- | A url cut where its authority begins and where it ends.
--
-- Hand-split. A platform URL type would have to agree with eleven other
-- ports about malformed input, and none of them do.
cuturl :: String -> (String, String, String)
cuturl url = (scheme, authority, rest)
  where
    (scheme, body) = case break (':' ==) url of
      (name, ':' : '/' : '/' : after) -> (name ++ "://", after)
      _ -> ("", url)

    (authority, rest) = break (\head -> elem head "/?#") body

-- | The address with its host as it is signed: in lower case, the port a
-- plain number, and the scheme's own left out.
plainaddr :: String -> String
plainaddr addr = case placeof (scheme ++ naked ++ nakedurl rest) of
  Left message -> throw (SekretoError message)
  Right (host, port) -> scheme ++ host ++ (if own == port then "" else ':' : show port) ++ rest
  where
    (name, authority, rest) = cuturl addr
    scheme = map toLower name
    own = if "https://" == scheme then 443 else 80

    -- Everything after the LAST @, so that userinfo is stripped whether or
    -- not it carries a colon.
    naked = reverse (takeWhile ('@' /=) (reverse authority))

-- | The path as it appears in the url, already percent-encoded and not
-- re-escaped; @/@ when there is none.
pathof :: String -> String
pathof url = if null raw then "/" else raw
  where
    (_, _, rest) = cuturl url
    raw = takeWhile (\head -> not (elem head "?#")) rest

queryof :: String -> String
queryof url = case break ('?' ==) url of
  (_, []) -> ""
  (_, _ : rest) -> takeWhile ('#' /=) rest

-- | Trim, then collapse every internal run of spaces and tabs to one.
-- AWS folds sequential whitespace before signing, so @a  b\\tc@ must sign
-- as @a b c@ or the service refuses the request.
foldspace :: String -> String
foldspace = unwords . words

-- | Sign one request. Answers the headers to attach: @authorization@,
-- @x-amz-date@, and @x-amz-security-token@ only when a session was given,
-- in that order - the spec compares the whole map, so the order is
-- contract.
sigv4 :: Signing -> [(String, String)]
sigv4 input =
  [("authorization", authorization)]
    ++ [("x-amz-date", signdatetime input)]
    ++ [("x-amz-security-token", signsession input) | not (null (signsession input))]
  where
    url = plainaddr (signurl input)
    (_, host, _) = cuturl url
    date = take 8 (signdatetime input)

    -- The caller's headers first, then host, x-amz-date and the session
    -- token, so that those win over anything the caller passed.
    given = [(map toLower key, foldspace value) | (key, value) <- signheaders input]

    withhost =
      foldl set given $
        [("host", host), ("x-amz-date", signdatetime input)]
          ++ [("x-amz-security-token", signsession input) | not (null (signsession input))]

    set entries (key, value) =
      if any ((key ==) . fst) entries
        then map (\(at, was) -> if key == at then (at, value) else (at, was)) entries
        else entries ++ [(key, value)]

    headers = sortBy (comparing fst) withhost

    canonicalheaders = concat [key ++ ":" ++ value ++ "\n" | (key, value) <- headers]
    signedheaders = intercalate ";" (map fst headers)

    canonicalrequest =
      intercalate
        "\n"
        [ map upperhead (signmethod input),
          pathof url,
          canonicalquery (queryof url),
          canonicalheaders,
          signedheaders,
          sha256hex (signbody input)
        ]

    scope = date ++ "/" ++ signregion input ++ "/" ++ signservice input ++ "/aws4_request"

    stringtosign =
      intercalate
        "\n"
        ["AWS4-HMAC-SHA256", signdatetime input, scope, sha256hex canonicalrequest]

    kdate = hmacsha256 (utf8encode ("AWS4" ++ signsecret input)) (utf8encode date)
    kregion = hmacsha256 kdate (utf8encode (signregion input))
    kservice = hmacsha256 kregion (utf8encode (signservice input))
    ksigning = hmacsha256 kservice (utf8encode "aws4_request")
    signature = hex (hmacsha256 ksigning (utf8encode stringtosign))

    authorization =
      "AWS4-HMAC-SHA256 Credential="
        ++ signkeyid input
        ++ "/"
        ++ scope
        ++ ", SignedHeaders="
        ++ signedheaders
        ++ ", Signature="
        ++ signature

    upperhead head = if 'a' <= head && 'z' >= head then chr (ord head - 32) else head
