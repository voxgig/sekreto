-- | Running a child process to completion, for the two kinds that read a
-- CLI rather than a socket.
--
-- Under @plugins/@ with the rest: a chain of built-in kinds spawns
-- nothing, and the way to know that is that "System.Process" is not
-- reachable from the core at all.
--
-- A port of the child-process half of typescript/plugins/boru.ts and
-- typescript/plugins/secretspec.ts, which are canonical.

module Subproc (Ran (..), runcmd) where

import Bytes (utf8decode)
import Control.Concurrent (forkIO, newEmptyMVar, putMVar, takeMVar)
import Control.Exception (IOException, throwIO, try)
import qualified Data.ByteString as B
import qualified GHC.Foreign as Foreign
import GHC.IO.Encoding (getForeignEncoding)
import Providers (fail', pathof, systemtext, trim)
import System.Environment (getEnvironment)
import System.Exit (ExitCode (..))
import System.IO (hClose)
import System.IO.Error (ioeGetFileName, ioeSetFileName)
import System.Info (os)
import System.Process
  ( CreateProcess (..),
    StdStream (CreatePipe),
    proc,
    waitForProcess,
    withCreateProcess,
  )

-- | What a finished child process left behind.
data Ran = Ran {ranout :: String, ranwhy :: String, ranstatus :: Int}

-- | Run a child to completion and collect both its streams.
--
-- The child's stdin is closed - so a CLI that reads it, one prompting for
-- a passphrase when its environment variable is absent, sees EOF and gives
-- up instead of waiting forever - and stdout and stderr are drained
-- CONCURRENTLY. Reading stdout to EOF and only then reading stderr
-- deadlocks the moment the child writes more than one pipe buffer (64 KiB
-- on Linux) to stderr, and nothing here sets a timeout, so that hang would
-- be permanent. secretspec's diagnostics are box-drawn and reach that size
-- easily.
--
-- Both are read as bytes, where @readCreateProcessWithExitCode@ reads them
-- by the locale.
--
-- Arguments are passed as a list, never through a shell, and no secret
-- ever goes on a command line where the process table would publish it.
-- They come as bytes, and the variables as 'pathof' shapes them.
runcmd :: String -> [B.ByteString] -> [(String, String)] -> IO Ran
runcmd command args extraenv = do
  program <- pathof command
  given <- mapM (argument command) args

  let shaped =
        (proc program given) {std_in = CreatePipe, std_out = CreatePipe, std_err = CreatePipe}

  outcome <- try $ do
    vars <- if null extraenv then pure Nothing else Just <$> getEnvironment
    withCreateProcess shaped {env = fmap (\base -> foldl setvar base extraenv) vars} finished

  case outcome :: Either IOException (ExitCode, B.ByteString, B.ByteString) of
    Left err ->
      fail'
        ( "sekreto: cannot run " ++ command ++ ": "
            ++ show (maybe err (const (ioeSetFileName err command)) (ioeGetFileName err))
        )
    Right (code, out, why) ->
      pure
        Ran
          { ranout = utf8decode out,
            ranwhy = trim (utf8decode why),
            ranstatus = case code of
              ExitSuccess -> 0
              ExitFailure status -> status
          }
  where
    setvar entries (key, value) = (key, value) : filter ((key /=) . fst) entries

    finished (Just input) (Just out) (Just why) child = do
      hClose input
      held <- newEmptyMVar
      _ <- forkIO (try (B.hGetContents why) >>= putMVar held)
      printed <- B.hGetContents out
      said <- takeMVar held >>= either (throwIO :: IOException -> IO a) pure
      code <- waitForProcess child
      pure (code, printed, said)
    finished _ _ _ _ = ioError (userError "no pipe to the child")

-- | The text that the runtime writes as this argument, or an error.
--
-- A newer process library does not write an argument as it writes a name:
-- it drops what the locale has no character for. A NUL ends one in any
-- version. Neither raises, and the child would be asked for another secret.
-- An older library is held to the same, so that the compiler makes no
-- difference.
argument :: String -> B.ByteString -> IO String
argument command raw = do
  text <- systemtext raw
  encoding <- getForeignEncoding
  given <- try (Foreign.withCString encoding text B.packCString)

  if Right raw == (given :: Either IOException B.ByteString) || "mingw32" == os
    then pure text
    else
      fail'
        ( "sekreto: cannot run " ++ command ++ ": "
            ++ ( if B.elem 0 raw
                   then "an argument holds a NUL"
                   else "the runtime hands over no text past ASCII in this locale (use a UTF-8 one)"
               )
        )
