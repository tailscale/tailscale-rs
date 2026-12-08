{-# OPTIONS_GHC -Wall #-}

module Setup.Util where

import Control.Monad (unless)
import Data.Bits (xor)
import Data.Char (toUpper)
import Data.List (intercalate)
import Data.Word (Word64)
import System.Directory
    ( createDirectoryIfMissing
    , doesFileExist
    )
import System.FilePath (takeDirectory)
import qualified System.FilePath as FP
import qualified Data.ByteString as BS

import Distribution.Simple.SetupHooks

fnv1a64 :: BS.ByteString -> Word64
fnv1a64 = BS.foldl' (\h b -> (h `xor` fromIntegral b) * 0x100000001b3) 0xcbf29ce484222325

isMainLib :: ComponentName -> Bool
isMainLib (CLibName LMainLibName) = True
isMainLib _ = False

-- | Append directories to PATH, matching the variable's name
-- case-insensitively (Windows environments typically spell it @Path@).
appendPath :: [FilePath] -> [(String, String)] -> [(String, String)]
appendPath [] env = env
appendPath dirs env = case break (isPath . fst) env of
    (pre, (k, v) : post) -> pre ++ (k, joinPath' (v : dirs)) : post
    _ -> ("PATH", joinPath' dirs) : env
    where
        isPath k = map toUpper k == "PATH"
        joinPath' = intercalate [FP.searchPathSeparator]

-- | Don't touch mtimes when nothing changed, so GHC doesn't recompile/relink.
writeIfChanged :: FilePath -> BS.ByteString -> IO ()
writeIfChanged path new = do
    createDirectoryIfMissing True (takeDirectory path)
    exists <- doesFileExist path
    old <- if exists then Just <$> BS.readFile path else pure Nothing
    unless (old == Just new) $ BS.writeFile path new
