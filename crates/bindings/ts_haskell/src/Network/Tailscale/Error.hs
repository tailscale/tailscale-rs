{-|
Module      : Network.Tailscale.Error
Description : Errors which may arise calling the tailscale package.
-}
module Network.Tailscale.Error
    ( TailscaleError
    , nonNull
    , nonNeg
    ) where

import Control.Exception (Exception, throwIO)
import Control.Monad (when)
import Foreign
import Foreign.C

-- | A call into @ts_ffi@ failed. The `String` names the C function which was invoked.
newtype TailscaleError = TailscaleError String
    deriving (Show)

instance Exception TailscaleError

-- | Assert that the pointer is not null.
--
-- Throws `TailscaleError` with the specified function name if it is.
nonNull :: String -> IO (Ptr a) -> IO (Ptr a)
nonNull fn act = do
    p <- act
    when (p == nullPtr) $ throwIO (TailscaleError fn)
    pure p

-- | Assert that the value is non-negative.
--
-- Throws `TailscaleError` with the specified function name if it is.
nonNeg :: String -> IO CInt -> IO CInt
nonNeg fn act = do
    r <- act
    when (r < 0) $ throwIO (TailscaleError fn)
    pure r
