{-
Module      : Network.Tailscale
Description : Haskell interface to @tailscale-rs@ via @ts_ffi@.
-}
module Network.Tailscale
  ( initTracing

  -- * Errors
  , TailscaleError

  -- * Build info
  , rustTarget
  , rustLibHash
  ) where

import qualified Network.Tailscale.FFI as FFI
import Network.Tailscale.FFI.BuildInfo (rustTarget, rustLibHash)
import Network.Tailscale.Error

-- | Install Rust-side tracing to stdout.
--
-- This can be controlled by the RUST_LOG environment variable; by default, traces down to INFO level
-- are compiled-in.
initTracing :: IO ()
initTracing = FFI.ts_init_tracing
