-- Not used by cabal-install for build-type: Hooks (it generates its own
-- setup script around SetupHooks.hs); present for tools that expect one,
-- and for Hackage, which rejects packages without it.
module Main (main) where

import Distribution.Simple (defaultMainWithSetupHooks)
import SetupHooks (setupHooks)

main :: IO ()
main = defaultMainWithSetupHooks setupHooks
