{-# OPTIONS_GHC -Wall #-}

-- | Builds @ts_ffi@ to as a static lib to link into this package.
--
-- In dev, the @rust-workspace@ cabal flag causes cargo to just build
-- @ts_ffi@ at @../ts_ffi@ and look for the output in workspace `target/`.
--
-- In an sdist (e.g. uploaded to hackage), the @rust-workspace@ flag is off,
-- and instead a stub crate is generated in the build directory which depends
-- on @ts_ffi@ through crates.io at a pinned version updated when the package
-- is deployed.
--
-- Note that the hooks run in two phases: pre-configure and pre-build.
-- Pre-configure is the core phase, and we just run pre-build because
-- pre-configure may not run if cabal believes that dependencies haven't
-- changed. Pre-configure actually builds the library archive and discovers
-- additional native libs that are dependencies, then dynamically populates
-- the corresponding cabal project fields (include for `tailscale.h`,
-- lib dirs, configures the additional native libs to link). The build
-- is configured to use the same bintools as GHC if there isn't one already
-- set via `CC_$rust_triple` and `AR_$rust_Triple`, so e.g. building aws-lc-rs
-- can proceed on windows with minimal dependencies or concern of ABI mismatch.
--
-- Pre-build rebuilds the library in case something changed and additionally
-- generates @Network.Tailscale.FFI.BuildInfo@, an autogen module containing the
-- hash of the rust library file and the target it was built for. This is required because
-- cabal has a load-bearing assumption that meaningful build rules must produce
-- an autogen module, so semantically the hash is a proxy for/proof that the library
-- archive itself was built.
--
-- Pre-configure communicates its discoveries to pre-build through a file written
-- to the out dir. This is done because cabal may not run the configure phase at
-- all if it believes nothing has changed.
module SetupHooks (setupHooks) where

import Distribution.Simple.SetupHooks

import Setup.PreBuild
import Setup.PreConf

setupHooks :: SetupHooks
setupHooks = noSetupHooks
    { configureHooks = noConfigureHooks
        { preConfComponentHook = Just preConfComponent
        }
    , buildHooks = noBuildHooks
        { preBuildComponentRules = Just preBuildRules
        }
    }
