{-# OPTIONS_GHC -Wall #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}

module Setup.Config where

import Data.Binary (Binary)
import GHC.Generics (Generic)
import Data.Char (isSpace)
import System.Environment (lookupEnv)
import qualified System.FilePath as FP

import Distribution.Simple.SetupHooks
import Distribution.System (Arch (..), OS (..))

-- | Everything the build rule needs, resolved once at configure time and
-- stashed in the build dir (configure and build are separate processes, and
-- this keeps them from disagreeing if e.g. the environment changes without a
-- reconfigure).
data RustConfig = RustConfig
    { rcTriple :: String
    , rcSource :: RustSource
    , rcTargetDir :: FilePath
    , rcEnv :: [(String, String)]
    -- ^ added to cargo's environment
    , rcPathAppend :: [FilePath]
    -- ^ appended to cargo's PATH
    , rcOutLib :: FilePath
    , rcIncludeDir :: FilePath
    , rcNativeLibsFile :: FilePath
    -- ^ where rustc writes native-static-libs
    }
    deriving (Show, Read, Generic, Binary)

-- | Where the crate comes from.
data RustSource
    = FromWorkspace FilePath
    -- ^ workspace Cargo.toml
    | FromStub FilePath
    -- ^ dir (in the build dir) to generate the stub crate in
    deriving (Show, Read, Generic, Binary)

-- | Cargo package (@-p@) to build as a staticlib.
cargoPackage :: String
cargoPackage = "ts_ffi"

-- | Registry version requirement for 'cargoPackage' (sdist builds). Exact,
-- since no lockfile is shipped; transitive deps still resolve fresh.
cargoVersion :: String
cargoVersion = "=0.7.1"

-- | Name the archive is linked under (@-l<linkName>@): ts_ffi's @[lib] name@.
linkName :: String
linkName = "tailscalers"

-- | Extra environment for cargo. ts_ffi's build script otherwise also writes
-- tailscale.h into its own source dir (i.e. the registry cache, for a
-- registry build); we only want the OUT_DIR copy.
cargoEnv :: [(String, String)]
cargoEnv = [("TS_FFI_BUILDRS_STRICT", "1")]

-- | Cargo workspace root (relative to the package root) used when the
-- @rust-workspace@ flag is on. Only meaningful in the repo, never in an sdist.
devWorkspaceDir :: FilePath
devWorkspaceDir = "../../.."

-- | Subdirectory of Cabal's build dir holding everything Rust-related.
rustSubdir :: FilePath
rustSubdir = "rust"

-- | Environment variable overriding the cargo target dir for registry builds.
targetDirEnvVar :: String
targetDirEnvVar = "TS_HASKELL_CARGO_TARGET_DIR"

-- | Environment variable overriding the Rust target triple.
targetEnvVar :: String
targetEnvVar = "TS_HASKELL_RUST_TARGET"

-- | Rust triple to build for.
--
-- On Windows GHC (>= 9.4) ships a clang/lld + mingw-w64 (UCRT) toolchain, so
-- the Rust side must be a MinGW-ABI target. @*-windows-msvc@ would produce
-- @tailscalers.lib@ built against the MSVC CRT; @*-windows-gnullvm@ produces
-- @libtailscalers.a@ against UCRT + LLVM libunwind, matching GHC's
-- toolchain.
--
-- Current Rust emits @-exclude-symbols:@ in @.drectve@, which lld < 16
-- rejects, so the .cabal file requires GHC >= 9.14 on Windows.
rustTriple :: Platform -> IO String
rustTriple (Platform arch os) = do
    override <- lookupEnv targetEnvVar

    case override of
        Just t | not (all isSpace t) -> pure t
        _ -> case (arch, os) of
            (X86_64, Linux) -> pure "x86_64-unknown-linux-gnu"
            (AArch64, Linux) -> pure "aarch64-unknown-linux-gnu"
            (X86_64, OSX) -> pure "x86_64-apple-darwin"
            (AArch64, OSX) -> pure "aarch64-apple-darwin"
            (X86_64, Windows) -> pure "x86_64-pc-windows-gnullvm"
            (AArch64, Windows) -> pure "aarch64-pc-windows-gnullvm"
            (X86_64, FreeBSD) -> pure "x86_64-unknown-freebsd"
            _ -> fail $ "SetupHooks: no default Rust target for "
                ++ show (arch, os)
                ++ "; set " ++ targetEnvVar

configFile :: FilePath -> FilePath
configFile rustDir = rustDir FP.</> "config"
