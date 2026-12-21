{-# OPTIONS_GHC -Wall #-}
{-# LANGUAGE RecordWildCards #-}

module Setup.PreConf
    ( preConfComponent
    ) where

import Control.Monad (when)
import Data.List (isSuffixOf)
import System.Directory (createDirectoryIfMissing)
import System.FilePath (normalise)
import qualified System.FilePath as FP
import System.IO (hPutStrLn, stderr)

import Distribution.Simple.Flag (flagToMaybe)
import Distribution.Simple.Setup (CommonSetupFlags (..))
import Distribution.Simple.SetupHooks
import Distribution.Types.Flag (lookupFlagAssignment, mkFlagName)
import qualified Distribution.Types.LocalBuildConfig as LBC
import Distribution.Types.LocalBuildInfo (buildDirPBD)
import Distribution.Utils.Path
  ( absoluteWorkingDir
  , interpretSymbolicPathAbsolute
  , makeRelativePathEx
  , makeSymbolicPath
  , (</>)
  )

import Setup.Cargo
import Setup.Config
import Setup.Util

preConfComponent :: PreConfComponentInputs -> IO PreConfComponentOutputs
preConfComponent inputs@PreConfComponentInputs {localBuildConfig = lbc, packageBuildDescr = pbd, component = comp}
    | not (isMainLib (componentName comp)) = pure (noPreConfComponentOutputs inputs)
    | otherwise = do
        let common = configCommonFlags (LBC.configFlags pbd)
        pkgDir <- absoluteWorkingDir (flagToMaybe (setupWorkingDir common))
        let inPkg = normalise . interpretSymbolicPathAbsolute pkgDir . makeSymbolicPath
            rustDir =
                interpretSymbolicPathAbsolute pkgDir $
                    buildDirPBD pbd </> makeRelativePathEx rustSubdir
            useWorkspace =
                lookupFlagAssignment (mkFlagName "rust-workspace") (LBC.flagAssignment pbd)
                    == Just True

        triple <- rustTriple (LBC.hostPlatform pbd)
        when ("-windows-msvc" `isSuffixOf` triple) $
            fail $ "SetupHooks: " ++ triple ++ " uses the MSVC ABI/CRT, which GHC's "
                ++ "MinGW toolchain can't link; use a *-windows-gnullvm target"

        createDirectoryIfMissing True rustDir

        ccEnv <- ccToolEnv triple (LBC.withPrograms lbc)
        let source
                | useWorkspace = FromWorkspace (inPkg devWorkspaceDir FP.</> "Cargo.toml")
                | otherwise = FromStub (rustDir FP.</> "stub")
            env = cargoEnv ++ ccEnv
            pathAppend = windowsPathAppend triple (LBC.withPrograms lbc)

        -- Dev mode shares the workspace's target dir (whatever cargo would use:
        -- CARGO_TARGET_DIR, config, or <workspace>/target) with normal cargo
        -- builds.
        targetDir <- case source of
            FromWorkspace manifest -> cargoTargetDir (Proc env pathAppend) manifest
            FromStub _ -> stubTargetDir rustDir

        let cfg = RustConfig
                { rcTriple = triple
                , rcSource = source
                , rcTargetDir = targetDir
                , rcEnv = env
                , rcPathAppend = pathAppend
                , rcOutLib = rustDir FP.</> ("lib" ++ linkName ++ ".a")
                , rcIncludeDir = rustDir FP.</> "include"
                -- Next to the archive it describes, so that it's deleted
                -- whenever cargo's fingerprints for it are (see runCargo).
                , rcNativeLibsFile =
                        targetDir FP.</> triple FP.</> "release" FP.</> (linkName ++ ".native-static-libs.txt")
                }

        writeFile (configFile rustDir) (show cfg)

        hPutStrLn stderr $ "SetupHooks: " ++ cargoPackage
            ++ (if useWorkspace then " from workspace" else " " ++ cargoVersion ++ " from registry via stub")
            ++ "; target " ++ triple
            ++ concat [" " ++ k ++ "=" ++ v | (k, v) <- ccEnv]

        nativeLibs <- runCargo False cfg
        hPutStrLn stderr $ "SetupHooks: native libs: " ++ unwords (map show nativeLibs)

        let bi = emptyBuildInfo
                { extraLibs = linkName : linkLibs triple nativeLibs
                , frameworks = [makeRelativePathEx f | Framework f <- nativeLibs]
                , extraLibDirs = [makeSymbolicPath rustDir]
                , includeDirs = [makeSymbolicPath (rcIncludeDir cfg)]
                }

        pure PreConfComponentOutputs
                { componentDiff = buildInfoComponentDiff (componentName comp) bi
                }
