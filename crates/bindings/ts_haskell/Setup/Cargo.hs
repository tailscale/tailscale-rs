{-# OPTIONS_GHC -Wall #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE OverloadedStrings #-}

module Setup.Cargo where

import Control.Exception (IOException, try)
import Control.Monad (forM_, unless)
import Data.Aeson (FromJSON (..), withObject, (.:), (.:?))
import qualified Data.Aeson as Aeson
import Data.Char (isSpace)
import Data.List (isInfixOf, isSuffixOf, nub, stripPrefix)
import Data.Maybe (catMaybes, isJust, listToMaybe, mapMaybe)
import System.Directory
    ( createDirectoryIfMissing
    , doesFileExist
    , listDirectory
    , getXdgDirectory
    , XdgDirectory (..)
    )
import System.Environment (getEnvironment, lookupEnv)
import System.Exit (ExitCode (..))
import System.FilePath (takeDirectory, takeExtension, takeFileName)
import qualified System.FilePath as FP
import System.IO (hPutStrLn, hSetBinaryMode, stderr)
import System.Process
    ( CreateProcess (..)
    , StdStream (..)
    , createProcess
    , proc
    , waitForProcess
    )
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BS8

import Distribution.Simple.Program (arProgram, gccProgram, lookupProgram, programPath)
import Distribution.Simple.SetupHooks

import Setup.Config
import Setup.Util

-- | The subset of cargo's @--message-format=json@ output we use. Each stdout
-- line is one JSON object; we only look at two @reason@s.
data CargoMessage
    = Artifact String [FilePath] -- ^ package_id, filenames
    | BuildScript String FilePath -- ^ package_id, out_dir
    | Other

instance FromJSON CargoMessage where
    parseJSON = withObject "cargo message" $ \o -> do
        reason <- o .:? "reason"
        case reason :: Maybe String of
            Just "compiler-artifact" -> Artifact <$> o .: "package_id" <*> o .: "filenames"
            Just "build-script-executed" -> BuildScript <$> o .: "package_id" <*> o .: "out_dir"
            _ -> pure Other

-- | Environment additions for running cargo.
data Proc = Proc [(String, String)] [FilePath]

newtype Metadata = Metadata FilePath

instance FromJSON Metadata where
    parseJSON = withObject "cargo metadata" $ \o -> Metadata <$> o .: "target_directory"

data NativeLib
    = Lib String
    | Framework String
    deriving (Eq, Show)

-- | Build the staticlib, copy it to 'rcOutLib' and its build script's
-- headers to 'rcIncludeDir'; return the native libs it needs.
runCargo :: Bool -> RustConfig -> IO [NativeLib]
runCargo verbose RustConfig {..} = do
    manifest <- resolveManifest rcSource

    let args =
            [ "rustc", "--release"
            , "--manifest-path", manifest
            , "--package", cargoPackage
            , "--crate-type", "staticlib"
            , "--target", rcTriple
            -- JSON on stdout; diagnostics still rendered for humans on stderr.
            , "--message-format=json-render-diagnostics"
            , "--target-dir", rcTargetDir
            , if verbose then "-v" else "-q"
            -- Passed to the final rustc only. cargo doesn't rerun rustc when
            -- it considers the crate fresh, so the file has to persist exactly
            -- as long as cargo's fingerprint for it: hence its location in the
            -- target dir. The path is itself part of the fingerprint, so it
            -- must not vary between runs.
            , "--", "--print=native-static-libs=" ++ rcNativeLibsFile
            ]

    hPutStrLn stderr $ "SetupHooks: cargo " ++ unwords args
    stdoutBytes <- runCargoStdout (Proc rcEnv rcPathAppend) manifest args

    let msgs = mapMaybe Aeson.decodeStrict (BS8.lines stdoutBytes)
        -- Selected by exact file name rather than by extension (on Windows
        -- hosts proc-macros come with .dll.a import libs) or by package_id
        -- (whose spec format varies by source and cargo version).
        archives =
            [ (pid, f)
            | Artifact pid fs <- msgs
            , f <- fs
            , takeFileName f == "lib" ++ linkName ++ ".a"
            ]

    (pkgId, archive) <- case archives of
        [a] -> pure a
        as -> fail $ "SetupHooks: expected one static archive from cargo, got " ++ show (map snd as)
    BS.readFile archive >>= writeIfChanged rcOutLib

    createDirectoryIfMissing True rcIncludeDir
    let outDir = listToMaybe [d | BuildScript pid d <- msgs, pid == pkgId]
    forM_ outDir $ \d -> do
        headers <- filter ((== ".h") . takeExtension) <$> listDirectory d
        forM_ headers $ \h -> BS.readFile (d FP.</> h) >>= writeIfChanged (rcIncludeDir FP.</> h)

    haveLibs <- doesFileExist rcNativeLibsFile
    unless haveLibs $
        fail $
            "SetupHooks: cargo considered " ++ cargoPackage ++ " fresh but " ++ rcNativeLibsFile
            ++ " is missing; `cargo clean -p " ++ cargoPackage ++ " --release --target " ++ rcTriple
            ++ " --target-dir " ++ rcTargetDir ++ "` to force a rebuild"

    parseNativeLibs . BS8.unpack <$> BS.readFile rcNativeLibsFile

-- | Run cargo from the manifest's dir (so a rust-toolchain.toml there is
-- honoured) and return its stdout. stderr is inherited, so cargo's own
-- diagnostics go straight to the user; stdout is read as bytes, since it's
-- UTF-8 JSON regardless of the locale.
runCargoStdout :: Proc -> FilePath -> [String] -> IO BS.ByteString
runCargoStdout (Proc extra pathAppend) manifest args = do
    env <- getEnvironment
    let env' = appendPath pathAppend (extra ++ [kv | kv@(k, _) <- env, k `notElem` map fst extra])
    (_, Just out, _, ph) <-
        createProcess
            (proc "cargo" args)
                { cwd = Just (takeDirectory manifest)
                , env = Just env'
                , std_out = CreatePipe
                }
    hSetBinaryMode out True
    bytes <- BS.hGetContents out
    code <- waitForProcess ph
    unless (code == ExitSuccess) $ fail ("SetupHooks: cargo " ++ unwords (take 1 args) ++ " failed")
    pure bytes

-- | The target dir cargo uses for this manifest by default.
cargoTargetDir :: Proc -> FilePath -> IO FilePath
cargoTargetDir p manifest = do
    out <- runCargoStdout p manifest ["metadata", "--format-version", "1", "--no-deps", "--manifest-path", manifest]
    case Aeson.decodeStrict out of
        Just (Metadata d) -> pure d
        Nothing -> fail "SetupHooks: couldn't parse `cargo metadata` output"

-- | Generate the stub root crate in @dir@ and return its manifest path. It
-- exists only so cargo has a root package to resolve 'cargoPackage' from;
-- the empty @src/lib.rs@ is there because cargo rejects a package with no
-- targets. The lockfile cargo writes next to it stays in the build dir, so
-- later builds of this build dir reuse its resolution.
generateStubCrate :: FilePath -> IO FilePath
generateStubCrate dir = do
    let manifest = dir FP.</> "Cargo.toml"
    writeIfChanged manifest . BS8.pack $
        unlines
            [ "# Generated by SetupHooks.hs; do not edit."
            , "[package]"
            , "name = \"ts-haskell-stub\""
            , "version = \"0.0.0\""
            , "edition = \"2024\""
            , "publish = false"
            , ""
            , "# Own workspace root: the build dir may sit inside an unrelated workspace."
            , "[workspace]"
            , ""
            , "[dependencies]"
            , cargoPackage ++ " = " ++ show cargoVersion
            , ""
            , "[profile.release]"
            , "panic = \"abort\""
            ]
    writeIfChanged (dir FP.</> "src" FP.</> "lib.rs") BS.empty
    pure manifest

-- | extra-libraries entries for rustc's native libs.
--
-- Rust's std on windows-gnu{,llvm} references @_Unwind_*@ /
-- @_GCC_specific_handler@. Depending on the rustc version, native-static-libs
-- lists @-lunwind@ (1.98.1, gnullvm) or no unwinder at all. Either way GHC's
-- clang would resolve it from @libunwind.dll.a@, making the exe depend on a
-- @libunwind.dll@ that only exists in GHC's mingw/bin, so link the static
-- archive instead (cabal emits @-l:libunwind.a@).
linkLibs :: String -> [NativeLib] -> [String]
linkLibs triple nativeLibs
    | "-windows-" `isInfixOf` triple = filter (/= "unwind") libs ++ [":libunwind.a"]
    | otherwise = libs
    where
    libs = [l | Lib l <- nativeLibs]

-- | rustc implements @#[link(kind = "raw-dylib")]@ (used by e.g. getrandom
-- and windows-link) on @*-windows-gnu*@ targets by running @dlltool.exe@
-- from PATH. GHC's mingw/bin (where its C compiler lives) has one, but isn't
-- normally on PATH. Appended rather than prepended: mingw/bin also has
-- cc/clang/ld, and nothing there should shadow the host toolchain's choices
-- (it has no gcc.exe / x86_64-w64-mingw32-gcc.exe, which is what rustc's
-- windows-gnu host looks for to link build scripts).
windowsPathAppend :: String -> ProgramDb -> [FilePath]
windowsPathAppend triple progs
    | "-windows-" `isInfixOf` triple =
        [takeDirectory (programPath cp) | Just cp <- [lookupProgram gccProgram progs]]
    | otherwise = []

-- | Parse rustc's native-static-libs line: @-lfoo@ / @-l:file@ (gnu-style)
-- and @foo.lib@ (msvc-style) become libraries, @-framework X@ a framework.
parseNativeLibs :: String -> [NativeLib]
parseNativeLibs = nub . go . words
    where
    go ("-framework" : f : rest) = Framework f : go rest
    go (w : rest)
        | Just l <- stripPrefix "-l" w = Lib l : go rest
        | ".lib" `isSuffixOf` w, take 1 w /= "/" = Lib (take (length w - 4) w) : go rest
        | otherwise = go rest
    go [] = []


-- | @CC_<triple>@ / @AR_<triple>@ for cc-rs, pointing at the C compiler and
-- archiver Cabal configured (i.e. GHC's). On Windows this is the only C
-- toolchain known to exist (GHC's bundled clang), and it guarantees C
-- dependencies are built for the same CRT the final link uses. Skipped for
-- either variable if the environment already selects one for cc-rs.
ccToolEnv :: String -> ProgramDb -> IO [(String, String)]
ccToolEnv triple progs = do
    env <- getEnvironment

    let underscored = map (\c -> if c == '-' then '_' else c) triple
        set tool p
            | any (\k -> isJust (lookup k env)) [tool ++ "_" ++ triple, tool ++ "_" ++ underscored, "TARGET_" ++ tool, tool] =
                Nothing
            | otherwise = (\cp -> (tool ++ "_" ++ underscored, programPath cp)) <$> lookupProgram p progs

    pure (catMaybes [set "CC" gccProgram, set "AR" arProgram])

-- | Manifest to pass to cargo. (Re)generates the stub on every cargo run, so
-- a changed 'cargoVersion' can't be shadowed by a stub from an older build.
resolveManifest :: RustSource -> IO FilePath
resolveManifest (FromWorkspace m) = pure m
resolveManifest (FromStub dir) = generateStubCrate dir

-- | Target dir for stub (registry) builds: 'targetDirEnvVar', else a
-- per-user cache dir, else (if that can't be created) the build dir.
--
-- Not the build dir by default because of Windows' MAX_PATH (260): under a
-- typical dist-newstyle or cabal-store prefix, paths like
-- @release\build\icu_properties_data-<hash>\build_script_build-<hash>.exe@
-- exceed it and cargo can't run the build script. A shared dir also means
-- the slow C dependencies (aws-lc-sys) are built once per user rather than
-- once per build dir: registry crates' fingerprints don't depend on the root
-- manifest's location, and cargo locks the dir against concurrent use.
stubTargetDir :: FilePath -> IO FilePath
stubTargetDir rustDir = do
    override <- lookupEnv targetDirEnvVar
    case override of
        Just d | not (all isSpace d) -> pure d
        _ -> do
            cache <- try $ do
                d <- (FP.</> "cargo-target") <$> getXdgDirectory XdgCache "ts-haskell"
                createDirectoryIfMissing True d
                pure d

            pure $ case cache of
                Right d -> d
                Left (_ :: IOException) -> rustDir FP.</> "cargo-target"
