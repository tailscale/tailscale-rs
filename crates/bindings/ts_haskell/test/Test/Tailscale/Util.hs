module Test.Tailscale.Util
    ( requireNet
    , withAuthKey
    , netIngredient
    , authIngredient
    , controlServerIngredient
    , assertNonEmpty
    , assertNonzero
    , mkUniqueTmpDir
    , withUniqueTmpDir
    , withDevice
    , withDeviceDeps
    ) where

import Control.Exception (throwIO, bracket)
import Data.Proxy
import System.Directory (removeDirectoryRecursive)
import System.IO.Temp (createTempDirectory, getCanonicalTemporaryDirectory)

import Test.Tasty
import Test.Tasty.Options
import Test.Tasty.Ingredients
import Test.Tasty.ExpectedFailure

import Network.Tailscale
import Network.Tailscale.Device (connect, close, defaultConfig, Config(..), Device)

assertNonEmpty :: [a] -> IO ()
assertNonEmpty [] = throwIO $ userError "empty list"
assertNonEmpty _ = pure ()

assertNonzero :: (Num a, Eq a) => a -> IO ()
assertNonzero 0 = throwIO $ userError "value was zero but should not have been"
assertNonzero _ = pure ()

newtype NetTests = NetTests Bool

instance IsOption NetTests where
    defaultValue = NetTests False
    parseValue = fmap NetTests . safeReadBool
    optionName = pure "net-tests"
    optionHelp = pure "Run tests requiring network access."
    optionCLParser = flagCLParser Nothing (NetTests True)

requireNet :: TestTree -> TestTree
requireNet tree = askOption $ \(NetTests enabled) ->
    if enabled
        then tree
        else ignoreTestBecause "net tests disabled" tree

netIngredient :: Ingredient
netIngredient = includingOptions [Option (Proxy :: Proxy NetTests)]

newtype AuthKey = AuthKey (Maybe String)
instance IsOption AuthKey where
    defaultValue = AuthKey Nothing
    parseValue = \s -> case s of
        "" -> Just $ AuthKey Nothing
        x -> Just $ AuthKey $ Just x
    optionName = pure "auth-key"
    optionHelp = pure "Use the specified tailscale auth key for running tests."

-- | Require an auth key for a given test (skipping it otherwise).
withAuthKey :: (String -> TestTree) -> TestTree
withAuthKey f =
    askOption $ \(AuthKey k) -> case k of
        Just key -> f key
        Nothing -> ignoreTestBecause "no auth key" (f $ error "auth key unset")

authIngredient :: Ingredient
authIngredient = includingOptions [Option (Proxy :: Proxy AuthKey)]

newtype ControlServer = ControlServer (Maybe String)
instance IsOption ControlServer where
    defaultValue = ControlServer Nothing
    parseValue = \s -> case s of
        "" -> Just $ ControlServer Nothing
        x -> Just $ ControlServer $ Just x
    optionName = pure "control-server"
    optionHelp = pure "Use the specified tailscale control server for running tests."

controlServerIngredient :: Ingredient
controlServerIngredient = includingOptions [Option (Proxy :: Proxy ControlServer)]

-- | Require an auth key and the network to be enabled.
--
-- The closure provides the auth key and the control server override, if set.
withDeviceDeps :: (String -> Maybe String -> TestTree) -> TestTree
withDeviceDeps f = withDeviceDeps' ignoredTest f
    where
        ignoredTest = f (error "device deps unavailable") Nothing

-- | `withDeviceDeps`, also accepting a `TestTree` to be used when the test should be ignored.
withDeviceDeps' :: TestTree -> (String -> Maybe String -> TestTree) -> TestTree
withDeviceDeps' ignoredTest f =
    askOption $ \(AuthKey k) ->
    askOption $ \(NetTests net) ->
    askOption $ \(ControlServer control) ->
    case (net, k) of
        (False, _) -> ignoreTestBecause "net tests disabled" ignoredTest
        (_, Nothing) -> ignoreTestBecause "no auth key" ignoredTest
        (True, Just key) -> f key control

-- | Run a test with the given device, assuming an auth key and the network are enabled.
withDevice :: (IO Device -> TestTree) -> TestTree
withDevice f = withDeviceDeps' ignoredTest resAct
    where
        resAct = \k control -> let
            config = defaultConfig
                    { controlServerUrl = control
                    }
            acquire = do
                _ <- initTracing
                connect config $ Just k
            in withResource acquire close f

        ignoredTest = f $ pure $ error "device deps unavailable"

-- | Make a unique temporary directory with a named based on a suffix of @ts_haskell_test_@.
mkUniqueTmpDir :: IO FilePath
mkUniqueTmpDir = getCanonicalTemporaryDirectory >>= (`createTempDirectory` "ts_haskell_test_")

-- | Run a function in the context of a temporary directory, recursively deleting it when done.
--
-- Be sure to release all file handles within the dir before returning, or this may fail on
-- Windows.
withUniqueTmpDir :: (FilePath -> IO a) -> IO a
withUniqueTmpDir = bracket mkUniqueTmpDir removeDirectoryRecursive
