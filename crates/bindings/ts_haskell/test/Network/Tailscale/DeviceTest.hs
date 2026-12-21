module Network.Tailscale.DeviceTest where

import Control.Monad (void)
import System.FilePath ((</>))

import Test.Tasty
import Test.Tasty.HUnit
import Test.Tasty.ExpectedFailure (ignoreTest)

import Network.Tailscale.Device
import Test.Tailscale.Util

test_keyFile :: TestTree
test_keyFile = testCase "key file" $ withUniqueTmpDir $ \d -> do
    let
        keyPath = d </> "ts-haskell-demo-keys.json"

    ks <- loadKeyFile keyPath True
    ks' <- loadKeyFile keyPath False

    ks @=? ks'

test_connect :: TestTree
test_connect = withDevice $ \d -> testCase "connect" $ do
    void d

test_fromKeyFile :: TestTree
test_fromKeyFile = withDeviceDeps $ \authKey control -> let
        test = testCase "fromKeyFile" $
            withUniqueTmpDir $ \d -> do
                let keyFile = d </> "keys.json"
                void $ fromKeyFile keyFile (Just authKey)

    in case control of
        -- | We can't test fromKeyFile with a control server set because it won't
        -- respect the setting
        Just _ -> ignoreTest test
        Nothing -> test

test_isAuthorized :: TestTree
test_isAuthorized = testGroup "isAuthorized"
    [ withDevice $ \d -> testCase "valid key" $ do
        d' <- d
        auth <- isAuthorized d'
        auth @=? Authorized
    , requireNet $ testCase "no key" $ do
        dev <- connect defaultConfig Nothing
        auth <- isAuthorized dev
        case auth of
            NotAuthorized _ -> pure ()
            other -> assertFailure $ "expected NotAuthorized, got " <> show other
    , requireNet $ testCase "bad key" $ do
        dev <- connect defaultConfig $ Just "badkey"
        auth <- isAuthorized dev
        auth @=? Rejected
    ]

test_IPv4 :: TestTree
test_IPv4 = withDevice $ \d -> testCase "ipv4 addr" $ do
    addr <- d >>= ipv4Addr
    putStrLn (show addr)

test_IPv6 :: TestTree
test_IPv6 = withDevice $ \d -> testCase "ipv6 addr" $ do
    addr <- d >>= ipv6Addr
    putStrLn (show addr)
