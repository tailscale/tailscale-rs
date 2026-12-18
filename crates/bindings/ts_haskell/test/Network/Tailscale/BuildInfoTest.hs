module Network.Tailscale.BuildInfoTest where

import Test.Tasty
import Test.Tasty.HUnit

import Network.Tailscale
import Test.Tailscale.Util

test_libHash :: TestTree
test_libHash = testCase "libHash" $ assertNonzero rustLibHash

test_rustTarget :: TestTree
test_rustTarget = testCase "rustTarget" $ assertNonEmpty rustTarget
