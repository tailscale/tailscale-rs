{-# LANGUAGE OverloadedStrings #-}
module Network.Tailscale.UDPTest where

import Control.Exception (bracket)
import Data.IP

import Test.Tasty
import Test.Tasty.HUnit
import Test.Tasty.ExpectedFailure (ignoreTest)

import Network.Tailscale.Device hiding (close)
import Network.Tailscale.UDP
import Test.Tailscale.Util

test_bind :: TestTree
test_bind = withDevice $ \d -> testCase "udp bind" $ do
    d' <- d
    ipv4 <- ipv4Addr d'
    let sa = toSockAddr (IPv4 ipv4, 1234)

    sock <- bind d' sa
    addr <- localAddr sock

    addr @=? sa

-- TODO(npry): same issue with TCP connect/pingpong tests
test_pingPong :: TestTree
test_pingPong = ignoreTest $ withDevice $ \d -> testCase "udp ping/pong to self" $ do
    d' <- d
    ipv4 <- ipv4Addr d'
    let sa = toSockAddr (IPv4 ipv4, 1234)

    bracket (bind d' sa) close $ \sock -> do
        addr <- localAddr sock

        sendTo sock sa "hi"
        (remote, bs) <- recvFrom sock 32

        bs @=? "hi"
        remote @=? sa
        addr @=? sa
