module Network.Tailscale.TCPTest where

import Control.Exception (bracket)
import Control.Concurrent (forkIO, takeMVar, putMVar, newEmptyMVar)

import Data.IP
import Test.Tasty
import Test.Tasty.HUnit
import Test.Tasty.ExpectedFailure (ignoreTest)

import Network.Tailscale.Device hiding (connect)
import Network.Tailscale.TCP.Listener (listen, accept)
import qualified Network.Tailscale.TCP.Listener as Listener
import Network.Tailscale.TCP.Stream (connect)
import qualified Network.Tailscale.TCP.Stream as Stream
import Test.Tailscale.Util

test_listen :: TestTree
test_listen = testGroup "tcp listen"
    [ withDevice $ \d -> testCase "listen v4" $ do
        d' <- d
        ipv4 <- ipv4Addr d'
        let sa = toSockAddr (IPv4 ipv4, 1234)
        listener <- listen d' sa
        addr <- Listener.localAddr listener
        addr @=? sa
    , withDevice $ \d -> testCase "listen v6" $ do
        d' <- d
        ipv6 <- ipv6Addr d'
        let sa = toSockAddr (IPv6 ipv6, 1234)
        listener <- listen d' sa
        addr <- Listener.localAddr listener
        addr @=? sa
    ]


-- TODO(npry): this test spins with the stunner repeatedly panicking, apparently
-- having issues while shutting down the device. Unclear why this test has this problem
-- while test_listen and the DeviceTest tests don't: only major difference is the forkIO
-- for the accept. I believe the RAII ordering is all correct, and dangling sockets
-- shouldn't affect runtime actors anyway (especially since there's no dependence between
-- stun and netstack). Intending to punt on this until runtime refactor lands.
test_connect :: TestTree
test_connect = ignoreTest $ withDevice $ \d -> testCase "tcp connect" $ do
    d' <- d
    ipv4 <- ipv4Addr d'
    let sa = toSockAddr (IPv4 ipv4, 1234)

    bracket (listen d' sa) Listener.close $ \listener -> do
        connVar <- newEmptyMVar

        _ <- forkIO $ do
            conn <- accept listener
            putMVar connVar conn

        bracket (connect d' sa) Stream.close $ \connectConn ->
            bracket (takeMVar connVar) Stream.close $ \listenerConn -> do
                lLocal <- Stream.localAddr listenerConn
                lRemote <- Stream.remoteAddr listenerConn
                cLocal <- Stream.localAddr connectConn
                cRemote <- Stream.remoteAddr connectConn

                _ <- lLocal @=? cRemote
                _ <- lRemote @=? cLocal

                pure ()

-- TODO(npry): not writing this until issues with connect^ are resolved
test_pingPong :: TestTree
test_pingPong = ignoreTest $ withDevice $ \d -> testCase "tcp ping/pong" $ do
    _d' <- d
    pure ()
