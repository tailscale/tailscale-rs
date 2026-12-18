{-# LANGUAGE OverloadedStrings #-}

{-|
Module:         Network.Tailscale.TCP.Stream.Internal
Description:    Tailscale TCP stream functionality.

This module is kept internal to hide the `TcpStream` constructor outside this package.
-}
module Network.Tailscale.TCP.Stream.Internal
    ( TcpStream(..)
    , connect
    , send
    , recv
    , recvExact
    , localAddr
    , remoteAddr
    , close
    , sendAll
    ) where

import Control.Monad (when)
import Foreign hiding (void)

import qualified Data.ByteString as BS
import qualified Data.ByteString.Internal as BSI
import qualified Data.ByteString.Unsafe as BSU
import qualified Network.Socket as NS
import Network.TLS as TLS

import Network.Tailscale.Address
import Network.Tailscale.Error
import Network.Tailscale.Device.Internal (Device(..))
import qualified Network.Tailscale.FFI as FFI

-- | Tailscale TCP stream.
newtype TcpStream = TcpStream (Ptr FFI.TcpStream)

-- | Create a new `TcpStream` connected to the endpoint.
connect :: Device -> NS.SockAddr -> IO TcpStream
connect (Device d) sa =
    withSockAddr sa $ \psa -> TcpStream <$> nonNull "ts_tcp_connect" (FFI.ts_tcp_connect d psa)

-- | Send some prefix of the bytes; returns how many were sent.
send :: TcpStream -> BS.ByteString -> IO Int
send (TcpStream s) bs =
    BSU.unsafeUseAsCStringLen bs $ \(p, n) ->
    fromIntegral <$> nonNeg "ts_tcp_send" (FFI.ts_tcp_send s (castPtr p) (fromIntegral n))

-- | Send all bytes.
--
-- Based on the implementation of
-- [`Network.Socket.ByteString.sendAll`](https://github.com/haskell/network/blob/v3.2/Network/Socket/ByteString/IO.hsc#L110)
-- (used under BSD-3 license).
sendAll :: TcpStream -> BS.ByteString -> IO ()
sendAll _ "" = pure ()
sendAll s bs = sendAll' bs
    where
        sendAll' bs' = do
            sent <- send s bs'
            when (sent /= BS.length bs') $ sendAll' $ BS.drop sent bs'

-- | Receive up to n bytes; empty on EOF.
recv :: TcpStream -> Int -> IO BS.ByteString
recv (TcpStream s) n =
    BSI.createAndTrim n $ \p ->
        fromIntegral <$> nonNeg "ts_tcp_recv" (FFI.ts_tcp_recv s p (fromIntegral n))

-- | Receive exactly the specified number of bytes.
--
-- Fewer bytes are received on EOF.
recvExact :: TcpStream -> Int -> IO BS.ByteString
recvExact s n = BS.concat <$> recvExact' n
    where
        recvExact' n' = do
            bs <- recv s n'
            if BS.null bs
                then pure []
                else (bs :) <$> recvExact' (n' - BS.length bs)

-- | The local address this socket is bound to.
localAddr :: TcpStream -> IO NS.SockAddr
localAddr (TcpStream s) = loadSockAddr $ FFI.ts_haskell_tcp_local_addr s

-- | The remote the socket is connected to.
remoteAddr :: TcpStream -> IO NS.SockAddr
remoteAddr (TcpStream s) = loadSockAddr $ FFI.ts_haskell_tcp_remote_addr s

-- | Close the TCP stream.
close :: TcpStream -> IO ()
close (TcpStream s) = FFI.ts_tcp_close s

instance TLS.HasBackend TcpStream where
    initializeBackend = const $ pure ()
    getBackend s = TLS.Backend
        { TLS.backendFlush = pure ()
        , TLS.backendClose = close s
        , TLS.backendSend = sendAll s
        , TLS.backendRecv = recvExact s
        }
