{-|
Module:         Network.Tailscale.TCP.Listener
Description:    Tailscale TCP listener functionality.
-}

module Network.Tailscale.TCP.Listener
    ( TcpListener
    , listen
    , accept
    , localAddr
    , close
    ) where

import Foreign hiding (void)

import qualified Network.Socket as NS

import Network.Tailscale.Address
import Network.Tailscale.Error
import Network.Tailscale.Device.Internal (Device(..))
import Network.Tailscale.TCP.Stream.Internal (TcpStream(..))
import qualified Network.Tailscale.FFI as FFI

-- | A Tailscale TCP listening socket.
newtype TcpListener = TcpListener (Ptr FFI.TcpListener)

-- | Open a new listening socket bound to the specified address.
listen :: Device -> NS.SockAddr -> IO TcpListener
listen (Device d) sa =
    withSockAddr sa $ \psa -> TcpListener <$> nonNull "ts_tcp_listen" (FFI.ts_tcp_listen d psa)

-- | Accept an incoming connection, returning a new `TcpStream`.
accept :: TcpListener -> IO TcpStream
accept (TcpListener l) = TcpStream <$> nonNull "ts_tcp_accept" (FFI.ts_tcp_accept l)

-- | The local address this socket is bound to.
localAddr :: TcpListener -> IO NS.SockAddr
localAddr (TcpListener l) = loadSockAddr $ FFI.ts_haskell_tcp_listener_local_addr l

-- | Shut down the socket.
close :: TcpListener -> IO ()
close (TcpListener l) = FFI.ts_tcp_close_listener l
