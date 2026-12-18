{-
Module      : Tailscale.UDP
Description : Support for tailscale UDP sockets.
-}
module Network.Tailscale.UDP
    ( UdpSocket
    , bind
    , recvFrom
    , sendTo
    , close
    , localAddr
    ) where

import Control.Monad (void)
import Foreign hiding (void)

import qualified Data.ByteString as BS
import qualified Data.ByteString.Unsafe as BSU
import qualified Data.ByteString.Internal as BSI
import qualified Network.Socket as NS

import Network.Tailscale.Address
import Network.Tailscale.Error
import Network.Tailscale.Device.Internal (Device(..))
import qualified Network.Tailscale.FFI as FFI

-- | A UDP socket.
newtype UdpSocket = UdpSocket (Ptr FFI.UdpSocket)

-- | Create a new UDP socket bound to the specified address.
bind :: Device -> NS.SockAddr -> IO UdpSocket
bind (Device d) sa = do
    withSockAddr sa $ \psa ->
        UdpSocket <$> nonNull "ts_udp_bind" (FFI.ts_udp_bind d psa)

-- | The local address this socket is bound to.
localAddr :: UdpSocket -> IO NS.SockAddr
localAddr (UdpSocket s) = loadSockAddr $ FFI.ts_haskell_udp_local_addr s

-- | Send the payload to a peer at the specified address.
sendTo :: UdpSocket -> NS.SockAddr -> BS.ByteString -> IO ()
sendTo (UdpSocket s) sa bs = do
    withSockAddr sa $ \psa ->
        BSU.unsafeUseAsCStringLen bs $ \(p, n) ->
            void $ nonNeg "ts_udp_sendto" (FFI.ts_udp_sendto s psa (castPtr p) (fromIntegral n))

-- | Receive one datagram of at most n bytes.
recvFrom :: UdpSocket -> Int -> IO (NS.SockAddr, BS.ByteString)
recvFrom (UdpSocket s) n =
    alloca $ \psa -> do
        bs <-
            BSI.createAndTrim n $ \p ->
                fromIntegral <$> nonNeg "ts_udp_recvfrom" (FFI.ts_udp_recvfrom s psa p (fromIntegral n))
        sa <- peek psa
        sa' <- unwrapOrUnsupported $ sockAddrFromFFI sa
        pure (sa', bs)

-- | Close the socket.
close :: UdpSocket -> IO ()
close (UdpSocket s) = FFI.ts_udp_close s
