{-|
Module:         Network.Tailscale.TCP.Stream
Description:    Tailscale TCP stream functionality (public module).
-}
module Network.Tailscale.TCP.Stream
    ( module Network.Tailscale.TCP.Stream.Internal
    ) where

-- TcpStream constructor intentionally hidden:
import Network.Tailscale.TCP.Stream.Internal hiding (TcpStream(..))
import Network.Tailscale.TCP.Stream.Internal (TcpStream)
