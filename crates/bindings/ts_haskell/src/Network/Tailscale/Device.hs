{-|
Module      : Network.Tailscale.Device
Description : Tailscale "device", i.e. a connection to a specific tailnet (public module).
-}
module Network.Tailscale.Device
    ( module Network.Tailscale.Device.Internal
    ) where

-- Intentionaly hide `Device` constructor.
import Network.Tailscale.Device.Internal hiding (Device(..))
import Network.Tailscale.Device.Internal (Device)
