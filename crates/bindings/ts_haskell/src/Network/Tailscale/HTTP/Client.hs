{-|
Module:         Network.Tailscale.HTTP.Client
Description:    HTTP `ManagerSettings` which work for a Tailscale `Device`.
-}
module Network.Tailscale.HTTP.Client
    ( tsManagerSettings
    ) where

import Control.Exception (throwIO)
import Text.Read (readMaybe)

import Data.IP
import Network.HTTP.Client
import Network.HTTP.Client.Internal (Connection)

import Network.Tailscale.Device (Device)
import qualified Network.Tailscale.TCP.Stream as TCPS

-- | Construct a `ManagerSettings` which operates on the tailnet.
--
-- This necessarily operates without a proxy, because it would divert traffic through the
-- host network stack.
--
-- Currently, peer lookup is not supported; if using a client based on this `ManagerSettings`,
-- you must only look up devices using their Tailnet IPs.
--
-- TODO(npry): this is untested pending TCPTest issues.
tsManagerSettings :: Device -> ManagerSettings
tsManagerSettings dev = managerSetProxy noProxy defaultManagerSettings
    { managerRawConnection = pure $ \_hostAddr host port -> connect dev host port
    }
    where
        connect :: Device -> String -> Int -> IO Connection
        connect dev' host port = do
            ip <- case readMaybe host :: Maybe IP of
                Just x -> pure x
                -- TODO(npry): peer lookup
                Nothing -> throwIO $ userError "host is not a tailscale IP"

            let sa = toSockAddr (ip, fromIntegral port)
            sock <- TCPS.connect dev' sa

            let
                rd = TCPS.recv sock 2048
                wr = TCPS.sendAll sock
                close = TCPS.close sock

            makeConnection rd wr close
