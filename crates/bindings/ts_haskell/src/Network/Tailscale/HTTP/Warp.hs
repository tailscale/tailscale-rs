{-# LANGUAGE CPP #-}

{-|
Module:         Network.Tailscale.HTTP.Warp
Description:    Bindings for running a Warp server on the tailnet.

This module is dependent on Warp internals because we don't use `Network.Socket`,
so is unstable and may break if they update.

It's turned on when the `unstable-warp` build flag is set.
-}
module Network.Tailscale.HTTP.Warp
    ( runWarp
    , acceptConn
    , warpConn
    ) where

-- TODO(npry): this module should probably be its own package `tailscale-warp`
-- or similar rather than using the build flag.

#if MIN_VERSION_warp(3,4,13)
import Control.Concurrent.STM (newTVarIO)
#endif
import Data.IORef (newIORef)

import Network.Wai (Application)
import Network.Wai.Handler.Warp (Settings)
import Network.Wai.Handler.Warp.Internal
    ( Connection(..)
    , readSendFile
    , bufBuffer
    , createWriteBuffer
    , runSettingsConnectionMaker
    )
import qualified Network.Socket as NS

import Network.Tailscale.TCP.Listener (TcpListener, accept)
import Network.Tailscale.TCP.Stream (localAddr, remoteAddr, sendAll, recv, TcpStream, close)

-- | Run warp in plain HTTP mode given settings, an existing listener, and an application to run.
runWarp :: Settings -> TcpListener -> Application -> IO ()
runWarp settings listener app = runSettingsConnectionMaker settings accept' app
    where accept' = acceptConn listener

-- | Accept a connection for a given listener.
--
-- Run repeatedly by `runWarp`, exposed in case users need to assemble their own version of `runWarp`.
acceptConn :: TcpListener -> IO (IO Connection, NS.SockAddr)
acceptConn l = do
    s <- accept l
    remote <- remoteAddr s
    pure (warpConn s, remote)

-- | Construct a warp `Connection` for a given Tailscale `TcpStream`.
warpConn :: TcpStream -> IO Connection
warpConn s = do
    buf <- createWriteBuffer bufSize
    wbRef <- newIORef buf
    isH2 <- newIORef False
    _me <- localAddr s

#if MIN_VERSION_warp(3,4,13)
    inProgress <- newTVarIO 0
#endif

    pure Connection
        { connSendMany = mapM_ (sendAll s)
        , connSendAll = sendAll s
        , connSendFile = readSendFile (bufBuffer buf) (bufSize) (sendAll s)
        , connRecv = recv s bufSize
        , connClose = close s
        , connRecvBuf = \_ _ -> pure True -- obsolete
        , connWriteBuffer = wbRef
        , connHTTP2 = isH2

#if MIN_VERSION_warp(3,4,0)
        , connMySockAddr = _me
#endif
#if MIN_VERSION_warp(3,4,13)
        , connAppsInProgress = inProgress
#endif
        }

bufSize :: Int
bufSize = 16384
