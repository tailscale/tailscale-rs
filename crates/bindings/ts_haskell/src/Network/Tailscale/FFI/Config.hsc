{-# LANGUAGE RecordWildCards #-}

{-|
Module:         Network.Tailscale.FFI.Config
Description:    FFI bindings for tailnet config.
-}
module Network.Tailscale.FFI.Config
    ( Config(..)
    , defaultConfig
    , withConfig
    ) where

import Foreign
import Foreign.C

import Network.Tailscale.FFI.KeyState

#include "tailscale.h"

-- | @struct ts_config@. 'Nothing' fields are passed as @NULL@ and get
-- ts_ffi's defaults.
data Config = Config
    { controlServerUrl :: Maybe String
    , hostname :: Maybe String
    , tags :: [String]
    , clientName :: Maybe String
    , keyState :: Maybe KeyState
    , ephemeral :: Bool
    }
    deriving (Show)

defaultConfig :: Config
defaultConfig = Config Nothing Nothing [] Nothing Nothing False

-- | Marshal a 'Config' for the duration of the callback.
withConfig :: Config -> (Ptr Config -> IO a) -> IO a
withConfig Config {..} act =
    allocaBytesAligned #{size struct ts_config} #{alignment struct ts_config} $ \p ->
        maybeWith withCString controlServerUrl $ \url ->
        maybeWith withCString hostname $ \host ->
        maybeWith withCString clientName $ \client ->
        withMany withCString tags $ \tagPtrs ->
        withArray0 nullPtr tagPtrs $ \tagArr ->
        maybeWith with keyState $ \ks -> do
            fillBytes p 0 #{size struct ts_config}
            #{poke struct ts_config, control_server_url} p url
            #{poke struct ts_config, hostname} p host
            #{poke struct ts_config, tags} p (if null tags then nullPtr else tagArr)
            #{poke struct ts_config, client_name} p client
            #{poke struct ts_config, key_state} p ks
            #{poke struct ts_config, ephemeral} p (fromBool ephemeral :: CBool)
            act (castPtr p)
