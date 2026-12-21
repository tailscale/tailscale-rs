{-|
Module:         Network.Tailscale.FFI.KeyState
Description:    FFI bindings for tailnet key state.
-}
module Network.Tailscale.FFI.KeyState
    ( KeyState(..)
    ) where

import Foreign

import qualified Data.ByteString as BS
import qualified Data.ByteString.Unsafe as BSU

#include "tailscale.h"

data KeyState = KeyState
    { nodePrivateKey :: !BS.ByteString
    , machinePrivateKey :: !BS.ByteString
    , networkLockPrivateKey :: !BS.ByteString
    }
    deriving (Eq)

instance Show KeyState where
    show _ = "KeyState <redacted>"

instance Storable KeyState where
    sizeOf _ = #{size struct ts_persisted_key_state}
    alignment _ = #{alignment struct ts_persisted_key_state}

    peek p =
        KeyState
            <$> key nodeOffs
            <*> key machineOffs
            <*> key nlOffs
        where
            key off = BS.packCStringLen (castPtr p `plusPtr` off, keyLen)

    poke p (KeyState n m l) = do
        put nodeOffs    n
        put machineOffs m
        put nlOffs      l
        where
            put :: Int -> BS.ByteString -> IO ()
            put off k
                | BS.length k /= keyLen = ioError errWrongKeySize
                | otherwise = BSU.unsafeUseAsCString k $ \src -> copyBytes (p `plusPtr` off) src keyLen

nodeOffs :: Int
nodeOffs = #{offset struct ts_persisted_key_state, node_private_key}

machineOffs :: Int
machineOffs = #{offset struct ts_persisted_key_state, machine_private_key}

nlOffs :: Int
nlOffs = #{offset struct ts_persisted_key_state, network_lock_private_key}

keyLen :: Int
keyLen = #{size ts_key}

errWrongKeySize :: IOError
errWrongKeySize = userError $ "Tailscale.FFI: key must be " <> show keyLen <> " bytes"
