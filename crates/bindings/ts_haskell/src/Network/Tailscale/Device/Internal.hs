{-|
Module      : Network.Tailscale.Device.Internal
Description : Tailscale "device", i.e. a connection to a specific tailnet.

This is kept @Internal@ so other modules in this package can see the Device
constructor to destructure it and grab the internal pointer. External callers
don't need access, so they get the public module which just hides that
constructor.
-}
module Network.Tailscale.Device.Internal
    ( Device(..)
    , connect
    , fromKeyFile
    , loadKeyFile
    , AuthState(..)
    , isAuthorized
    , close
    , with
    , ipv4Addr
    , ipv6Addr
    , peerIpv4Addr
    , peerIpv6Addr
    , FFI.Config(..)
    , FFI.defaultConfig
    , FFI.withConfig
    , FFI.KeyState(..)
    ) where

import Control.Exception (bracket)
import Control.Concurrent.MVar
import Control.Monad (void)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Foreign hiding (with, void)
import Foreign.C

import Data.IP
import qualified Data.ByteString.Internal as BSI

import Network.Tailscale.Address
import Network.Tailscale.Error
import qualified Network.Tailscale.FFI as FFI

-- | A device on a tailnet.
newtype Device = Device (Ptr FFI.Device)

-- | Connect to tailscale with the given config and auth key.
--
-- This function starts a connection to the control server in the background; success does not mean
-- this authentication has completed and you have been authorized. Use `is_authorized` to block
-- until the control connection completes and check the result.
connect :: FFI.Config -> Maybe String -> IO Device
connect cfg authKey =
    FFI.withConfig cfg $ \pcfg ->
        maybeWith withCString authKey $ \pkey ->
            Device <$> nonNull "ts_init" (FFI.ts_init pcfg pkey)

-- | Connect to tailscale using the default config and persisting keys to the specified key file (created if missing).
fromKeyFile :: FilePath -> Maybe String -> IO Device
fromKeyFile path authKey =
    withCString path $ \ppath ->
        maybeWith withCString authKey $ \pkey ->
            Device <$> nonNull "ts_init_from_key_file" (FFI.ts_init_from_key_file ppath pkey)

-- TODO(npry): config from env -- needs to be threaded through ts_ffi.

-- | Response to `isAuthorized`.
data AuthState
    -- | The device is authorized to join the tailnet.
    = Authorized
    -- | The device wasn't authorized to join the tailnet, but the user may authenticate it by visiting the URL.
    | NotAuthorized String
    -- | The device wasn't authorized to join the tailnet, and the control server didn't provide a URL with which
    -- to authenticate.
    --
    -- This typically means you provided an invalid or expired auth key. If you connect without providing an auth
    -- key at all, the control server may return `NotAuthorized` instead.
    | Rejected
    deriving (Show, Eq)

-- | Check whether the device is authorized to join the tailnet, blocking until this information is available.
isAuthorized :: Device -> IO AuthState
isAuthorized (Device dev) = do
    let bufSize = 128

    okVar <- newEmptyMVar

    url <- BSI.createAndTrim bufSize $ \p -> do
        ok <- toBool <$> FFI.ts_is_authorized dev p (fromIntegral bufSize)
        _ <- putMVar okVar ok

        if ok
            then pure 0
            else fromIntegral <$> BSI.c_strlen (castPtr p)

    let url' = T.unpack $ TE.decodeUtf8Lenient url
    ok' <- takeMVar okVar

    pure $ toAuthState ok' url'
        where
            toAuthState :: Bool -> String -> AuthState
            toAuthState True _ = Authorized
            toAuthState _ "" = Rejected
            toAuthState _ u = NotAuthorized u

-- | Close the device.
close :: Device -> IO ()
close (Device p) = FFI.ts_deinit p

-- | Helper to `bracket` device creation and `close`.
with :: IO Device -> (Device -> IO a) -> IO a
with open = bracket open close

-- | This device's tailnet IPv4 address; blocks until assigned.
ipv4Addr :: Device -> IO IPv4
ipv4Addr (Device d) = loadIPv4 $ \buf ->
    void $ nonNeg "ts_ipv4_addr" (FFI.ts_ipv4_addr d buf)

-- | This device's tailnet IPv6 address (8 segments); blocks until assigned.
ipv6Addr :: Device -> IO IPv6
ipv6Addr (Device d) = loadIPv6 $ \buf ->
    void $ nonNeg "ts_ipv6_addr" (FFI.ts_ipv6_addr d buf)

-- | IPv4 address of a peer by (short or fully-qualified) name.
peerIpv4Addr :: Device -> String -> IO IPv4
peerIpv4Addr (Device d) name = do
    withCString name $ \namePtr ->
        loadIPv4 $ \buf ->
            void $ nonNeg "ts_peer_ipv4_addr" (FFI.ts_peer_ipv4_addr d namePtr buf)

-- | IPv6 address of a peer by (short or fully-qualified) name.
peerIpv6Addr :: Device -> String -> IO IPv6
peerIpv6Addr (Device d) name = do
    withCString name $ \namePtr ->
        loadIPv6 $ \buf ->
            void $ nonNeg "ts_peer_ipv6_addr" (FFI.ts_peer_ipv6_addr d namePtr buf)

-- | Load the key state from a file. With the flag set, a missing or
-- unreadable file is (re)written with freshly generated keys.
loadKeyFile :: FilePath -> Bool -> IO FFI.KeyState
loadKeyFile path overwrite =
    withCString path $ \ppath ->
    alloca $ \pks -> do
        _ <- nonNeg "ts_load_key_file" (FFI.ts_load_key_file ppath (fromBool overwrite) pks)
        peek pks
