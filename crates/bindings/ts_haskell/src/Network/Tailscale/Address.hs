{-# LANGUAGE RecordWildCards #-}

{-|
Module      : Network.Tailscale.Address
Description : Internal helpers for converting address types across the FFI boundary.
-}
module Network.Tailscale.Address
    ( sockAddrFromFFI
    , sockAddrToFFI
    , loadSockAddr
    , loadIPv4
    , loadIPv6
    , unwrapOrUnsupported
    , withSockAddr
    ) where

import Control.Exception (Exception, throwIO)
import Data.Word
import Data.Function ((&))
import Foreign

import Data.IP
import qualified Network.Socket as NS

import qualified Network.Tailscale.FFI as FFI

-- | Convert an `FFI.SockAddr` to a `NS.SockAddr`.
--
-- Produces `Nothing` if the address has an unknown @sa_family@.
sockAddrFromFFI :: FFI.SockAddr -> Maybe NS.SockAddr
sockAddrFromFFI FFI.SockAddrV4{..} = Just $ NS.SockAddrInet port host
    where
        port = fromIntegral saPort
        host = NS.tupleToHostAddress saAddr4

sockAddrFromFFI FFI.SockAddrV6{..} = Just $ NS.SockAddrInet6 port flow host scope
    where
        port = fromIntegral saPort
        -- Every producer (FFI.SockAddr's peek, sockAddrToFFI) yields exactly 8 segments.
        host = case saAddr6 of
            [a, b, c, d, e, f, g, h] -> NS.tupleToHostAddress6 (a, b, c, d, e, f, g, h)
            segs -> error $ "Tailscale.Address: IPv6 address has " ++ show (length segs) ++ " segments, expected 8"
        flow = saFlowInfo
        scope = saScopeId

sockAddrFromFFI _ = Nothing

-- | Convert a `NS.SockAddr` to an `FFI.SockAddr`.
--
-- Produces `Nothing` iff the address is not IPv4 or IPv6.
sockAddrToFFI :: NS.SockAddr -> Maybe FFI.SockAddr
sockAddrToFFI (NS.SockAddrInet port host) = Just $ FFI.SockAddrV4
    { saPort    = fromIntegral port
    , saAddr4   = host'
    }
    where
        host' = NS.hostAddressToTuple host

sockAddrToFFI (NS.SockAddrInet6 port flow host scope) = Just $ FFI.SockAddrV6
    { saPort        = fromIntegral port
    , saFlowInfo    = flow
    , saAddr6       = host'
    , saScopeId     = scope
    }
    where
        (a, b, c, d, e, f, g, h) = NS.hostAddress6ToTuple host
        host' = [a, b, c, d, e, f, g, h]

sockAddrToFFI _ = Nothing

data UnsupportedSocketType = UnsupportedSocketType
    deriving (Show)

instance Exception UnsupportedSocketType

unwrapOrUnsupported :: Maybe a -> IO a
unwrapOrUnsupported (Just x) = pure x
unwrapOrUnsupported Nothing = throwIO UnsupportedSocketType

-- | Helper: convert the given `NS.SockAddr` into an `FFI.SockAddr` for the callback.
--
-- Throws an error if the address is of an unsupported address family.
withSockAddr :: NS.SockAddr -> (Ptr FFI.SockAddr -> IO a) -> IO a
withSockAddr sa f = do
    sa' <- unwrapOrUnsupported $ sockAddrToFFI sa
    with sa' f

-- | Allocate a buffer for an `FFI.SockAddr` and invoke the argument function on it,
-- presumably loading data into it by calling an FFI function. The buffer is then
-- converted into `NS.SockAddr`.
--
-- Throws an error if the address is of an unknown address family.
loadSockAddr :: (Ptr FFI.SockAddr -> IO ()) -> IO NS.SockAddr
loadSockAddr f = do
    addr <- alloca $ \psa -> (f psa) >> peek psa
    sockAddrFromFFI addr & unwrapOrUnsupported

-- | Allocate a buffer for an `FFI.InAddr` and invoke the argument function ont it,
-- presumably loading data into the buffer by calling an FFI function. The buffer is
-- then converted into `IPv4`.
loadIPv4 :: (Ptr FFI.InAddr -> IO ()) -> IO IPv4
loadIPv4 f = allocaArray 4 $ \buf -> do
    _ <- f (castPtr buf)
    elems <- peekArray 4 buf :: IO [Word8]
    map fromIntegral elems & toIPv4 & pure

-- | Allocate a buffer for an `FFI.In6Addr` and invoke the argument function ont it,
-- presumably loading data into the buffer by calling an FFI function. The buffer is
-- then converted into `IPv6`.
loadIPv6 :: (Ptr FFI.In6Addr -> IO ()) -> IO IPv6
loadIPv6 f = allocaArray 8 $ \buf -> do
    _ <- f (castPtr buf)
    elems <- peekArray 8 buf :: IO [Word16]
    map fromIntegral elems & toIPv6 & pure
