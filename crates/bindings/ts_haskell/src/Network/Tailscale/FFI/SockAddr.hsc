{-|
Module:         Network.Tailscale.FFI.SockAddr
Description:    FFI bindings for tailnet socket addresses.
-}
module Network.Tailscale.FFI.SockAddr
    ( SockAddr(..)
    ) where

import Foreign

#include "tailscale.h"

-- | Haskell-side representation of @struct ts_sockaddr@.
data SockAddr
    = SockAddrV4
        { saPort :: !Word16
        , saAddr4 :: !(Word8, Word8, Word8, Word8)
        }
    | SockAddrV6
        { saPort :: !Word16
        , saFlowInfo :: !Word32
        , saAddr6 :: ![Word16]
        , saScopeId :: !Word32
        }
    | SockAddrUnknown !Word16
    -- ^ unknown @sa_family@
    deriving (Eq, Show)

instance Storable SockAddr where
    sizeOf _ = #{size struct ts_sockaddr}
    alignment _ = #{alignment struct ts_sockaddr}

    peek p = do
        fam <- #{peek struct ts_sockaddr, sa_family} p :: IO Word16
        case fam of
            #{const TS_AF_INET} -> do
                port <- #{peek struct ts_sockaddr, sa_data.sockaddr_in.sin_port} p
                [a, b, c, d] <- peekArray 4 (#{ptr struct ts_sockaddr, sa_data.sockaddr_in.sin_addr} p)
                pure $ SockAddrV4 port (a, b, c, d)
            #{const TS_AF_INET6} ->
                SockAddrV6
                <$> #{peek struct ts_sockaddr, sa_data.sockaddr_in6.sin6_port} p
                <*> #{peek struct ts_sockaddr, sa_data.sockaddr_in6.sin6_flowinfo} p
                <*> peekArray 8 (#{ptr struct ts_sockaddr, sa_data.sockaddr_in6.sin6_addr} p)
                <*> #{peek struct ts_sockaddr, sa_data.sockaddr_in6.sin6_scope_id} p
            _ -> pure $ SockAddrUnknown fam

    poke p sa = do
        fillBytes p 0 #{size struct ts_sockaddr}
        case sa of
            SockAddrV4 port (a, b, c, d) -> do
                #{poke struct ts_sockaddr, sa_family} p (#{const TS_AF_INET} :: Word16)
                #{poke struct ts_sockaddr, sa_data.sockaddr_in.sin_port} p port
                pokeArray (#{ptr struct ts_sockaddr, sa_data.sockaddr_in.sin_addr} p) [a, b, c, d]
            SockAddrV6 port flow segs scope -> do
                #{poke struct ts_sockaddr, sa_family} p (#{const TS_AF_INET6} :: Word16)
                #{poke struct ts_sockaddr, sa_data.sockaddr_in6.sin6_port} p port
                #{poke struct ts_sockaddr, sa_data.sockaddr_in6.sin6_flowinfo} p flow
                pokeArray (#{ptr struct ts_sockaddr, sa_data.sockaddr_in6.sin6_addr} p) (take 8 (segs ++ repeat 0))
                #{poke struct ts_sockaddr, sa_data.sockaddr_in6.sin6_scope_id} p scope
            SockAddrUnknown fam ->
                #{poke struct ts_sockaddr, sa_family} p fam
