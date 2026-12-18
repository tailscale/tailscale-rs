{-# LANGUAGE CApiFFI #-}
{-# LANGUAGE RecordWildCards #-}

{-|
Module      : Network.Tailscale.FFI
Description : Bindings to the @ts_ffi@ API (@tailscale.h@)

Blocking calls are @safe@: this means that the thread calling the function releases its lock on
the runtime, and for the duration of the call: a) do not block it, and b) cannot run Haskell
code, including signal handlers. This means that (unfortunately) ^C, SIGTERM, etc. handlers
cannot run if the main thread is blocking on an FFI call like `ts_tcp_accept` or `ts_tcp_recv`.
To resolve this, we some sort of nonblocking interface to @ts_ffi@:
see [#553](https://github.com/tailscale/tailscale-rs/issues/553).
-}
module Network.Tailscale.FFI
    ( Device
    , TcpListener
    , TcpStream
    , UdpSocket
    , InAddr
    , In6Addr

    , module Network.Tailscale.FFI.Config
    , module Network.Tailscale.FFI.KeyState
    , module Network.Tailscale.FFI.SockAddr

    , ts_init_tracing
    , ts_init
    , ts_init_from_key_file
    , ts_deinit
    , ts_is_authorized
    , ts_ipv4_addr
    , ts_ipv6_addr
    , ts_peer_ipv4_addr
    , ts_peer_ipv6_addr
    , ts_load_key_file
    , ts_tcp_listen
    , ts_tcp_accept
    , ts_tcp_close_listener
    , ts_tcp_connect
    , ts_tcp_send
    , ts_tcp_recv
    , ts_tcp_close
    , ts_udp_bind
    , ts_udp_close
    , ts_udp_sendto
    , ts_udp_recvfrom
    , ts_haskell_tcp_listener_local_addr
    , ts_haskell_tcp_local_addr
    , ts_haskell_tcp_remote_addr
    , ts_haskell_udp_local_addr
    ) where

import Foreign
import Foreign.C

import Network.Tailscale.FFI.SockAddr
import Network.Tailscale.FFI.Config
import Network.Tailscale.FFI.KeyState

#include "tailscale.h"

-- | Opaque pointee type for a tailscale device (@ts_device@).
data Device
-- | Opaque pointee type for a tailscale TCP listener (@ts_tcp_listener@).
data TcpListener
-- | Opaque poitnee type for a tailscale TCP listener (@ts_tcp_stream@).
data TcpStream
-- | Opaque pointee type for a tailscale TCP listener (@ts_udp_socket@).
data UdpSocket
-- | Opaque pointee type for a @ts_in_addr_t@.
data InAddr
-- | Opaque pointee type for a @ts_in6_addr_t@.
data In6Addr

foreign import capi unsafe "tailscale.h ts_init_tracing"
  ts_init_tracing :: IO ()

foreign import capi safe "tailscale.h ts_init"
  ts_init :: Ptr Config -> CString -> IO (Ptr Device)

foreign import capi safe "tailscale.h ts_init_from_key_file"
  ts_init_from_key_file :: CString -> CString -> IO (Ptr Device)

foreign import capi safe "tailscale.h ts_deinit"
  ts_deinit :: Ptr Device -> IO ()

foreign import capi safe "tailscale.h ts_is_authorized"
  ts_is_authorized :: Ptr Device -> Ptr Word8 -> CUIntPtr -> IO CBool

foreign import capi safe "tailscale.h ts_ipv4_addr"
  ts_ipv4_addr :: Ptr Device -> Ptr InAddr -> IO CInt

foreign import capi safe "tailscale.h ts_ipv6_addr"
  ts_ipv6_addr :: Ptr Device -> Ptr In6Addr -> IO CInt

foreign import capi safe "tailscale.h ts_peer_ipv4_addr"
  ts_peer_ipv4_addr :: Ptr Device -> CString -> Ptr InAddr -> IO CInt

foreign import capi safe "tailscale.h ts_peer_ipv6_addr"
  ts_peer_ipv6_addr :: Ptr Device -> CString -> Ptr In6Addr -> IO CInt

foreign import capi safe "tailscale.h ts_load_key_file"
  ts_load_key_file :: CString -> CBool -> Ptr KeyState -> IO CInt

foreign import capi safe "tailscale.h ts_tcp_listen"
  ts_tcp_listen :: Ptr Device -> Ptr SockAddr -> IO (Ptr TcpListener)

foreign import capi safe "tailscale.h ts_tcp_accept"
  ts_tcp_accept :: Ptr TcpListener -> IO (Ptr TcpStream)

foreign import capi safe "tailscale.h ts_tcp_close_listener"
  ts_tcp_close_listener :: Ptr TcpListener -> IO ()

foreign import capi safe "tailscale.h ts_tcp_connect"
  ts_tcp_connect :: Ptr Device -> Ptr SockAddr -> IO (Ptr TcpStream)

foreign import capi safe "tailscale.h ts_tcp_send"
  ts_tcp_send :: Ptr TcpStream -> Ptr Word8 -> CUIntPtr -> IO CInt

foreign import capi safe "tailscale.h ts_tcp_recv"
  ts_tcp_recv :: Ptr TcpStream -> Ptr Word8 -> CUIntPtr -> IO CInt

foreign import capi safe "tailscale.h ts_tcp_close"
  ts_tcp_close :: Ptr TcpStream -> IO ()

foreign import capi safe "tailscale.h ts_udp_bind"
  ts_udp_bind :: Ptr Device -> Ptr SockAddr -> IO (Ptr UdpSocket)

foreign import capi safe "tailscale.h ts_udp_close"
  ts_udp_close :: Ptr UdpSocket -> IO ()

foreign import capi safe "tailscale.h ts_udp_sendto"
  ts_udp_sendto :: Ptr UdpSocket -> Ptr SockAddr -> Ptr Word8 -> CUIntPtr -> IO CInt

foreign import capi safe "tailscale.h ts_udp_recvfrom"
  ts_udp_recvfrom :: Ptr UdpSocket -> Ptr SockAddr -> Ptr Word8 -> CUIntPtr -> IO CInt

-- GHC doesn't support non-primitve returns (i.e. returning structs): you _must_ use an
-- outparam. Hence these functions (wrapped in @cbits/@).
--
-- These are `unsafe` because they are known not to block on the Rust side (the addresses
-- are just fields in Rust structs and these are getter methods).

foreign import capi unsafe "ts_haskell.h ts_haskell_tcp_listener_local_addr"
  ts_haskell_tcp_listener_local_addr :: Ptr TcpListener -> Ptr SockAddr -> IO ()

foreign import capi unsafe "ts_haskell.h ts_haskell_tcp_local_addr"
  ts_haskell_tcp_local_addr :: Ptr TcpStream -> Ptr SockAddr -> IO ()

foreign import capi unsafe "ts_haskell.h ts_haskell_tcp_remote_addr"
  ts_haskell_tcp_remote_addr :: Ptr TcpStream -> Ptr SockAddr -> IO ()

foreign import capi unsafe "ts_haskell.h ts_haskell_udp_local_addr"
  ts_haskell_udp_local_addr :: Ptr UdpSocket -> Ptr SockAddr -> IO ()
