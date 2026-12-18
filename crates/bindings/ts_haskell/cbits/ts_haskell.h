/**
 * GHC doesn't support non-primitive (e.g. struct) returns and requires outparams instead.
 * Hence the rewrapping here.
 */
#ifndef TS_HASKELL_H
#define TS_HASKELL_H

#include "tailscale.h"

void ts_haskell_tcp_listener_local_addr(const struct ts_tcp_listener *l, struct ts_sockaddr *out);
void ts_haskell_tcp_local_addr(const struct ts_tcp_stream *s, struct ts_sockaddr *out);
void ts_haskell_tcp_remote_addr(const struct ts_tcp_stream *s, struct ts_sockaddr *out);
void ts_haskell_udp_local_addr(const struct ts_udp_socket *s, struct ts_sockaddr *out);

#endif
