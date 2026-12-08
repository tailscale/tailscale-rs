#include "ts_haskell.h"

void ts_haskell_tcp_listener_local_addr(const struct ts_tcp_listener *l, struct ts_sockaddr *out) {
    *out = ts_tcp_listener_local_addr(l);
}

void ts_haskell_tcp_local_addr(const struct ts_tcp_stream *s, struct ts_sockaddr *out) {
    *out = ts_tcp_local_addr(s);
}

void ts_haskell_tcp_remote_addr(const struct ts_tcp_stream *s, struct ts_sockaddr *out) {
    *out = ts_tcp_remote_addr(s);
}

void ts_haskell_udp_local_addr(const struct ts_udp_socket *s, struct ts_sockaddr *out) {
    *out = ts_udp_local_addr(s);
}
