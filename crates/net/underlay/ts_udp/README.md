# ts_udp

Batched UDP I/O for tailscale's direct underlay.

- **Sends:** UDP GSO (`UDP_SEGMENT`) and `sendmmsg` on Linux, one `send_to` per datagram elsewhere.
  Many threads can send on one socket at once, each with its own `Sender`. A full socket makes the
  sender wait and retry rather than drop.
- **Receives:** `recvmmsg` with UDP GRO (`UDP_GRO`) on Linux, plain `recvmmsg` without GRO support,
  one `recv_from` per datagram elsewhere. Coalesced messages are split into datagrams that share
  the receive buffer instead of being copied.
