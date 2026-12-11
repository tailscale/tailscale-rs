# ts_udp

Batched UDP sends for tailscale's direct underlay: UDP GSO (`UDP_SEGMENT`) and `sendmmsg` on
Linux, one `send_to` per datagram elsewhere. Many threads can send on one socket at once, each with
its own `Sender`. A full socket makes the sender wait and retry rather than drop.
