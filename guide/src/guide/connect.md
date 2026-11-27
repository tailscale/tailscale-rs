# Connecting to a tailnet and authorization

TODO

- creating a Tailscale `Device`
  - required fields in `Config` with explanations (control_server_url, PersistState::default)
  - key file/config file or config struct, what happens if no config
  - connected to the tailnet, but not connected in the sense of a TCP socket to any other node
  - more on bind/listen/connect in the netstack.md
- Tailscale authorization (what an auth key is and how to get one), is_authorized method, AuthState, auth errors, authorization URLs
- Shutdown
