# Example: Hyper

> [!NOTE]
> See the top-level [Requirements section](../README.md#requirements) for pre-requisites.

An HTTP client which uses the Hyper legacy client to fetch a URL over the tailnet and prints the
response.

Requires `tailscale-rs` to be compiled with the `hyper` feature.

To test, run an HTTP server on a tailnet peer, e.g., the [axum example](../axum) or
`python3 -m http.server 8080` on your local machine, then run the example with that peer's name or
tailnet IP:

```sh
$ cargo run --example hyper --features hyper -- --auth-key $AUTH_KEY --key-file tsrs_keys.json http://<tailnet IP>:8080/
...
INFO hyper: received response status=200 OK
...
```

If you can't connect, verify the tailnet policy is configured to allow the example's tailnet IP
address access to the peer on the server's TCP port.
