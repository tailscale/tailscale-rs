# `ts_haskell`

Experimental Haskell bindings for `tailscale-rs` using [`ts_ffi`](../ts_ffi).

The crate is/will be known as `tailscale` on hackage, but this would be confusing
inside this repo, hence the name mismatch.

**Status**: these bindings were built as a hack week project and, while functional, 
are not stable yet or ready to be published to Hackage.

## Build

Builds just with modern cabal (stack isn't required). This is a `Hooks` build
which automatically compiles `ts_ffi` and includes the relevant files. In local
dev (capturing `cabal.project`), this grabs the local `ts_ffi`. On hackage (or
in any `sdist`), the Rust source is not part of the distribution, but the
`SetupHooks.hs` generates a dummy crate which depends upon `ts_ffi` from
crates.io at a specific pinned verison, then compiles it. As a result, the user
has to have `cargo` installed to build this package.

The dev build also includes `ts-haskell-dev-watch`, a Cabal project in the root
which includes all of the rust source in the repo. This lets Cabal detect when
the Rust has changed to trigger a recompile (otherwise it only looks at the Haskell
in this directory and reports up-to-date if nothing has changed).

## Example

```console
$ cd crates/bindings/ts_haskell
$ TS_AUTH_KEY=tskey-auth-... cabal run
# starts http server -- browse to $IP:8080
```

## Running tests

```console
# minimal, non-network tests
$ cabal test

# actually talk to the control server on the network
$ cabal test --test-options="--net-tests --auth-key=$TS_AUTH_KEY"

# overiding the control server url
$ cabal test --test-options="--net-tests --auth-key=$TS_AUTH_KEY --control-server=$TS_CONTROL_URL"
```

## Notable limitations

As noted in a few places in the source code, the FFI layer uses the Haskell `safe`
keyword for blocking functions, which means that the calling thread essentially 
releases its lock on the Haskell runtime for the duration of the call. This has
the drawback that if the main thread is blocking on an FFI call Haskell signal
handlers have to block until the FFI function returns, so ^C, SIGTERM, etc. will
just hang.

You can work around this for the moment by running `ts_haskell` code inside
`forkIO` -- in the future we intend to mitigate this by providing a [non-blocking API
for `ts_ffi`](https://github.com/tailscale/tailscale-rs/issues/553).
