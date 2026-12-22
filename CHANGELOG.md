# Changelog

Record breaking or significant changes here. All dates are UTC.

## Unreleased - January 2027

Put changes for the upcoming release here!

## [0.8.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.8.1) - 2026-12-22

- Fixed: created the `ts_kv_store_kameo` crate that prevented publishing `0.8.0` to crates.io.
- Fixed: updated erlef/setup-beam action that prevented publishing `0.8.0` to hex.pm.

## [0.8.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.8.0) - 2026-12-22

- **Breaking** (Rust API): key state files' permissions are restricted to 0600 on unix and a
  comparable ACL on Windows. Existing files' permissions will be changed on access; if this fails
  but we're nonetheless able to read the file, a warning is emitted which will become a hard error
  in a future
  release. [#493](https://github.com/tailscale/tailscale-rs/pull/493), [#504](https://github.com/tailscale/tailscale-rs/pull/504)
- **Breaking** (Rust API): `Device` can now be cloned. The semantics and return type of `Device::shutdown`
  have changed, and a `force_shutdown` method has been added. The `ssh` module now uses `Device` rather than
  `Arc<Device>`. [#545](https://github.com/tailscale/tailscale-rs/pull/545)
- Added (ts_netstack_smoltcp): support for explicitly half-closing and aborting TCP
  streams. [#525](https://github.com/tailscale/tailscale-rs/pull/525)
- Added (ts_ffi): `ts_is_authorized` exposes support for
  `Device::is_authorized`. [#573](https://github.com/tailscale/tailscale-rs/pull/573)
- Fixed (ts_ffi): `ts_sockaddr_set_port` now sets the port; it previously assigned to a copy of the
  address and left the argument unchanged. [#571](https://github.com/tailscale/tailscale-rs/pull/571)
- Fixed (ts_runtime): UDP sockets for direct connections now reuse the existing receive buffer rather than
  allocating a 64K buffer for each packet. Thanks to @leojrfs for the
  report! [#491](https://github.com/tailscale/tailscale-rs/pull/491)
- Changed (ts_tunnel): `aws-lc-rs` is now used for ChaCha20-Poly1305 encryption for better performance on
  ARM devices. [#560](https://github.com/tailscale/tailscale-rs/pull/560)
- Changed (ts_ffi): tracing is now disabled by default, and you must call `ts_init_tracing` to
  enable it. [#574](https://github.com/tailscale/tailscale-rs/pull/574)

## [0.7.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.7.1) - 2026-11-06

- Changed (ts_netstack_smoltcp): reverts change to cubic congestion control in smoltcp, which requires `std` for a few
  math functions, preventing publishing to crates.io.

## [0.7.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.7.0) - 2026-11-06

- Changed (all): tidied up the repo root by grouping crates into category-specific directories and consolidating some
  crates. [#425](https://github.com/tailscale/tailscale-rs/pull/425), [#426](https://github.com/tailscale/tailscale-rs/pull/426), [#429](https://github.com/tailscale/tailscale-rs/pull/429)
- Changed (ts_netstack_smoltcp): enabled cubic congestion control on TCP streams by default.
  [#438](https://github.com/tailscale/tailscale-rs/pull/438)
- Changed (ts_netmon): only export PlatformMon on supported platforms. Thanks to @YisHub for the report!
  [#467](https://github.com/tailscale/tailscale-rs/pull/467)
- Fixed (ts_netstack_smoltcp): accept TCP sockets in the half-closed state rather than dropping/closing them. Thanks to
  @kasper0406 for the report! [#475](https://github.com/tailscale/tailscale-rs/pull/475)
- Fixed (ts_python): passing both `keys` and a key file no longer generates and saves a new set of
  keys before saving the `keys` argument. [#472](https://github.com/tailscale/tailscale-rs/pull/472)
- Fixed (Rust API): return an error from `is_authorized` when the user's auth key is rejected by
  the control server. Resolves crashes and panics that would otherwise occur in this case.
  [#440](https://github.com/tailscale/tailscale-rs/pull/440)
- Fixed (ts_netstack_smoltcp): netstack futures now (configurably) cancel on drop, preventing futures like UDP recv
  from silently eating queued datagrams after cancellation. Thanks to @kasper0406 for the report!
  [#466](https://github.com/tailscale/tailscale-rs/pull/466)
- Fixed (ts_control_serde): Unicode escapes in `ResolverAddr` are now properly handled, which allows deserialization of
  DoH/DoT/etc URLs for NextDNS users with per-device configuration profiles. Thanks to @a1ecbr0wn for the report!
  [#418](https://github.com/tailscale/tailscale-rs/pull/418)

## [0.6.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.6.1) - 2026-09-17

- Fixed: a Trusted Publisher issue with the `ts_future_util` crate that prevented publishing `0.6.0` to crates.io.

## [0.6.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.6.0) - 2026-09-17

- **Security** (ts_tunnel): we've completed a third-party security audit of the cryptography in ts_tunnel, and this
  release remediates all security-relevant findings. A number of low-priority findings and "things to think about" are
  open in [GitHub Issues](https://github.com/tailscale/tailscale-rs/issues/162), but aren't security-relevant at the
  moment; as such, we're comfortable recommending `tailscale-rs` from a security perspective. We've removed the README
  security caveats and env var requirement (see below).
- **Breaking** (Rust API): changed the key types of `tailscale::keys::PersistState` to new "exportable" keys. This
  should require no changes to code if you're just serializing/deserializing `PersistStates` without touching the
  contents.
- **Breaking** (Rust API): removed support for the "old" stored key format. State files produced by v0.2 and that
  have not been loaded by a more recent version (up to v0.5 inclusive) will no longer load.
- **Breaking** (ts_keys): removed a number of methods and trait impls from key types, to make it harder to accidentally
  leak private keys through serialization and type-erasing conversions. In code that requires the ability to serialize
  private keys (e.g. state storage), a new `Export` wrapper type and corresponding `export()` methods on private and
  pair types allow code to explicitly opt into serializability.
- Changed (Rust API, lang bindings): the `TS_RS_EXPERIMENT` environment variable is no longer required to use the
  library. The library logs a warning during initialization, as a reminder that it's still work-in-progress software.
- Changed (ts_runtime): the overlay netstack is now configured with 64KiB TCP rx/tx buffers (up from 16KiB) and a deeper
  command channel queue, improving throughput for file downloads.
- Added (ts_netmon): support for macOS. This brings macOS support for direct peer-to-peer connections to parity with
  Linux and Windows. [#396](https://github.com/tailscale/tailscale-rs/pull/396)
- Fixed (ts_control_serde): `DerpMap::omit_default_regions` is now correctly deserialized from the control plane. Thanks
  to @valkum for the report! [#416](https://github.com/tailscale/tailscale-rs/pull/416)
- Updated MSRV to 1.97.

## [0.5.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.5.0) - 2026-08-14

- **Breaking** (Rust API, lang bindings, ts_control): Support for `ephemeral`
  config option. This was previously effectively hardcoded to `true`, the default is now `false` (tailscale-rs nodes are
  _not_ ephemeral unless you explicitly configure them to be).
  [#292](https://github.com/tailscale/tailscale-rs/pull/292).
- **Security** (C bindings): Don't log private keys in `ts_load_key_file`. Previously loaded keys were logged at INFO
  priority. These logs aren't persisted or streamed anywhere by default, so this is only a concern in non-default
  configurations. Users of the C bindings who persisted logs should provision new nodes with fresh keys and invalidate
  existing credentials.
- **Security** (ts_netmon, Windows): Fix use-after-free in Windows network monitoring code. During client shutdown,
  there is a short window in which network change notifications could fire with an already freed context pointer.
- **Security** (ts_control_serde): don't print authkeys when logging `RegistrationRequest`s. Previously when TRACE level
  logging was enabled, the client printed the authkey as part of logging the serialized registration request.
- **Security** (ts_keys): remove Debug/Display implementation for private keys to avoid inadvertent logging via
  Debug/Display impls of structs that carry private keys. Private keys now `Debug`-format themselves as `[redacted]` and
  do not have a `Display` impl. Private keys continue to have serde implementations for serializing to/from disk.
- **Security** (ts_elixir): don't print fields of the Keystate struct when inspected. Previously a GenServer crash would
  print the keystate in logs.
- **Security** (ts_tunnel): fix DoS in handshake logic, where an attacker could force handshakes to fail by racing an
  invalid response to the initiator. (#334)
- Fixed (ts_keys): Return an error when parsing a key string with invalid hex digits, rather than panic.
- Fixed (ts_tunnel): adjust session rotation logic to match the spec (#286)
- Fixed (ts_tunnel): don't yield empty decrypted keepalive packets to the caller (#287)

## [0.4.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.4.0) - 2026-07-08

- Added (Rust API): Experimental support for user-defined tailnet SSH servers using
  [`russh`](https://docs.rs/russh/latest/russh/) and (optionally)
  [`ratatui`](https://docs.rs/ratatui/latest/ratatui/).
  [#178](https://github.com/tailscale/tailscale-rs/pull/178).
- Added (ts_netmon): Monitor network interface changes across Linux and Windows (macOS coming in a future release).
  [#214](https://github.com/tailscale/tailscale-rs/pull/214).
- Added (ts_kv_store): Transactional KV store for future use by multiple components (peer tracker, control client,
  etc.).
  [#208](https://github.com/tailscale/tailscale-rs/pull/208).
  [#223](https://github.com/tailscale/tailscale-rs/pull/223).
  [#228](https://github.com/tailscale/tailscale-rs/pull/228).
  [#241](https://github.com/tailscale/tailscale-rs/pull/241).
  [#252](https://github.com/tailscale/tailscale-rs/pull/252).
  [#263](https://github.com/tailscale/tailscale-rs/pull/263).
  [#265](https://github.com/tailscale/tailscale-rs/pull/265).
- Added (ts_control*, ts_derp, ts_runtime): Handling of various peer change messages from the control plane.
  [#185](https://github.com/tailscale/tailscale-rs/pull/185).
  [#248](https://github.com/tailscale/tailscale-rs/pull/248).
- Added (ts_runtime): STUN protocol support and periodic STUN checks.
  [#234](https://github.com/tailscale/tailscale-rs/pull/234).
  [#244](https://github.com/tailscale/tailscale-rs/pull/244).
- Added (ts_tunnel): Cleanup of expired sessions that no longer receive traffic.
  [#264](https://github.com/tailscale/tailscale-rs/pull/264).
- Added (ts_python): Type stubs for the `tailscale-py` package, along with minor improvements to documentation.
  [#211](https://github.com/tailscale/tailscale-rs/pull/211).
  [#247](https://github.com/tailscale/tailscale-rs/pull/247).
- Fixed (ts_keys, ts_noise): Private key types are properly zeroized on drop and are now passed by reference rather than
  Copy.
  [#221](https://github.com/tailscale/tailscale-rs/pull/221).
  [#245](https://github.com/tailscale/tailscale-rs/pull/245).
  [#249](https://github.com/tailscale/tailscale-rs/pull/249).
  [#251](https://github.com/tailscale/tailscale-rs/pull/251).
- Fixed (ts_packetfilter_serde): `IpRange::Wildcard.iter_prefixes()` now covers the full `::/0`
  IPv6 address space. Thanks to @immanuwell for the report!
  [#212](https://github.com/tailscale/tailscale-rs/pull/212).
- Fixed (ts_netstack_smoltcp{_core}): Overlay network stack now returns an error on IP version mismatch between
  local/remote endpoints instead of panicking.
  [#213](https://github.com/tailscale/tailscale-rs/pull/213).
- Fixed (ts_netstack_smoltcp_core): TCP accept loop now correctly handles CLOSE_WAIT transitions and half-open sockets
  that transition back to the LISTEN state.
  [#200](https://github.com/tailscale/tailscale-rs/pull/200).
  [#239](https://github.com/tailscale/tailscale-rs/pull/239).
- Fixed (ts_runtime): DERP connectivity is now re-established after a control client reconnect.
  [#242](https://github.com/tailscale/tailscale-rs/pull/242).

## [0.3.3](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.3) - 2026-05-20

- Fixed: don't generate `tailscale.h` on publish.
  [#196](https://github.com/tailscale/tailscale-rs/pull/196).
- Fixed: Elixir CI/CD publishing infrastructure.
  [#197](https://github.com/tailscale/tailscale-rs/pull/197).

## [0.3.2](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.2) - 2026-05-20

Partial release; this version is tagged and published to PyPI, but was not published to crates.io or hex.pm.

- Fixed: removed `std` dependency from `ts_netstack_smoltcp_core`.
  [#194](https://github.com/tailscale/tailscale-rs/pull/194).

## [0.3.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.1) - 2026-05-20

Partial release; this version is tagged and published to PyPI, but was not published to crates.io or hex.pm.

- Fixed: Python CI/CD publishing infrastructure.
  [#191](https://github.com/tailscale/tailscale-rs/pull/191).
- Fixed: Rust CI/CD publishing infrastructure.
  [#193](https://github.com/tailscale/tailscale-rs/pull/193).

## [0.3.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.0) - 2026-05-19

Internal release; this version is tagged, but was not published to any package repositories.

- **Breaking** (Rust API): exports `config`, `netstack`, and `keys` modules and moves some functionality from the crate
  root to these modules. Replaces `load_key_file` with `Config::default_with_key_file`. Exports a few more types so
  fewer users will have to depend on internal crates.
  [#105](https://github.com/tailscale/tailscale-rs/pull/105).
- **Breaking** (Rust API, ts_netstack_smoltcp, ts_control): errors have been refactored, some minor changes to APIs
  around errors.
  [#154](https://github.com/tailscale/tailscale-rs/pull/154).
- Added (Rust API): load configuration options from environment variables. Adds `config::auth_key_from_env`
  and `config::Config::default_from_env`.
  [#97](https://github.com/tailscale/tailscale-rs/pull/97).
- Added (Rust API, Python, Elixir): `Device::self_node`.
  [#147](https://github.com/tailscale/tailscale-rs/pull/147).
- Added (Python and Elixir bindings): optional configuration parameters.
  [#140](https://github.com/tailscale/tailscale-rs/pull/140)
  and [#148](https://github.com/tailscale/tailscale-rs/pull/148).
- Fixed (ts_netstack_smoltcp): big improvement to TCP accept performance.
  [#141](https://github.com/tailscale/tailscale-rs/pull/141).
- Updated MSRV to 1.94.1.
  [#181](https://github.com/tailscale/tailscale-rs/pull/181).

## [0.2.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.2.0) - 2026-04-15

Initial public release.

## 0.1.0

Hello, world!
