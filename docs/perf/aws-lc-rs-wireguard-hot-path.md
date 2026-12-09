# Using aws-lc-rs for the WireGuard data-plane AEAD

Status: implemented on `smmckay/aws-lc-aead`. The proposal below is kept as written, except for
the corrections in [Implementation notes](#implementation-notes).

## Implementation notes

Where the implementation differs from the proposal:

- **Dependency features.** The workspace entry is
  `aws-lc-rs = { version = "1.19", default-features = false, features = ["aws-lc-sys", "prebuilt-nasm"] }`.
  rustls enables `prebuilt-nasm`. Without it, building ts_tunnel on x86_64 Windows without rustls
  in the graph would need NASM installed. Inside this workspace, features unify, so nothing
  changes.
- **Decrypt uses `open_in_place_separate_tag`, not `open_in_place`.** In aws-lc-rs 1.19,
  `open_in_place` goes through `open_within`, which ends with
  `in_out.copy_within(0..ciphertext_len, 0)`, a memmove of the plaintext onto itself. Splitting
  off the tag avoids that. The cost is an explicit `len < 16` check, which maps to
  `DecryptError::Aead`, the same as RustCrypto's error for short inputs.
- **Nonce conversion** takes `Nonce` by value (`From<Nonce>`, with `Clone, Copy` derived), using
  `zerocopy::transmute!`, so the 12-byte size is checked at compile time.
- **Zeroization.** Verified in the AWS-LC sources vendored in aws-lc-sys 0.47: `EVP_AEAD_CTX_free`
  calls `OPENSSL_free`, which `OPENSSL_cleanse`s the whole allocation unless a custom allocator is
  installed. The ChaCha20-Poly1305 context keeps its 32-byte key inline in that allocation.
- **Testing.** Instead of a fixed known-answer vector, the tests cross-check against RustCrypto,
  which is still a ts_tunnel dependency through `macs.rs`. Packets from `BidiSession::encrypt`
  must be byte-identical to RustCrypto's output and must decrypt with RustCrypto. Packets built
  with RustCrypto must decrypt through `ReceiveSession` to exactly the plaintext. The tests cover
  payload sizes 0 to 8900 and counters including `0x0102030405060708` and
  `REJECT_AFTER_MESSAGES`. RFC 8439 §2.8.2 can't be pushed through the session, because its nonce
  prefix is non-zero and it uses AAD.
- **Benchmarks** already existed on `smmckay/perf` (`benches/session.rs`, including 8900 B
  payloads). The `raw_cipher` benches now call aws-lc-rs, the AEAD that `Endpoint` uses.

## Summary

Swap the ChaCha20-Poly1305 implementation used for WireGuard transport data messages in
`ts_tunnel` from RustCrypto's `chacha20poly1305` crate to `aws-lc-rs`. Local benchmarking showed
aws-lc-rs's ChaCha20-Poly1305 to be 2.5–3x faster.

The change is small and self-contained:

- **One source file** changes: `crates/net/protocol/ts_tunnel/src/session.rs`.
- **No public API changes.** `ts_noise::core::Session` keeps its current key type.
- **No new build requirements.** `aws-lc-rs` 1.19 / `aws-lc-sys` 0.47 are already in
  `Cargo.lock` through `ts_tls_util` → `tokio-rustls` → `rustls`, and through `russh`. AWS-LC
  already gets built for every target we ship.
- No wire-format changes. Both libraries implement RFC 8439 ChaCha20-Poly1305 with a 96-bit
  nonce and a 16-byte tag.

Estimated effort: about half a day of implementation and tests, plus benchmarking.

## Scope

### In scope

| Location | Use | Change |
|---|---|---|
| `ts_tunnel/src/session.rs` — `ReceiveSession::cipher` | Decrypt transport data | → `aws_lc_rs::aead::LessSafeKey` |
| `ts_tunnel/src/session.rs` — `BidiSession::send_cipher` | Encrypt transport data | → `aws_lc_rs::aead::LessSafeKey` |

### Out of scope (unchanged)

| Location | Why it stays |
|---|---|
| `ts_tunnel/src/macs.rs` (`XChaCha20Poly1305`) | aws-lc-rs has no XChaCha20-Poly1305. Cookie replies are a cold path. |
| `ts_noise/src/core.rs` (handshake AEAD) | Cold path, runs once per handshake. Moving it would change the `ZeroizeOnDrop` guarantees documented there (see [Follow-ups](#follow-ups)). |
| `ts_control_noise/src/codec.rs` | Control-plane traffic, not the WireGuard hot path. Easy to migrate later the same way (see [Follow-ups](#follow-ups)). |
| `crypto_box` users (disco, DERP, `ts_keys`, `ts_packet`) | NaCl box (XSalsa20-Poly1305). AWS-LC has no Salsa20. |

As a result, the `chacha20poly1305` and `aead` dependencies of `ts_tunnel` stay, but only for
`macs.rs`.

## Changes

### 1. Dependencies

Root `Cargo.toml`, `[workspace.dependencies]`:

```toml
aws-lc-rs = { version = "1.19", default-features = false, features = ["aws-lc-sys"] }
```

`crates/net/protocol/ts_tunnel/Cargo.toml`, `[dependencies]`:

```toml
aws-lc-rs.workspace = true
```

`aws_lc_rs::aead` isn't feature-gated. Cargo's feature unification with `rustls`'s usage means
this still builds a single copy of AWS-LC. Check with `cargo tree -d -i aws-lc-sys` that only
one version shows up.

`cargo deny`: no new licenses, because the crates are already in the graph.

### 2. Key construction

`SessionKey` stays `chacha20poly1305::Key` (`GenericArray<u8, U32>`), the type `ts_noise`
produces. We only need its bytes:

```rust
use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, UnboundKey};

fn new_cipher(key: &SessionKey) -> LessSafeKey {
    // UnboundKey::new only fails if the key length is wrong for the algorithm; SessionKey is
    // statically 32 bytes.
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key.as_slice()).unwrap())
}
```

This replaces the three `ChaCha20Poly1305::new(&key)` calls (`session.rs:166`, `:277`, `:301`).
Field types change from `ChaCha20Poly1305` to `LessSafeKey`.

`LessSafeKey` is `Send + Sync` (`aws-lc-rs/src/aead/aead_ctx.rs:60-61`), so
`BidiSession::encrypt(&self, …)` keeps working from shared references.

### 3. Nonce conversion

The existing `Nonce` struct (`session.rs:85-112`) is a 12-byte `#[repr(C)]` zerocopy type
(`[0u32; LE u64 counter]`), which is exactly the WireGuard nonce layout. Replace the
`AsRef<chacha20poly1305::Nonce>` impl with an infallible conversion:

```rust
impl From<&Nonce> for aws_lc_rs::aead::Nonce {
    fn from(n: &Nonce) -> Self {
        let bytes: [u8; aws_lc_rs::aead::NONCE_LEN] = zerocopy::transmute!(*n);
        aws_lc_rs::aead::Nonce::assume_unique_for_key(bytes)
    }
}
```

(`Nonce` would need `Clone, Copy` for the transmute. Alternatively, copy `n.as_bytes()` into a
`[u8; 12]`.)

`aws_lc_rs::aead::Nonce` is consumed by value on every call, and it's 12 bytes on the stack.

### 4. Encrypt (`BidiSession::encrypt`, `session.rs:315-319`)

Today `encrypt_in_place` uses `PacketMut`'s `aead::Buffer` impl to append the tag.
aws-lc-rs's `seal_in_place_append_tag` needs `Extend<&u8>` instead, which `PacketMut` doesn't
implement. Use the separate-tag variant and append the tag ourselves:

```rust
let tag = self
    .send_cipher
    .seal_in_place_separate_tag((&nonce).into(), Aad::empty(), packet.as_mut())
    // Only fails for inputs longer than the algorithm's max (~256 GiB).
    .unwrap();
packet.extend_from_slice(tag.as_ref());
```

The memory behaviour matches today's: RustCrypto's `encrypt_in_place` also calls
`extend_from_slice` for the tag, so any tailroom or reallocation behaviour is unchanged.

(Alternative: add `impl<'a> Extend<&'a u8> for PacketMut` in `ts_packet` and use
`seal_in_place_append_tag`. That touches another crate for no real gain.)

### 5. Decrypt (`ReceiveSession::decrypt_one`, `session.rs:221-233`)

RustCrypto's `decrypt_in_place` truncates the tag off the buffer. aws-lc-rs's `open_in_place`
instead returns the plaintext sub-slice and leaves the buffer length alone, so truncate
explicitly:

```rust
let nonce = Nonce::from(header.nonce);
pkt.truncate_front(size_of_val(header));

match self.cipher.open_in_place((&nonce).into(), Aad::empty(), pkt.as_mut()) {
    Ok(plaintext) => {
        let len = plaintext.len();
        pkt.truncate(len);
        self.window.set(counter);
        true
    }
    Err(e) => {
        tracing::error!(err = %e, "decryption failed");
        false
    }
}
```

**Getting this wrong is the main correctness risk in this change.** If the `truncate` is left
out, every decrypted packet has 16 bytes of garbage on the end. The existing round-trip tests
should catch it, and the known-answer test below definitely will.

Inputs shorter than the 16-byte tag return `Err(Unspecified)`, the same as RustCrypto's error
path. `Unspecified` implements `Display`, so the log line compiles unchanged. It was already
uninformative and still is.

### 6. Imports

In `session.rs`, remove `use aead::AeadInPlace;` and `use chacha20poly1305::{ChaCha20Poly1305, KeyInit};`.
`chacha20poly1305::Key` stays as the `SessionKey` alias.

## Zeroization

- **Cipher state.** RustCrypto's `ChaCha20Poly1305` is `ZeroizeOnDrop`. aws-lc-rs keeps the key
  schedule in a C-allocated `EVP_AEAD_CTX`, which is freed through `EVP_AEAD_CTX_free`, and
  AWS-LC cleanses memory on free (`aws-lc-rs/src/ptr.rs:222`). Expired sessions still have their
  key material wiped, but the guarantee now comes from AWS-LC, not the type system.
  `ts_tunnel` has no compile-time `ZeroizeOnDrop` assertion for its ciphers today (the
  `test_zeroize` in `ts_noise` covers only the handshake types), so no test breaks. Add a
  comment on the `cipher` / `send_cipher` fields recording where the guarantee comes from.
- **Pre-existing gap, not introduced by this change.** `SessionKey` (`GenericArray<u8, U32>`)
  is passed by value into `ReceiveSession::new` and dropped *without* zeroization, both before
  and after this change. `ts_noise::core::Session` isn't `ZeroizeOnDrop` either. This is worth
  fixing separately, for example by wrapping the `Session` key fields in `zeroize::Zeroizing`
  (which breaks `ts_noise`'s API), or by explicitly zeroizing the key in `ReceiveSession::new`
  and `BidiSession::new_*` after building the cipher.

## Testing

Existing coverage that exercises the new code:

- `ts_tunnel::handshake::tests::test_handshake`: full handshake plus bidirectional
  `encrypt`/`decrypt` round-trip.
- `ts_tunnel::session::tests::*`: session lifecycle and nonce limits.
- The `ts_tunnel` `handshake` example.

New tests to add in `session.rs`:

1. **Known-answer test.** Encrypt a fixed plaintext with a fixed key and counter, and assert the
   exact ciphertext and tag bytes. Generate the expected bytes with the *current* RustCrypto
   implementation before switching (or from RFC 8439 §2.8.2 with an empty AAD and the WireGuard
   nonce layout). This proves the wire output is identical.
2. **Decrypt truncation.** After `decrypt`, assert `pkt.len() == plaintext.len()` and that the
   contents match exactly. This guards against the risk in step 5.
3. **Tamper rejection.** Flip a bit in the ciphertext and then in the tag, and assert `decrypt`
   drops the packet and doesn't advance the replay window.
4. **Short packet.** A transport header followed by fewer than 16 bytes is rejected without
   panicking.

Interop: run the `handshake` example or an end-to-end `tailscale` integration test against a Go
`tailscaled` peer to confirm real traffic flows.

## Benchmarking

`ts_tunnel` has no benches yet. Add `crates/net/protocol/ts_tunnel/benches/session.rs` using
`divan` (already a workspace dependency, used by `ts_bart` and `ts_actor`):

- Use `BidiSession::encrypt` / `decrypt` on batches of `PacketMut`, not raw AEAD calls, so the
  numbers include header handling and `PacketMut` growth.
- Payload sizes: 64, 512, 1280, 1420 bytes (typical WireGuard MTU payload). The speedup at
  small sizes is the main thing to confirm.
- Batch sizes: 1 and 64.
- Run on x86_64 (AVX2 and AVX-512 if available) and aarch64, and record the before/after numbers
  in the PR.

## Rollout

1. Land the known-answer test against the current RustCrypto implementation first, so the
   swap PR has to pass an unchanged test.
2. Land the bench, also against RustCrypto, to get a baseline.
3. Swap to aws-lc-rs in `session.rs`, and include the bench numbers in the PR.
4. CHANGELOG: there's no user-facing API change. A short "Performance: WireGuard data-plane
   encryption now uses aws-lc-rs" line under `Unreleased` is optional.

## Follow-ups

- **`ts_control_noise/src/codec.rs`.** Same pattern: `encrypt_in_place_detached` →
  `seal_in_place_separate_tag`, `decrypt_in_place_detached` → `open_in_place_separate_tag`.
  Not WireGuard, but it carries all control-plane traffic.
- **`ts_noise` handshake AEAD.** Possible, but the `test_zeroize` assertion
  (`core.rs:247-262`) and the `StateWithAead` field comment would need to change to rely on
  AWS-LC's free-time cleansing. Low value, since handshakes are rare.
- **`Session` key zeroization.** See [Zeroization](#zeroization).
- **Removing `chacha20poly1305` completely.** You'd need an XChaCha20-Poly1305 wrapper over
  `aws-lc-sys`'s `EVP_aead_xchacha20_poly1305` for `macs.rs`. `aead` would still remain through
  `crypto_box`.
