# Changelog

## edmorbox 0.1.0

Continues ecies-ed25519-morus 0.3.0 under a new name.

- Crate renamed: `ecies_ed25519_morus` → `edmorbox`; the API is unchanged.
- `KDF_CONTEXT` is `"edmorbox 2026-12-11 MORUS-1280-128 sealing key"`, so ciphertexts do not interoperate with ecies-ed25519-morus.
- `comparison/`: benchmark against AEGIS, AES-GCM and ChaCha20-Poly1305.

## ecies-ed25519-morus

### 0.3.1

Deprecated: the crate continues as [`edmorbox`](https://crates.io/crates/edmorbox). No code changes.

### 0.3.0

Breaking: ciphertexts from 0.2.x do not decrypt with 0.3.0, and the reverse.

#### Security

- Key agreement multiplies by the clamped scalar (`mul_clamped`). 0.2.x reduced the clamped scalar mod ℓ first; that kept the torsion component of a mixed-order peer key in the shared secret, leaking 3 bits of the local secret scalar to whoever supplied that key.
- Small-order peer keys are rejected with `Error::WeakPublicKey`.
- The KDF binds both public keys: `derive_key(KDF_CONTEXT, sender ‖ receiver ‖ shared)`. Keys are per direction, so a message cannot be reflected back to its sender.
- Tags are compared in constant time (`subtle`). MORUS state, key-agreement secrets and KDF state are zeroized after use.

#### Added

- `SealingKey` / `OpeningKey`: agree once, then seal or open many messages without a scalar multiplication each.
- `morus::Morus::{encrypt_to, decrypt_to}`: out-of-place encryption and decryption.
- `alloc` and `serde` features.
- Re-exports of `ed25519_dalek` and `rand_core`.

#### Changed

- ed25519-dalek 3, rand_core 0.10; edition 2024, MSRV 1.85.
- The RNG bound is `rand_core::TryCryptoRng + ?Sized`; `getrandom::SysRng` and `rand_core::UnwrapErr(getrandom::SysRng)` both work.
- `Error` is `#[non_exhaustive]` and implements `PartialEq`/`Eq`. `EdwardsPointDecompressionFailure` is replaced by `WeakPublicKey`.
- `DecryptionMaterials` (de)serialization requires the `serde` feature.
- On `InvalidTag` the output buffer is zeroed (0.2.x filled it with `0xaa`).
- `no_std` builds work: `rand_core` no longer pulls in `getrandom` and `serde` with `std`.
- MORUS throughput +18% (1.13 → 1.34 GiB/s on the benchmark host); one-shot sealing 65 → 53 µs at 32 B.

#### Migration

| 0.2.x | 0.3.0 |
|---|---|
| `rand_core::OsRng` | `getrandom::SysRng`, or `rand_core::UnwrapErr(getrandom::SysRng)` for `SigningKey::generate` |
| ed25519-dalek 2 keys | ed25519-dalek 3 keys (byte encodings unchanged) |
| `serde` always on | `features = ["serde"]` |
| repeated `encrypt_into` to one receiver | `SealingKey::new` once, then `seal_into` |
