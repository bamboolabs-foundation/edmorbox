# EdMorBox

[![crates.io](https://img.shields.io/crates/v/edmorbox?logo=rust)](https://crates.io/crates/edmorbox)
[![docs.rs](https://img.shields.io/docsrs/edmorbox?logo=docs.rs)](https://docs.rs/edmorbox)
[![CI](https://github.com/bamboolabs-foundation/edmorbox/actions/workflows/ci.yml/badge.svg)](https://github.com/bamboolabs-foundation/edmorbox/actions/workflows/ci.yml)
[![downloads](https://img.shields.io/crates/d/edmorbox)](https://crates.io/crates/edmorbox)
[![license](https://img.shields.io/crates/l/edmorbox)](https://github.com/bamboolabs-foundation/edmorbox/blob/main/LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.85-blue?logo=rust)](https://github.com/bamboolabs-foundation/edmorbox/blob/main/Cargo.toml)
[![no_std](https://img.shields.io/badge/no__std-compatible-success)](#features)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success)](https://github.com/rust-secure-code/safety-dance/)

**Ed**25519 + **Mor**US + crypto_**box**: authenticated public-key encryption between two Ed25519 key pairs, in safe Rust with no SIMD intrinsics, assembly or C.

> **⚠️ Experimental.** No security audit has been done, and none is planned. Read [Security](#security) first.

Formerly [`ecies-ed25519-morus`](https://crates.io/crates/ecies-ed25519-morus); see [Migrating](#migrating-from-ecies-ed25519-morus).

## What it is, and is not

EdMorBox is a static-static box in the style of NaCl's [`crypto_box`](https://nacl.cr.yp.to/box.html): the sender's long-term key and the receiver's long-term key agree on a key for that direction, and each message is sealed with it.

- **Use it when** both parties already hold Ed25519 identities, the receiver must know who sent a message, and you want pure safe Rust that also runs on `no_std` and wasm.
- **Do not use it when** you need forward secrecy, sender anonymity, a standard, or audited code. [HPKE (RFC 9180)](https://www.rfc-editor.org/rfc/rfc9180) in auth mode covers the same ground with a standard and a per-message ephemeral key.
- **It is not ECIES**: ECIES uses a fresh ephemeral sender key per message; EdMorBox does not.

## Install

```bash
cargo add edmorbox
cargo add getrandom --features sys_rng
```

`getrandom` supplies OS randomness for keys and nonces; any [`rand_core`](https://docs.rs/rand_core/0.10) `TryCryptoRng` works.

## Usage

Several messages to the same receiver: agree on the key once.

```rust
use edmorbox::{OpeningKey, SealingKey, SigningKey, rand_core::UnwrapErr};

fn main() -> Result<(), edmorbox::Error> {
    let mut rng = UnwrapErr(getrandom::SysRng);
    let alice = SigningKey::generate(&mut rng);
    let bob = SigningKey::generate(&mut rng);

    let to_bob = SealingKey::new(&alice, &bob.verifying_key())?;
    let message = b"meet at noon";
    let mut ciphertext = vec![0; message.len()];
    let materials = to_bob.seal_into(&mut rng, b"header", message, &mut ciphertext)?;

    let from_alice = OpeningKey::new(&bob, &alice.verifying_key())?;
    let mut opened = vec![0; ciphertext.len()];
    from_alice.open_into(&materials, b"header", &ciphertext, &mut opened)?;
    assert_eq!(opened, message);
    Ok(())
}
```

One message: the one-shot functions agree on the key on every call.

```rust
use edmorbox::{SigningKey, decrypt_into, encrypt_into, rand_core::UnwrapErr};

fn main() -> Result<(), edmorbox::Error> {
    let mut rng = UnwrapErr(getrandom::SysRng);
    let alice = SigningKey::generate(&mut rng);
    let bob = SigningKey::generate(&mut rng);

    let message = b"one-off";
    let mut ciphertext = vec![0; message.len()];
    let materials = encrypt_into(&mut rng, &alice, &bob.verifying_key(), b"", message, &mut ciphertext)?;

    let mut opened = vec![0; ciphertext.len()];
    decrypt_into(&materials, &bob, &alice.verifying_key(), b"", &ciphertext, &mut opened)?;
    assert_eq!(opened, message);
    Ok(())
}
```

## How it works

```mermaid
sequenceDiagram
    participant A as Sender a, A = a·G
    participant B as Receiver b, B = b·G
    Note over A: SealingKey::new(a, B)<br/>S = clamp(a)·B<br/>k = KDF(A ‖ B ‖ S)
    A->>A: nonce ← RNG<br/>ct, tag = MORUS(k, nonce, ad, msg)
    A->>B: nonce ‖ tag ‖ ct (ad known to both)
    Note over B: OpeningKey::new(b, A)<br/>S = clamp(b)·A<br/>k = KDF(A ‖ B ‖ S)
    B->>B: msg = MORUS⁻¹(k, nonce, ad, ct), or InvalidTag
```

| Step | Definition |
|---|---|
| Peer check | reject a peer key of small order (`Error::WeakPublicKey`) |
| Shared point `S` | `clamp(SHA-512(secret)[..32]) · peer`, compressed to 32 bytes; the clamp's factor 8 clears torsion |
| Key `k` | first 16 bytes of `BLAKE3::derive_key("edmorbox 2026-12-11 MORUS-1280-128 sealing key", A ‖ B ‖ S)`; `A` is always the sender, so each direction has its own key |
| Nonce | 16 random bytes per message |
| Output | `DecryptionMaterials { nonce: 16 B, tag: 16 B }` and a ciphertext as long as the message; framing is up to the caller |

## Why MORUS

The goal was the fastest authenticated cipher in safe Rust, without SIMD intrinsics, assembly or C. Against that goal MORUS wins on large messages. Once hardware AES and C or assembly are allowed, AEGIS wins outright.

Seal throughput and latency, measured with [`comparison/`](https://github.com/bamboolabs-foundation/edmorbox/tree/main/comparison):
- Intel Xeon Platinum 8176 (AES-NI, no VAES), rustc 1.100.1, LTO;
- in-place sealing with a detached tag and 16 B of associated data;
- two builds: the portable x86-64 baseline and `-C target-cpu=native`.

| Cipher (implementation) | Code | Seal 1 MiB, GiB/s (base / native) | Seal 64 B, ns (base / native) |
|---|---|---:|---:|
| **MORUS-1280-128 (edmorbox)** | safe Rust, no intrinsics | **1.39 / 1.54** | 512 / 478 |
| ChaCha20-Poly1305 (RustCrypto) | Rust + SIMD intrinsics | 0.89 / 0.91 | 1833 / 474 |
| ChaCha20-Poly1305 (ring) | assembly | 1.52 / 1.50 | 232 / 230 |
| AES-128-GCM (RustCrypto) | Rust + AES-NI intrinsics | 1.58 / 2.07 | 138 / 92 |
| AES-128-GCM (ring) | assembly | 4.11 / 4.06 | 127 / 135 |
| AEGIS-128L (aegis, pure Rust) | Rust, AES via target features | 0.11 / 2.92 | 5193 / 65 |
| AEGIS-128L (aegis) | C + AES-NI | 10.17 / 10.19 | 73 / 73 |
| AEGIS-256 (aegis) | C + AES-NI | 6.28 / 6.27 | 79 / 82 |

- **Implementations differ in kind** (the Code column): rows with intrinsics, assembly or C are outside the goal above.
- **AES-based ciphers need AES hardware.** Without it, AEGIS falls to 0.11 GiB/s (the pure-Rust baseline column). MORUS and ChaCha do not depend on it, which matters on wasm and small CPUs.
- **Small messages are MORUS's weak spot:** 26 fixed state updates cost ≈500 ns, against ≈75 ns for AEGIS.
- **Random-nonce headroom:** AES-GCM and ChaCha20-Poly1305 have 96-bit nonces, which limits random nonces to ≈2³² messages per key. MORUS and AEGIS-128L have 128-bit nonces.
- **Key sizes differ:** ChaCha20 and AEGIS-256 use 256-bit keys; the rest use 128-bit.

Reproduce:

```bash
cd comparison
cargo bench
cargo bench --features aegis-pure -- AEGIS
RUSTFLAGS="-C target-cpu=native" cargo bench
```

## Security

- **Confidentiality and integrity** of the message and associated data rest on MORUS-1280-128 with a 128-bit key. Random nonces collide with probability ≈ q²/2¹²⁹ after q messages on one sender → receiver key; stay below ≈2⁴⁸ messages per key.
- **Sender authentication, not non-repudiation**: only the sender's or the receiver's secret produces the key, so the receiver knows who sent a message but cannot prove it to anyone else.
- **Key-compromise impersonation**: whoever holds the receiver's secret can forge messages from any sender to that receiver.
- **No forward secrecy**: both keys are static; leaking either secret exposes all traffic between the pair, past and future.
- **No replay protection**: put a counter or timestamp in the associated data if replays matter.
- **Key reuse**: one Ed25519 key pair both signs and agrees keys. See [On using the same key pair for Ed25519 and an X25519 based KEM](https://eprint.iacr.org/2021/509).
- **MORUS**: a CAESAR finalist, not in the final portfolio. [Cryptanalysis of MORUS](https://eprint.iacr.org/2018/464) finds a keystream correlation for MORUS-1280 usable after ≈2¹⁵² encryptions: below the 256-bit key variant's claim, above the 128-bit claim of the variant used here.

## Features

| Feature | Default | Effect |
|---|---|---|
| `std` | ✅ | BLAKE3 runtime SIMD detection; enables `alloc` |
| `alloc` | via `std` | `morus::Morus::{encrypt, decrypt}` returning `Vec` |
| `serde` | | `Serialize`/`Deserialize` for `DecryptionMaterials` |
| `pure` | | portable BLAKE3 without assembly, for `wasm32` and other targets without a C toolchain |
| `aarch64-optimizations` | | BLAKE3 NEON on `aarch64`; conflicts with `pure` |

`no_std` (CI builds `thumbv7em-none-eabi` and `wasm32-unknown-unknown`):

```bash
cargo add edmorbox --no-default-features --features pure
```

## Performance

`cargo bench` on the same host, ChaCha20 RNG:

| Operation | ecies-ed25519-morus 0.2.0 | edmorbox 0.1.0 |
|---|---:|---:|
| Key agreement (`SealingKey::new`) | n/a | 53.0 µs |
| Seal 32 B, one-shot | 65.4 µs | 53.0 µs |
| Seal 32 B, `SealingKey` | n/a | 0.49 µs |
| Open 32 B, `OpeningKey` | n/a | 0.50 µs |
| Seal 1 MiB, one-shot | 1131 µs | 897 µs |
| Seal 1 MiB, `SealingKey` | n/a | 705 µs |

On this CPU, the AVX2 scalar multiplication lowers the clock for the MORUS pass right after it, so a 1 MiB one-shot call costs ≈140 µs more than key agreement plus session sealing. With `--cfg curve25519_dalek_backend="serial"` the gap disappears, and key agreement takes 69.6 µs instead.

## Migrating from ecies-ed25519-morus

- Replace the dependency and rename `ecies_ed25519_morus::` to `edmorbox::`; the API is the same as ecies-ed25519-morus 0.3.0.
- Ciphertexts do not interoperate: the KDF context string changed with the name.

## Inspirations

- [ecies-ed25519](https://github.com/phayes/ecies-ed25519): AES-GCM with ephemeral key pairs.
- [rust-morus](https://github.com/jedisct1/rust-morus): the MORUS implementation this crate adapts, with the changes listed at the top of [`src/morus.rs`](https://github.com/bamboolabs-foundation/edmorbox/blob/main/src/morus.rs).

## Roadmap

- [x] Encrypt and decrypt with associated data
- [x] Property, differential and known-answer tests
- [x] Benchmarks, including other AEADs
- [x] Diagram of the scheme
- [ ] Fuzzing harnesses
- [ ] `python` and `c/c++` bindings

## License

[MIT](https://github.com/bamboolabs-foundation/edmorbox/blob/main/LICENSE). Changes per release: [CHANGELOG](https://github.com/bamboolabs-foundation/edmorbox/blob/main/CHANGELOG.md).
