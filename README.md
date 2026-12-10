# ecies-ed25519-morus

[![crates.io](https://img.shields.io/crates/v/ecies-ed25519-morus?logo=rust)](https://crates.io/crates/ecies-ed25519-morus)
[![docs.rs](https://img.shields.io/docsrs/ecies-ed25519-morus?logo=docs.rs)](https://docs.rs/ecies-ed25519-morus)
[![CI](https://github.com/bamboolabs-foundation/edmorbox/actions/workflows/ci.yml/badge.svg)](https://github.com/bamboolabs-foundation/edmorbox/actions/workflows/ci.yml)
[![downloads](https://img.shields.io/crates/d/ecies-ed25519-morus)](https://crates.io/crates/ecies-ed25519-morus)
[![license](https://img.shields.io/crates/l/ecies-ed25519-morus)](https://github.com/bamboolabs-foundation/edmorbox/blob/main/LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.85-blue?logo=rust)](https://github.com/bamboolabs-foundation/edmorbox/blob/main/Cargo.toml)
[![no_std](https://img.shields.io/badge/no__std-compatible-success)](#features)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success)](https://github.com/rust-secure-code/safety-dance/)

> **Renamed to [`edmorbox`](https://crates.io/crates/edmorbox).** 0.3.1 is the last release under this name and only adds this notice. `edmorbox` has the same API but its own KDF context, so ciphertexts do not interoperate with this crate.

An experimental [Integrated Encryption Scheme](https://en.wikipedia.org/wiki/Integrated_Encryption_Scheme): a static [Ed25519](https://en.wikipedia.org/wiki/EdDSA#Ed25519) key agreement, a [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) key derivation and the [MORUS-1280-128](https://competitions.cr.yp.to/round3/morusv2.pdf) authenticated cipher.

> **⚠️ Experimental.** No security audit has been done, and none is planned. Read [Security](#security) before using it.

## Install

```bash
cargo add ecies-ed25519-morus
cargo add getrandom --features sys_rng
```

`getrandom` supplies OS randomness for keys and nonces; any [`rand_core`](https://docs.rs/rand_core/0.10) `TryCryptoRng` works.

## Usage

Several messages to the same receiver: agree on the key once.

```rust
use ecies_ed25519_morus::{OpeningKey, SealingKey, SigningKey, rand_core::UnwrapErr};

fn main() -> Result<(), ecies_ed25519_morus::Error> {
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
use ecies_ed25519_morus::{SigningKey, decrypt_into, encrypt_into, rand_core::UnwrapErr};

fn main() -> Result<(), ecies_ed25519_morus::Error> {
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
| Key `k` | first 16 bytes of `BLAKE3::derive_key(KDF_CONTEXT, A ‖ B ‖ S)`; `A` is always the sender, so each direction has its own key |
| Nonce | 16 random bytes per message |
| Output | `DecryptionMaterials { nonce: 16 B, tag: 16 B }` and a ciphertext as long as the message; framing is up to the caller |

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
cargo add ecies-ed25519-morus --no-default-features --features pure
```

## Performance

`cargo bench` on an Intel Xeon Platinum 8176, rustc 1.100.1, ChaCha20 RNG:

| Operation | 0.2.0 | 0.3.0 |
|---|---:|---:|
| Key agreement (`SealingKey::new`) | n/a | 52.5 µs |
| Seal 32 B, one-shot | 65.4 µs | 53.2 µs |
| Seal 32 B, `SealingKey` | n/a | 0.49 µs |
| Open 32 B, one-shot | 69.1 µs | 53.1 µs |
| Open 32 B, `OpeningKey` | n/a | 0.50 µs |
| Seal 1 MiB, one-shot | 1131 µs | 902 µs |
| Seal 1 MiB, `SealingKey` | n/a | 711 µs |
| MORUS in place, 1 MiB | 1.13 GiB/s | 1.34 GiB/s |

On this CPU, the AVX2 scalar multiplication lowers the clock for the MORUS pass right after it, so a 1 MiB one-shot call costs ≈140 µs more than key agreement plus session sealing. With `--cfg curve25519_dalek_backend="serial"` the gap disappears, and key agreement takes 69.6 µs instead.

## Inspirations

- [ecies-ed25519](https://github.com/phayes/ecies-ed25519): AES-GCM with ephemeral key pairs.
- [rust-morus](https://github.com/jedisct1/rust-morus): the MORUS implementation this crate adapts, with the changes listed at the top of [`src/morus.rs`](https://github.com/bamboolabs-foundation/edmorbox/blob/main/src/morus.rs).

## Roadmap

- [x] Encrypt and decrypt with associated data
- [x] Property, differential and known-answer tests
- [x] Benchmarks
- [x] Diagram of the scheme
- [ ] Fuzzing harnesses
- [ ] `python` and `c/c++` bindings

## License

[MIT](https://github.com/bamboolabs-foundation/edmorbox/blob/main/LICENSE). Changes per release: [CHANGELOG](https://github.com/bamboolabs-foundation/edmorbox/blob/main/CHANGELOG.md).
