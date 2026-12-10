use core::fmt;

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::morus::{self, Morus};
use crate::{DecryptionMaterials, Error, Nonce};

/// BLAKE3 [`derive_key`](blake3::derive_key) context string; part of the wire format.
///
/// The key is `derive_key(KDF_CONTEXT, sender_public ‖ receiver_public ‖ shared_point)`,
/// truncated to the 16-byte MORUS-1280-128 key, where `shared_point` is the compressed
/// Edwards point `clamp(own_scalar) · peer_public`.
pub const KDF_CONTEXT: &str = "ecies-ed25519-morus 2026-12-11 MORUS-1280-128 sealing key";

/// The sender's half of a sender → receiver channel: seals messages only that receiver can open.
///
/// Derive it once per receiver and reuse it: [`SealingKey::new`] costs one scalar
/// multiplication, [`SealingKey::seal_into`] costs only MORUS.
///
/// # Examples
///
/// ```
/// use ecies_ed25519_morus::{OpeningKey, SealingKey, SigningKey};
///
/// let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
/// let alice = SigningKey::generate(&mut rng);
/// let bob = SigningKey::generate(&mut rng);
///
/// let to_bob = SealingKey::new(&alice, &bob.verifying_key())?;
/// let from_alice = OpeningKey::new(&bob, &alice.verifying_key())?;
///
/// for message in [&b"hello"[..], b"bob"] {
///     let mut ciphertext = vec![0; message.len()];
///     let materials = to_bob.seal_into(&mut rng, b"header", message, &mut ciphertext)?;
///
///     let mut opened = vec![0; ciphertext.len()];
///     from_alice.open_into(&materials, b"header", &ciphertext, &mut opened)?;
///     assert_eq!(opened, message);
/// }
/// # Ok::<(), ecies_ed25519_morus::Error>(())
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SealingKey(morus::Key);

/// The receiver's half of a sender → receiver channel: opens what that sender sealed for this receiver.
///
/// It cannot open messages the receiver sends back: the key is bound to the direction.
/// See [`SealingKey`] for an example.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpeningKey(morus::Key);

impl SealingKey {
    /// Agrees on the channel key from the sender's key pair and the receiver's public key.
    ///
    /// # Errors
    ///
    /// [`Error::WeakPublicKey`] if `receiver` has small order.
    pub fn new(sender: &SigningKey, receiver: &VerifyingKey) -> Result<Self, Error> {
        derive(sender, receiver, &sender.verifying_key(), receiver).map(Self)
    }

    /// Encrypts `message` into `ciphertext` under a fresh random nonce, authenticating
    /// `associated_data` too.
    ///
    /// Returns the nonce and tag the receiver needs; send them with the ciphertext.
    ///
    /// # Errors
    ///
    /// - [`Error::BufferSizeMismatch`] if `message` and `ciphertext` differ in length.
    /// - [`Error::RandomNumbersGenerationError`] if `rng` fails.
    pub fn seal_into<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        associated_data: &[u8],
        message: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<DecryptionMaterials, Error> {
        let mut nonce = Nonce::default();
        rng.try_fill_bytes(&mut nonce)
            .map_err(|_| Error::RandomNumbersGenerationError)?;
        let tag = Morus::new(&nonce, &self.0).encrypt_to(message, ciphertext, associated_data)?;

        Ok(DecryptionMaterials { nonce, tag })
    }
}

impl OpeningKey {
    /// Agrees on the channel key from the receiver's key pair and the sender's public key.
    ///
    /// # Errors
    ///
    /// [`Error::WeakPublicKey`] if `sender` has small order.
    pub fn new(receiver: &SigningKey, sender: &VerifyingKey) -> Result<Self, Error> {
        derive(receiver, sender, sender, &receiver.verifying_key()).map(Self)
    }

    /// Decrypts `ciphertext` into `message` after checking the tag over it and `associated_data`.
    ///
    /// # Errors
    ///
    /// - [`Error::BufferSizeMismatch`] if `ciphertext` and `message` differ in length.
    /// - [`Error::InvalidTag`] if authentication fails; `message` is then zeroed.
    pub fn open_into(
        &self,
        materials: &DecryptionMaterials,
        associated_data: &[u8],
        ciphertext: &[u8],
        message: &mut [u8],
    ) -> Result<(), Error> {
        Morus::new(&materials.nonce, &self.0).decrypt_to(
            ciphertext,
            message,
            &materials.tag,
            associated_data,
        )
    }
}

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKey").finish_non_exhaustive()
    }
}

impl fmt::Debug for OpeningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpeningKey").finish_non_exhaustive()
    }
}

fn derive(
    own: &SigningKey,
    peer: &VerifyingKey,
    sender: &VerifyingKey,
    receiver: &VerifyingKey,
) -> Result<morus::Key, Error> {
    let shared = shared_point(own, peer)?;
    let mut kdf = Zeroizing::new(blake3::Hasher::new_derive_key(KDF_CONTEXT));
    kdf.update(sender.as_bytes())
        .update(receiver.as_bytes())
        .update(&*shared);
    let mut key = morus::Key::default();
    Zeroizing::new(kdf.finalize_xof()).fill(&mut key);

    Ok(key)
}

/// `clamp(own) · peer`: clamping keeps the factor 8, which clears any torsion in `peer`.
fn shared_point(own: &SigningKey, peer: &VerifyingKey) -> Result<Zeroizing<[u8; 32]>, Error> {
    if peer.is_weak() {
        return Err(Error::WeakPublicKey);
    }
    let point = Zeroizing::new(peer.to_edwards().mul_clamped(own.to_scalar_bytes()));

    Ok(Zeroizing::new(point.compress().to_bytes()))
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::{Scalar, constants::EIGHT_TORSION, scalar::clamp_integer};

    use super::*;

    fn keys(seed: u8) -> (SigningKey, VerifyingKey) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let public = key.verifying_key();
        (key, public)
    }

    fn with_torsion(public: &VerifyingKey, torsion: usize) -> VerifyingKey {
        let point = public.to_edwards() + EIGHT_TORSION[torsion];
        VerifyingKey::from_bytes(point.compress().as_bytes()).unwrap()
    }

    #[test]
    fn torsion_in_peer_key_does_not_reach_shared_point() {
        let (alice, _) = keys(1);
        let (_, bob) = keys(2);
        let honest = shared_point(&alice, &bob).unwrap();

        for torsion in 1..8 {
            let tainted = with_torsion(&bob, torsion);
            assert_eq!(*shared_point(&alice, &tainted).unwrap(), *honest);
        }
    }

    #[test]
    fn reduced_scalar_leaks_torsion() {
        let (alice, _) = keys(1);
        let (_, bob) = keys(2);
        let reduced = Scalar::from_bytes_mod_order(clamp_integer(alice.to_scalar_bytes()));
        let honest = (bob.to_edwards() * reduced).compress();

        let leaked = (1..8)
            .filter(|&t| (with_torsion(&bob, t).to_edwards() * reduced).compress() != honest)
            .count();
        assert!(leaked > 0);
    }

    #[test]
    fn small_order_peer_is_rejected() {
        let (alice, _) = keys(1);
        for point in EIGHT_TORSION {
            let weak = VerifyingKey::from_bytes(point.compress().as_bytes()).unwrap();
            assert_eq!(
                shared_point(&alice, &weak).unwrap_err(),
                Error::WeakPublicKey
            );
        }
    }

    #[test]
    fn both_halves_agree_and_direction_matters() {
        let (alice, alice_public) = keys(1);
        let (bob, bob_public) = keys(2);
        let alice_to_bob = SealingKey::new(&alice, &bob_public).unwrap();
        let bob_from_alice = OpeningKey::new(&bob, &alice_public).unwrap();
        let bob_to_alice = SealingKey::new(&bob, &alice_public).unwrap();

        assert_eq!(alice_to_bob.0, bob_from_alice.0);
        assert_ne!(alice_to_bob.0, bob_to_alice.0);
    }
}
