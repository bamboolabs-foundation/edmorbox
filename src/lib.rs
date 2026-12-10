#![doc = include_str!("../README.md")]
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod errors;
mod key;
pub mod morus;

pub use ed25519_dalek::{self, SecretKey, SigningKey, VerifyingKey};
pub use errors::Error;
pub use key::{KDF_CONTEXT, OpeningKey, SealingKey};
pub use rand_core;

use rand_core::TryCryptoRng;

/// MORUS-1280-128 tag carried in [`DecryptionMaterials`].
pub type DecryptTag = morus::Tag;

/// MORUS-1280-128 nonce carried in [`DecryptionMaterials`].
pub type Nonce = morus::Nonce;

/// Nonce and tag of one sealed message; the receiver needs both, with the ciphertext, to open it.
///
/// Neither is secret; framing is up to the caller, for example `nonce ‖ tag ‖ ciphertext`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct DecryptionMaterials {
    /// Random nonce drawn for this message.
    pub nonce: Nonce,
    /// Tag over the associated data and the ciphertext.
    pub tag: DecryptTag,
}

/// Seals one message from `sender_keypair` to `receiver_public_key`.
///
/// Runs the key agreement on every call; to send several messages to the same receiver,
/// build a [`SealingKey`] once instead.
///
/// # Errors
///
/// - [`Error::WeakPublicKey`] if `receiver_public_key` has small order.
/// - [`Error::BufferSizeMismatch`] if `message` and `ciphertext` differ in length.
/// - [`Error::RandomNumbersGenerationError`] if `rng` fails.
pub fn encrypt_into<R: TryCryptoRng + ?Sized>(
    rng: &mut R,
    sender_keypair: &SigningKey,
    receiver_public_key: &VerifyingKey,
    associated_data: &[u8],
    message: &[u8],
    ciphertext: &mut [u8],
) -> Result<DecryptionMaterials, Error> {
    SealingKey::new(sender_keypair, receiver_public_key)?.seal_into(
        rng,
        associated_data,
        message,
        ciphertext,
    )
}

/// Opens one message `sender_public_key` sealed for `receiver_keypair`.
///
/// Runs the key agreement on every call; to open several messages from the same sender,
/// build an [`OpeningKey`] once instead.
///
/// # Errors
///
/// - [`Error::WeakPublicKey`] if `sender_public_key` has small order.
/// - [`Error::BufferSizeMismatch`] if `ciphertext` and `decrypted_message` differ in length.
/// - [`Error::InvalidTag`] if authentication fails; `decrypted_message` is then zeroed.
pub fn decrypt_into(
    decryption_materials: &DecryptionMaterials,
    receiver_keypair: &SigningKey,
    sender_public_key: &VerifyingKey,
    associated_data: &[u8],
    ciphertext: &[u8],
    decrypted_message: &mut [u8],
) -> Result<(), Error> {
    OpeningKey::new(receiver_keypair, sender_public_key)?.open_into(
        decryption_materials,
        associated_data,
        ciphertext,
        decrypted_message,
    )
}
