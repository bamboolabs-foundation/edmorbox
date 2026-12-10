//! Errors returned by sealing, opening and key agreement.

/// Why sealing, opening or key agreement failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The tag does not authenticate the input: wrong key pair, wrong associated data,
    /// or tampered nonce, tag or ciphertext. The output buffer has been zeroed.
    #[error("invalid tag supplied during decryption")]
    InvalidTag,
    /// The random number generator failed to produce a nonce.
    #[error("cannot generate random numbers")]
    RandomNumbersGenerationError,
    /// The input and output buffers differ in length.
    #[error("input and output buffer lengths differ")]
    BufferSizeMismatch,
    /// The peer public key has small order ([`VerifyingKey::is_weak`](crate::VerifyingKey::is_weak)),
    /// so the shared secret would be predictable.
    #[error("peer public key has small order")]
    WeakPublicKey,
}
