// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2021 Frank Denis
//
// Origin: https://github.com/jedisct1/rust-morus/blob/342cd3c35fabe9e4f2f04f209fbb1160e647bc48/src/lib.rs
// Modifications:
// - crate `Error` instead of the upstream error type
// - lane-wise state update; associated data absorbed without computing discarded keystream
// - out-of-place `encrypt_to`/`decrypt_to`; constant-time tag check via `subtle`
// - state zeroized on drop; `Vec` APIs behind the `alloc` feature

//! [MORUS-1280-128](https://competitions.cr.yp.to/round3/morusv2.pdf) authenticated cipher.
//!
//! Every method consumes the [`Morus`] instance: one key/nonce pair, one message.
//!
//! ```
//! use ecies_ed25519_morus::morus::Morus;
//!
//! let (key, nonce) = ([7; 16], [9; 16]);
//! let mut buffer = *b"attack at dawn";
//! let tag = Morus::new(&nonce, &key).encrypt_in_place(&mut buffer, b"ad");
//! Morus::new(&nonce, &key).decrypt_in_place(&mut buffer, &tag, b"ad")?;
//! assert_eq!(&buffer, b"attack at dawn");
//! # Ok::<(), ecies_ed25519_morus::Error>(())
//! ```

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

/// MORUS-1280-128 authentication tag.
pub type Tag = [u8; 16];

/// MORUS-1280-128 key.
pub type Key = [u8; 16];

/// MORUS-1280-128 nonce.
pub type Nonce = [u8; 16];

const BLOCK: usize = 32;

/// Fibonacci sequence mod 256: `const0 ‖ const1` of the specification.
const FIBONACCI: [u8; BLOCK] = [
    0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62,
    0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd,
];

#[repr(align(32))]
#[derive(Clone, Copy, Zeroize)]
struct Lane([u64; 4]);

impl Lane {
    const ZERO: Self = Self([0; 4]);

    #[inline(always)]
    fn from_bytes(bytes: &[u8; BLOCK]) -> Self {
        Self(core::array::from_fn(|i| {
            let mut word = [0; 8];
            word.copy_from_slice(&bytes[8 * i..][..8]);
            u64::from_le_bytes(word)
        }))
    }

    /// Zero-pads a partial block.
    #[inline(always)]
    fn from_partial(bytes: &[u8]) -> Self {
        let mut block = [0; BLOCK];
        block[..bytes.len()].copy_from_slice(bytes);
        Self::from_bytes(&block)
    }

    #[inline(always)]
    fn to_bytes(self) -> [u8; BLOCK] {
        let mut bytes = [0; BLOCK];
        for (chunk, word) in bytes.chunks_exact_mut(8).zip(self.0) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    #[inline(always)]
    fn xor(self, other: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] ^ other.0[i]))
    }

    #[inline(always)]
    fn and(self, other: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] & other.0[i]))
    }

    #[inline(always)]
    fn rotl(self, bits: u32) -> Self {
        Self(self.0.map(|word| word.rotate_left(bits)))
    }

    /// Word permutation: word `i` of the result is word `order[i]` of `self`.
    #[inline(always)]
    fn words(self, order: [usize; 4]) -> Self {
        Self(order.map(|i| self.0[i]))
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct State([Lane; 5]);

impl State {
    fn new(key: &Key, nonce: &Nonce) -> Self {
        let k = Lane::from_partial(key).words([0, 1, 0, 1]);
        let mut state = Self([
            Lane::from_partial(nonce),
            k,
            Lane([!0; 4]),
            Lane::ZERO,
            Lane::from_bytes(&FIBONACCI),
        ]);
        for _ in 0..16 {
            state.update(Lane::ZERO);
        }
        state.0[1] = state.0[1].xor(k);

        state
    }

    #[inline(always)]
    fn update(&mut self, m: Lane) {
        let [s0, s1, s2, s3, s4] = &mut self.0;
        *s0 = s0.xor(*s3).xor(s1.and(*s2)).rotl(13);
        *s3 = s3.words([3, 0, 1, 2]);
        *s1 = s1.xor(m).xor(*s4).xor(s2.and(*s3)).rotl(46);
        *s4 = s4.words([2, 3, 0, 1]);
        *s2 = s2.xor(m).xor(*s0).xor(s3.and(*s4)).rotl(38);
        *s0 = s0.words([1, 2, 3, 0]);
        *s3 = s3.xor(m).xor(*s1).xor(s4.and(*s0)).rotl(7);
        *s1 = s1.words([2, 3, 0, 1]);
        *s4 = s4.xor(m).xor(*s2).xor(s0.and(*s1)).rotl(4);
        *s2 = s2.words([3, 0, 1, 2]);
    }

    #[inline(always)]
    fn keystream(&self) -> Lane {
        let [s0, s1, s2, s3, _] = &self.0;
        s0.xor(s1.words([1, 2, 3, 0])).xor(s2.and(*s3))
    }

    fn absorb(&mut self, associated_data: &[u8]) {
        let mut blocks = associated_data.chunks_exact(BLOCK);
        for block in &mut blocks {
            self.update(Lane::from_bytes(block.try_into().unwrap()));
        }
        let tail = blocks.remainder();
        if !tail.is_empty() {
            self.update(Lane::from_partial(tail));
        }
    }

    #[inline(always)]
    fn seal_block(&mut self, plaintext: &[u8; BLOCK]) -> [u8; BLOCK] {
        let p = Lane::from_bytes(plaintext);
        let c = p.xor(self.keystream());
        self.update(p);
        c.to_bytes()
    }

    #[inline(always)]
    fn open_block(&mut self, ciphertext: &[u8; BLOCK]) -> [u8; BLOCK] {
        let p = Lane::from_bytes(ciphertext).xor(self.keystream());
        self.update(p);
        p.to_bytes()
    }

    fn seal_tail(&mut self, plaintext: &[u8], ciphertext: &mut [u8]) {
        let p = Lane::from_partial(plaintext);
        let c = p.xor(self.keystream()).to_bytes();
        self.update(p);
        ciphertext.copy_from_slice(&c[..plaintext.len()]);
    }

    fn open_tail(&mut self, ciphertext: &[u8], plaintext: &mut [u8]) {
        let len = ciphertext.len();
        let mut p = Lane::from_partial(ciphertext)
            .xor(self.keystream())
            .to_bytes();
        p[len..].fill(0);
        self.update(Lane::from_bytes(&p));
        plaintext.copy_from_slice(&p[..len]);
    }

    fn tag(&mut self, associated_data_length: usize, message_length: usize) -> Tag {
        let bits = |length: usize| (length as u64).wrapping_mul(8);
        let lengths = Lane([bits(associated_data_length), bits(message_length), 0, 0]);
        self.0[4] = self.0[4].xor(self.0[0]);
        for _ in 0..10 {
            self.update(lengths);
        }
        let mut tag = Tag::default();
        tag.copy_from_slice(&self.keystream().to_bytes()[..16]);
        tag
    }

    fn verify(
        &mut self,
        associated_data_length: usize,
        message: &mut [u8],
        tag: &Tag,
    ) -> Result<(), Error> {
        let expected = self.tag(associated_data_length, message.len());
        if bool::from(expected.ct_eq(tag)) {
            Ok(())
        } else {
            message.fill(0);
            Err(Error::InvalidTag)
        }
    }
}

/// A MORUS-1280-128 instance bound to one key and one nonce.
pub struct Morus(State);

impl Morus {
    /// Creates an instance for one message. Never reuse a nonce with the same key.
    pub fn new(nonce: &Nonce, key: &Key) -> Self {
        Self(State::new(key, nonce))
    }

    /// Encrypts `message` into `ciphertext` and returns the tag.
    ///
    /// # Errors
    ///
    /// [`Error::BufferSizeMismatch`] if `message` and `ciphertext` differ in length.
    pub fn encrypt_to(
        mut self,
        message: &[u8],
        ciphertext: &mut [u8],
        associated_data: &[u8],
    ) -> Result<Tag, Error> {
        if message.len() != ciphertext.len() {
            return Err(Error::BufferSizeMismatch);
        }
        let state = &mut self.0;
        state.absorb(associated_data);
        let mut input = message.chunks_exact(BLOCK);
        let mut output = ciphertext.chunks_exact_mut(BLOCK);
        for (p, c) in (&mut input).zip(&mut output) {
            c.copy_from_slice(&state.seal_block(p.try_into().unwrap()));
        }
        let tail = input.remainder();
        if !tail.is_empty() {
            state.seal_tail(tail, output.into_remainder());
        }

        Ok(state.tag(associated_data.len(), message.len()))
    }

    /// Encrypts `buffer` in place and returns the tag.
    pub fn encrypt_in_place(mut self, buffer: &mut [u8], associated_data: &[u8]) -> Tag {
        let state = &mut self.0;
        state.absorb(associated_data);
        let mut blocks = buffer.chunks_exact_mut(BLOCK);
        for block in &mut blocks {
            let c = state.seal_block(&(*block).try_into().unwrap());
            block.copy_from_slice(&c);
        }
        let tail = blocks.into_remainder();
        if !tail.is_empty() {
            let mut p = [0; BLOCK];
            p[..tail.len()].copy_from_slice(tail);
            state.seal_tail(&p[..tail.len()], tail);
        }

        state.tag(associated_data.len(), buffer.len())
    }

    /// Encrypts `message` and returns the ciphertext and tag.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn encrypt(self, message: &[u8], associated_data: &[u8]) -> (alloc::vec::Vec<u8>, Tag) {
        let mut ciphertext = message.to_vec();
        let tag = self.encrypt_in_place(&mut ciphertext, associated_data);
        (ciphertext, tag)
    }

    /// Decrypts `ciphertext` into `message` after checking `tag`.
    ///
    /// # Errors
    ///
    /// - [`Error::BufferSizeMismatch`] if `ciphertext` and `message` differ in length.
    /// - [`Error::InvalidTag`] if authentication fails; `message` is then zeroed.
    pub fn decrypt_to(
        mut self,
        ciphertext: &[u8],
        message: &mut [u8],
        tag: &Tag,
        associated_data: &[u8],
    ) -> Result<(), Error> {
        if ciphertext.len() != message.len() {
            return Err(Error::BufferSizeMismatch);
        }
        let state = &mut self.0;
        state.absorb(associated_data);
        let mut input = ciphertext.chunks_exact(BLOCK);
        let mut output = message.chunks_exact_mut(BLOCK);
        for (c, p) in (&mut input).zip(&mut output) {
            p.copy_from_slice(&state.open_block(c.try_into().unwrap()));
        }
        let tail = input.remainder();
        if !tail.is_empty() {
            state.open_tail(tail, output.into_remainder());
        }

        state.verify(associated_data.len(), message, tag)
    }

    /// Decrypts `buffer` in place after checking `tag`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidTag`] if authentication fails; `buffer` is then zeroed.
    pub fn decrypt_in_place(
        mut self,
        buffer: &mut [u8],
        tag: &Tag,
        associated_data: &[u8],
    ) -> Result<(), Error> {
        let state = &mut self.0;
        state.absorb(associated_data);
        let mut blocks = buffer.chunks_exact_mut(BLOCK);
        for block in &mut blocks {
            let p = state.open_block(&(*block).try_into().unwrap());
            block.copy_from_slice(&p);
        }
        let tail = blocks.into_remainder();
        if !tail.is_empty() {
            let mut c = [0; BLOCK];
            c[..tail.len()].copy_from_slice(tail);
            state.open_tail(&c[..tail.len()], tail);
        }

        state.verify(associated_data.len(), buffer, tag)
    }

    /// Decrypts `ciphertext` after checking `tag` and returns the message.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidTag`] if authentication fails.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn decrypt(
        self,
        ciphertext: &[u8],
        tag: &Tag,
        associated_data: &[u8],
    ) -> Result<alloc::vec::Vec<u8>, Error> {
        let mut message = alloc::vec![0; ciphertext.len()];
        self.decrypt_to(ciphertext, &mut message, tag, associated_data)?;
        Ok(message)
    }
}
