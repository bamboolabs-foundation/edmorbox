use ecies_ed25519_morus::{
    DecryptionMaterials, Error, OpeningKey, SealingKey, SigningKey, VerifyingKey, decrypt_into,
    encrypt_into,
};
use proptest::{collection::vec, prelude::*};
use rand_chacha::ChaCha20Rng;
use rand_core::{SeedableRng, TryCryptoRng, TryRng};

fn key_pair(seed: u8) -> (SigningKey, VerifyingKey) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let public = key.verifying_key();
    (key, public)
}

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([3; 32])
}

proptest! {
    #[test]
    fn one_shot_roundtrip(
        alice in 1..=255u8,
        bob in 1..=255u8,
        ad in vec(any::<u8>(), 0..100),
        message in vec(any::<u8>(), 0..300),
    ) {
        let (alice, alice_public) = key_pair(alice);
        let (bob, bob_public) = key_pair(bob);
        let mut ciphertext = vec![0; message.len()];
        let materials = encrypt_into(&mut rng(), &alice, &bob_public, &ad, &message, &mut ciphertext).unwrap();

        let mut opened = vec![0; ciphertext.len()];
        decrypt_into(&materials, &bob, &alice_public, &ad, &ciphertext, &mut opened).unwrap();
        prop_assert_eq!(opened, message);
    }

    #[test]
    fn session_matches_one_shot(
        ad in vec(any::<u8>(), 0..100),
        message in vec(any::<u8>(), 0..300),
    ) {
        let (alice, alice_public) = key_pair(1);
        let (bob, bob_public) = key_pair(2);
        let mut one_shot = vec![0; message.len()];
        let one_shot_materials = encrypt_into(&mut rng(), &alice, &bob_public, &ad, &message, &mut one_shot).unwrap();

        let mut session = vec![0; message.len()];
        let session_materials = SealingKey::new(&alice, &bob_public)
            .unwrap()
            .seal_into(&mut rng(), &ad, &message, &mut session)
            .unwrap();
        prop_assert_eq!(&session, &one_shot);
        prop_assert_eq!(session_materials, one_shot_materials);

        let mut opened = vec![0; session.len()];
        OpeningKey::new(&bob, &alice_public)
            .unwrap()
            .open_into(&session_materials, &ad, &session, &mut opened)
            .unwrap();
        prop_assert_eq!(opened, message);
    }

    #[test]
    fn flipped_bit_fails_and_wipes(
        message in vec(any::<u8>(), 1..100),
        target in 0..4usize,
        position: prop::sample::Index,
        bit in 0..8u8,
    ) {
        let (alice, alice_public) = key_pair(1);
        let (bob, bob_public) = key_pair(2);
        let mut ad = b"associated".to_vec();
        let mut ciphertext = vec![0; message.len()];
        let mut materials = encrypt_into(&mut rng(), &alice, &bob_public, &ad, &message, &mut ciphertext).unwrap();
        let field: &mut [u8] = match target {
            0 => &mut materials.nonce,
            1 => &mut materials.tag,
            2 => &mut ad,
            _ => &mut ciphertext,
        };
        let i = position.index(field.len());
        field[i] ^= 1 << bit;

        let mut opened = vec![0xff; ciphertext.len()];
        let result = decrypt_into(&materials, &bob, &alice_public, &ad, &ciphertext, &mut opened);
        prop_assert_eq!(result, Err(Error::InvalidTag));
        prop_assert!(opened.iter().all(|&b| b == 0));
    }
}

fn seal(from: &SigningKey, to: &VerifyingKey, message: &[u8]) -> (DecryptionMaterials, Vec<u8>) {
    let mut ciphertext = vec![0; message.len()];
    let materials = encrypt_into(&mut rng(), from, to, b"", message, &mut ciphertext).unwrap();
    (materials, ciphertext)
}

fn open(
    materials: &DecryptionMaterials,
    receiver: &SigningKey,
    sender: &VerifyingKey,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut opened = vec![0; ciphertext.len()];
    decrypt_into(materials, receiver, sender, b"", ciphertext, &mut opened).map(|()| opened)
}

#[test]
fn only_named_receiver_opens_and_learns_the_sender() {
    let (alice, alice_public) = key_pair(1);
    let (bob, bob_public) = key_pair(2);
    let (carol, carol_public) = key_pair(3);
    let (materials, ciphertext) = seal(&alice, &bob_public, b"for bob");

    assert_eq!(
        open(&materials, &bob, &alice_public, &ciphertext).unwrap(),
        b"for bob"
    );
    assert_eq!(
        open(&materials, &carol, &alice_public, &ciphertext),
        Err(Error::InvalidTag)
    );
    assert_eq!(
        open(&materials, &bob, &carol_public, &ciphertext),
        Err(Error::InvalidTag)
    );
}

#[test]
fn message_cannot_be_reflected_to_its_sender() {
    let (alice, _) = key_pair(1);
    let (_, bob_public) = key_pair(2);
    let (materials, ciphertext) = seal(&alice, &bob_public, b"to bob");

    assert_eq!(
        open(&materials, &alice, &bob_public, &ciphertext),
        Err(Error::InvalidTag)
    );
}

#[test]
fn every_seal_draws_a_new_nonce() {
    let (alice, _) = key_pair(1);
    let (_, bob_public) = key_pair(2);
    let key = SealingKey::new(&alice, &bob_public).unwrap();
    let mut rng = rng();
    let mut first = [0; 64];
    let mut second = [0; 64];

    let a = key.seal_into(&mut rng, b"", &[7; 64], &mut first).unwrap();
    let b = key.seal_into(&mut rng, b"", &[7; 64], &mut second).unwrap();
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(first, second);
}

#[test]
fn length_mismatch_is_rejected() {
    let (alice, alice_public) = key_pair(1);
    let (bob, bob_public) = key_pair(2);
    let mut short = [0; 3];

    assert_eq!(
        encrypt_into(&mut rng(), &alice, &bob_public, b"", b"four", &mut short),
        Err(Error::BufferSizeMismatch)
    );
    let (materials, _) = seal(&alice, &bob_public, b"four");
    assert_eq!(
        decrypt_into(&materials, &bob, &alice_public, b"", b"four", &mut short),
        Err(Error::BufferSizeMismatch)
    );
}

#[test]
fn small_order_peer_is_rejected() {
    let (alice, _) = key_pair(1);
    let mut identity = [0; 32];
    identity[0] = 1;
    let weak = VerifyingKey::from_bytes(&identity).unwrap();

    assert_eq!(
        SealingKey::new(&alice, &weak).unwrap_err(),
        Error::WeakPublicKey
    );
    assert_eq!(
        OpeningKey::new(&alice, &weak).unwrap_err(),
        Error::WeakPublicKey
    );
}

struct FailingRng;

impl TryRng for FailingRng {
    type Error = core::fmt::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(core::fmt::Error)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(core::fmt::Error)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        Err(core::fmt::Error)
    }
}

impl TryCryptoRng for FailingRng {}

#[test]
fn rng_failure_is_reported() {
    let (alice, _) = key_pair(1);
    let (_, bob_public) = key_pair(2);
    let mut ciphertext = [0; 4];

    assert_eq!(
        encrypt_into(
            &mut FailingRng,
            &alice,
            &bob_public,
            b"",
            b"four",
            &mut ciphertext
        ),
        Err(Error::RandomNumbersGenerationError)
    );
}

#[test]
fn fallible_and_infallible_system_rng_are_accepted() {
    let (alice, _) = key_pair(1);
    let (_, bob_public) = key_pair(2);
    let mut ciphertext = [0; 4];

    encrypt_into(
        &mut getrandom::SysRng,
        &alice,
        &bob_public,
        b"",
        b"four",
        &mut ciphertext,
    )
    .unwrap();
    let mut infallible = rand_core::UnwrapErr(getrandom::SysRng);
    encrypt_into(
        &mut infallible,
        &alice,
        &bob_public,
        b"",
        b"four",
        &mut ciphertext,
    )
    .unwrap();
}

#[test]
fn wire_format_v1_is_frozen() {
    let (alice, _) = key_pair(1);
    let (_, bob_public) = key_pair(2);
    let (materials, ciphertext) = seal(&alice, &bob_public, b"wire format v1");

    assert_eq!(materials.nonce, NONCE_V1);
    assert_eq!(materials.tag, TAG_V1);
    assert_eq!(ciphertext, CIPHERTEXT_V1);
}

const NONCE_V1: [u8; 16] = [
    56, 85, 83, 170, 35, 162, 75, 20, 216, 187, 194, 223, 246, 6, 39, 127,
];
const TAG_V1: [u8; 16] = [
    107, 42, 63, 161, 92, 114, 46, 199, 218, 214, 7, 153, 169, 154, 62, 65,
];
const CIPHERTEXT_V1: [u8; 14] = [
    218, 75, 27, 198, 136, 149, 158, 238, 239, 63, 106, 73, 31, 147,
];
