use ecies_ed25519_morus::{Error, morus::Morus};
use proptest::{collection::vec, prelude::*};

const KEY: &[u8; 16] = b"YELLOW SUBMARINE";
const NONCE: [u8; 16] = [0; 16];
const AD: &[u8] = b"Comment numero un";
const MESSAGE: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const CIPHERTEXT: [u8; 114] = [
    113, 42, 233, 132, 67, 60, 238, 160, 68, 138, 106, 79, 53, 175, 212, 107, 66, 244, 45, 105, 49,
    110, 66, 170, 84, 38, 77, 253, 137, 81, 41, 59, 110, 214, 118, 201, 168, 19, 231, 244, 39, 69,
    230, 33, 13, 233, 200, 44, 74, 198, 127, 222, 87, 105, 92, 45, 30, 31, 47, 48, 38, 130, 241,
    24, 198, 137, 89, 21, 222, 143, 166, 61, 225, 187, 121, 140, 122, 23, 140, 227, 41, 13, 254,
    53, 39, 195, 112, 164, 198, 91, 224, 28, 165, 91, 122, 187, 38, 181, 115, 173, 233, 7, 108,
    191, 155, 140, 6, 172, 199, 80, 71, 10, 69, 36,
];
const TAG: [u8; 16] = [
    254, 11, 243, 234, 96, 11, 3, 85, 235, 83, 93, 221, 53, 50, 14, 27,
];

#[test]
fn upstream_vector_vec() {
    let (ciphertext, tag) = Morus::new(&NONCE, KEY).encrypt(MESSAGE, AD);
    assert_eq!(ciphertext, CIPHERTEXT);
    assert_eq!(tag, TAG);

    let message = Morus::new(&NONCE, KEY)
        .decrypt(&ciphertext, &tag, AD)
        .unwrap();
    assert_eq!(message, MESSAGE);
}

#[test]
fn upstream_vector_in_place() {
    let mut buffer = MESSAGE.to_vec();
    let tag = Morus::new(&NONCE, KEY).encrypt_in_place(&mut buffer, AD);
    assert_eq!(buffer, CIPHERTEXT);
    assert_eq!(tag, TAG);

    Morus::new(&NONCE, KEY)
        .decrypt_in_place(&mut buffer, &tag, AD)
        .unwrap();
    assert_eq!(buffer, MESSAGE);
}

#[test]
fn upstream_vector_out_of_place() {
    let mut ciphertext = [0; CIPHERTEXT.len()];
    let tag = Morus::new(&NONCE, KEY)
        .encrypt_to(MESSAGE, &mut ciphertext, AD)
        .unwrap();
    assert_eq!(ciphertext, CIPHERTEXT);
    assert_eq!(tag, TAG);

    let mut message = [0; CIPHERTEXT.len()];
    Morus::new(&NONCE, KEY)
        .decrypt_to(&ciphertext, &mut message, &tag, AD)
        .unwrap();
    assert_eq!(message, MESSAGE);
}

#[test]
fn length_mismatch_is_rejected() {
    let mut short = [0; 3];
    assert_eq!(
        Morus::new(&NONCE, KEY).encrypt_to(b"four", &mut short, AD),
        Err(Error::BufferSizeMismatch)
    );
    assert_eq!(
        Morus::new(&NONCE, KEY).decrypt_to(b"four", &mut short, &TAG, AD),
        Err(Error::BufferSizeMismatch)
    );
}

proptest! {
    #[test]
    fn matches_upstream_crate(
        key: [u8; 16],
        nonce: [u8; 16],
        ad in vec(any::<u8>(), 0..300),
        message in vec(any::<u8>(), 0..300),
    ) {
        let (expected, expected_tag) = ::morus::Morus::new(&nonce, &key).encrypt(&message, &ad);

        let mut ciphertext = vec![0; message.len()];
        let tag = Morus::new(&nonce, &key).encrypt_to(&message, &mut ciphertext, &ad).unwrap();
        prop_assert_eq!(&ciphertext, &expected);
        prop_assert_eq!(tag, expected_tag);

        let mut buffer = message.clone();
        prop_assert_eq!(Morus::new(&nonce, &key).encrypt_in_place(&mut buffer, &ad), expected_tag);
        prop_assert_eq!(&buffer, &expected);

        let mut opened = vec![0; ciphertext.len()];
        Morus::new(&nonce, &key).decrypt_to(&ciphertext, &mut opened, &tag, &ad).unwrap();
        prop_assert_eq!(&opened, &message);

        Morus::new(&nonce, &key).decrypt_in_place(&mut buffer, &tag, &ad).unwrap();
        prop_assert_eq!(&buffer, &message);
    }

    #[test]
    fn flipped_bit_fails_and_wipes(
        key: [u8; 16],
        nonce: [u8; 16],
        ad in vec(any::<u8>(), 0..100),
        message in vec(any::<u8>(), 1..100),
        target in 0..3usize,
        position: prop::sample::Index,
        bit in 0..8u8,
    ) {
        let (mut ciphertext, mut tag) = Morus::new(&nonce, &key).encrypt(&message, &ad);
        let mut ad = ad;
        let field: &mut [u8] = match target {
            0 => &mut ciphertext,
            1 => &mut tag,
            _ if !ad.is_empty() => &mut ad,
            _ => &mut tag,
        };
        let i = position.index(field.len());
        field[i] ^= 1 << bit;

        let mut opened = vec![0xff; ciphertext.len()];
        let result = Morus::new(&nonce, &key).decrypt_to(&ciphertext, &mut opened, &tag, &ad);
        prop_assert_eq!(result, Err(Error::InvalidTag));
        prop_assert!(opened.iter().all(|&b| b == 0));

        prop_assert_eq!(
            Morus::new(&nonce, &key).decrypt_in_place(&mut ciphertext, &tag, &ad),
            Err(Error::InvalidTag)
        );
        prop_assert!(ciphertext.iter().all(|&b| b == 0));
    }
}
