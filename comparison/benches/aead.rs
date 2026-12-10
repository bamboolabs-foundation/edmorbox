use std::hint::black_box;

use aes_gcm::{
    Aes128Gcm,
    aead::{AeadInOut, KeyInit},
};
use chacha20poly1305::ChaCha20Poly1305;
use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use edmorbox::morus::Morus;
use ring::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

const SIZES: [usize; 4] = [64, 1024, 16 * 1024, 1024 * 1024];
const AD: [u8; 16] = [0xad; 16];

type Seal = Box<dyn Fn(&mut [u8]) -> Vec<u8>>;
type Open = Box<dyn Fn(&mut [u8], &[u8])>;

fn ciphers() -> Vec<(&'static str, Seal, Open)> {
    let k16 = [7u8; 16];
    let k32 = [7u8; 32];
    let n16 = [9u8; 16];
    let n12 = [9u8; 12];
    let n32 = [9u8; 32];

    let rc_aes = Aes128Gcm::new(&k16.into());
    let rc_aes2 = rc_aes.clone();
    let rc_chacha = ChaCha20Poly1305::new(&k32.into());
    let rc_chacha2 = rc_chacha.clone();
    let ring_aes = || LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &k16).unwrap());
    let ring_chacha = || LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k32).unwrap());
    let (ra1, ra2, rc1, rc2) = (ring_aes(), ring_aes(), ring_chacha(), ring_chacha());

    vec![
        (
            "MORUS-1280-128 (edmorbox, safe Rust)",
            Box::new(move |b| Morus::new(&n16, &k16).encrypt_in_place(b, &AD).to_vec()),
            Box::new(move |b, t| {
                Morus::new(&n16, &k16)
                    .decrypt_in_place(b, t.try_into().unwrap(), &AD)
                    .unwrap()
            }),
        ),
        (
            "AEGIS-128L (aegis)",
            Box::new(move |b| {
                aegis::aegis128l::Aegis128L::<16>::new(&k16, &n16)
                    .encrypt_in_place(b, &AD)
                    .to_vec()
            }),
            Box::new(move |b, t| {
                aegis::aegis128l::Aegis128L::<16>::new(&k16, &n16)
                    .decrypt_in_place(b, t.try_into().unwrap(), &AD)
                    .unwrap()
            }),
        ),
        (
            "AEGIS-256 (aegis)",
            Box::new(move |b| {
                aegis::aegis256::Aegis256::<16>::new(&k32, &n32)
                    .encrypt_in_place(b, &AD)
                    .to_vec()
            }),
            Box::new(move |b, t| {
                aegis::aegis256::Aegis256::<16>::new(&k32, &n32)
                    .decrypt_in_place(b, t.try_into().unwrap(), &AD)
                    .unwrap()
            }),
        ),
        (
            "AES-128-GCM (RustCrypto)",
            Box::new(move |b| {
                rc_aes
                    .encrypt_inout_detached(&n12.into(), &AD, b.into())
                    .unwrap()
                    .to_vec()
            }),
            Box::new(move |b, t| {
                rc_aes2
                    .decrypt_inout_detached(&n12.into(), &AD, b.into(), t.try_into().unwrap())
                    .unwrap()
            }),
        ),
        (
            "ChaCha20-Poly1305 (RustCrypto)",
            Box::new(move |b| {
                rc_chacha
                    .encrypt_inout_detached(&n12.into(), &AD, b.into())
                    .unwrap()
                    .to_vec()
            }),
            Box::new(move |b, t| {
                rc_chacha2
                    .decrypt_inout_detached(&n12.into(), &AD, b.into(), t.try_into().unwrap())
                    .unwrap()
            }),
        ),
        (
            "AES-128-GCM (ring asm)",
            Box::new(move |b| {
                ra1.seal_in_place_separate_tag(Nonce::assume_unique_for_key(n12), Aad::from(AD), b)
                    .unwrap()
                    .as_ref()
                    .to_vec()
            }),
            Box::new(move |b, t| {
                let tag = ring::aead::Tag::try_from(t).unwrap();
                ra2.open_in_place_separate_tag(
                    Nonce::assume_unique_for_key(n12),
                    Aad::from(AD),
                    tag,
                    b,
                    0..,
                )
                .unwrap();
            }),
        ),
        (
            "ChaCha20-Poly1305 (ring asm)",
            Box::new(move |b| {
                rc1.seal_in_place_separate_tag(Nonce::assume_unique_for_key(n12), Aad::from(AD), b)
                    .unwrap()
                    .as_ref()
                    .to_vec()
            }),
            Box::new(move |b, t| {
                let tag = ring::aead::Tag::try_from(t).unwrap();
                rc2.open_in_place_separate_tag(
                    Nonce::assume_unique_for_key(n12),
                    Aad::from(AD),
                    tag,
                    b,
                    0..,
                )
                .unwrap();
            }),
        ),
    ]
}

fn bench(c: &mut Criterion) {
    let ciphers = ciphers();
    for size in SIZES {
        let mut group = c.benchmark_group(format!("seal_{size}"));
        group.throughput(Throughput::Bytes(size as u64));
        for (name, seal, _) in &ciphers {
            let mut buf = vec![0x5a; size];
            group.bench_function(BenchmarkId::from_parameter(name), |b| {
                b.iter(|| seal(black_box(&mut buf)))
            });
        }
        group.finish();

        let mut group = c.benchmark_group(format!("open_{size}"));
        group.throughput(Throughput::Bytes(size as u64));
        for (name, seal, open) in &ciphers {
            let mut ct = vec![0x5a; size];
            let tag = seal(&mut ct);
            let batch = if size >= 1024 * 1024 {
                BatchSize::LargeInput
            } else {
                BatchSize::SmallInput
            };
            group.bench_function(BenchmarkId::from_parameter(name), |b| {
                b.iter_batched_ref(|| ct.clone(), |buf| open(black_box(buf), &tag), batch)
            });
        }
        group.finish();
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(std::time::Duration::from_secs(1)).measurement_time(std::time::Duration::from_secs(2)).without_plots();
    targets = bench
}
criterion_main!(benches);
