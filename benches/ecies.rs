use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use ecies_ed25519_morus::{
    OpeningKey, SealingKey, SigningKey, decrypt_into, encrypt_into, morus::Morus,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const SIZES: [usize; 4] = [32, 1024, 64 * 1024, 1024 * 1024];

fn ecies(c: &mut Criterion) {
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let alice = SigningKey::from_bytes(&[1; 32]);
    let bob = SigningKey::from_bytes(&[2; 32]);
    let (alice_public, bob_public) = (alice.verifying_key(), bob.verifying_key());

    c.bench_function("key_agreement", |b| {
        b.iter(|| SealingKey::new(black_box(&alice), black_box(&bob_public)))
    });

    let sealing = SealingKey::new(&alice, &bob_public).unwrap();
    let opening = OpeningKey::new(&bob, &alice_public).unwrap();
    let mut group = c.benchmark_group("seal");
    for size in SIZES {
        let message = vec![0x5a; size];
        let mut ciphertext = vec![0; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::new("one_shot", size), &message, |b, m| {
            b.iter(|| encrypt_into(&mut rng, &alice, &bob_public, b"", m, &mut ciphertext))
        });
        group.bench_with_input(BenchmarkId::new("session", size), &message, |b, m| {
            b.iter(|| sealing.seal_into(&mut rng, b"", m, &mut ciphertext))
        });
    }
    group.finish();

    let mut group = c.benchmark_group("open");
    for size in SIZES {
        let message = vec![0x5a; size];
        let mut ciphertext = vec![0; size];
        let materials = sealing
            .seal_into(&mut rng, b"", &message, &mut ciphertext)
            .unwrap();
        let mut opened = vec![0; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::new("one_shot", size), &ciphertext, |b, c| {
            b.iter(|| decrypt_into(&materials, &bob, &alice_public, b"", c, &mut opened))
        });
        group.bench_with_input(BenchmarkId::new("session", size), &ciphertext, |b, c| {
            b.iter(|| opening.open_into(&materials, b"", c, &mut opened))
        });
    }
    group.finish();
}

fn morus(c: &mut Criterion) {
    let size = 1024 * 1024;
    let message = vec![0x5a; size];
    let mut buffer = vec![0; size];
    let mut group = c.benchmark_group("morus");
    group.throughput(Throughput::Bytes(size as u64));
    group.bench_function("encrypt_to", |b| {
        b.iter(|| Morus::new(&[0; 16], &[1; 16]).encrypt_to(&message, &mut buffer, b""))
    });
    group.bench_function("encrypt_in_place", |b| {
        b.iter(|| Morus::new(&[0; 16], &[1; 16]).encrypt_in_place(&mut buffer, b""))
    });
    group.bench_function("decrypt_in_place", |b| {
        b.iter(|| Morus::new(&[0; 16], &[1; 16]).decrypt_in_place(&mut buffer, &[0; 16], b""))
    });
    group.finish();
}

criterion_group!(benches, ecies, morus);
criterion_main!(benches);
