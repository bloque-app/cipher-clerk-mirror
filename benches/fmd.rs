//! FMD timing benchmarks.
//!
//! The crucial measurement: `DetectionKey::test` runtime should be
//! independent of whether the input flag is a true positive, a false
//! positive, or malformed in various ways. A delegated scanner that
//! distinguishes those cases by timing defeats FMD's privacy.
//!
//! These benchmarks don't *prove* constant-time-ness — that requires
//! `dudect`-style instruction-level analysis or hardware-counter
//! measurement. What they do: a sanity check that our `Choice`-based
//! accumulation doesn't accidentally optimize into branchy code at
//! `--release` levels. Look for tightly-overlapping mean times across
//! the input categories.
//!
//! Run with:
//!   cargo bench --features fmd-experimental --bench fmd

use cipher_clerk::fmd::{ClueKey, DetectionKey, Flag, Precision, RootKey};
use criterion::{Criterion, criterion_group, criterion_main};
use curve25519_dalek::scalar::Scalar;
use rand_core::RngCore;

fn bench_test_true_positive(c: &mut Criterion) {
    let root = RootKey::generate(&mut rand_core::OsRng);
    let ck = root.clue_key();
    let dk = root.detection_key(Precision::new(8).unwrap());
    let flag = ck.flag(Precision::new(8).unwrap(), &mut rand_core::OsRng);
    c.bench_function("fmd/test/true_positive", |b| {
        b.iter(|| {
            let r = dk.test(&flag);
            criterion::black_box(r);
        });
    });
}

fn bench_test_false_positive(c: &mut Criterion) {
    // Flag from an unrelated root → ~99.6% chance of false-rejection
    // here; pick one that happened to pass for a specific dk by
    // generating until match. Fine for benchmark purposes since
    // ct property doesn't depend on which case we hit.
    let receiver = RootKey::generate(&mut rand_core::OsRng);
    let dk = receiver.detection_key(Precision::new(4).unwrap()); // wider FP
    let mut flag: Option<Flag> = None;
    for _ in 0..200 {
        let sender = RootKey::generate(&mut rand_core::OsRng);
        let f = sender
            .clue_key()
            .flag(Precision::new(8).unwrap(), &mut rand_core::OsRng);
        if dk.test(&f) {
            flag = Some(f);
            break;
        }
    }
    let flag = flag.expect("γ=4 sample should land a hit in 200 tries");
    c.bench_function("fmd/test/false_positive", |b| {
        b.iter(|| {
            let r = dk.test(&flag);
            criterion::black_box(r);
        });
    });
}

fn bench_test_random_reject(c: &mut Criterion) {
    let receiver = RootKey::generate(&mut rand_core::OsRng);
    let dk = receiver.detection_key(Precision::new(8).unwrap());
    let sender = RootKey::generate(&mut rand_core::OsRng);
    let flag = sender
        .clue_key()
        .flag(Precision::new(8).unwrap(), &mut rand_core::OsRng);
    c.bench_function("fmd/test/random_reject", |b| {
        b.iter(|| {
            let r = dk.test(&flag);
            criterion::black_box(r);
        });
    });
}

fn bench_test_tampered_y(c: &mut Criterion) {
    let root = RootKey::generate(&mut rand_core::OsRng);
    let ck = root.clue_key();
    let dk = root.detection_key(Precision::new(8).unwrap());
    let flag = ck.flag(Precision::new(8).unwrap(), &mut rand_core::OsRng);
    let mut buf = [0u8; 64];
    rand_core::OsRng.fill_bytes(&mut buf);
    let bad = Flag {
        y: Scalar::from_bytes_mod_order_wide(&buf),
        ..flag
    };
    c.bench_function("fmd/test/tampered_y", |b| {
        b.iter(|| {
            let r = dk.test(&bad);
            criterion::black_box(r);
        });
    });
}

fn bench_flag(c: &mut Criterion) {
    let root = RootKey::generate(&mut rand_core::OsRng);
    let ck = root.clue_key();
    c.bench_function("fmd/flag/precision=8", |b| {
        b.iter(|| {
            let f = ck.flag(Precision::new(8).unwrap(), &mut rand_core::OsRng);
            criterion::black_box(f);
        });
    });
}

fn bench_flag_max_precision(c: &mut Criterion) {
    let root = RootKey::generate(&mut rand_core::OsRng);
    let ck = root.clue_key();
    c.bench_function("fmd/flag/precision=14", |b| {
        b.iter(|| {
            let f = ck.flag(Precision::new(14).unwrap(), &mut rand_core::OsRng);
            criterion::black_box(f);
        });
    });
}

fn bench_root_to_detection_key(c: &mut Criterion) {
    let root = RootKey::generate(&mut rand_core::OsRng);
    c.bench_function("fmd/detection_key/precision=8", |b| {
        b.iter(|| {
            let dk: DetectionKey = root.detection_key(Precision::new(8).unwrap());
            criterion::black_box(dk);
        });
    });
}

fn bench_root_to_clue_key(c: &mut Criterion) {
    let root = RootKey::generate(&mut rand_core::OsRng);
    c.bench_function("fmd/clue_key", |b| {
        b.iter(|| {
            let ck: ClueKey = root.clue_key();
            criterion::black_box(ck);
        });
    });
}

criterion_group!(
    benches,
    bench_test_true_positive,
    bench_test_false_positive,
    bench_test_random_reject,
    bench_test_tampered_y,
    bench_flag,
    bench_flag_max_precision,
    bench_root_to_detection_key,
    bench_root_to_clue_key,
);
criterion_main!(benches);
