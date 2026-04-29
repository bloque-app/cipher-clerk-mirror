//! Native baseline benchmarks. Useful as a reference point for the
//! eventual zkVM cycle measurement: anything that's expensive natively
//! is going to be even more expensive inside a STARK prover.
//!
//! Run with:
//!   cargo bench --features helpers
//!
//! Sections:
//!  - crypto/* — primitive operations (hashing, sigs, commit, reveal)
//!  - transfer/* — end-to-end apply_batch under various shapes
//!
//! All amounts are committed up front so commit-cost isn't double-
//! counted into the apply_batch numbers.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

use cipher_clerk::crypto::{verify_signature, Amount, Blinding, Keypair};
use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;

// =================================================================
// crypto primitives
// =================================================================

fn bench_signature_verify(c: &mut Criterion) {
    let kp = Keypair::generate();
    let msg = vec![0xAB; 256];
    let sig = kp.secret.sign(&msg, &mut rand_core::OsRng);
    c.bench_function("crypto/verify_signature", |b| {
        b.iter(|| {
            let ok = verify_signature(&kp.public, &msg, &sig);
            criterion::black_box(ok);
        });
    });
}

fn bench_sign(c: &mut Criterion) {
    let kp = Keypair::generate();
    let msg = vec![0xAB; 256];
    c.bench_function("crypto/sign", |b| {
        b.iter(|| {
            let sig = kp.secret.sign(&msg, &mut rand_core::OsRng);
            criterion::black_box(sig);
        });
    });
}

fn bench_amount_commit(c: &mut Criterion) {
    let blinding = Blinding::random(&mut rand_core::OsRng);
    c.bench_function("crypto/Amount::commit", |b| {
        b.iter(|| {
            let a = Amount::commit(criterion::black_box(12_345), &blinding);
            criterion::black_box(a);
        });
    });
}

// =================================================================
// end-to-end apply_batch
// =================================================================

/// Returns ledger / oracle / journal / (alice, alice_kp) / (bob, bob_kp)
/// fully bootstrapped: journal exists, both accounts exist on it.
fn bootstrapped() -> (MemLedger, MemOracle, JournalId, Account, Keypair, Account, Keypair) {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let alice_kp = Keypair::generate();
    let bob_kp = Keypair::generate();
    let alice = Account::asset(journal, alice_kp.public, 840, 100);
    let bob = Account::liability(journal, bob_kp.public, 840, 200);
    let _ = cipher_clerk::apply_account_creations(
        &mut ledger,
        &[
            CreateAccount::signed(alice.clone(), &registrar.secret),
            CreateAccount::signed(bob.clone(), &registrar.secret),
        ],
        &mut oracle,
        100_000,
    );
    (ledger, oracle, journal, alice, alice_kp, bob, bob_kp)
}

fn bench_apply_one_transfer(c: &mut Criterion) {
    c.bench_function("transfer/apply_batch/1_event_2_entries", |b| {
        b.iter_batched(
            || {
                // Setup is per-iteration: the kernel persists state, so
                // we need a fresh ledger or unique TransferIds each
                // round. Going with fresh ledger for clarity.
                let (ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) =
                    bootstrapped();
                let amount = oracle.commit(100);
                let transfer = Transfer::builder(journal)
                    .debit(&alice, Layer::Settled, amount)
                    .credit(&bob, Layer::Settled, amount)
                    .signed_with(&[(&alice, &alice_kp.secret)]);
                (ledger, oracle, transfer)
            },
            |(mut ledger, mut oracle, t)| {
                let r = cipher_clerk::apply_batch(&mut ledger, &[t], &mut oracle, 1_000_000);
                criterion::black_box(r);
            },
            criterion::BatchSize::SmallInput,
        );
    });
}

fn bench_apply_chain(c: &mut Criterion) {
    let mut group = c.benchmark_group("transfer/apply_batch/linked_chain");
    for &n in &[1usize, 4, 10] {
        group.throughput(Throughput::Elements(n as u64));
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, &n| {
            b.iter_batched(
                || {
                    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) =
                        bootstrapped();
                    let mut transfers = Vec::with_capacity(n);
                    for k in 0..n {
                        let amount = oracle.commit(100);
                        let flags = if k + 1 == n {
                            TransferFlags::NONE
                        } else {
                            TransferFlags::LINKED
                        };
                        let t = Transfer::builder(journal)
                            .debit(&alice, Layer::Settled, amount)
                            .credit(&bob, Layer::Settled, amount)
                            .flags(flags)
                            .signed_with(&[(&alice, &alice_kp.secret)]);
                        transfers.push(t);
                    }
                    (ledger, oracle, transfers)
                },
                |(mut ledger, mut oracle, ts)| {
                    let r = cipher_clerk::apply_batch(&mut ledger, &ts, &mut oracle, 1_000_000);
                    criterion::black_box(r);
                },
                criterion::BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

fn bench_apply_two_phase(c: &mut Criterion) {
    c.bench_function("transfer/apply_batch/pending_then_post", |b| {
        b.iter_batched(
            || {
                let (ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) =
                    bootstrapped();
                let amount = oracle.commit(100);
                let pending_id = TransferId::random();
                let pending = Transfer::builder(journal)
                    .id(pending_id)
                    .debit(&alice, Layer::Pending, amount)
                    .credit(&bob, Layer::Pending, amount)
                    .flags(TransferFlags::PENDING | TransferFlags::LINKED)
                    .signed_with(&[(&alice, &alice_kp.secret)]);
                let post = Transfer::builder(journal)
                    .finalizing(pending_id)
                    .flags(TransferFlags::POST_PENDING_TRANSFER)
                    .signed_by(&[&alice_kp.secret]);
                (ledger, oracle, vec![pending, post])
            },
            |(mut ledger, mut oracle, ts)| {
                let r = cipher_clerk::apply_batch(&mut ledger, &ts, &mut oracle, 1_000_000);
                criterion::black_box(r);
            },
            criterion::BatchSize::SmallInput,
        );
    });
}

criterion_group!(
    benches,
    bench_signature_verify,
    bench_sign,
    bench_amount_commit,
    bench_apply_one_transfer,
    bench_apply_chain,
    bench_apply_two_phase,
);
criterion_main!(benches);
