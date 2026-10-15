//! Native baseline benchmarks.
//!
//! Run with:
//!   cargo bench --features helpers,signatures
//!
//! Sections:
//!  - crypto/* — the edge helper's primitives (signing, verification)
//!  - transfer/* — end-to-end apply_batch under various shapes

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

use cipher_clerk::crypto::{Keypair, verify_signature};
use cipher_clerk::helpers::MemLedger;
use cipher_clerk::prelude::*;

// =================================================================
// crypto primitives
// =================================================================

fn bench_signature_verify(c: &mut Criterion) {
    let kp = Keypair::generate(&mut rand_core::OsRng);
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
    let kp = Keypair::generate(&mut rand_core::OsRng);
    let msg = vec![0xAB; 256];
    c.bench_function("crypto/sign", |b| {
        b.iter(|| {
            let sig = kp.secret.sign(&msg, &mut rand_core::OsRng);
            criterion::black_box(sig);
        });
    });
}

// =================================================================
// end-to-end apply_batch
// =================================================================

const REGISTRAR: Owner = [0xEE; 32];
const BANK: Owner = [0xB0; 32];
const ALICE: Owner = [0xA1; 32];

/// A ledger with the bank's cash and Alice's wallet.
fn bootstrapped() -> (MemLedger, JournalId, Account<Value>, Account<Value>) {
    let mut ledger = MemLedger::new();
    let journal = ledger.bootstrap_journal(JournalId::from_os_rng(), REGISTRAR, 1);
    let open = |kind, holder| {
        Account::open(
            AccountId::from_os_rng(),
            kind,
            journal,
            holder,
            840u32,
            100u16,
        )
        .unwrap()
    };
    let cash = open(AccountKind::Asset, Holder::Operator(BANK));
    let wallet = open(AccountKind::Liability, Holder::User(ALICE));
    let _ = cipher_clerk::apply_account_creations(
        &mut ledger,
        &[cash.clone(), wallet.clone()].map(|a| Authorized::new(a, Authority::of([REGISTRAR]))),
        100_000,
    );
    (ledger, journal, cash, wallet)
}

fn bench_apply_one_transfer(c: &mut Criterion) {
    c.bench_function("transfer/apply_batch/1_event_2_entries", |b| {
        b.iter_batched(
            || {
                // The kernel persists state, so each round needs a
                // fresh ledger.
                let (ledger, journal, cash, wallet) = bootstrapped();
                let t = Transfer::builder(TransferId::from_os_rng(), journal)
                    .debit(&cash, Layer::Settled, Value(100))
                    .credit(&wallet, Layer::Settled, Value(100))
                    .build();
                (ledger, Authorized::new(t, Authority::of([BANK])))
            },
            |(mut ledger, event)| {
                let r = cipher_clerk::apply_batch(&mut ledger, &[event], 1_000_000);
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
                    let (ledger, journal, cash, wallet) = bootstrapped();
                    let events: Vec<_> = (0..n)
                        .map(|k| {
                            let flags = if k + 1 == n {
                                TransferFlags::NONE
                            } else {
                                TransferFlags::LINKED
                            };
                            let t = Transfer::builder(TransferId::from_os_rng(), journal)
                                .debit(&cash, Layer::Settled, Value(100))
                                .credit(&wallet, Layer::Settled, Value(100))
                                .flags(flags)
                                .build();
                            Authorized::new(t, Authority::of([BANK]))
                        })
                        .collect();
                    (ledger, events)
                },
                |(mut ledger, events)| {
                    let r = cipher_clerk::apply_batch(&mut ledger, &events, 1_000_000);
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
                let (ledger, journal, cash, wallet) = bootstrapped();
                let pending_id = TransferId::from_os_rng();
                let pending = Transfer::builder(TransferId::from_os_rng(), journal)
                    .id(pending_id)
                    .debit(&cash, Layer::Pending, Value(100))
                    .credit(&wallet, Layer::Pending, Value(100))
                    .flags(TransferFlags::PENDING | TransferFlags::LINKED)
                    .timeout(1_000_000)
                    .build();
                let post = Transfer::builder(TransferId::from_os_rng(), journal)
                    .finalizing(pending_id)
                    .flags(TransferFlags::POST_PENDING_TRANSFER)
                    .build();
                let events = vec![
                    Authorized::new(pending, Authority::of([BANK])),
                    Authorized::new(post, Authority::of([ALICE])),
                ];
                (ledger, events)
            },
            |(mut ledger, events)| {
                let r = cipher_clerk::apply_batch(&mut ledger, &events, 1_000_000);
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
    bench_apply_one_transfer,
    bench_apply_chain,
    bench_apply_two_phase,
);
criterion_main!(benches);
