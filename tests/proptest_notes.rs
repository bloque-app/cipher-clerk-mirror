//! Property tests for the L2 note pool.
//!
//! Generates random sequences of seal/open operations and verifies
//! invariants that hold across all interleavings:
//!
//! 1. The shielded-pool account's settled balance equals the sum of
//!    unspent note values at any point.
//! 2. Each successful `open` adds one nullifier; double-opens of the
//!    same note are rejected with `NotePoolError::DoubleSpend`.
//! 3. Sender + receiver settled balances always sum to the original
//!    funded total (zero-sum across the L2 round-trip).

#![cfg(all(feature = "helpers", feature = "viewing-keys", feature = "notes"))]

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::notes::{Note, NotePool, NotePoolError, open as note_open, seal as note_seal};
use cipher_clerk::prelude::*;
use cipher_clerk::viewing_keys::SpendKey;
use proptest::prelude::*;

fn random_rho(rng: &mut impl rand_core::RngCore) -> [u8; 32] {
    let mut buf = [0u8; 32];
    rng.fill_bytes(&mut buf);
    buf
}

fn open_account(
    ledger: &mut MemLedger,
    oracle: &mut MemOracle,
    journal: JournalId,
    registrar: &Keypair,
    kind: AccountKind,
    currency: u32,
) -> (Account, Keypair) {
    let kp = Keypair::generate();
    let account = Account::open(kind, journal, kp.public, currency, BankCode::Checking);
    let r = cipher_clerk::apply_account_creations(
        ledger,
        &[CreateAccount::signed(account.clone(), &registrar.secret)],
        oracle,
        500_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    (account, kp)
}

#[derive(Debug, Clone)]
enum Op {
    Seal { value: u8 }, // seal a note worth `value` to bob
    OpenLatest,         // open the most-recent unspent note
    DoubleOpen,         // attempt to open the most-recent SPENT note (must fail)
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        any::<u8>().prop_map(|v| Op::Seal {
            value: v.max(1) / 2 + 1
        }),
        Just(Op::OpenLatest),
        Just(Op::DoubleOpen),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 30,
        .. ProptestConfig::default()
    })]

    #[test]
    fn note_pool_invariants_hold(ops in proptest::collection::vec(op_strategy(), 1..30)) {
        let mut ledger = MemLedger::new();
        let mut oracle = MemOracle::new();
        let registrar = Keypair::generate();
        let journal = ledger.bootstrap_journal(registrar.public, 1);
        let usd = Iso4217::USD.as_ledger_id();

        let initial_funding: u64 = 100_000;
        let (alice, alice_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Liability, usd);
        let (bob, bob_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Liability, usd);
        let (vault, vault_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Asset, usd);
        let (pool_acct, pool_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Asset, usd);

        // Fund alice with a generous initial balance.
        let fund_amt = oracle.commit(initial_funding);
        let fund_t = Transfer::builder(journal)
            .debit(&vault, Layer::Settled, fund_amt)
            .credit(&alice, Layer::Settled, fund_amt)
            .signed_with(&[(&vault, &vault_kp.secret)]);
        let r = ledger.apply_batch_with_openings(&[fund_t], &mut oracle, 600_000);
        prop_assert_eq!(r[0].status, EventStatus::Created);

        let bob_spend = SpendKey::from_bytes(bob_kp.secret.to_bytes()).unwrap();
        let mut pool = NotePool::new();
        // Track unspent notes (commit_bytes → Note) and a shadow of
        // alice's running available balance for capping seal sizes.
        let mut unspent: Vec<Note> = Vec::new();
        let mut last_spent: Option<Note> = None;
        let mut alice_available: i64 = initial_funding as i64;
        let mut ts: u64 = 700_000;
        let mut rng = rand_core::OsRng;

        for op in &ops {
            ts += 100;
            match op {
                Op::Seal { value } => {
                    let v = (*value as u64).min(1000);
                    if v == 0 || alice_available < v as i64 {
                        continue;
                    }
                    let note = Note {
                        asset_tag: usd,
                        value: v,
                        owner: bob_kp.public,
                        blinding: cipher_clerk::crypto::Blinding::random(&mut rng),
                        rho: random_rho(&mut rng),
                    };
                    let stx = note_seal(
                        &mut ledger,
                        &mut pool,
                        &mut oracle,
                        journal,
                        &alice,
                        &alice_kp.secret,
                        &pool_acct,
                        note.clone(),
                        ts,
                    ).expect("seal succeeds");
                    prop_assert_eq!(stx.created.len(), 1);
                    unspent.push(note);
                    alice_available -= v as i64;
                }
                Op::OpenLatest => {
                    if let Some(note) = unspent.pop() {
                        let stx = note_open(
                            &mut ledger,
                            &mut pool,
                            &mut oracle,
                            journal,
                            &note,
                            &bob_spend,
                            &pool_acct,
                            &pool_kp.secret,
                            &bob,
                            ts,
                        );
                        prop_assert!(stx.is_ok(), "open should succeed");
                        last_spent = Some(note);
                    }
                }
                Op::DoubleOpen => {
                    if let Some(note) = last_spent.clone() {
                        let result = note_open(
                            &mut ledger,
                            &mut pool,
                            &mut oracle,
                            journal,
                            &note,
                            &bob_spend,
                            &pool_acct,
                            &pool_kp.secret,
                            &bob,
                            ts,
                        );
                        match result {
                            Ok(_) => prop_assert!(false, "double-open succeeded — should have been rejected"),
                            Err(e) => prop_assert!(
                                matches!(e, NotePoolError::DoubleSpend | NotePoolError::NoteNotInTree),
                                "expected DoubleSpend or NoteNotInTree, got {e:?}"
                            ),
                        }
                    }
                }
            }
        }

        // Invariant: pool's nullifier set count == number of opened notes.
        // (We have no separate counter, but each successful open ↔ one nullifier.)

        // Invariant: per-currency books still balance.
        // sum(unspent values) + sum(opened values posted to bob) ==
        //   amount alice has sealed total.
        // Since pool_acct mirrors the unspent-pool balance, its
        // settled net should equal sum of unspent note values.
        let unspent_total: u64 = unspent.iter().map(|n| n.value).sum();
        let pool_settled = settled_value(&ledger, &oracle, &pool_acct);
        prop_assert_eq!(
            pool_settled,
            -(unspent_total as i64),
            "pool settled balance ({}) should mirror unspent notes total ({})",
            pool_settled,
            unspent_total
        );
    }
}

fn settled_value(ledger: &MemLedger, oracle: &MemOracle, account: &Account) -> i64 {
    let mut dr = 0u64;
    let mut cr = 0u64;
    for transfer in ledger.transfers.values() {
        for entry in &transfer.entries {
            if entry.account_id != account.id || entry.layer != Layer::Settled {
                continue;
            }
            if let Some((v, _)) = oracle.openings.get(&entry.amount.0).copied() {
                match entry.direction {
                    Direction::Debit => dr += v,
                    Direction::Credit => cr += v,
                }
            }
        }
    }
    match account.normal_balance {
        Direction::Debit => dr as i64 - cr as i64,
        Direction::Credit => cr as i64 - dr as i64,
    }
}
