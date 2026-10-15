//! Property tests for the L2 note pool.
//!
//! Random sequences of seal and open operations keep, across every
//! interleaving:
//!
//! 1. the shielded-pool account's settled balance mirroring the sum of
//!    unspent note values;
//! 2. one nullifier per successful open, and a second open of the same
//!    note refused with `NotePoolError::DoubleSpend`.

#![cfg(all(feature = "helpers", feature = "viewing-keys", feature = "notes"))]

use cipher_clerk::crypto::Blinding;
use cipher_clerk::helpers::MemLedger;
use cipher_clerk::notes::{Note, NotePool, NotePoolError, open as note_open, seal as note_seal};
use cipher_clerk::prelude::*;
use cipher_clerk::viewing_keys::SpendKey;
use proptest::prelude::*;

const REGISTRAR: Owner = [0xEE; 32];
const BANK: Owner = [0xB0; 32];

fn random_rho(rng: &mut impl rand_core::RngCore) -> [u8; 32] {
    let mut buf = [0u8; 32];
    rng.fill_bytes(&mut buf);
    buf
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
        let journal = ledger.bootstrap_journal(JournalId::from_os_rng(), REGISTRAR, 1);
        let usd = Iso4217::USD;
        let initial_funding: u64 = 100_000;
        let alice_kp = Keypair::generate(&mut rand_core::OsRng);
        let bob_kp = Keypair::generate(&mut rand_core::OsRng);
        let open = |kind, holder| Account::open(AccountId::from_os_rng(), kind, journal, holder, usd, BankCode::Checking).unwrap();
        let alice = open(AccountKind::Liability, Holder::User(alice_kp.public.0));
        let bob = open(AccountKind::Liability, Holder::User(bob_kp.public.0));
        let vault = open(AccountKind::Asset, Holder::Operator(BANK));
        let pool_acct = open(AccountKind::Asset, Holder::Operator(BANK));
        let creations = [&alice, &bob, &vault, &pool_acct]
            .map(|a| Authorized::new(a.clone(), Authority::of([REGISTRAR])));
        cipher_clerk::apply_account_creations(&mut ledger, &creations, 500_000);

        // Fund alice with a generous initial balance.
        let fund = Transfer::builder(TransferId::from_os_rng(), journal)
            .debit(&vault, Layer::Settled, Value(initial_funding))
            .credit(&alice, Layer::Settled, Value(initial_funding))
            .build();
        let r = cipher_clerk::apply_batch(&mut ledger, &[Authorized::new(fund, Authority::of([BANK]))], 600_000);
        prop_assert_eq!(r[0].status, EventStatus::Created);

        let bob_spend = SpendKey::from_bytes(bob_kp.secret.to_bytes()).unwrap();
        let mut pool = NotePool::new();
        let mut unspent: Vec<Note> = Vec::new();
        let mut last_spent: Option<Note> = None;
        let mut alice_available = initial_funding;
        let mut ts: u64 = 700_000;
        let mut rng = rand_core::OsRng;
        // Sealing credits the bank's pool asset; paying out debits it.
        let seal_authority = Authority::of([alice.owner, BANK]);
        let open_authority = Authority::of([BANK]);

        for op in &ops {
            ts += 100;
            match op {
                Op::Seal { value } => {
                    let v = u64::from(*value).min(1000);
                    if v == 0 || alice_available < v {
                        continue;
                    }
                    let note = Note {
                        asset_tag: usd.as_ledger_id(),
                        value: v,
                        owner: bob_kp.public,
                        blinding: Blinding::random(&mut rng),
                        rho: random_rho(&mut rng),
                    };
                    let stx = note_seal(
                        &mut ledger,
                        &mut pool,
                        journal,
                        TransferId::from_os_rng(),
                        &alice,
                        &pool_acct,
                        seal_authority.clone(),
                        note.clone(),
                        ts,
                    ).expect("seal succeeds");
                    prop_assert_eq!(stx.created.len(), 1);
                    unspent.push(note);
                    alice_available -= v;
                }
                Op::OpenLatest => {
                    if let Some(note) = unspent.pop() {
                        let stx = note_open(
                            &mut ledger,
                            &mut pool,
                            journal,
                            TransferId::from_os_rng(),
                            &note,
                            &bob_spend,
                            &pool_acct,
                            &bob,
                            open_authority.clone(),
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
                            journal,
                            TransferId::from_os_rng(),
                            &note,
                            &bob_spend,
                            &pool_acct,
                            &bob,
                            open_authority.clone(),
                            ts,
                        );
                        prop_assert_eq!(result.map(|_| ()), Err(NotePoolError::DoubleSpend));
                    }
                }
            }
        }

        // The pool, an asset, is credited by seals and debited by opens:
        // its net is minus the unspent notes' total.
        let unspent_total: u64 = unspent.iter().map(|n| n.value).sum();
        let pool_settled = ledger.accounts[&pool_acct.id.0].net(Layer::Settled);
        prop_assert_eq!(pool_settled, -i128::from(unspent_total));
        prop_assert_eq!(
            ledger.accounts[&alice.id.0].net(Layer::Settled),
            i128::from(alice_available)
        );
    }
}
