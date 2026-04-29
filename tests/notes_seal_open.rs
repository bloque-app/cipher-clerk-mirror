//! End-to-end seal/open: account → note pool → account, with kernel
//! debits/credits of a shielded-pool pseudo-account mirroring the
//! note pool's total balance.

#![cfg(all(feature = "helpers", feature = "viewing-keys", feature = "notes"))]

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::notes::{open, seal, Note, NotePool, NotePoolError};
use cipher_clerk::prelude::*;
use cipher_clerk::viewing_keys::SpendKey;
use rand_core::RngCore;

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

fn random_rho() -> [u8; 32] {
    let mut buf = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut buf);
    buf
}

#[test]
fn seal_open_round_trip_with_double_spend_protection() {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let usd = Iso4217::USD.as_ledger_id();

    // Set up: alice (liability), bob (liability), vault (asset),
    // shielded_pool (asset, the pool's mirror balance).
    let (alice, alice_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Liability, usd);
    let (bob, _bob_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Liability, usd);
    let (vault, vault_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Asset, usd);
    let (shielded_pool, pool_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Asset, usd);

    // Fund alice 200 USD (debit vault, credit alice).
    let fund_amt = oracle.commit(200);
    let fund_t = Transfer::builder(journal)
        .debit(&vault, Layer::Settled, fund_amt)
        .credit(&alice, Layer::Settled, fund_amt)
        .signed_with(&[(&vault, &vault_kp.secret)]);
    let r = ledger.apply_batch_with_openings(&[fund_t], &mut oracle, 600_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // ----- seal: alice → note (50 USD) -----
    let mut pool = NotePool::new();
    // Bob will receive the note (his pubkey owns it).
    let bob_spend = SpendKey::from_bytes(_bob_kp.secret.to_bytes()).unwrap();
    let note = Note {
        asset_tag: usd,
        value: 50,
        owner: _bob_kp.public,
        blinding: Blinding::random(&mut rand_core::OsRng),
        rho: random_rho(),
    };
    let stx = seal(
        &mut ledger,
        &mut pool,
        &mut oracle,
        journal,
        &alice,
        &alice_kp.secret,
        &shielded_pool,
        note.clone(),
        700_000,
    )
    .expect("seal succeeds");
    assert_eq!(stx.created.len(), 1);
    assert!(pool.contains_commitment(&note.commitment().unwrap()));

    // ----- open: bob spends the note -----
    let stx = open(
        &mut ledger,
        &mut pool,
        &mut oracle,
        journal,
        &note,
        &bob_spend,
        &shielded_pool,
        &pool_kp.secret,
        &bob,
        800_000,
    )
    .expect("open succeeds");
    assert_eq!(stx.spent.len(), 1);
    assert!(pool.is_spent(&note.nullifier(&bob_spend)));

    // ----- double-spend protection -----
    let again = open(
        &mut ledger,
        &mut pool,
        &mut oracle,
        journal,
        &note,
        &bob_spend,
        &shielded_pool,
        &pool_kp.secret,
        &bob,
        900_000,
    );
    assert_eq!(again.unwrap_err(), NotePoolError::DoubleSpend);

    // ----- balance sanity: alice -50, bob +50, shielded_pool 0 net -----
    fn settled_value(
        ledger: &MemLedger,
        oracle: &MemOracle,
        account: &Account,
    ) -> i64 {
        let mut dr = 0u64;
        let mut cr = 0u64;
        for transfer in ledger.transfers.values() {
            for entry in &transfer.entries {
                if entry.account_id != account.id || entry.layer != Layer::Settled {
                    continue;
                }
                let (v, _) = oracle.openings.get(&entry.amount.0).copied().unwrap();
                match entry.direction {
                    Direction::Debit => dr += v,
                    Direction::Credit => cr += v,
                }
            }
        }
        match account.normal_balance {
            Direction::Debit => dr as i64 - cr as i64,
            Direction::Credit => cr as i64 - dr as i64,
        }
    }
    assert_eq!(settled_value(&ledger, &oracle, &alice), 200 - 50);
    assert_eq!(settled_value(&ledger, &oracle, &bob), 50);
    // Shielded pool: debited 50 by open, credited 50 by seal → net 0
    // (asset balance = dr - cr = 50 - 50 = 0).
    assert_eq!(settled_value(&ledger, &oracle, &shielded_pool), 0);
}

#[test]
fn open_rejects_note_not_in_pool() {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let usd = Iso4217::USD.as_ledger_id();

    let (bob, _bob_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Liability, usd);
    let (shielded_pool, pool_kp) = open_account(&mut ledger, &mut oracle, journal, &registrar, AccountKind::Asset, usd);

    let bob_spend = SpendKey::from_bytes(_bob_kp.secret.to_bytes()).unwrap();
    let note = Note {
        asset_tag: usd,
        value: 10,
        owner: _bob_kp.public,
        blinding: Blinding::random(&mut rand_core::OsRng),
        rho: random_rho(),
    };

    let mut pool = NotePool::new();
    // Note never sealed → not in pool.
    let result = open(
        &mut ledger,
        &mut pool,
        &mut oracle,
        journal,
        &note,
        &bob_spend,
        &shielded_pool,
        &pool_kp.secret,
        &bob,
        700_000,
    );
    assert_eq!(result.unwrap_err(), NotePoolError::NoteNotInTree);
}
