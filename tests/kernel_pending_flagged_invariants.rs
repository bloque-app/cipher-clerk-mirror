//! Confirms that the pending-creation negativity check transitively
//! prevents post-finalize from ever pushing a flagged account's
//! Settled-layer net negative. Documents the reasoning in the
//! `apply_pending_finalize` doc comment.

#![cfg(feature = "helpers")]

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;

fn open_account_flagged(
    ledger: &mut MemLedger,
    oracle: &mut MemOracle,
    journal: JournalId,
    registrar: &Keypair,
    kind: AccountKind,
    currency: u32,
    flagged: bool,
) -> (Account, Keypair) {
    let kp = Keypair::generate();
    let mut account = Account::open(kind, journal, kp.public, currency, BankCode::Checking);
    if flagged {
        account = account.with_flags(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE);
    }
    let r = cipher_clerk::apply_account_creations(
        ledger,
        &[CreateAccount::signed(account.clone(), &registrar.secret)],
        oracle,
        500_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    (account, kp)
}

#[test]
fn pending_credit_side_on_flagged_asset_is_rejected_at_creation() {
    // Audit's scenario: flagged debit-normal asset receiving a
    // credit-side pending entry. If allowed, the subsequent post
    // would add credit to Settled and could push Settled net
    // negative. The kernel must reject the pending creation itself.
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let (asset_acct, _asset_kp) = open_account_flagged(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
        Iso4217::USD.as_ledger_id(),
        /* flagged */ true,
    );
    // The other side is a liability — has no flag, can absorb the
    // counter-debit on Pending.
    let (liab, liab_kp) = open_account_flagged(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
        Iso4217::USD.as_ledger_id(),
        /* flagged */ false,
    );

    let amt = oracle.commit(100);
    // Try to credit the flagged asset on Pending. Pending net for a
    // dr-normal account = dr − cr = −100 → negative → rejected.
    let pending_t = Transfer::builder(journal)
        .flags(TransferFlags::PENDING)
        .debit(&liab, Layer::Pending, amt)
        .credit(&asset_acct, Layer::Pending, amt)
        .signed_with(&[(&liab, &liab_kp.secret)]);
    let r = ledger.apply_batch_with_openings(&[pending_t], &mut oracle, 600_000);
    assert_eq!(r[0].status, EventStatus::BalanceMustNotBeNegative);
}

#[test]
fn pending_debit_side_on_flagged_liability_is_rejected_at_creation() {
    // Symmetric case: flagged credit-normal liability receiving a
    // debit-side pending entry. Pending net for cr-normal = cr − dr
    // = −100 → negative → rejected at creation.
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let (liab, liab_kp) = open_account_flagged(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
        Iso4217::USD.as_ledger_id(),
        true,
    );
    let (asset_acct, _) = open_account_flagged(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
        Iso4217::USD.as_ledger_id(),
        false,
    );

    let amt = oracle.commit(50);
    let pending_t = Transfer::builder(journal)
        .flags(TransferFlags::PENDING)
        .debit(&liab, Layer::Pending, amt)
        .credit(&asset_acct, Layer::Pending, amt)
        .signed_with(&[(&liab, &liab_kp.secret)]);
    let r = ledger.apply_batch_with_openings(&[pending_t], &mut oracle, 700_000);
    assert_eq!(r[0].status, EventStatus::BalanceMustNotBeNegative);
}
