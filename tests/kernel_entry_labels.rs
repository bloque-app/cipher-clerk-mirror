//! An entry's `ledger` and `code` must equal those of the account it
//! touches. Zero-sum groups entries by their own `(ledger, layer)`
//! labels, so a mislabelled entry would let a debtor move value between
//! currencies at 1:1 with only their own signature.

#![cfg(feature = "helpers")]

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;
use cipher_clerk::state::PendingStatus;

struct Fixture {
    ledger: MemLedger,
    oracle: MemOracle,
    journal: JournalId,
    alice_usd: Account,
    alice_usd_kp: Keypair,
    alice_eur: Account,
    vault_usd: Account,
    vault_eur: Account,
    vault_eur_kp: Keypair,
}

fn open(
    ledger: &mut MemLedger,
    oracle: &mut MemOracle,
    registrar: &Keypair,
    account: Account,
) -> Account {
    let r = cipher_clerk::apply_account_creations(
        ledger,
        &[CreateAccount::signed(account.clone(), &registrar.secret)],
        oracle,
        500_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    account
}

fn fixture() -> Fixture {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let usd = Iso4217::USD.as_ledger_id();
    let eur = Iso4217::EUR.as_ledger_id();

    let alice_usd_kp = Keypair::generate();
    let alice_eur_kp = Keypair::generate();
    let vault_usd_kp = Keypair::generate();
    let vault_eur_kp = Keypair::generate();
    let alice_usd = open(
        &mut ledger,
        &mut oracle,
        &registrar,
        Account::liability(journal, alice_usd_kp.public, usd, BankCode::Checking),
    );
    let alice_eur = open(
        &mut ledger,
        &mut oracle,
        &registrar,
        Account::liability(journal, alice_eur_kp.public, eur, BankCode::Checking),
    );
    let vault_usd = open(
        &mut ledger,
        &mut oracle,
        &registrar,
        Account::asset(journal, vault_usd_kp.public, usd, BankCode::Vault),
    );
    let vault_eur = open(
        &mut ledger,
        &mut oracle,
        &registrar,
        Account::asset(journal, vault_eur_kp.public, eur, BankCode::Vault),
    );
    Fixture {
        ledger,
        oracle,
        journal,
        alice_usd,
        alice_usd_kp,
        alice_eur,
        vault_usd,
        vault_eur,
        vault_eur_kp,
    }
}

/// A transfer debiting `from` and crediting `to`, with both entries
/// labelled `(ledger, code)` regardless of the accounts' own values.
fn labelled(
    journal: JournalId,
    from: &Account,
    to: &Account,
    amount: Amount,
    ledger: u32,
    code: u16,
    layer: Layer,
) -> Transfer {
    let id = TransferId::random();
    Transfer::draft(
        id,
        journal,
        vec![
            Entry::debit(
                EntryId::random(),
                id,
                journal,
                from.id,
                layer,
                amount,
                ledger,
                code,
            ),
            Entry::credit(
                EntryId::random(),
                id,
                journal,
                to.id,
                layer,
                amount,
                ledger,
                code,
            ),
        ],
    )
}

#[test]
fn one_to_one_cross_currency_conversion_is_refused() {
    let mut f = fixture();
    let usd = f.alice_usd.ledger;
    let amount = f.oracle.commit(100);
    // Debit Alice's USD account and credit her EUR account, both entries
    // labelled USD: the USD group sums to zero and only Alice signs.
    let t = labelled(
        f.journal,
        &f.alice_usd,
        &f.alice_eur,
        amount,
        usd,
        f.alice_usd.code,
        Layer::Settled,
    )
    .signed_by(&[&f.alice_usd_kp.secret]);
    let tid = t.id;
    let r = f
        .ledger
        .apply_batch_with_openings(&[t], &mut f.oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::EntryLedgerMismatch);
    assert!(!f.ledger.transfers.contains_key(&tid.0));
    assert_eq!(
        f.ledger.accounts[&f.alice_eur.id.0].balance(Layer::Settled),
        &BalancePair::ZERO
    );
}

#[test]
fn entry_code_differing_from_its_account_is_refused() {
    let mut f = fixture();
    let usd = f.alice_usd.ledger;
    let amount = f.oracle.commit(5);
    // Same currency on both sides; only the code label is wrong.
    let t = labelled(
        f.journal,
        &f.alice_usd,
        &f.vault_usd,
        amount,
        usd,
        BankCode::Revenue.as_code(),
        Layer::Settled,
    )
    .signed_by(&[&f.alice_usd_kp.secret]);
    let r = f
        .ledger
        .apply_batch_with_openings(&[t], &mut f.oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::EntryLedgerMismatch);
}

#[test]
fn two_currency_exchange_still_passes() {
    let mut f = fixture();
    let usd_amt = f.oracle.commit(100);
    let eur_amt = f.oracle.commit(90);
    let t = Transfer::builder(f.journal)
        .debit(&f.alice_usd, Layer::Settled, usd_amt)
        .credit(&f.vault_usd, Layer::Settled, usd_amt)
        .debit(&f.vault_eur, Layer::Settled, eur_amt)
        .credit(&f.alice_eur, Layer::Settled, eur_amt)
        .signed_with(&[
            (&f.alice_usd, &f.alice_usd_kp.secret),
            (&f.vault_eur, &f.vault_eur_kp.secret),
        ]);
    let r = f
        .ledger
        .apply_batch_with_openings(&[t], &mut f.oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);
}

/// Store `t` as an accepted transfer without running the kernel, the
/// way a ledger written by an earlier version could hold it.
fn inject(f: &mut Fixture, t: Transfer) {
    f.ledger.put_transfer(t, &mut f.oracle);
}

#[test]
fn finalizing_a_pending_with_mislabelled_entries_is_refused() {
    for flag in [
        TransferFlags::POST_PENDING_TRANSFER,
        TransferFlags::VOID_PENDING_TRANSFER,
    ] {
        let mut f = fixture();
        let usd = f.alice_usd.ledger;
        let amount = f.oracle.commit(100);
        let pending = labelled(
            f.journal,
            &f.alice_usd,
            &f.alice_eur,
            amount,
            usd,
            f.alice_usd.code,
            Layer::Pending,
        )
        .with_flags(TransferFlags::PENDING);
        let pending_id = pending.id;
        inject(&mut f, pending);
        f.ledger
            .mark_pending_status(&pending_id, PendingStatus::Pending, &mut f.oracle);

        let finalize = Transfer::draft(TransferId::random(), f.journal, vec![])
            .finalizing(pending_id)
            .with_flags(flag)
            .signed_by(&[&f.alice_usd_kp.secret]);
        let r = f
            .ledger
            .apply_batch_with_openings(&[finalize], &mut f.oracle, 2_000_000);
        assert_eq!(r[0].status, EventStatus::EntryLedgerMismatch, "{flag:?}");
        assert_eq!(
            f.ledger.pending_statuses.get(&pending_id.0),
            Some(&PendingStatus::Pending)
        );
    }
}

#[test]
fn void_mirroring_a_mislabelled_original_is_refused() {
    let mut f = fixture();
    let usd = f.alice_usd.ledger;
    let amount = f.oracle.commit(100);
    let original = labelled(
        f.journal,
        &f.alice_eur,
        &f.alice_usd,
        amount,
        usd,
        f.alice_usd.code,
        Layer::Settled,
    );
    let original_id = original.id;
    let mirrored: Vec<Entry> = original
        .entries
        .iter()
        .map(|e| {
            let id = EntryId::random();
            match e.direction {
                Direction::Debit => Entry::credit(
                    id,
                    TransferId::ZERO,
                    e.journal_id,
                    e.account_id,
                    e.layer,
                    e.amount,
                    e.ledger,
                    e.code,
                ),
                Direction::Credit => Entry::debit(
                    id,
                    TransferId::ZERO,
                    e.journal_id,
                    e.account_id,
                    e.layer,
                    e.amount,
                    e.ledger,
                    e.code,
                ),
            }
        })
        .collect();
    inject(&mut f, original);

    let void_id = TransferId::random();
    let entries = mirrored
        .into_iter()
        .map(|mut e| {
            e.transfer_id = void_id;
            e
        })
        .collect();
    let void = Transfer::draft(void_id, f.journal, entries)
        .voiding(original_id)
        .signed_by(&[&f.alice_usd_kp.secret]);
    let r = f
        .ledger
        .apply_batch_with_openings(&[void], &mut f.oracle, 2_000_000);
    assert_eq!(r[0].status, EventStatus::EntryLedgerMismatch);
}

#[test]
fn void_whose_entries_differ_in_code_does_not_mirror() {
    let mut f = fixture();
    let amount = f.oracle.commit(10);
    let original = Transfer::builder(f.journal)
        .debit(&f.alice_usd, Layer::Settled, amount)
        .credit(&f.vault_usd, Layer::Settled, amount)
        .signed_with(&[(&f.alice_usd, &f.alice_usd_kp.secret)]);
    let original_id = original.id;
    let r = f
        .ledger
        .apply_batch_with_openings(&[original], &mut f.oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    let vault_usd_code = f.vault_usd.code;
    let mut void = Transfer::builder(f.journal)
        .debit(&f.vault_usd, Layer::Settled, amount)
        .credit(&f.alice_usd, Layer::Settled, amount)
        .voiding(original_id)
        .build_unsigned();
    for e in void.entries.iter_mut() {
        e.code = vault_usd_code.wrapping_add(1);
    }
    let r = f
        .ledger
        .apply_batch_with_openings(&[void], &mut f.oracle, 2_000_000);
    assert_eq!(r[0].status, EventStatus::VoidEntriesMustMirror);
}
