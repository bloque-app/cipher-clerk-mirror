//! Multi-currency exchange: 4-entry transfer with per-(ledger, layer)
//! zero-sum holding independently for each currency.

#![cfg(feature = "helpers")]

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;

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

#[test]
fn exchange_balances_per_currency_independently() {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);

    let usd = Iso4217::USD.as_ledger_id();
    let eur = Iso4217::EUR.as_ledger_id();

    let (alice_usd, alice_usd_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
        usd,
    );
    let (alice_eur, _) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
        eur,
    );
    let (vault_usd, _) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
        usd,
    );
    let (vault_eur, vault_eur_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
        eur,
    );

    // Same-currency check first: a one-way transfer alice_usd → alice_eur is
    // unbalanced per-currency and rejected.
    let bad_amt = oracle.commit(100);
    let bad = Transfer::builder(journal)
        .debit(&alice_usd, Layer::Settled, bad_amt)
        .credit(&alice_eur, Layer::Settled, bad_amt)
        .signed_with(&[(&alice_usd, &alice_usd_kp.secret)]);
    let r = ledger.apply_batch_with_openings(&[bad], &mut oracle, 600_000);
    assert_eq!(r[0].status, EventStatus::UnbalancedTransfer);

    // Real exchange: 100 USD for 90 EUR.
    let from_amt = oracle.commit(100);
    let to_amt = oracle.commit(90);
    let xfer = Transfer::builder(journal)
        .debit(&alice_usd, Layer::Settled, from_amt)
        .credit(&vault_usd, Layer::Settled, from_amt)
        .debit(&vault_eur, Layer::Settled, to_amt)
        .credit(&alice_eur, Layer::Settled, to_amt)
        .signed_with(&[
            (&alice_usd, &alice_usd_kp.secret),
            (&vault_eur, &vault_eur_kp.secret),
        ]);
    let r = ledger.apply_batch_with_openings(&[xfer], &mut oracle, 700_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // Each currency's books balance.
    let bal = |id: AccountId, kind: AccountKind| {
        let acct = ledger.accounts.get(&id.0).unwrap();
        let layer = Layer::Settled.as_index();
        let dr = acct.balances[layer].dr.0;
        let cr = acct.balances[layer].cr.0;
        let v = |bytes: &[u8; 32], side: Direction| {
            // Just asserting the side balances exist; real value comes from openings.
            let _ = (bytes, side);
        };
        v(&dr, Direction::Debit);
        v(&cr, Direction::Credit);
        match kind {
            AccountKind::Asset => "asset",
            AccountKind::Liability => "liability",
            _ => "other",
        }
    };

    // Quick balance-via-history sanity (uses oracle openings).
    fn settled_value(ledger: &MemLedger, oracle: &MemOracle, account: &Account) -> i64 {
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

    // Account balances reflect the entries: alice_usd's customer claim
    // shrunk by 100 (debit on a cr-normal account), and the vault_usd
    // asset shrunk by 100 too (credit on a dr-normal account). On the
    // EUR side, alice's claim grew 90 and vault_eur's asset grew 90.
    // The kernel's per-(ledger, layer) zero-sum invariant — checking
    // entry sums, not account balances — is what holds across both
    // currencies; the account balances above are individual
    // consequences of each account's `normal_balance`.
    assert_eq!(settled_value(&ledger, &oracle, &alice_usd), -100);
    assert_eq!(settled_value(&ledger, &oracle, &vault_usd), -100);
    assert_eq!(settled_value(&ledger, &oracle, &alice_eur), 90);
    assert_eq!(settled_value(&ledger, &oracle, &vault_eur), 90);

    // Both kinds shown for completeness.
    let _ = bal(alice_usd.id, AccountKind::Liability);
    let _ = bal(vault_eur.id, AccountKind::Asset);
}
