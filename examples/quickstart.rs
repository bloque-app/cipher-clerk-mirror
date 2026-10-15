//! Quick-start, with concept explanations inline.
//!
//! Walks through the moving parts of a double-entry ledger built with
//! cipher-clerk:
//!
//!   1. The **ledger** (storage) behind the `LedgerState` trait.
//!   2. A **journal** with a **registrar** that authorizes new accounts.
//!   3. **Accounts**: asset (debit-normal) and liability
//!      (credit-normal), each with an owner.
//!   4. A balanced **transfer** under the **authority** of the owners
//!      the kernel's rule asks for.
//!
//! Run with:
//!   cargo run --features helpers,signatures --example quickstart

use cipher_clerk::helpers::MemLedger;
use cipher_clerk::prelude::*;

fn main() {
    // ============================================================
    // 1. The ledger.
    // ============================================================
    //
    // A `LedgerState` holds the world state: accounts, transfers,
    // journals, idempotency keys, voided-transfer marks and pending
    // statuses, through point reads and writes. `MemLedger` is the
    // in-memory reference store; a host plugs in its own storage.
    let mut ledger = MemLedger::new();

    // ============================================================
    // 2. Journal and registrar.
    // ============================================================
    //
    // A journal is a scope inside which accounts transact; accounts in
    // different journals cannot. Its registrar is who may create
    // accounts in it. The host writes journals; from there on, account
    // creations go through the kernel.
    //
    // Under VOS an owner is an identity id and the host knows who is
    // calling. Standalone, an owner is a public key and the host learns
    // who is calling from signatures: here, the `signatures` helper.
    let registrar = Keypair::generate(&mut rand_core::OsRng);
    let journal = ledger.bootstrap_journal(
        JournalId::from_os_rng(),
        registrar.public,
        /* code */ 1,
    );

    // ============================================================
    // 3. Accounts.
    // ============================================================
    //
    // The bank's vault is an asset (debit-normal: balance = debits −
    // credits); Alice's deposit is a liability of the bank to her
    // (credit-normal). A debit-normal account's owner vouches that its
    // asset grew, so only the operator or a custodian holds one:
    // `Holder` refuses a user.
    //
    // The `ledger` field (840 = ISO 4217 USD) tags the currency;
    // accounts in different currencies cannot transact directly. The
    // `code` is an application tag the kernel does not interpret.
    let bank = Keypair::generate(&mut rand_core::OsRng);
    let alice_kp = Keypair::generate(&mut rand_core::OsRng);
    let open = |kind, holder| {
        Account::open(
            AccountId::from_os_rng(),
            kind,
            journal,
            holder,
            Iso4217::USD,
            BankCode::Checking,
        )
        .expect("the holder may hold this kind")
    };
    let vault = open(AccountKind::Asset, Holder::Operator(bank.public.0));
    let alice = open(AccountKind::Liability, Holder::User(alice_kp.public.0));
    assert!(
        Account::<Value>::open(
            AccountId::from_os_rng(),
            AccountKind::Asset,
            journal,
            Holder::User(alice_kp.public.0),
            Iso4217::USD,
            BankCode::Checking,
        )
        .is_err()
    );

    // The registrar signs each creation; the signatures become the
    // event's authority, and the kernel checks it holds the journal's
    // registrar, that balances are zero (creation cannot mint), and
    // stores the account.
    let creations = [vault.clone(), alice.clone()].map(|account| {
        Signed::sign_with(account, &[&registrar.secret], &mut rand_core::OsRng)
            .authorize()
            .expect("our own signatures verify")
    });
    let results = cipher_clerk::apply_account_creations(
        &mut ledger,
        &creations,
        /* batch timestamp */ 500_000,
    );
    assert!(results.iter().all(|r| r.status == EventStatus::Created));
    println!("opened two accounts: the vault (asset) and alice (liability)");

    // ============================================================
    // 4. A balanced transfer, under its owners' authority.
    // ============================================================
    //
    // `Transfer::builder` takes each entry's ledger and code from the
    // account it touches. Debiting the vault records cash arriving,
    // which only the bank can vouch for; crediting Alice's deposit is a
    // push payment, which needs no one. So the bank alone signs.
    let deposit = Transfer::builder(TransferId::from_os_rng(), journal)
        .debit(&vault, Layer::Settled, Value(100))
        .credit(&alice, Layer::Settled, Value(100))
        .build();
    let by_alice = Signed::sign_with(deposit.clone(), &[&alice_kp.secret], &mut rand_core::OsRng)
        .authorize()
        .unwrap();
    let by_bank = Signed::sign_with(deposit, &[&bank.secret], &mut rand_core::OsRng)
        .authorize()
        .unwrap();

    // `apply_batch` validates and applies each event and returns one
    // `EventResult` apiece: `Created`, or the status saying why not.
    // The timestamp is the host's, one per batch; the kernel reads no
    // clock, so every replica reaches the same state.
    let results = cipher_clerk::apply_batch(&mut ledger, &[by_alice, by_bank], 1_000_000);
    println!("alice records a deposit:   {:?}", results[0].status);
    println!("the bank records it:       {:?}", results[1].status);
    assert_eq!(results[0].status, EventStatus::Unauthorized);
    assert_eq!(results[1].status, EventStatus::Created);
    println!("kernel-stamped timestamp:  {}", results[1].timestamp);

    // Balances are plain: each account's net on its normal side.
    let alice_after = &ledger.accounts[&alice.id.0];
    println!(
        "alice's settled balance: {}",
        alice_after.net(Layer::Settled)
    );
    assert_eq!(alice_after.net(Layer::Settled), 100);
}
