# Quickstart

Five minutes to a working transparent ledger: two accounts, one
transfer, balance read.

## Add the dependency

```toml
[dependencies]
cipher-clerk = { version = "0.3", features = ["helpers"] }
```

The `helpers` feature provides `MemLedger`, the in-memory reference
store. Real deployments implement the `LedgerState` trait against
their own storage, covered in
[Embedding cipher-clerk](integration/embedding.md).

## A transparent transfer

```rust,ignore
use cipher_clerk::prelude::*;
use cipher_clerk::helpers::MemLedger;

// Owners are identity ids under VOS, public keys standalone. The host
// knows who each event acts for and says so with an `Authority`.
let registrar: Owner = [0xEE; 32];
let bank: Owner = [0xB0; 32];
let alice: Owner = [0xA1; 32];

// Ids are the caller's too: a VOS agent derives them from its batch's
// seed so every replica agrees; host tooling may draw them
// (`AccountId::from_os_rng()`, feature `helpers`).

// 1. The host writes a journal naming its registrar.
let mut ledger = MemLedger::new();
let journal = ledger.bootstrap_journal(JournalId([1; 16]), registrar, /*code=*/ 1);

// 2. Create the bank's vault (an asset) and Alice's wallet (what the
//    bank owes her) under the registrar's authority.
let vault = Account::open(AccountId([2; 16]), AccountKind::Asset, journal, Holder::Operator(bank), Iso4217::USD, BankCode::Vault)?;
let wallet = Account::open(AccountId([3; 16]), AccountKind::Liability, journal, Holder::User(alice), Iso4217::USD, BankCode::Checking)?;
let created = cipher_clerk::apply_account_creations(
    &mut ledger,
    &[vault.clone(), wallet.clone()].map(|a| Authorized::new(a, Authority::of([registrar]))),
    /*timestamp=*/ 500_000,
);
assert!(created.iter().all(|r| r.status == EventStatus::Created));

// 3. A $100 deposit: the vault's cash grows, which only the bank can
//    vouch for; Alice's wallet takes a push payment, which needs no one.
let deposit = Transfer::builder(TransferId([4; 16]), journal)
    .debit(&vault, Layer::Settled, Value(100))
    .credit(&wallet, Layer::Settled, Value(100))
    .build();
let results = cipher_clerk::apply_batch(
    &mut ledger,
    &[Authorized::new(deposit, Authority::of([bank]))],
    /*timestamp=*/ 1_000_000,
);
assert_eq!(results[0].status, EventStatus::Created);

// 4. Alice's balance, on her wallet's normal side.
assert_eq!(ledger.accounts[&wallet.id.0].net(Layer::Settled), 100);
```

Amounts are plain `Value`s in the currency's smallest unit. The
kernel touches them only through the `ValueModel` seam, so a space
could choose a confidential model instead; one is written up and
postponed in `docs/confidential-value.md`.

## What just happened

- The **registrar** authorizes each account creation; under VOS it is
  a role or grant. A user may not own a debit-normal account:
  `Holder` refuses it, since such an account's owner vouches that its
  asset grew.
- Each `Transfer` carries two or more **entries**, each pointing at
  one account on one balance **layer** in one direction (debit or
  credit). The kernel enforces zero-sum per `(ledger, layer)`.
- Every entry needs its account owner's **authority**, except a
  credit to a credit-normal account. The host builds the authority;
  the kernel checks no signature. A standalone host can build it from
  Schnorr signatures with the `signatures` feature.

## Try the CLI

```sh
cargo run -p cipherclerk-cli -- \
    -p /tmp/showcase init
cargo run -p cipherclerk-cli -- \
    -p /tmp/showcase account open alice
cargo run -p cipherclerk-cli -- \
    -p /tmp/showcase deposit alice 1000
cargo run -p cipherclerk-cli -- \
    -p /tmp/showcase balance alice
```

Same kernel and data model, driven from the shell. The
[CLI chapter](cli/basics.md) covers the full surface.

## Next

You have a transparent ledger. The privacy layers below are
prototypes, not for value; where you read next depends on your threat
model:

- An observer should not learn **transfer values** → [L1: hidden amounts](layers/l1-amounts.md) (postponed).
- An observer should not link **sender to recipient** → [L2: hidden graph](layers/l2-graph.md).
- An observer should not learn **whether anything happened** for an account → [L3 metadata](layers/l3-metadata.md).
- Recipients should publish **unlinkable payment addresses** → [L3 payee](layers/l3-payee.md).

The layers compose; the L3 payee chapter shows all four at once.
