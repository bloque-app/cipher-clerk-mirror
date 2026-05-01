# Quickstart

Five minutes to a working transparent ledger: two accounts, one
transfer, balance read.

## Add the dependency

```toml
[dependencies]
cipher-clerk = { version = "0.1", features = ["helpers", "signing"] }
```

The `helpers` feature provides an in-memory `MemLedger` and
`MemOracle` for getting started. Real deployments implement the
`LedgerState` and `Oracle` traits against their own storage —
covered in [Embedding cipher-clerk](integration/embedding.md).

## A transparent transfer

```rust,ignore
use cipher_clerk::prelude::*;
use cipher_clerk::helpers::{MemLedger, MemOracle, bootstrap_journal};

// 1. Boot a journal with a registrar.
let registrar = Keypair::generate();
let journal_id = JournalId::new();
let mut state = MemLedger::new();
let mut oracle = MemOracle::new();
bootstrap_journal(&mut state, journal_id, registrar.public, /*code=*/ 1);

// 2. Create two accounts under that journal.
let alice = Keypair::generate();
let bob = Keypair::generate();
let alice_acc = state.create_account(
    journal_id, alice.public,
    /*ledger=*/ 840, /*code=*/ 100, &registrar.secret,
)?;
let bob_acc = state.create_account(
    journal_id, bob.public,
    /*ledger=*/ 840, /*code=*/ 100, &registrar.secret,
)?;

// 3. Post a transfer: alice → bob, $100.
let amount = 100u64;
let blinding = Blinding::random(&mut rand_core::OsRng);
let amt = Amount::commit(amount, &blinding);
oracle.openings.insert(amt.0, (amount, blinding));

let t = Transfer::builder(journal_id)
    .debit(&alice_acc, Layer::Settled, amt)
    .credit(&bob_acc, Layer::Settled, amt)
    .signed_with(&[(&alice_acc, &alice.secret)]);

let results = state.apply_batch_with_openings(
    &[t], &mut oracle, /*timestamp_seed=*/ 1_000_000,
);
assert_eq!(results[0].status, EventStatus::Created);

// 4. Bob's balance now reflects the credit.
let (dr, cr) = state.balance(&bob_acc.id, Layer::Settled);
println!("bob credited: {:?}", cr); // → Pedersen commitment of $100
```

`Amount::commit` is a Pedersen commitment over the value with a
random blinding factor. The kernel verifies it opens to the claimed
value via the oracle. Even at L0, values on the wire are
commitments rather than plaintext — the [L1
chapter](layers/l1-amounts.md) explains why this matters.

## What just happened

- The **registrar** signs off on each `create_account` event. Keep
  the registrar key offline or swap it for an N-of-M threshold
  scheme.
- Each `Transfer` carries two or more **entries**, each pointing at
  one account on one balance **layer** in one direction (debit or
  credit). The kernel enforces zero-sum per `(ledger, layer)`.
- The **oracle** is the boundary where private inputs (here, the
  Pedersen openings) cross into the kernel. In a zkVM deployment
  it's replaced by witness data; the kernel API is the same.

## Try the CLI

```sh
cargo run -p cipherclerk-cli --features helpers -- \
    -p /tmp/showcase init
cargo run -p cipherclerk-cli --features helpers -- \
    -p /tmp/showcase account create alice
cargo run -p cipherclerk-cli --features helpers -- \
    -p /tmp/showcase deposit alice 1000
cargo run -p cipherclerk-cli --features helpers -- \
    -p /tmp/showcase balance alice
```

Same kernel and data model, driven from the shell. The
[CLI chapter](cli/basics.md) covers the full surface.

## Next

You have a transparent ledger. Where you go next depends on your
threat model:

- An observer should not learn **transfer values** → [L1: hidden amounts](layers/l1-amounts.md).
- An observer should not link **sender to recipient** → [L2: hidden graph](layers/l2-graph.md).
- An observer should not learn **whether anything happened** for an account → [L3 metadata](layers/l3-metadata.md).
- Recipients should publish **unlinkable payment addresses** → [L3 payee](layers/l3-payee.md).

The layers compose; the L3 payee chapter shows all four at once.
