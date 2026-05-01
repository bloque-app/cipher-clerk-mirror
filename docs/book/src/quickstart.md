# Quickstart

A five-minute end-to-end. We'll build a tiny ledger with two
accounts, post a transfer, and verify the balance — all transparent
(L0). No privacy features yet; that's the next chapters.

## Add the dependency

```toml
[dependencies]
cipher-clerk = { version = "0.1", features = ["helpers", "signing"] }
```

The `helpers` feature gives you in-memory `MemLedger` / `MemOracle`
for tests and showcase code. **Do not use `MemLedger` in
production** — implement [`LedgerState`] against your own storage.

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

That's the full L0 flow. The `Amount::commit` is a Pedersen
commitment to the value with a random blinding factor; the kernel
verifies the commitment opens to the claimed value via the oracle.
Even at L0, **values on the wire are commitments, not plaintext** —
the L1 chapter explains why this matters.

## What just happened

- The **registrar** signed off on each `create_account` event.
  Production deployments either keep the registrar key offline or
  swap it for an N-of-M threshold scheme.
- Each `Transfer` carries 2..N **entries**, each pointing at one
  account on one balance **layer** in one direction (debit /
  credit). The kernel enforces zero-sum per `(ledger, layer)`.
- The **oracle** is the boundary where private inputs (here, the
  Pedersen openings) cross into the kernel. In a zkVM deployment,
  the oracle is replaced by witness data; the kernel API doesn't
  change.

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

Same kernel, same data model — just driven from the shell. The CLI
chapter has the full surface; for now, this is enough to confirm
the build.

## Next

You now have a transparent ledger. Whether to layer privacy on top
depends on your threat model:

- Worried about an observer learning **transfer values**? → [L1: hidden amounts](layers/l1-amounts.md).
- Worried about an observer linking **sender to recipient**? → [L2: hidden graph](layers/l2-graph.md).
- Worried about an observer learning **whether anything happened** for an account? → [L3 metadata: FMD](layers/l3-metadata.md).
- Want recipients to publish **unlinkable payment addresses**? → [L3 payee: stealth addresses](layers/l3-payee.md).

The chapters compose. By the end you'll be doing all four at once.
