# CipherClerk

A `no_std + alloc` Rust core library for a **confidential
double-entry financial ledger**. Targets a `riscv32imac` VM and a
separate zkVM. Default builds ship a transparent kernel; privacy
levels (amount / graph / metadata / payee) layer on as opt-in cargo
features.

> **📖 Read the [book](docs/src/SUMMARY.md)** for the tutorial path
> through the privacy ladder, CLI walkthroughs, and integration
> guides. Build locally with `cd docs && mdbook serve`.

## Status

- 319 tests passing across the workspace.
- Builds clean for `riscv32imac-unknown-none-elf` (kernel) and the
  host workspace.
- All crypto schemes are ports of published constructions; `*-experimental`
  features stay gated until external review.
- See [STATUS](STATUS.md) for the live capability matrix and
  [PLAN](PLAN.md) for what's next.

## Hello, ledger

```rust,ignore
use cipher_clerk::prelude::*;
use cipher_clerk::helpers::{MemLedger, MemOracle, bootstrap_journal};

let registrar = Keypair::generate();
let journal_id = JournalId::new();
let mut state = MemLedger::new();
let mut oracle = MemOracle::new();
bootstrap_journal(&mut state, journal_id, registrar.public, /*code=*/ 1);

let alice = state.create_account(journal_id, alice_kp.public, /*ledger=*/ 840, 100, &registrar.secret)?;
let bob   = state.create_account(journal_id, bob_kp.public,   /*ledger=*/ 840, 100, &registrar.secret)?;

let blinding = Blinding::random(&mut rand_core::OsRng);
let amt = Amount::commit(100, &blinding);
oracle.openings.insert(amt.0, (100, blinding));

let t = Transfer::builder(journal_id)
    .debit(&alice, Layer::Settled, amt)
    .credit(&bob,  Layer::Settled, amt)
    .signed_with(&[(&alice, &alice_kp.secret)]);

state.apply_batch_with_openings(&[t], &mut oracle, /*ts=*/ 1_000_000);
```

→ Full walkthrough: [book / Quickstart](docs/src/quickstart.md).

## CLI

A `cipherclerk` binary lives in `cli/` with the full library surface
behind a CSV-backed state file. Top-level commands cover everyday
transparent operations; advanced privacy / settlement / audit /
diagnostics are grouped under named subcommand verbs (`cross`,
`shielded`, `settle`, `audit`, `fmd`, `stealth`, `inspect`).

```sh
cargo run -p cipherclerk-cli -- -p ./mystate init
cargo run -p cipherclerk-cli -- -p ./mystate account create alice
cargo run -p cipherclerk-cli -- -p ./mystate deposit alice 1000
cargo run -p cipherclerk-cli -- -p ./mystate transfer alice bob 250
cargo run -p cipherclerk-cli -- -p ./mystate balance alice
```

→ Full walkthrough: [book / CLI basics](docs/src/cli/basics.md) and
[CLI privacy commands](docs/src/cli/privacy.md). End-to-end demo:
`bash examples/demo.sh`.

## Crate layout

- `cipher-clerk` (this crate, `src/`) — the kernel, types, crypto
  primitives, and feature-gated privacy modules.
- `cipherclerk-cli` (`cli/`) — showcase binary and CSV state.
- `docs/` — the book (tutorial + deep-dive references).
- `examples/` — `quickstart.rs` (library) and `demo.sh` (CLI).

## License

Apache-2.0 OR MIT, at your option.
