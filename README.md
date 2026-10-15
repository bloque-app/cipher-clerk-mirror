# CipherClerk

A `no_std + alloc` Rust core library for a **double-entry financial
ledger** that runs inside a VOS agent as is, and builds for
`riscv32imac`. Default builds ship the operator-readable kernel:
plain amounts, authority from the host, point reads and writes,
versioned encodings; payments between spaces, the window statements
that settle them (feature `settlement`), and predicates over an
account's balance.
Privacy modules (graph / metadata / payee) are opt-in cargo features
and not for value; a confidential value model is written up and
postponed (`docs/confidential-value.md`).

> **📖 Read the [book](docs/src/SUMMARY.md)** for the tutorial path
> through the privacy ladder, CLI walkthroughs, and integration
> guides, among them [running inside VOS](docs/src/integration/vos.md).
> Build locally with `cd docs && mdbook serve`.

## Status

- Version 0.3.0: the v0.2 kernel surface ([docs/kernel-v2.md](docs/kernel-v2.md)),
  with randomness as a parameter: nothing reads the OS random source
  unless the caller passes it or uses a `helpers` convenience.
- 315 tests passing across the workspace (`--all-features`).
- Builds clean for `riscv32imac-unknown-none-elf` (kernel) and the
  host workspace.
- The VOS fit check passes: host and PVM agree byte for byte on
  `riscv64em-vos`, the kernel touches only point keys its events name,
  links no hash and no curve arithmetic, fits a handler's heap, and
  fuzzing under `panic = "abort"` finds no panic
  (`cargo test --manifest-path fit/Cargo.toml`).
- All crypto schemes are ports of published constructions; `*-experimental`
  features stay gated until external review.
- See [STATUS](STATUS.md) for the live capability matrix and
  [PLAN](PLAN.md) for what's next.

## Hello, ledger

```rust,ignore
use cipher_clerk::prelude::*;
use cipher_clerk::helpers::MemLedger;

// The host knows who each event acts for: under VOS the caller's
// identity, standalone verified signatures (feature `signatures`).
let (registrar, bank, alice): (Owner, Owner, Owner) = ([0xEE; 32], [0xB0; 32], [0xA1; 32]);
// Ids are the caller's too: a VOS agent derives them from its batch's
// seed; host tooling may draw them (`AccountId::from_os_rng()`, feature
// `helpers`). Nothing in the library reads the OS random source unless
// asked to.
let mut ledger = MemLedger::new();
let journal = ledger.bootstrap_journal(JournalId([1; 16]), registrar, /*code=*/ 1);

let vault = Account::open(AccountId([2; 16]), AccountKind::Asset, journal, Holder::Operator(bank), Iso4217::USD, BankCode::Vault)?;
let wallet = Account::open(AccountId([3; 16]), AccountKind::Liability, journal, Holder::User(alice), Iso4217::USD, BankCode::Checking)?;
cipher_clerk::apply_account_creations(
    &mut ledger,
    &[vault.clone(), wallet.clone()].map(|a| Authorized::new(a, Authority::of([registrar]))),
    /*ts=*/ 500_000,
);

// Debiting the vault records cash arriving: the bank vouches for it.
let deposit = Transfer::builder(TransferId([4; 16]), journal)
    .debit(&vault, Layer::Settled, Value(100))
    .credit(&wallet, Layer::Settled, Value(100))
    .build();
cipher_clerk::apply_batch(&mut ledger, &[Authorized::new(deposit, Authority::of([bank]))], /*ts=*/ 1_000_000);
```

→ Full walkthrough: [book / Quickstart](docs/src/quickstart.md).

## CLI

A `cipherclerk` binary lives in `cli/`: one ledger directory per
space, kept as CSV. It showcases the transparent ledger (accounts
opened with their holders, transfers, two-phase payments with expiry,
voids, predicates) and payments between two spaces with the window
that settles them. It is each space's host: it holds every owner's
key and signs for whoever acts, so the authority rule's refusals show.

```sh
cargo run -p cipherclerk-cli -- -p ./a init
cargo run -p cipherclerk-cli -- -p ./a account open alice
cargo run -p cipherclerk-cli -- -p ./a account open bob
cargo run -p cipherclerk-cli -- -p ./a deposit alice 1000
cargo run -p cipherclerk-cli -- -p ./a pending alice bob 250
cargo run -p cipherclerk-cli -- -p ./a check alice at-least 700
```

→ Full walkthrough: [book / CLI basics](docs/src/cli/basics.md) and
[payments between spaces](docs/src/cli/spaces.md). End to end:
`bash examples/demo.sh`.

## Crate layout

- `cipher-clerk` (this crate, `src/`) — the kernel, types, payments and
  settlement between spaces, crypto primitives, and feature-gated
  privacy modules.
- `cipherclerk-cli` (`cli/`) — showcase binary and CSV state.
- `fit/` — the VOS fit check, a workspace of its own with a PVM guest.
- `docs/` — the book (tutorial + deep-dive references), the v0.2
  kernel surface (`kernel-v2.md`) and the plan it follows
  (`viability-plan.md`).
- `examples/` — `quickstart.rs`, `shielded_send.rs` and
  `stealth_send.rs` (library) and `demo.sh` (CLI).

## License

Apache-2.0 OR MIT, at your option.
