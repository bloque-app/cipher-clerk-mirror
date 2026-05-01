# CipherClerk

A `no_std` Rust core library for a **confidential double-entry
financial ledger**.

> **Tutorial** — read [`docs/book/`](docs/book/src/SUMMARY.md) for
> a layered walk through the privacy ladder (L0 transparent → L1
> hidden amounts → L2 hidden graph → L3 hidden metadata → L3
> hidden payee). Build with `cd docs/book && mdbook serve`.

You give it signed transfers; it gives you balanced state transitions
where amounts are hidden, accounts authenticate their own debits, and
every accept/reject decision is deterministic and reproducible — the
same code can run on a normal CPU, inside a virtualized execution
environment (a riscv-ish VM), or as a guest program inside a zkVM that
re-executes it to produce a proof.

```rust
use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;

let mut ledger = MemLedger::new();
let mut oracle = MemOracle::new();

let registrar = Keypair::generate();
let journal = ledger.bootstrap_journal(registrar.public, /* code */ 1);

let alice_kp = Keypair::generate();
let bob_kp = Keypair::generate();
let alice = Account::open(AccountKind::Asset,     journal, alice_kp.public, Iso4217::USD, BankCode::Checking);
let bob   = Account::open(AccountKind::Liability, journal, bob_kp.public,   Iso4217::USD, BankCode::Checking);
cipher_clerk::apply_account_creations(
    &mut ledger,
    &[CreateAccount::signed(alice.clone(), &registrar.secret),
      CreateAccount::signed(bob.clone(),   &registrar.secret)],
    &mut oracle, /* batch seed timestamp */ 500_000);

let amount = oracle.commit(100);
let transfer = Transfer::builder(journal)
    .debit(&alice, Layer::Settled, amount)
    .credit(&bob,  Layer::Settled, amount)
    .signed_with(&[(&alice, &alice_kp.secret)]);

cipher_clerk::apply_batch(&mut ledger, &[transfer], &mut oracle, 1_000_000);
```

A runnable version with comments lives in
[`examples/quickstart.rs`](examples/quickstart.rs); run it with
`cargo run --features helpers --example quickstart`.

## CLI showcase

The `cli/` workspace member ships a `cipherclerk` binary that persists
a single ledger as CSV files on disk:

```sh
cargo run -p cipherclerk-cli -- init
cargo run -p cipherclerk-cli -- account create alice
cargo run -p cipherclerk-cli -- account create bob
cargo run -p cipherclerk-cli -- deposit alice 1000        # debit vault, credit alice
cargo run -p cipherclerk-cli -- transfer alice bob 200
cargo run -p cipherclerk-cli -- list
cargo run -p cipherclerk-cli -- history alice --limit 10
```

`init` auto-creates a standing `vault` asset account that backs all
deposits. Customer accounts default to `liability` (the clerk owes its
customer); pick `--kind asset` for vault-style accounts and
`--currency 200840` (or any `u32`) for crypto / non-fiat ledger ids.

State persists as four CSVs under `--path` (default `./ledger`):
`meta.csv` (journal + registrar key), `accounts.csv`, `transfers.csv`,
`openings.csv` (demo-mode oracle: commit → value + blinding). Summary
columns are human-readable; `archive_hex` columns round-trip every
kernel-side field for lossless reload.

### Cross-clerk demo

Two ledger directories, one binary per clerk, one voucher file in
between. `viewing_keys` (envelope seal/open) + `voucher` (signed
cross-clerk wire format) wired together end-to-end:

```sh
# Bootstrap two clerks
cargo run -p cipherclerk-cli -- -p clerk1 init
cargo run -p cipherclerk-cli -- -p clerk2 init
cargo run -p cipherclerk-cli -- -p clerk1 account create alice
cargo run -p cipherclerk-cli -- -p clerk2 account create bob
cargo run -p cipherclerk-cli -- -p clerk1 deposit alice 1000

# Discover peer pubkeys (clerk's signing key + recipient's IVK pubkey)
CLERK2_PK=$(cargo run -q -p cipherclerk-cli -- -p clerk2 clerk-pubkey)
BOB_IVK=$(cargo run -q -p cipherclerk-cli -- -p clerk2 account ivk-pk bob)
CLERK1_PK=$(cargo run -q -p cipherclerk-cli -- -p clerk1 clerk-pubkey)

# clerk1: locally debit alice + emit a signed voucher
cargo run -p cipherclerk-cli -- -p clerk1 cross-send alice 100 \
    --to-clerk "$CLERK2_PK" --to-ivk-pk "$BOB_IVK" -o voucher.bin

# clerk2: verify signature, decrypt sealed envelope, locally credit bob
cargo run -p cipherclerk-cli -- -p clerk2 cross-receive bob \
    --voucher voucher.bin --from-clerk "$CLERK1_PK"
```

After: alice -100 / `outgoing-to-{clerk2}-USD` +100 on clerk1's books;
`incoming-from-{clerk1}-USD` +100 / bob +100 on clerk2's books. Each
side balances independently; the outgoing/incoming pseudo-accounts
mirror each other and would net out at settlement.

### Bilateral settlement

Each clerk produces a signed [`SettlementClaim`] for net flow vs each
peer; chain-side reconciliation checks they sum to identity:

```sh
cipherclerk -p clerk1 settle --peer "$CLERK2_PK" -o claim1.bin
cipherclerk -p clerk2 settle --peer "$CLERK1_PK" -o claim2.bin
cipherclerk             settle-reconcile claim1.bin claim2.bin
```

The two claims' Pedersen-commitment `net_flow`s sum to the identity
point exactly, because both clerks reference the same voucher amount
commitments (so blindings line up automatically). When the v0.2 zkVM
lands, this becomes the on-chain settlement check.

### One-shot demo

`examples/demo.sh` walks two clerks through every CLI feature in one
script — init / accounts / deposit / transfer / solvency rejection /
pending-post / multi-currency exchange / cross-clerk send-receive /
settlement reconcile / disclosure prove-verify / note seal-open.

```sh
bash examples/demo.sh
```

Scratch state lives under `/tmp/cipherclerk-demo/`; cleaned and
recreated on each run.

### Other CLI surface

- `pending` / `post` / `void` — two-phase transfers (kernel's
  `PENDING` / `POST_PENDING_TRANSFER` / `VOID_PENDING_TRANSFER`).
- `exchange <from> <to> <from-amount> <to-amount>` — 4-entry cross-
  currency transfer; per-currency zero-sum holds independently.
  Auto-creates a `vault-{currency}` for any new currency.
- `prove balance-at-least <name> <threshold> -o proof.bin` /
  `prove transfer-existed <id-prefix> -o proof.bin` /
  `verify <file> --clerk <hex>` — signed disclosure proofs (today)
  with the same wire shape v0.2 zk proofs will use.
- `account ivk-pk <name>` — per-account incoming-viewing-key pubkey
  for cross-clerk envelope sealing.

---

## Why you might want this

| You want… | Why this fits |
|---|---|
| **Confidential balances**, but still real double-entry accounting (debits = credits, no money created or destroyed) | Amounts are hidden inside `Amount` values; the kernel checks balance using homomorphic group equations, never plaintext |
| **Auditable, append-only history** with cryptographic guarantees, not just a database log | Voids are forward-mirror entries, never edits. Every accepted transfer is signature-authorized. State transitions are deterministic and reproducible |
| **A ledger that runs in unusual places** — embedded VMs, blockchain execution environments, zkVMs | `no_std` + `alloc`-only, no clock, no async, no allocator-clever tricks; all data structures are fixed-width and rkyv-archivable |
| **Strong invariants without committing to a database** | Storage-agnostic: you provide a `LedgerState` impl (in-memory map, Merkle witness, persistent KV) and the kernel stays pure |
| **Optional zk-proof generation** without committing to a specific zkVM | The kernel is a pure function of `(state, events, oracle, time_seed)`. Drop it into RISC Zero, SP1, Stwo, Nexus, etc., to prove correct execution — or never prove anything; same code |

---

## Glossary

The library uses a small vocabulary borrowed from accounting and from
ZK-friendly cryptography. If you've seen one but not the other, this is
the bridge.

### Accounting concepts

- **Ledger** — the whole book. In this library "ledger" appears in two
  places with two distinct meanings:
  - `LedgerState` (the trait): the host-supplied storage view holding
    accounts, transfers, journals, and side indexes. The mutable
    "world state" the kernel reads and writes.
  - `Account.ledger: u32` (the field): a *currency or asset class
    tag*. Two accounts on different `ledger` values cannot transact
    with each other directly. Mirrors TigerBeetle's `ledger` field;
    you might use ISO 4217 currency codes (840 for USD, 978 for EUR)
    or any application-defined tagging scheme.
- **Journal** — a *named scope* inside which accounts live and
  transfer to each other. Think of it as one company's books, or one
  product's books, or a single regulatory boundary. Accounts always
  belong to a journal, and a transfer's entries must all share the
  same journal. A journal is just a `Journal { id, registrar_auth_key,
  code }` record; the registrar is the only party that can authorize
  new accounts in it.
- **Account** — the named locus of value. Each account belongs to
  exactly one journal, declares one `ledger` (currency tag) and one
  `code` (application-defined sub-type, like "checking" vs "savings"),
  and tracks balances.
- **Direction (Debit / Credit)** — the two sides of every entry.
  Each account also has a `normal_balance` (Debit or Credit) that
  determines how the non-negativity check is computed. Asset accounts
  are debit-normal (balance = debits − credits ≥ 0); liability/equity
  accounts are credit-normal (balance = credits − debits ≥ 0).
- **Layer (Settled / Pending / Encumbrance)** — a per-account
  partition of the balance into three sub-balances, each tracked
  independently. Use `Settled` for normal posted balances, `Pending`
  for two-phase reservations (card holds, escrow), and `Encumbrance`
  for budget-style commitments. A transfer can touch multiple layers
  in one event; each layer balances independently.
- **Transfer** — one logical operation; carries a list of `Entry`s
  that together must satisfy double-entry per `(ledger, layer)`.
  Has an `id`, a `journal_id`, optional `external_id` for
  idempotency, and one signature per debited account.
- **Entry** — one line of a transfer: "this account, this layer,
  this direction, this amount". Multiple entries make up a transfer.
- **Voiding** — undoing a prior transfer by appending a new transfer
  whose entries mirror the original's with directions flipped.
  Never an in-place edit. The kernel rejects double-voids.
- **Linked chain** — a run of transfers that must commit
  atomically: contiguous events with the `LINKED` flag set, ending
  with one event without it. If any fails, all roll back.

### Roles

- **Registrar** — the per-journal authority that signs off on the
  creation of new accounts in the journal. A `Journal` carries the
  registrar's public key; `CreateAccount` events are
  signature-authorized against it. Bootstrap (creating the first
  registrar / first journal) is off-kernel; everything downstream
  is kernel-proven.
- **Account holder** — owns the secret key matching an `Account`'s
  `auth_key`. Only an account holder can debit their account
  (a transfer must carry one signature per *distinct debited
  account*).

### Cryptographic concepts

You don't need to understand any of these to use the library — the
defaults work and the public API uses plain-language names — but if
you want to look under the hood:

- **Amount** — a 32-byte value that hides an underlying `u64` integer.
  Internally a Pedersen commitment over Ristretto255, written
  `Com(value, blinding) = value·G + blinding·H`. Two amounts with the
  same value but different blindings are indistinguishable; same value
  AND same blinding produces identical bytes. Amounts compose
  homomorphically: `Com(a) + Com(b) = Com(a+b)` as group elements,
  which is what makes the per-`(ledger, layer)` zero-sum check
  possible without ever revealing the values.
- **Blinding** — a random scalar paired with each amount. Without it,
  hidden values would be guessable by exhaustion. The blinding is
  effectively the "key" that unlocks an amount's plaintext.
- **Oracle** — the `Oracle` trait gives the kernel a private port to
  three things it can't put on the public wire: the integer value
  behind an `Amount`, Merkle paths into state, and fresh blindings
  for kernel-derived amounts. On a normal CPU the oracle reads from
  the actor's local memory; inside a zkVM, from the prover's witness.
  ZK literature calls this a "witness oracle"; the API name is
  `Oracle` to keep the term mode-agnostic.
- **AuthKey / SecretKey / Keypair** — public/secret keys for signing
  transfers and account creations. Schnorr-on-Ristretto under the
  hood, with a blake2b challenge. You generate them with
  `Keypair::generate()`; the secret signs, the public goes on
  records (auth keys on accounts, registrar keys on journals).
- **Reveal** — what the oracle hands the kernel: `(value, blinding)`
  for an amount. The kernel re-derives `value·G + blinding·H` and
  checks it matches the public commitment, then uses `value` as a
  `u64` (which automatically bounds it to [0, 2^64)).

---

## Architecture in one paragraph

The kernel is a pure Rust function of `(state, events, oracle, time_seed)`.
You submit transfers (or account-creation events); the kernel runs the
double-entry rules over them, verifies signatures, asks the oracle for
amount openings to do range checks and rolling-balance updates on
hidden values, stamps deterministic timestamps, and produces an
`EventResult` per event with a closed-enum `EventStatus`. Storage is
your problem: you provide a `LedgerState` impl that the kernel
reads/writes through. The whole thing is `no_std` + `alloc` and never
calls a clock — the host stamps one timestamp per batch, and the
kernel derives strictly-monotonic per-event timestamps from it. Because
the kernel is deterministic and pure, dropping it into a zkVM as a
guest produces, for free, a proof that "I executed this batch on these
events in this state and got these results." No prover code lives in
this crate.

---

## What's in the box

- **`Account`** + **`Transfer`** + **`Entry`** + **`Journal`** value
  types, rkyv-archived for stable wire/Merkle bytes.
- **Three balance layers** per account: `Settled`, `Pending`,
  `Encumbrance`.
- **Per-`(ledger, layer)` zero-sum** invariant: a single transfer can
  touch multiple currencies and layers; each group balances
  independently.
- **Linked chains** for atomic multi-event groups.
- **Voiding via mirror entries** with double-void protection.
- **Idempotency** via per-transfer `external_id`.
- **`BALANCE_MUST_NOT_BE_NEGATIVE`** account flag enforces
  non-negativity via a range check on the post-update net balance
  commitment.
- **`CLOSING_DEBIT` / `CLOSING_CREDIT`** for atomically closing
  accounts at the end of their last transfer.
- **`IMPORTED`** for backfill / replay-from-history with
  caller-supplied timestamps.
- **`Keypair`**, **`Transfer::builder(...)`**, **`Account::open` /
  `Account::asset` / `Account::liability`**,
  **`MemLedger::bootstrap_journal`**, **`TransferBatch`** for
  ergonomic batched submission, **`MemLedger::account_history`** for
  cursor-paginated transfer history, and the `helpers` feature's
  `MemLedger` / `MemOracle` for prototype-grade plumbing.
- **Typed conventions** — `AccountKind { Asset, Liability, Equity,
  Revenue, Expense }`, `Currency` trait + `Iso4217`, `AccountCode`
  trait + `BankCode`. Bring your own currency enum for crypto /
  multi-asset ledgers (blanket `impl Currency for u32` keeps numeric
  literals working).
- **Closed error taxonomy** with a `transient()` classifier so
  callers can distinguish retry-safe failures from permanent ones.

## What it does not do

- Persistence — you bring storage (provide a `LedgerState` impl).
- Networking — you bring it.
- Generate zk-proofs itself — the kernel is shaped so a host zkVM can
  re-execute it and produce one, but the prover hookup lives outside
  this crate.
- High-level "templates" for composite operations — those compose at
  the layer above, e.g. as separate actors that emit primitive
  transfers.
- Viewing keys / disclosure proofs / cross-clerk vouchers / notes-and-
  nullifiers — module skeletons are stubbed today; bodies land in
  v0.2+. See the **Privacy levels** and **Roadmap** sections below.

## Cargo features

Production:

- *(default)* — `no_std`, `alloc`-only kernel + types. No off-VM
  helpers, no signing, no in-memory backends.
- `signing` — adds `Keypair`, `SecretKey`, `Transfer::signed_by`,
  `CreateAccount::signed`, etc. Requires `std` (pulls in
  `getrandom`).
- `helpers` (implies `signing`) — adds `cipher_clerk::helpers::MemLedger`
  and `MemOracle`, plus convenience constructors and
  `MemLedger::bootstrap_journal`. Use for tests and prototypes; not
  for production storage.

Roadmap features:

- `viewing-keys` — per-account ivk/ovk/fvk hierarchy + ECDH-sealed
  envelope (working v0.1 implementation).
- `voucher` (implies `viewing-keys`) — cross-clerk wire format with
  signing + verification (zk proof body still stub for v0.2).
- `disclosure` — `prove_balance_at_least` / `prove_transfer_existed` /
  `prove_aggregate_in_window` as signed assertions today; v0.2 swaps
  in zk proofs at the same wire shape.
- `settlement` (implies `voucher`) — bilateral net-flow `SettlementClaim`
  + `reconcile` for paired chain-side validation.
- `notes` (implies `viewing-keys`) — L2 notes + nullifiers + in-memory
  `NotePool`. Pedersen note commitments and blake2b-derived nullifiers
  work end-to-end; the seal/open kernel bridges and the spend zk proof
  still stub for v0.2.
- `roadmap` — umbrella turning on every roadmap module.

`cargo doc --all-features` shows the full API surface.

## Privacy levels

CipherClerk is a flexible toolkit, not a fixed product. The same
kernel runs at different privacy postures:

| Level | Amount hidden from clerk? | Graph hidden from clerk? | Payee hidden from clerk? |
|---|---|---|---|
| **L0** — current v0.1 | No | No | No |
| **L1** — user-oracle | Yes | No | No |
| **L2** — notes/nullifiers | Yes | Yes | No |
| **L3** — FMD/stealth | Yes | Yes | Yes |

L0 fits regulated banks; L1 adds a wallet-supplied oracle and
encrypted envelopes (no kernel changes); L2 adds a parallel
notes-and-nullifiers pool for graph privacy; L3 layers payee
anonymity on top.

The cross-clerk voucher format is **invariant across all levels** —
each clerk picks its own internal posture independently of its peers.

See [`docs/privacy-levels.md`](docs/privacy-levels.md) for the full
ladder, [`docs/privacy-flows.md`](docs/privacy-flows.md) for the
multi-clerk architecture, and
[`docs/zkvm-integration.md`](docs/zkvm-integration.md) for the zkVM
plan.

## Bring-your-own currency

```rust
use cipher_clerk::prelude::*;

#[derive(Clone, Copy)]
pub enum MyAssets { Usd, Usdc, EthMainnet, CustomToken(u16) }

impl Currency for MyAssets {
    fn as_ledger_id(self) -> u32 {
        match self {
            MyAssets::Usd        => 840,
            MyAssets::Usdc       => 200_840,
            MyAssets::EthMainnet => 200_001,
            MyAssets::CustomToken(n) => 1_000_000 + n as u32,
        }
    }
}

let acct = Account::open(
    AccountKind::Liability, journal, key, MyAssets::Usdc, BankCode::Checking,
);
```

The kernel stores the resulting `u32` in `Account.ledger`; two
accounts can only transact when their ids match. Pick a stable
namespace (ISO 4217 fiat below 1000, crypto in higher ranges) per
deployment.

## Status

Pre-1.0. Kernel, types, crypto primitives, CLI showcase, and all
roadmap modules (viewing keys, voucher, disclosure, settlement, notes)
have working v0.1 bodies. The wire formats are stable; the
signing-as-attestation parts get swapped for zkVM-produced proofs in
v0.2 at the same shapes.

Read [`STATUS.md`](STATUS.md) for the current capability matrix
(what's solid, what's stubbed, what's NOT yet built);
[`PLAN.md`](PLAN.md) for the forward-looking work; and
[`CHANGELOG.md`](CHANGELOG.md) for what shipped when.
