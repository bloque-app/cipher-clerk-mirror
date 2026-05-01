# Module index

Quick map for contributors. For detailed API docs, run
`cargo doc --no-deps --all-features --open`.

## Core modules (always compiled)

| Module | Purpose |
|---|---|
| [`kernel`] | The state-transition kernel: `apply_batch`, `apply_account_creations`, `apply_batch_refine`. |
| [`types`] | `Account`, `Transfer`, `Entry`, `Journal`, `Layer`, `Direction`, `AccountFlags`, `TransferFlags`. |
| [`crypto`] | Pedersen commits (`Amount`), Schnorr-on-Ristretto (`Signature`, `verify_signature`), blake2b helpers. |
| [`merkle`] | Flat `merkle_root` over sorted leaves; depth-128 `SparseMerkleTree` with inclusion + non-inclusion proofs. |
| [`ids`] | Newtype IDs (`AccountId`, `TransferId`, `JournalId`, etc.). |
| [`error`] | `EventResult`, `EventStatus` (closed taxonomy with `transient()` classifier). |
| [`state`] | `LedgerState` and `Oracle` traits + `SnapshotLedger` adapter. |
| [`refine`] | VOS-style refine-phase apply (`apply_batch_refine`, `StateDelta`). |
| [`proof`] | `Proof { mode, bytes }` envelope + signature-mode baseline. |
| [`batch`] | `TransferBatch` collector. |
| [`conventions`] | `AccountKind`, `Currency` trait, `Iso4217`, `AccountCode`, `BankCode`. |

## Helpers (`helpers` feature)

| Module | Purpose |
|---|---|
| [`helpers`] | `MemLedger`, `MemOracle`, `bootstrap_journal`, `apply_batch_with_openings`, `account_history`. **Tests/showcase only — not for production.** |

## Privacy modules (feature-gated)

| Feature | Module | Layer |
|---|---|---|
| `viewing-keys` | [`viewing_keys`] | L1 (key hierarchy + ECDH-sealed envelopes) |
| `voucher` | [`voucher`] | L1 cross-clerk |
| `notes` | [`notes`] | L2 graph privacy |
| `disclosure` | [`disclosure`] | Selective-disclosure proofs |
| `settlement` | [`settlement`] | Bilateral net-flow reconciliation |
| `fmd-experimental` | [`fmd`] | L3 metadata privacy |
| `stealth-experimental` | [`stealth`] | L3 payee privacy |

## Per-circuit `proof` submodules

Every privacy module ships a `proof` submodule with the trait-light
`Public` / `Secret` / `check` / `public_bytes` shape:

- [`voucher::proof`]
- [`notes::proof`]
- [`disclosure::proof::balance_at_least`], [`...::transfer_existed`],
  [`...::transfer_amount_equals`], [`...::aggregate_in_window`]
- [`settlement::proof`]
- [`kernel::proof`]

## Where the action is

- Reading the kernel? Start in `src/kernel/apply.rs`. Then
  `src/kernel/verify.rs` for crypto checks, `src/kernel/invariants.rs`
  for accounting checks.
- Adding a privacy module? Use `src/voucher/` as a template — it has
  a `mod.rs` (wire format + sign/verify_against helpers) and a
  `proof.rs` (typed Public/Secret/check shape).
- Hardening one of the `*-experimental` features? Read the
  corresponding `docs/{fmd,stealth}.md` for the line-by-line spec
  mapping, then `src/fmd/` or `src/stealth.rs`.

## Long-form reference docs

These live outside the book at `docs/`:

- [`docs/proofs.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/proofs.md) — proof envelope and per-circuit shape.
- [`docs/fmd.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/fmd.md) — FMD construction (standard + compact).
- [`docs/stealth.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/stealth.md) — stealth-address construction.
- [`docs/vos-integration.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/vos-integration.md) — VOS actor wire-level spec.
- [`docs/self-audit.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/self-audit.md) — internal audit findings.
- [`docs/privacy-flows.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/privacy-flows.md), [`docs/privacy-levels.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/privacy-levels.md), [`docs/zkvm-integration.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/zkvm-integration.md) — design notes.
