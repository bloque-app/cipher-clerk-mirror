# Module index

Quick map for contributors. For detailed API docs, run
`cargo doc --no-deps --all-features --open`.

## Core modules (always compiled)

| Module | Purpose |
|---|---|
| `kernel` | The state-transition kernel: `apply_batch`, `apply_account_creations`, `apply_batch_refine`. |
| `types` | `Account`, `Transfer`, `Entry`, `Journal`, `Layer`, `Direction`, `AccountFlags`, `TransferFlags`. |
| `crypto` | Pedersen commits (`Amount`), Schnorr-on-Ristretto (`Signature`, `verify_signature`), blake2b helpers. |
| `merkle` | Flat `merkle_root` over sorted leaves; depth-128 `SparseMerkleTree` with inclusion + non-inclusion proofs. |
| `ids` | Newtype IDs (`AccountId`, `TransferId`, `JournalId`, etc.). |
| `error` | `EventResult`, `EventStatus` (closed taxonomy with a `transient()` classifier). |
| `state` | `LedgerState` and `Oracle` traits + `SnapshotLedger` adapter. |
| `refine` | Refine-phase apply (`apply_batch_refine`, `StateDelta`). |
| `proof` | `Proof { mode, bytes }` envelope + signature-mode baseline. |
| `batch` | `TransferBatch` collector. |
| `conventions` | `AccountKind`, `Currency` trait, `Iso4217`, `AccountCode`, `BankCode`. |

## Helpers (`helpers` feature)

| Module | Purpose |
|---|---|
| `helpers` | `MemLedger`, `MemOracle`, `bootstrap_journal`, `apply_batch_with_openings`, `account_history`. In-memory backend; real deployments implement `LedgerState`/`Oracle` against their own storage. |

## Privacy modules (feature-gated)

| Feature | Module | Layer |
|---|---|---|
| `viewing-keys` | `viewing_keys` | L1 — key hierarchy + ECDH-sealed envelopes |
| `voucher` | `voucher` | L1 cross-clerk |
| `notes` | `notes` | L2 graph privacy |
| `disclosure` | `disclosure` | Selective-disclosure proofs |
| `settlement` | `settlement` | Bilateral net-flow reconciliation |
| `fmd-experimental` | `fmd` | L3 metadata privacy |
| `stealth-experimental` | `stealth` | L3 payee privacy |

## Per-circuit `proof` submodules

Every privacy module ships a `proof` submodule with the
`Public` / `Secret` / `check` / `public_bytes` shape:

- `voucher::proof`
- `notes::proof`
- `disclosure::proof::balance_at_least`, `::transfer_existed`,
  `::transfer_amount_equals`, `::aggregate_in_window`
- `settlement::proof`
- `kernel::proof`

## Where the action is

- Reading the kernel? Start in `src/kernel/apply.rs`. Then
  `src/kernel/verify.rs` for crypto checks and
  `src/kernel/invariants.rs` for accounting checks.
- Adding a privacy module? Use `src/voucher/` as a template — it
  has a `mod.rs` (wire format + sign/verify helpers) and a
  `proof.rs` (typed Public/Secret/check shape).
- Working on one of the experimental features? The chapters
  [FMD construction](fmd.md) and
  [Stealth-address construction](stealth.md) have the line-by-line
  spec mapping, then `src/fmd/` and `src/stealth.rs`.

## Deep-dive references

- [Proof envelope spec](proofs.md)
- [FMD construction](fmd.md)
- [Stealth-address construction](stealth.md)
- [VOS integration spec](vos-integration.md)
