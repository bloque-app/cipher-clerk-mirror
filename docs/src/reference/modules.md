# Module index

Quick map for contributors. For detailed API docs, run
`cargo doc --no-deps --all-features --open`.

## Core modules (always compiled)

| Module | Purpose |
|---|---|
| `kernel` | The state-transition kernel: `apply_batch`, `apply_account_creations`, `Authority`, the `ValueModel` seam and `Value`. |
| `types` | `Account`, `Transfer`, `Entry`, `Journal`, `Layer`, `Direction`, `AccountFlags`, `TransferFlags`, generic over the value model. |
| `codec` | The canonical `Codec` encoding of values and records: a record leads with its version byte (`Record`), and what is hashed or signed is its domain tag, then the record (`Tagged`). |
| `crypto` | Schnorr-on-Ristretto (`Signature`, `verify_signature`), Pedersen commits (`Amount`) for the note pool, blake2b helpers. |
| `ids` | Newtype IDs (`AccountId`, `TransferId`, `JournalId`, etc.) and `Owner`. |
| `error` | `EventResult`, `EventStatus` (closed taxonomy with a `transient()` classifier). |
| `state` | The `LedgerState` trait, and its bookkeeping rows `PendingStatus` and `Marker`. |
| `batch` | `TransferBatch` collector. |
| `conventions` | `AccountKind`, `Holder`, `Currency` trait, `Iso4217`, `AccountCode`, `BankCode`; `PseudoAccount`, the accounts payments between spaces move through; `client_external_id`. |
| `predicates` | `balance_at_least`, `balance_at_most`, `balance_within`: statements about one account row over its available balance. |
| `payment` | Payments between spaces: the `Payment` message, `send` and `receive` for both halves' transfers, deduplicated by `Payment::external_id`. |

## Helpers (`helpers` feature)

| Module | Purpose |
|---|---|
| `helpers` | `MemLedger`, the reference store, with `bootstrap_journal` and `account_history`. Real deployments implement `LedgerState` against their own storage. |

## Privacy modules (feature-gated)

| Feature | Module | Layer |
|---|---|---|
| `signatures` | `signatures` | Signed events → `Authority`, for standalone hosts |
| `viewing-keys` | `viewing_keys` | Key hierarchy + ECDH-sealed envelopes |
| `notes` | `notes`, `merkle` | L2 graph privacy (prototype) |
| `settlement` | `settlement` | Window statements over a space's pseudo-accounts (`window`, `NetFlow`) and the bilateral check (`reconcile`) |
| `fmd-experimental` | `fmd` | L3 metadata privacy |
| `stealth-experimental` | `stealth` | L3 payee privacy |

## Where the action is

- Reading the kernel? Start with `docs/kernel-v2.md`, then
  `src/kernel/apply.rs`, `src/kernel/authority.rs` for the rule and
  `src/kernel/invariants.rs` for the accounting checks and holds.
- Adding a privacy module? Use `src/notes/` as a template — it
  has a `mod.rs` (records and helpers) and a `proof.rs` (typed
  Public/Secret/check shape).
- Working on one of the experimental features? The chapters
  [FMD construction](fmd.md) and
  [Stealth-address construction](stealth.md) have the line-by-line
  spec mapping, then `src/fmd/` and `src/stealth.rs`.

## Deep-dive references

- [FMD construction](fmd.md)
- [Stealth-address construction](stealth.md)
