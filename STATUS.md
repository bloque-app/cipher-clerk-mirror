# Status

Live capability matrix for **CipherClerk** at the current `master`
HEAD. For what shipped when, see [CHANGELOG](CHANGELOG.md). For
what's next, see [PLAN](PLAN.md).

| | |
|---|---|
| Version | 0.1.x track on `master` (last released tag: `v0.1.0`) |
| Tests | **273 passing** (lib + integration + property; workspace-wide) |
| Build matrix | host workspace, `riscv32imac-unknown-none-elf` no_std, `cargo doc --all-features` — all clean |
| MSRV | edition 2024, `rust-version = "1.85"` |

## Solid — kernel + types

The kernel surface is wire-stable. Behavior changes here would be a
breaking release.

- **Kernel** — `apply_batch`, `apply_account_creations`,
  per-`(ledger, layer)` zero-sum, signature verification, range checks
  via the witness oracle, three balance layers (Settled / Pending /
  Encumbrance), kernel-stamped strictly-monotonic timestamps, linked
  chains with atomic rollback, voiding via mirror entries with
  double-void protection, idempotency via `external_id`,
  `BALANCE_MUST_NOT_BE_NEGATIVE` flag, `CLOSING_DEBIT` /
  `CLOSING_CREDIT`, `IMPORTED` for replay-from-history.
- **Types** — `Account`, `Transfer`, `Entry`, `Journal`, `BalancePair`,
  `AccountFlags`, `TransferFlags`, `Direction`, `Layer`, all
  rkyv-archived for stable bytes. Closed `EventStatus` taxonomy with
  `transient()` classifier.
- **Crypto** — Pedersen `Amount` on Ristretto255, `Blinding`,
  `AuthKey`, `Signature` (Schnorr-on-Ristretto with blake2b
  challenge), domain-separated `pedersen_h`, `blake2b_256`,
  `blake2b_512`, `SCHNORR_DOMAIN`.
- **Conventions** — `AccountKind` (5-way), `Currency` trait + `Iso4217`,
  `AccountCode` trait + `BankCode`. Bring-your-own currency enums
  via blanket `impl Currency for u32`.
- **VOS integration scaffolding** — `SnapshotLedger` read-only
  adapter (panics on write, defense-in-depth for refine-phase
  sub-actors); `apply_batch_refine(snapshot, events, oracle, ts)
  → RefinedBatch { results, delta, root_before, root_after }` with
  `StateDelta::apply` for parent's accumulate-phase replay.
  `docs/vos-integration.md` captures the parent / sub-actor
  lifecycle, what VOS must guarantee, and what cipher-clerk
  provides.
- **Helpers** (feature: `helpers`) — `MemLedger`, `MemOracle`
  (with optional `strict()` mode), `bootstrap_journal`,
  `apply_batch_with_openings` (incremental precompute + LINKED
  fallback), `account_history` (cursor-paginated).
- **Batch** — `TransferBatch` collector.
- **Merkle** — `merkle_root` over sorted leaves;
  `SparseMerkleTree` (depth-128, blake2b, inclusion +
  non-inclusion proofs).
- **Error taxonomy** — closed enum; the `transient()` classifier
  partitions retry-safe vs permanent failures.

## Solid — CLI showcase

Workspace member `cipherclerk-cli` (binary `cipherclerk`), CSV-backed
state under `--path`. Subcommands:

| Group | Commands |
|---|---|
| Bootstrap | `init`, `account create`, `account ivk-pk`, `clerk-pubkey` |
| Same-clerk | `deposit`, `transfer`, `pending` / `post` / `void`, `exchange [--fee]` |
| Cross-clerk | `cross-send` / `cross-receive [--expected-root-before]`, `shielded-send` / `shielded-receive` |
| Settlement | `settle`, `settle-verify`, `settle-reconcile` |
| Disclosure | `prove balance-at-least`, `prove transfer-existed`, `prove transfer-amount-equals`, `verify` |
| L2 notes | `seal`, `open`, `notes-list` |
| Diagnostics | `voucher-inspect`, `state-root`, `balance`, `history`, `list` |

End-to-end demo: `bash examples/demo.sh`.

## Privacy modules (feature-gated, real bodies + stubbed proofs)

Wire formats are stable; the *proof* fields are placeholders that v0.2
swaps for zkVM-produced proofs at the same wire shapes.

The top-level `cipher_clerk::proof` module ships the trait-light proof
API: `Proof { mode, bytes }` envelope, `ProofMode { Signature, External }`,
and `proof::signature::{sign, verify}` baseline helpers. Every privacy
module ships a `proof` submodule with concrete `Public` / `Secret` input
structs, a `check(public, secret)` function carrying the integrity
rules, and `public_bytes(public)` for the canonical verifier-side
bytes — `voucher::proof`, `settlement::proof`, `notes::proof`,
`disclosure::proof` (with one sub-module per claim shape), and
`kernel::proof` (the load-bearing state-transition module). One
kernel proof per batch discharges the state-root half of every
voucher / disclosure / settlement / shielded-spend proof anchored at
the same `(root_before, root_after)` pair. See
[`docs/proofs.md`](docs/proofs.md).

| Feature | What's real | What's stubbed |
|---|---|---|
| `viewing-keys` | `SpendKey` hierarchy (ivk/ovk/fvk derivations), ECDH-sealed `EncryptedEnvelope` (40-byte payload) and `EncryptedNoteEnvelope` (140-byte payload), **ChaCha20-Poly1305** AEAD (RustCrypto) | None — the AEAD is the vetted RustCrypto impl |
| `voucher` | `Voucher` and `ShieldedVoucher` types; `sign` / `verify_signature` / `verify_against` (state-root anchoring) / `verify_with_envelope` (binds note_commit to envelope); canonical wire encoding; bounded-length parsers. `voucher::proof::{Public, Secret, check, public_bytes}` for the trait-light proof API | `ZkProof.bytes` is opaque, populated by user's external runtime; voucher::proof::check today covers `amount_commit` binding + balance non-underflow, state-root transition consistency lands later |
| `disclosure` | Four claim shapes — `prove_balance_at_least`, `prove_transfer_existed`, `prove_transfer_amount_equals`, `prove_aggregate_in_window` — each as signed assertions over canonical, domain-separated public-input bytes; self-describing parse via `kind()`. `disclosure::proof::{balance_at_least, transfer_existed, transfer_amount_equals, aggregate_in_window}` sub-modules each ship the trait-light `Public` / `Secret` / `check` / `public_bytes` shape | Proof body is a clerk-key Schnorr signature today; external-mode runtime is wired via `proof::signature` baseline plus per-claim `check`. State-root–transition consistency for `transfer_existed` / `aggregate_in_window` lands with the kernel-side state-transition circuit |
| `settlement` | `SettlementClaim` per-peer net-flow, `reconcile` with full bilateral cancellation check (signature + peer pairing + currency + window + `sum_commits == identity`); `reconcile_multi_peer(claimant, pairs) → AggregatedNetFlow` rolls up N bilateral pairs into per-currency aggregate commitments for one chain transition. `settlement::proof::{Public, Secret, check, public_bytes}` for the trait-light shape — `check` enforces `net_flow_commit == ±Pedersen(value, blinding)` per the sign in `claimant_owes` | The claim aggregates the state-root committed outgoing/incoming pseudo-account points; the corresponding aggregation circuit is shipped alongside the kernel-side state-transition circuit |
| `notes` | `Note::commitment` (Pedersen, validates blinding canonicality), `Note::nullifier` (blake2b-derived); `NotePool` with double-spend detection + Merkle anchor; `seal` / `open` kernel bridges through a shielded-pool pseudo-account. `notes::proof::{Public, Secret, check, public_bytes}` for the trait-light shape — `check` enforces nullifier derivation, commitment binding, and per-asset Σ-input == Σ-output value balance | `ShieldedTransfer.proof` opaque without an external runtime; without that runtime, on-chain observers can link `seal` to its eventual `open` by matching value/timing. Merkle membership at `anchor` lands with the state-transition circuit |

## Constant-time properties

| Path | Backed by | Constant-time? |
|---|---|---|
| Schnorr signature verification (`verify_signature`) | `curve25519-dalek::Scalar::from_canonical_bytes` + group equality | ✅ via dalek's CT-by-default operations |
| AEAD MAC verification (`EncryptedEnvelope::open` / `EncryptedNoteEnvelope::open_note`) | RustCrypto `chacha20poly1305` | ✅ Poly1305 tag comparison is CT inside the crate |
| ECDH (`ivk * ephemeral_pub` etc.) | `curve25519-dalek::Scalar` × `RistrettoPoint` | ✅ via dalek |
| `SecretKey::from_bytes` (canonicality check) | dalek's `from_canonical_bytes` | ✅ |
| Pedersen commit decompression | `CompressedRistretto::decompress` | ✅ |

Length comparisons (e.g. envelope ciphertext length) leak length but
not content; payload sizes are fixed for each envelope kind so an
attacker observing length-mismatch timing learns nothing useful.

## Test coverage

- 273 tests total. Includes:
  - `tests/kernel_*` — happy path, multi-entry, chains, voiding,
    flags, genesis, cross-feature, edge cases, replay,
    pending-flagged invariants.
  - `tests/wire_format.rs` — rkyv determinism.
  - `tests/proptest_*` — shadow-ledger agreement, chain rollback,
    determinism, fuzz inputs, notes seal/open invariants, settlement
    bilateral reconcile.
  - `tests/cross_clerk_flow.rs`, `tests/multi_currency_exchange.rs`,
    `tests/notes_seal_open.rs`, `tests/convenience_helpers.rs`,
    `tests/coverage_gaps.rs` — integration-level scenarios.
- `cargo bench` stub via `benches/kernel.rs`.

## Known limitations / NOT yet built

- **No real zkVM proofs.** Voucher / disclosure / settlement / notes
  proof fields are stubbed. The user's `zkpvm` crate (Stwo on PVM)
  hasn't been wired yet — see [PLAN](PLAN.md).
- **`MemLedger` is in-memory only.** Per-kind SMTs (accounts /
  transfers / journals) are updated incrementally on every `put_*`
  so `root()` is sub-millisecond, but the underlying maps live in
  RAM. Persistence is the CLI's CSV layer, not a real DB.
- **CSV persistence is snapshot-style.** `cipherclerk-cli` rewrites
  every CSV on each command. Fine for the showcase; a real deployment
  needs append-only storage.
- **No published crate yet.** `cipher-clerk` and `cipherclerk-cli`
  haven't been pushed to crates.io.
- **L3 FMD / stealth addresses.** Not started; the `notes` body
  doesn't yet support payee anonymity.
- **Pluggable storage.** Only `MemLedger` exists today. A `sled` or
  `rkyv-files` backend is in the wishlist.

See [PLAN](PLAN.md) for what's next.
