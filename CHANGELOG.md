# Changelog

All notable changes to **CipherClerk** are documented here. The format
is loosely [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer](https://semver.org/) once we hit 1.0.

## Unreleased — v0.1.x track

The whole v0.1 surface is shipping incrementally on `master`. This
section covers everything since the initial v0.1.0 tag.

### Added — Kernel & Wire

- `cipher_clerk::merkle::SparseMerkleTree` — depth-128 SMT keyed by
  16-byte ids, blake2b_256 hash, domain-separated leaf vs internal
  node tags. Inclusion + non-inclusion proofs via `prove(key) ->
  SmtProof`; `SmtProof::verify(root)` recomputes deterministically.
- `cipher_clerk::merkle::merkle_root` — pairwise Merkle over sorted
  leaves; the lightweight commitment used by `MemLedger::root`.
- `cipher_clerk::conventions` — `AccountKind` (Asset / Liability /
  Equity / Revenue / Expense), `Currency` trait + `Iso4217` enum,
  `AccountCode` trait + `BankCode`, with blanket `impl Currency for
  u32` / `impl AccountCode for u16` so existing literals still work.
- `cipher_clerk::batch::TransferBatch` — fluent collector for batched
  apply.
- `cipher_clerk::helpers::MemLedger::account_history` — cursor-based
  paginated history reader.
- `cipher_clerk::helpers::MemLedger::apply_batch_with_openings` —
  pre-computes negativity-check openings before kernel apply (handles
  post/void auto-derived effects).
- `Account::open(kind, journal, key, currency, code)` — typed
  constructor.
- `SecretKey::to_bytes()` — explicit canonical serialization for
  wallets / keystores.

### Added — Privacy modules (feature-gated)

- `viewing_keys` — `SpendKey` hierarchy (`incoming_viewing_key` /
  `outgoing_viewing_key` / `full_viewing_key`); `EncryptedEnvelope`
  for sealing `(value, blinding)`; `EncryptedNoteEnvelope` for the
  full note body. ECDH on Ristretto + counter-mode blake2b
  keystream + blake2b MAC. **Demo-grade** AEAD-like: production
  should swap in a vetted AEAD before deploying.
- `voucher` — `Voucher` with sign/verify_signature/verify_against
  (state-root anchoring); canonical wire encoding via
  to_bytes/from_bytes; `ShieldedVoucher` for cross-clerk L2 notes.
- `disclosure` — four signed-assertion claim shapes:
  `prove_balance_at_least`, `prove_transfer_existed`,
  `prove_transfer_amount_equals`, `prove_aggregate_in_window`. Same
  wire shape v0.2 zk variants will use; verifier API unchanged when
  proofs land.
- `settlement` — `SettlementClaim` per-peer net-flow + `reconcile`
  for paired chain-side validation; bilateral `sum_commits` is
  identity when blindings line up (which they do automatically when
  both clerks reference the same voucher commits).
- `notes` — Pedersen note commitments + blake2b-derived nullifiers,
  in-memory `NotePool` with double-spend detection, anchor() blake2b
  Merkle root over commitments, `seal` / `open` kernel bridges
  through a shielded-pool pseudo-account.

### Added — CLI showcase

- Workspace member `cipherclerk-cli` ships the `cipherclerk` binary
  persisting state as CSV under `--path`.
- Subcommands: `init`, `account create | ivk-pk`, `deposit`,
  `transfer`, `pending` / `post` / `void`, `exchange [--fee]`,
  `clerk-pubkey`, `cross-send` / `cross-receive
  [--expected-root-before]`, `shielded-send` / `shielded-receive`,
  `settle` / `settle-verify` / `settle-reconcile`,
  `prove balance-at-least | transfer-existed | transfer-amount-equals`,
  `verify`, `seal` / `open` / `notes-list`, `voucher-inspect`,
  `state-root`, `balance`, `history`, `list`.
- `examples/demo.sh` — single-script end-to-end walkthrough of every
  feature for stakeholder demos.

### Added — Tests

- 112 tests passing across kernel happy-path, wire-format, audit
  edge-cases, replay/idempotency, multi-entry, cross-feature, flags,
  shadow-mode property tests, chain-rollback, determinism, and:
  - `tests/cross_clerk_flow.rs` — library-level cross-clerk + settle.
  - `tests/multi_currency_exchange.rs` — 4-entry exchange.
  - `tests/notes_seal_open.rs` — L2 seal/open + double-spend.
  - `tests/proptest_notes.rs` — randomized seal/open invariants.
  - `tests/proptest_settlement.rs` — randomized cross-flows always
    reconcile bilaterally.
  - `tests/convenience_helpers.rs` — TransferBatch + paginated history.

### Changed

- Renamed `mini-clerk` → `cipher-clerk` / CipherClerk (no
  functional change).
- `MemOracle::reveal_amount` no longer panics on unknown amounts;
  returns a synthetic non-matching opening so the kernel rejects
  cleanly via `BalanceMustNotBeNegative`.
- `EncryptedEnvelope` keystream switched to counter-mode (was
  single-block) to support the wider 140-byte payload shape used by
  `EncryptedNoteEnvelope`. Wire format change; all tests updated.

### Stubbed for v0.2

The following fields/functions exist with stable wire shapes but
return placeholder bodies pending zkVM integration:

- `voucher::ZkProof.bytes` — empty by default; populated by zkpvm
  prover output in v0.2.
- Disclosure proof bodies are signed assertions today; v0.2 swaps in
  zk proofs (same wire shape, same verifier API).
- `notes::ShieldedTransfer.proof` — opaque bytes.
- `settlement::SettlementClaim` — signature today; zk-verified
  variant in v0.2.

The kernel's per-(ledger, layer) zero-sum check, signature
verification, range/negativity checks, and the CLI persistence layer
are real and final.

## v0.1.0

Initial public release: kernel + types + helpers + 70 baseline
tests under the `mini-clerk` name.
