# Plan

Forward-looking work, ordered by what unlocks what. Each milestone
has an *Outcome* (the user-visible deliverable) and a *Definition of
Done* (concrete bar). For shipped work see
[CHANGELOG](CHANGELOG.md); for the current capability matrix see
[STATUS](STATUS.md).

## Milestone v0.2 — proof API & VOS host wiring

cipher-clerk's role in privacy is to define **what gets proved** for
each kind of record (vouchers, disclosures, settlements, shielded
spends, kernel state transitions) and provide a tiny built-in
signing baseline. The choice of *prover* is the user's — they wire
their preferred privacy-preserving runtime (Stwo, Risc0, SP1, …) by
calling each circuit's `check(public, secret)` inside the runtime
and sealing the resulting bytes into a `Proof { mode: External, ...
}`. See [`docs/proofs.md`](docs/proofs.md) and
[`docs/vos-integration.md`](docs/vos-integration.md).

**Outcome:** every wire-format record has a typed proof shape and a
ready-to-extend `check`. An honest clerk runs it through any backend;
a malicious clerk that forges a record is caught by verification, not
just signature presence.

**Definition of done:**

- [x] **Trait-light proof API.** ✅ Shipped: `cipher_clerk::proof`
      with `Proof { mode, bytes }`, `Mode { Signature, External }`,
      `ProofError`, and `proof::signature::{sign, verify}` baseline.
      `HasProofBackend` removed. See `docs/proofs.md`.
- [x] **Per-circuit `Public`/`Secret`/`check`/`public_bytes` modules.**
      ✅ Shipped: `voucher::proof`, `settlement::proof`, `notes::proof`,
      `disclosure::proof` (with four sub-modules — `balance_at_least`,
      `transfer_existed`, `transfer_amount_equals`,
      `aggregate_in_window`).
- [x] **Kernel state-transition module.** ✅ Shipped:
      `kernel::proof::{Public, Secret<S, O>, check, public_bytes}`.
      A successful `check` is a proof that `apply_batch_refine`
      takes the secret snapshot from `root_before` to `root_after`
      producing the claimed event-results digest. `Secret` is
      generic over `S: LedgerState + Clone` and `O: Oracle + Clone`,
      so any user-provided storage backend (not just `MemLedger`)
      slots in. The per-circuit modules anchor against the same
      `(root_before, root_after)` pair, so one kernel proof per
      batch discharges the state-root half of every other proof in
      that batch.
- [—] ~~**`LedgerStateRead` trait split.**~~ *Not needed:* borrow
      checker enforces refine read-only-ness via `&S: LedgerState`.
- [x] **`apply_batch_refine` helper.** ✅ Shipped: returns
      `RefinedBatch { results, delta, root_before, root_after }`;
      `StateDelta::apply(&mut state, &mut oracle)` is the parent's
      accumulate-phase replay primitive.
- [—] ~~**Wire `cipher-clerk` as a VOS actor against `zkpvm`.**~~
      *De-scoped:* user-side responsibility per the design pivot.
      cipher-clerk ships the proof shape + signing baseline; users
      wire any external runtime via the `External` mode.
- [—] ~~**Per-record `ZkProof.bytes` populated by stwo.**~~
      *Reframed:* the per-circuit `proof` modules expose the shape;
      `ZkProof.bytes` is filled by whatever runtime the user picks.
- [x] **CLI `verify` invokes `proof::signature::verify` with the
      correct `*::proof::public_bytes`.** ✅ Shipped: `cipherclerk
      verify` parses the legacy file, rebuilds the matching
      `disclosure::proof::*::Public`, computes `public_bytes`, and
      calls `proof::signature::verify` against a `Proof { Signature,
      sig_64 }` envelope. Same wire format because the new module's
      domain tags are aligned with the legacy ones; `Mode::External`
      is now a one-line substitution for users wiring a runtime.
- [x] **End-to-end test.** ✅ Shipped: `tests/proof_signature_flow.rs`
      exercises build → check → `signature::sign` → wire bytes →
      `signature::verify` for voucher, settlement, notes, disclosure
      (two shapes), plus negative cases (tampered signature,
      wrong-mode envelope).
- [x] **Notes anchor membership in `notes::proof::check`.** ✅
      Shipped: `merkle::{MerkleInclusionProof, prove_inclusion}`
      added; each `notes::proof::SpentInput` carries an
      `anchor_witness`; `check` verifies it against
      `leaf_hash(commit.0)` and `public.anchor`.

**v0.2 is done.** What remains to close out and tag is doc polish.

## Milestone v0.3 — production-grade primitives

Items that aren't soundness-blocking today but are required before a
deployment.

**Outcome:** a third party could plausibly run `cipher-clerk` against
real money.

- [x] **Vetted AEAD.** ✅ Shipped: ChaCha20-Poly1305 (RustCrypto)
      replaces the blake2b counter-mode + blake2b MAC in
      `EncryptedEnvelope` / `EncryptedNoteEnvelope`. Domain tag
      bumped to `cipher-clerk/envelope/v2`.
- [—] **Pluggable persistent storage.** *Out of scope:* user's
      responsibility. cipher-clerk's `LedgerState` trait is the
      integration point; concrete backends (sled, rkyv-files,
      sqlite, etc.) belong to the deploying host. We provide
      `MemLedger` for tests / showcase only.
- [x] **Incremental Merkle root on `MemLedger`.** ✅ Shipped: three
      sub-SMTs (accounts / transfers / journals) updated on every
      `put_*` call; `root()` combines them via `smt_node_hash`.
      Empty-subtree-hash chain memoized per call so root computation
      stays sub-millisecond at demo scale. `rebuild_smt_indexes()`
      for callers that bulk-load via direct `BTreeMap::insert`.
- [x] **Constant-time tag comparison hardening.** ✅ Audited and
      documented in STATUS — every secret-dependent comparison path
      is CT via dalek (signatures, ECDH, secret key parsing) or
      via RustCrypto's chacha20poly1305 (AEAD tag). Length
      comparisons leak length only, which is fixed per envelope
      kind.
- [x] **Wire-format determinism guarantees.** ✅ Shipped: pinned
      domain tags + payload lengths in
      `tests/wire_format_determinism.rs` (Account, Transfer,
      Voucher, ShieldedVoucher, SettlementClaim, DisclosureProof,
      Note commitment). Catches silent rkyv layout drift.

## Milestone v0.4 — privacy depth

Round out the L2/L3 privacy ladder beyond the data-structural v0.1
versions.

**Outcome:** L2 transfers are not just structurally correct but
*actually private* (zkVM proofs land in v0.2, but L2 needs more).

- [x] **Persistent NotePool storage.** ✅ Shipped: anchor history
      via `NotePool::{anchor_at, prove_inclusion_at, version_count}`.
      Every `insert_commitment` records the resulting root; callers
      can produce inclusion witnesses against any past anchor. A note
      created at version `v` carries a witness against `anchor_at(v)`
      even after later inserts have moved the live root forward.
      Memory cost: O(N) anchors. An MMR-backed variant for log-space
      proofs is a future optimization, not a soundness blocker.
- [x] **Wallet-side note scanning.** ✅ Shipped:
      `ShieldedVoucher::scan(issuer, ivks, expected_root)` takes an
      iterator of candidate `IncomingViewingKey`s and returns the
      first match. Replaces the CLI's brute-force loop. AEAD failures
      and commitment-binding failures are not distinguishable from
      `PublicInputMismatch` — the scan is privacy-preserving.
- [x] **L3 FMD.** ✅ Shipped (experimental): Ristretto-native S-FMD2
      port behind `fmd-experimental` feature. `RootKey` (32-byte
      seed-based), `ClueKey`, `DetectionKey`, `Flag` with variable
      precision γ ∈ 1..=14, plus `FlaggedShieldedVoucher` wrapper
      and CLI subcommands (`account fmd-clue-key`,
      `account fmd-detection-key`, `fmd-flag`, `fmd-prefilter`).
      `SpendKey::fmd_root_key()` derives an FMD root deterministically
      from spend authority. ~33 tests including statistical FP-rate
      validation, criterion timing benchmarks confirming CT property
      at fixed precision. **Unaudited** — `fmd-experimental` feature
      flag stays as a structural reminder until external review. See
      `docs/fmd.md` for the full construction and discipline rules.
- [ ] **L3 stealth addresses.** Either Decaf377 import (for
      Penumbra-compatible diversifier-based stealth) or Ristretto-
      native diversifier scheme. Layered atop FMD for
      payee-anonymity. Larger crypto undertaking; deferred.
- [—] **Cross-clerk shielded with multi-output notes.** *Local
      multi-output ✅ shipped:* `notes::seal_many(notes)` mints N
      notes from one transparent debit (single kernel transfer for
      `Σ values`, all asset_tag-equal, ordered insertion into the
      pool). The cross-clerk variant — emitting N `ShieldedVoucher`s
      from one peer-bound debit — is the remaining piece. Today's
      `shielded-send` works one voucher at a time; batching is a CLI
      change plus optionally a multi-envelope wire variant.
- [x] **Auditor disclosure flows.** ✅ Shipped:
      `FullViewingKey::{to_bytes, from_bytes, scan_voucher}` plus
      CLI `account audit-export` (prints fvk hex) and
      `audit-scan --fvk <hex> --issuer <hex> <files>...` (trial-
      decrypts each voucher with the fvk; prints hits and a summary).
      Outgoing-note scanning lands when `ovk`-tagged envelopes ship.

## Milestone v0.5 — ergonomics + ecosystem

Lower-priority polish that makes the library more pleasant to adopt.

- [ ] **Crate publication.** Push `cipher-clerk` and
      `cipherclerk-cli` to crates.io. Sort out the workspace
      version-bump dance.
- [x] **Doc.rs feature config.** ✅ Set:
      `[package.metadata.docs.rs] all-features = true` in
      `Cargo.toml`. Renders the full roadmap surface on docs.rs.
- [x] **MSRV declaration.** ✅ Set: `rust-version = "1.85"` (edition
      2024 floor) on both crates.
- [ ] **`Account` / `Transfer` invariant accessors.** Currently
      `pub` fields. Switch to `pub(crate)` + accessors so external
      mutation can't desync from kernel state. Cascades through
      ~30 sites; deferred until the API surface freezes.
- [x] **Currency-name parsing in CLI extends to crypto symbols.**
      ✅ Shipped: `--currency USDC` (and USDT/DAI/PYUSD/EUROC/BTC/ETH/
      SOL/ADA/DOT/WETH) parse to their built-in registry ids.
      `currency_display` helper used everywhere a currency label
      appears in CLI output or generated account names.
- [x] **`cipherclerk repl` — interactive shell.** ✅ Shipped:
      `cipherclerk -p <path> repl` enters an in-memory loop. Each
      line is parsed as a regular subcommand and dispatched against
      the held state. State persists to disk on `:save` or `:quit`
      (auto-saved on EOF if the buffer's dirty). No third-party
      line-editing dep — plain stdin. Built-ins: `:save`, `:quit`,
      `:exit` (no save), `:help`. Dispatch is shared with one-shot
      mode via the new `dispatch(cmd, state, Option<save_path>)`
      helper; `command_mutates_state` tracks the dirty flag.

## Wishlist / deferred

Items the audit surfaced or that are interesting but unscoped.

- **Threshold registrar.** Account creation requires N-of-M registrar
  signatures, not single-key.
- **Multi-asset transfers (ZSA-style).** A single transfer touching
  several asset tags atomically, with per-asset zero-sum.
- ~~**Account closure flow with `CLOSING_*`.**~~ ✅ Shipped: CLI
  `close <account> <to> <amount>` issues a final transfer with
  `CLOSING_DEBIT` set; subsequent transfers touching the closed
  account are rejected with `DebitAccountAlreadyClosed`.
- ~~**Settlement aggregation across multiple peers in one claim.**~~
  ✅ Shipped: `settlement::reconcile_multi_peer(claimant, pairs) →
  AggregatedNetFlow` verifies a bundle of bilateral pairs from one
  claimant against N peers, returns per-currency aggregate net-flow
  commitments. Cross-currency netting still requires an FX layer
  (out of scope).
- **`--shielded` auto-routing.** CLI auto-picks `transfer` vs `seal`
  based on whether the recipient has a published IVK pubkey.
- **Browser-side wallet.** Compile the kernel + viewing_keys to wasm,
  drive a web UI from JS.

## Process notes

- Ship via small, focused commits. Each milestone splits into ≤10
  sub-items; cross off as PRs land.
- Add to STATUS / CHANGELOG as items complete. PLAN is the
  forward-looking ledger; STATUS is the current snapshot; CHANGELOG
  is the historical record.
- Audit findings get folded into the relevant milestone — no
  separate audit-followup milestone.
