# Plan

Forward-looking work, ordered by what unlocks what. Each milestone
has an *Outcome* (the user-visible deliverable) and a *Definition of
Done* (concrete bar). For shipped work see
[CHANGELOG](CHANGELOG.md); for the current capability matrix see
[STATUS](STATUS.md).

## Milestone v0.2 — zkVM proof integration & VOS host wiring

The single biggest piece, plus the VOS-side hooks that pair with it.
Today's signed-assertion bodies in `voucher` / `disclosure` /
`settlement` / `notes` get replaced by zk proofs at the same wire
shapes — wire formats stay stable. See
[`docs/vos-integration.md`](docs/vos-integration.md) for the
parent-agent / sub-actor lifecycle and what cipher-clerk expects from
the host.

**Outcome:** an honest clerk produces a real proof; a malicious
clerk that forges a voucher / disclosure / claim is caught by
verification, not just signature presence.

**Definition of done:**

- [ ] Wire `cipher-clerk` as a VOS actor against the user's local
      `zkpvm` crate (Stwo over PVM/JAM). Living plan in
      [`docs/zkvm-integration.md`](docs/zkvm-integration.md).
- [ ] `voucher::ZkProof` populated for cross-clerk flows; `Voucher::verify_with_envelope`
      additionally invokes the zk verifier.
- [ ] `disclosure::DisclosureProof` body becomes a stwo proof for
      each of the four claim shapes — same `verify_*` callsite
      signatures.
- [ ] `settlement::SettlementClaim` carries a zk proof that
      `net_flow` correctly aggregates the underlying outgoing /
      incoming pseudo-account state at the claimed `state_root`.
- [ ] `notes::ShieldedTransfer.proof` populated by a per-spend
      circuit proving (Merkle membership of input commits in pool
      tree at `anchor`) + (correct nullifier derivation) +
      (spend-key knowledge) + (Σ inputs == Σ outputs per asset).
- [ ] CLI's `verify` / `cross-receive` / `shielded-receive` /
      `settle-reconcile` invoke the zkVM verifier for the relevant
      proof types.
- [ ] At least one end-to-end test that produces a real proof,
      ships it across a CLI boundary, and verifies it.
- [—] ~~**`LedgerStateRead` trait split.**~~ *Not needed:* the
      borrow checker already enforces refine read-only-ness via
      `&S: LedgerState` (`put_*` methods take `&mut self`, so they
      are unreachable through an immutable reference). A separate
      trait would cascade through every caller for zero soundness
      benefit. `SnapshotLedger` remains as a defense-in-depth
      adapter for hosts that want a runtime panic on accidental
      write attempts.
- [x] **`apply_batch_refine` helper.** ✅ Shipped: returns
      `RefinedBatch { results, delta, root_before, root_after }`.
      `StateDelta::apply(&mut state, &mut oracle)` is the parent's
      accumulate-phase replay primitive. Internal `RefineStaging`
      overlay-on-snapshot adapter handles read-through + write-capture.
      `root_after` placeholder == `root_before`; the parent re-derives
      the real post-state root after `delta.apply`.

This milestone enables every later one.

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

- [ ] **Persistent NotePool storage.** Replace the in-memory
      `BTreeMap`-backed pool with a Merkle-mountain-range or
      append-only Merkle tree variant. Inclusion proofs at
      historical anchors, not just the current root.
- [ ] **Wallet-side note scanning.** A `viewing_keys`-driven helper
      that scans incoming `ShieldedVoucher`s and trial-decrypts —
      today the CLI brute-forces against every local IVK.
- [ ] **L3 FMD / stealth addresses.** Either Decaf377 import (for
      Penumbra-compatible FMD) or Ristretto-native FMD. Adds
      payee-anonymity. See `docs/privacy-levels.md`.
- [ ] **Cross-clerk shielded with multi-output notes.** Today's
      `shielded-send` mints exactly one note per voucher; richer
      transactions need N-input M-output spends.
- [ ] **Auditor disclosure flows.** Hand a regulator an `fvk`,
      regulator scans + decrypts past activity. CLI command for the
      regulator side.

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
- [ ] **Currency-name parsing in CLI extends to crypto symbols.**
      `--currency USDC` not just numeric. Requires either a builtin
      registry or a runtime config file.
- [ ] **`cipherclerk repl` — interactive shell.** Single process,
      held state, history. Useful for showcase + interactive
      auditing.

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
