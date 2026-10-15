# Plan

Forward-looking work. For shipped work see [CHANGELOG](CHANGELOG.md);
for the current capability matrix see [STATUS](STATUS.md).

## Now: v0.3.0

v0.3.0 makes randomness a parameter on the v0.2 surface: ids are the
caller's, every key, nonce and ephemeral secret comes from an rng the
caller passes, and only `helpers` conveniences read the OS random
source.

The plan of record is [docs/viability-plan.md](docs/viability-plan.md),
which answers the design and implementation review of 2026-10-15. All
of it is done but its postponed phase:

- **Phase 1,** soundness fixes on the 0.1 line: v0.1.1 and v0.1.2,
  tagged on that line (`release-0.1`).
- **Phase 2,** the shape VOS needs: the v2 kernel (D1 to D4,
  `docs/kernel-v2.md`), payments and settlement between spaces (D5),
  predicates (D6), the CLI (D8), and the VOS fit check (`fit/`).
- **Phase 4,** the documents: README, STATUS, this plan, the CHANGELOG
  and the book, with [Running inside VOS](docs/src/integration/vos.md).
- **Phase 3,** the private tier, is postponed (D7). Its checklist in
  the viability plan is the entry criteria for resuming: a reviewed
  design document comes before any code.

## Next

1. **VOS's consumers move to v0.3.** `actors/clerk-ledger` re-pins and
   wraps the v2 kernel: it builds an `Authority` per event from the
   logged origin, implements `LedgerState` over its committed maps,
   and enforces the agent rules (`docs/kernel-v2.md`, "What the agents
   must enforce"). The voucher's consumers (`clerk-bridge`, the
   `voucher-check` fixture) go with the voucher. The agent derives ids
   from its batch's seed. Tagging and publishing are the owner's call.
2. **The settlement protocol is VOS's:** the cut at which windows
   close, the JAM agent's consecutive windows from the last settled
   anchor, and window numbers on one JAM-derived schedule.
3. **Decisions the owner may overturn:** the payee's consent to post
   or void a reservation, and reservation expiry. B's exposure to a
   peer's credits may feed one kernel rule back ("post on
   settlement"), and a `bounce` helper follows once the suspense
   account's convention is fixed.
4. **A confidential value model,** if a space wants one between
   "trust the operator" and the private tier, starts from
   `docs/confidential-value.md`.

## History: the v0.1 roadmap

Kept as it was written. Its milestone numbers are that roadmap's, not
crate versions, and modules it names may since have been removed (see
the [CHANGELOG](CHANGELOG.md)); the self-audit it cites is withdrawn
([docs/self-audit.md](docs/self-audit.md)).

### Active, at v0.1

The library is in a coherent shippable state. The remaining
load-bearing items:

1. ✅ **Self-audit.** Done — `docs/src/reference/self-audit.md` covers every module.
   14 findings logged: 1 🔴 fixed, 4 🟡 (3 fixed, 1 deferred),
   9 🟢 documented as design choices or future-caller recommendations.
2. ✅ **L3 stealth addresses (Ristretto-native).** Phases 1+2+3 shipped
   behind `stealth-experimental`. See `docs/src/reference/stealth.md`.
3. ✅ **Compact 32-byte ClueKey + 80-byte Penumbra-shape Address.**
   Done — see milestone v0.6 below. `fmd::compact` ships the
   BIP32-HKD construction; `stealth::Address` carries `ck_d`.
4. **First real-world consumer.** A VOS actor in a sibling repo will
   exercise the API. Crates.io publication waits until that consumer
   has validated the surface — no churn after publishing.

The library is feature-frozen pending consumer-shaped testing.
Crypto modules behind `*-experimental` flags stay there pending
external review or first-real-deployment self-validation.

### Milestone v0.2 — proof API & VOS host wiring (✅ closed)

cipher-clerk's role in privacy is to define **what gets proved** for
each kind of record (vouchers, disclosures, settlements, shielded
spends, kernel state transitions) and provide a tiny built-in
signing baseline. The choice of *prover* is the user's — they wire
their preferred privacy-preserving runtime (Stwo, Risc0, SP1, …) by
calling each circuit's `check(public, secret)` inside the runtime
and sealing the resulting bytes into a `Proof { mode: External, ...
}`.

**Outcome:** every wire-format record has a typed proof shape and a
ready-to-extend `check`. An honest clerk runs it through any backend;
a malicious clerk that forges a record is caught by verification, not
just signature presence.

**Definition of done:**

- [x] **Trait-light proof API.** ✅ Shipped: `cipher_clerk::proof`
      with `Proof { mode, bytes }`, `Mode { Signature, External }`,
      `ProofError`, and `proof::signature::{sign, verify}` baseline.
      `HasProofBackend` removed. See `docs/src/reference/proofs.md`.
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

**v0.2 closed.** Every definition-of-done item is either shipped (✅)
or explicitly de-scoped (—). Tag `v0.2.0` is held until the first
real-world consumer (VOS actor) validates the surface.

### Milestone v0.3 — production-grade primitives (✅ closed)

Items that aren't soundness-blocking today but are required before a
deployment.

**Outcome (withdrawn):** this milestone claimed a third party could
plausibly run `cipher-clerk` against real money. The design and
implementation review of 2026-10-15 found critical flaws (F1–F3, F5)
that contradict it; see [docs/self-audit.md](docs/self-audit.md) and
[STATUS](STATUS.md).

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
      Note commitment, plus every per-circuit `*::proof::public_bytes`
      domain and the `proof::Mode` byte tags). Catches silent rkyv
      layout drift and silent domain-tag rename.

**v0.3 closed.**

### Milestone v0.4 — privacy depth (in progress; one item open)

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
      `docs/src/reference/fmd.md` for the full construction and discipline rules.
- [x] **L3 stealth addresses (Ristretto-native).** ✅ Phases 1+2+3
      shipped behind `stealth-experimental`: `Diversifier`,
      `DiversifierKey`, `Address` types + derivation following
      Penumbra's diversifier scheme line-by-line on Ristretto255.
      `EncryptedNoteEnvelope::seal_note_to_address(addr, ...)` uses
      the diversified basepoint `B_d` for the ephemeral keypair;
      receiver's `open_note(ivk)` is unchanged because ECDH collapses
      to `r * pk_d` regardless of basepoint. Phase 3 added Bech32m
      encoding (HRP `cclerk`, addresses look like `cclerk1...`) and
      the CLI surface: `account stealth-address --index <i>` to
      publish, `shielded-send --to-address <bech>` to spend toward.
      End-to-end smoke-tested across two clerks. EXPERIMENTAL — see
      `docs/src/reference/stealth.md`. Only deferred extension: per-address `ck_d`
      (FMD-clue bundling for 80-byte Penumbra-shape Address), which
      requires a compact 32-byte ClueKey design first.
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

### Milestone v0.5 — ergonomics + ecosystem (mostly closed)

Lower-priority polish that makes the library more pleasant to adopt.

- [—] **Crate publication.** *Held back deliberately:* push to
      crates.io waits until the first real-world consumer (VOS actor
      in sibling repo) has exercised the surface. Avoids the version-
      bump churn that comes from publishing too early. LICENSE files
      and metadata are in place; `cargo publish --dry-run` clean.
- [x] **Doc.rs feature config.** ✅ Set:
      `[package.metadata.docs.rs] all-features = true` in
      `Cargo.toml`. Renders the full roadmap surface on docs.rs.
- [x] **MSRV declaration.** ✅ Set: `rust-version = "1.85"` (edition
      2024 floor) on both crates.
- [—] **`Account` / `Transfer` invariant accessors.** *Deferred
      indefinitely:* `pub` fields stay until the API surface freezes
      (i.e. until v1.0). Cascades through ~30 sites; the cost of the
      refactor is wasted if the surface keeps moving. External mutation
      that desyncs from kernel state is a documented self-foot-shoot,
      not a soundness issue (the kernel re-derives invariants on
      apply).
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

**v0.5 status:** every item shipped or explicitly held back.

### Milestone v0.6 — compact ck + 80-byte Address (✅ closed)

The 48-byte stealth `Address` shipped in v0.4 (`d || pk_d`) didn't
carry an FMD clue. v0.6 ports Penumbra's `decaf377-fmd2`
**BIP32-style HKD compact clue-key construction** onto Ristretto255
and bundles it into the stealth address as `ck_d`, matching
Penumbra's 80-byte payment-address shape.

**Outcome:** one published address gives a sender everything needed
for the full L3 ladder — payment target (`pk_d`) AND FMD clue
(`ck_d`) — without out-of-band coordination. ✅

**Definition of done:**

- [x] **Port Penumbra's `decaf377-fmd2` construction onto Ristretto.**
      Done. Module docs in `src/fmd/compact.rs` map the construction
      line-by-line against Penumbra's source
      (`crates/crypto/decaf377-fmd/`). `fmd-experimental` flag stays
      on — no audit lift.
- [x] **`fmd::CompactClueKey` (32 bytes).** Done.
      `CompactSecretKey { dtk, xs }` holds the master scalar plus
      pre-expanded HKD children. `CompactClueKey(CompressedRistretto)`
      is the 32-byte public form. `CompactDetectionKey` carries the
      precision-truncated subset. Wire-format-compatible `Flag`
      shared with the standard scheme; cross-scheme flags do NOT
      match (pinned by `cross_scheme_flags_do_not_match`).
- [x] **`stealth::Address` → 80-byte `(d, pk_d, ck_d)`.** Done.
      Wire-format break: 48 → 80 bytes, `from_bytes` returns
      `Option<Self>`. Bech32m HRP stays `cclerk`; encoded length
      grows from 76 → 128 chars. Per-address `dtk_d` derived as
      `scalar_from_wide(blake2b_512("cipher-clerk/fmd2/dtk-d/v1",
      [ivk_bytes, d.0]))`; receiver recovers via the new
      `IncomingViewingKey::compact_fmd_secret(d)` method.
- [x] **CLI updates.** Done at the byte-level: `account
      stealth-address` automatically emits the 80-byte Bech32m form
      (~141 char string) and `shielded-send --to-address` parses the
      new shape transparently. Library piece for ck_d-bundled
      flagging: `FlaggedShieldedVoucher::new_compact /
      matches_compact`. CLI surfacing `--fmd-precision` on
      `shielded-send` for one-shot seal+flag remains as a small
      follow-up; the library primitives are in place.
- [x] **Tests.** 24 new tests: 18 in `fmd::compact::tests`
      (HKD identity, FP-rate scaling, three tampering checks,
      cross-scheme distinguishability, wire round-trip), 4 in
      `stealth::tests` (ck_d derivation identity, per-address
      divergence, end-to-end flag/detect, malformed-ck_d rejection),
      2 in `fmd::voucher::tests` (compact constructor + wire).
- [x] **Docs.** Module docs in `src/fmd/compact.rs` carry the
      construction; `docs/src/reference/fmd.md` and `docs/src/reference/stealth.md` updated to
      reflect the 80-byte Address and ck_d bundling.

**v0.6 closed.** Internal-audit-equivalent test surface in place,
end-to-end CLI smoke verified, library primitives ready for the
follow-up `--fmd-precision` flag on `shielded-send`.

### Wishlist — short-term follow-ups to v0.6

- ✅ **CLI: `shielded-send --fmd-precision <γ>`.** Shipped. Wraps
  the voucher in `FlaggedShieldedVoucher::new_compact` using the
  bundled `ck_d`; `shielded-receive` auto-detects via the wire
  domain tag.
- ✅ **CLI: `account fmd-detection-key --address <bech>`.** Shipped.
  Hands out per-address compact-form detection capability;
  `fmd-prefilter` auto-detects standard vs compact dk form by
  domain tag.
- ✅ **MAX_PRECISION bump 14 → 24.** Shipped. γ_max now matches
  Penumbra's `decaf377-fmd2::MAX_PRECISION`, FP rate ceiling drops
  from ≈ 1/16K to ≈ 1/16M. Wire breaks: `Flag` 67 → 68 bytes,
  `ClueKey::to_bytes` 476 → 796 bytes.

### Self-audit (closed)

No external auditor engaged; ran a thorough internal review instead
(see `docs/src/reference/self-audit.md` for findings). Scope was every module that
makes a privacy or soundness claim — kernel, crypto, viewing_keys,
voucher, disclosure, settlement, notes, fmd, proof. For each, the
audit asked:

1. **Soundness invariants** — does every accept path require what it
   claims to require? Are there witness-shape bugs (length, range,
   canonicality) that let an attacker pass invalid inputs?
2. **Domain separation** — does every `blake2b_*` call use a
   distinct, pinned tag? Could two distinct usages collide on
   identical input bytes?
3. **Constant-time properties** — are secret-dependent comparisons
   CT? Where is timing observable to a network adversary?
4. **Wire-format ambiguity** — can two distinct logical states
   produce the same canonical bytes? Are length-prefixed parsers
   safe on 32-bit targets?
5. **Trusting trust** — what does each `verify_*` actually verify?
   Where does signature presence stand in for cryptographic check?

Output: `docs/src/reference/self-audit.md` with one section per module, findings
ranked by severity (🔴 fix-before-deploy, 🟡 worth-fixing,
🟢 informational). 14 findings total: 1 🔴 fixed, 4 🟡 (3 fixed,
1 deferred), 9 🟢 documented. Its "no structural soundness flaws"
conclusion is withdrawn after the review of 2026-10-15.

`fmd-experimental` and `stealth-experimental` flags stay on as
structural reminders until external review or first-real-deployment
self-validation concludes — internal audit was a precondition, not
a substitute.

### Wishlist / deferred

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
