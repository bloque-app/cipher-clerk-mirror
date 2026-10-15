# Status

Live capability matrix for **CipherClerk** at the current `master`
HEAD. For what shipped when, see [CHANGELOG](CHANGELOG.md). For
what's next, see [PLAN](PLAN.md).

| | |
|---|---|
| Version | `0.1.1`: soundness fixes from the design and implementation review of 2026-10-15 (last tag: `v0.1.0`) |
| Tests | **391 passing** (lib + integration + property; workspace-wide, `--all-features`) |
| Build matrix | host workspace, `riscv32imac-unknown-none-elf` no_std, `cargo doc --all-features` — all build |
| MSRV | edition 2024, `rust-version = "1.85"` |

## Not for value

The design and implementation review of 2026-10-15 found critical
flaws in the privacy stack and one in the kernel (F2, fixed in
v0.1.1); the self-audit's "no fundamental soundness flaws" is
withdrawn (see [docs/self-audit.md](docs/self-audit.md)). F26, a
pending post overdrawing a flagged account, is fixed in v0.1.2. F25
is open in 0.1: a credit to a debit-normal account needs no signature
from its owner, so a host must approve such credits itself and must
not give users debit-normal accounts (see the CHANGELOG's v0.1.2).
Build on the transparent kernel only. These modules must not hold
real value:

| Module | Why |
|---|---|
| `notes` | Owner binding and nullifier uniqueness are interim checks with no spend proof; inside one clerk it hides nothing from the operator, who holds the pool key and sees every seal and open (F18); the pool is a prototype that rebuilds its tree on every insert (F21). |
| `fmd` | An unaudited port whose need depends on an undecided note-discovery design. |
| `stealth` | An unaudited port, and a note sent to a stealth address has owner `pk_d`, which no spend key matches, so it cannot be spent (F8). |
| `voucher` | The statement names no recipient and no sequence, so one debit can back vouchers to several peers (F4) and a clerk can fork its history (F6); every `verify_*` means only "the issuer signed it" (F11). |
| `settlement` | A claim's net flow is a self-reported commitment tied to no voucher, pseudo-account or state (F5), with no sequence against replay (F10). |
| `disclosure` | Each statement compares free secrets and reads no ledger state; `transfer_existed` checks nothing (F5). |

## Solid — kernel + types

The kernel surface is wire-stable. Behavior changes here would be a
breaking release; the v0.1.1 and v0.1.2 refusals below are soundness
fixes.

- **Kernel** — `apply_batch`, `apply_account_creations`,
  every entry's `ledger` and `code` equal to its account's (on
  transfers, voids and pending posts or voids),
  per-`(ledger, layer)` zero-sum, signature verification (the
  identity key refused, at creation and on verification), range checks
  via the witness oracle, three balance layers (Settled / Pending /
  Encumbrance), kernel-stamped strictly-monotonic timestamps, linked
  chains with atomic rollback, voiding via mirror entries with
  double-void protection (a pending ends only by its own post or
  void), idempotency via `external_id`,
  `BALANCE_MUST_NOT_BE_NEGATIVE` flag (checked on transfers and, on
  Settled, on pending posts), `CLOSING_DEBIT` /
  `CLOSING_CREDIT`, `IMPORTED` for replay-from-history.
- **Types** — `Account`, `Transfer`, `Entry`, `Journal`, `BalancePair`,
  `AccountFlags`, `TransferFlags`, `Direction`, `Layer`, all
  rkyv-archived for stable bytes. Closed `EventStatus` taxonomy,
  every status emitted by some path, with `transient()` classifier.
- **Crypto** — Pedersen `Amount` on Ristretto255, `Blinding`,
  `AuthKey`, `Signature` (Schnorr-on-Ristretto with blake2b
  challenge and hedged nonces), domain-separated `pedersen_h`, `blake2b_256`,
  `blake2b_512`, `SCHNORR_DOMAIN`.
- **Conventions** — `AccountKind` (5-way), `Currency` trait + `Iso4217`,
  `AccountCode` trait + `BankCode`. Bring-your-own currency enums
  via blanket `impl Currency for u32`.
- **VOS integration scaffolding** — `SnapshotLedger` read-only
  adapter (panics on write, defense-in-depth for refine-phase
  sub-actors); `apply_batch_refine(snapshot, events, oracle, ts)
  → RefinedBatch { results, delta, root_before, root_after }` with
  `StateDelta::apply` for parent's accumulate-phase replay.
  `docs/src/reference/vos-integration.md` captures the parent / sub-actor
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

Surface restructured into top-level (everyday transparent) and grouped
subcommands (advanced privacy / settlement / audit / diagnostics):

| Group | Commands |
|---|---|
| Bootstrap | `init`, `account create`, `account ivk-pk`, `clerk-pubkey` |
| Everyday | `deposit`, `transfer`, `pending` / `post` / `void`, `close`, `exchange [--fee]`, `balance`, `history` |
| Disclosure | `prove balance-at-least` / `prove transfer-existed` / `prove transfer-amount-equals`, `verify` |
| `cross` | `send`, `receive [--expected-root-before]` |
| `shielded` | `send [--to-ivk-pk <hex>` \| `--to-address <bech>] [--fmd-precision <γ>]`, `receive` (auto-detects flagged form), `seal`, `open`, `list` |
| `settle` | `file`, `verify`, `reconcile` |
| `audit` | `export` (fvk hex), `scan --fvk <hex> --issuer <hex>` |
| `fmd` (experimental) | `clue-key`, `detection-key [--address <bech>]` (per-address compact form when set), `flag`, `prefilter` (auto-detects standard vs compact dk form) |
| `stealth` (experimental) | `address --index <i>` (Bech32m `cclerk1...` output) |
| `inspect` | `voucher`, `state-root`, `accounts` |
| Interactive | `repl` (in-memory loop with `:save` / `:quit`) |

`cipherclerk verify`, `cross receive` and `shielded receive` route
inner proofs through `proof::signature::verify` against the typed
public-input bytes — external-mode verifiers slot in via a one-line
substitution.

End-to-end demo: `bash examples/demo.sh`.

## Privacy modules (feature-gated, not for value)

None of these holds real value; see [Not for value](#not-for-value).
Each privacy module ships both its
wire-format types and a typed **proof shape** (`Public` / `Secret` /
`check` / `public_bytes`). Verifiers can route through the built-in
`Mode::Signature` baseline (clerk-signed public bytes) or substitute
`Mode::External` to plug in any privacy-preserving runtime
(Stwo, Risc0, SP1, …). The wire envelope is the same in both modes;
only the bytes inside change.

The top-level `cipher_clerk::proof` module ships:

- **`Proof { mode, bytes }`** envelope, **`Mode { Signature, External }`**
  with a wire-stable `u8` tag, **`ProofError`** taxonomy.
- **`proof::signature::{sign, verify}`** built-in baseline.

Every privacy module ships a `proof` submodule with the
`Public` / `Secret` / `check` / `public_bytes` shape:

- **`voucher::proof`** — single circuit; `check` verifies
  `amount_commit ↔ Pedersen(amount, blinding)` + balance no-underflow.
- **`settlement::proof`** — `check` verifies
  `net_flow_commit == ±Pedersen(net_flow_value, blinding)` per the
  signed direction bit.
- **`notes::proof`** — `check` verifies (1) per-input nullifier
  derivation, (2) per-output commitment binding, (3) per-asset value
  balance, (4) Merkle membership of each spent note's commitment at
  `public.anchor` via `MerkleInclusionProof`.
- **`disclosure::proof`** — four sub-modules: `balance_at_least`,
  `transfer_existed`, `transfer_amount_equals`, `aggregate_in_window`.
- **`kernel::proof`** — load-bearing state-transition circuit.
  `Secret<S, O>` generic over `S: LedgerState + Clone` and
  `O: Oracle + Clone`; `check` runs `apply_batch_refine`, applies the
  delta to a clone, and asserts the resulting root matches
  `public.root_after`. One kernel proof per batch discharges the
  state-root half of every other proof anchored at the same
  `(root_before, root_after)` pair.

Wire format v2 (`cipher-clerk/voucher/v2`,
`cipher-clerk/shielded-voucher/v2`) embeds a `Mode` tag byte before
the proof bytes so receivers can dispatch without out-of-band
coordination. `disclosure/transfer-amount-equals` is also at v2 with
`amount_commit` included in the public bytes.

See [`docs/src/reference/proofs.md`](docs/src/reference/proofs.md) for the full pattern and
[`docs/src/reference/fmd.md`](docs/src/reference/fmd.md) for the FMD addition.

| Feature | Capabilities |
|---|---|
| `viewing-keys` | `SpendKey` hierarchy (ivk/ovk/fvk + canonical byte round-trips, zero keys refused), ECDH-sealed `EncryptedEnvelope` (40-byte payload) and `EncryptedNoteEnvelope` (140-byte payload) under **ChaCha20-Poly1305** (RustCrypto) with caller-supplied associated data and separate key and nonce domains (`…/envelope-key/v3`, `…/envelope-nonce/v3`). Key types zeroize on drop. `FullViewingKey`: `to_bytes` / `from_bytes` + `scan_voucher`. |
| `voucher` | `Voucher` and `ShieldedVoucher` (wire v2 with `Mode` tag): `sign` / `verify_against` / `verify_with_envelope` (checks the note commitment and that `amount_commit` opens to the sealed value); `ShieldedVoucher::scan(issuer, ivks, expected_root)` for wallet-side multi-IVK trial decryption; `envelope_aad` names the bytes each voucher's envelope is bound to. `voucher::proof::{Public, Secret, check, public_bytes}` for the trait-light proof shape. |
| `disclosure` | Four claim shapes — `prove_balance_at_least`, `prove_transfer_existed`, `prove_transfer_amount_equals` (wire v2 with `amount_commit`), `prove_aggregate_in_window` — domain-separated wire bytes, self-describing parse via `kind()`. `disclosure::proof::{balance_at_least, transfer_existed, transfer_amount_equals, aggregate_in_window}` sub-modules ship the trait-light shape; CLI `verify` routes uniformly through `proof::signature::verify`. |
| `settlement` | `SettlementClaim` per-peer net-flow + bilateral `reconcile` (signature + peer pairing + currency + window + `sum_commits == identity`); `reconcile_multi_peer` rolls up N bilateral pairs into per-currency `AggregatedNetFlow` commitments for one chain transition. `settlement::proof::{Public, Secret, check, public_bytes}` enforces `net_flow_commit == ±Pedersen(value, blinding)` per the sign bit. |
| `notes` | `Note::commitment` (Pedersen, one blinding canonicality check on host and `pvm-precompile`), `Note::nullifier` (blake2b over the spend key and the commitment, `…/nullifier/v2`); `NotePool` with double-spend detection, append-only distinct commitments (a repeated one is refused), and **anchor history** (`anchor_at(version)`, `prove_inclusion_at(commit_idx, anchor_version)`); `seal` / `open` kernel bridges plus `seal_many` for N-output L2 splits. `notes::proof::{Public, Secret, SpentInput, check, public_bytes}` enforces owner binding, nullifier derivation, commitment binding, distinct output `rho`, per-asset Σ-input == Σ-output balance, and **Merkle membership at `anchor`** via `MerkleInclusionProof`. |
| `fmd-experimental` | Two FMD constructions: standard S-FMD2 (Beck/Len/Miers/Green) with γ_max-independent secrets, and **compact** (port of Penumbra's `decaf377-fmd2` BIP32-HKD construction) with a 32-byte `CompactClueKey`. Variable precision γ ∈ 1..=24 (matches Penumbra's `decaf377-fmd2::MAX_PRECISION`; FP rate ceiling ≈ 1/16M). Shared 68-byte `Flag` wire (per-scheme; cross-scheme flags don't match). `FlaggedShieldedVoucher` wrapper supports both via `new` / `new_compact`. CLI: `account fmd-clue-key`, `account fmd-detection-key`, `fmd-flag`, `fmd-prefilter`. **EXPERIMENTAL — implementations unaudited.** See [`docs/src/reference/fmd.md`](docs/src/reference/fmd.md). |
| `stealth-experimental` | Diversifier-based stealth addresses (Penumbra port to Ristretto255): `DiversifierKey`, `Diversifier`, **80-byte `Address(d, pk_d, ck_d)`** matching Penumbra's payment-address shape. `EncryptedNoteEnvelope::seal_note_to_address` uses the diversified basepoint `B_d` for the ephemeral keypair; receiver's `open_note(ivk)` is unchanged because ECDH collapses to `r * pk_d` regardless of basepoint. The bundled `ck_d` is a `CompactClueKey` derived per-address as `[scalar_from_wide(blake2b_512(domain, ivk_bytes, d))] · B`; receiver recovers via `IncomingViewingKey::compact_fmd_secret(d)`. **EXPERIMENTAL — implementation unaudited.** See [`docs/src/reference/stealth.md`](docs/src/reference/stealth.md). |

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

- 391 tests total (workspace-wide, `--all-features`). Includes:
  - `tests/kernel_*` — happy path, multi-entry, chains, voiding,
    flags, genesis, cross-feature, edge cases, replay,
    pending-flagged invariants.
  - `tests/wire_format_determinism.rs` — pinned domain tags + payload
    layouts for every wire-stable record (Account / Transfer /
    Voucher / ShieldedVoucher / SettlementClaim / Disclosure shapes /
    Note commitment / kernel proof / per-circuit proof public-bytes /
    `Mode` envelope tag).
  - `tests/proptest_*` — shadow-ledger agreement, chain rollback,
    determinism, fuzz inputs, notes seal/open invariants, settlement
    bilateral reconcile.
  - `tests/cross_clerk_flow.rs`, `tests/multi_currency_exchange.rs`,
    `tests/notes_seal_open.rs` (now including multi-output `seal_many`),
    `tests/convenience_helpers.rs`, `tests/coverage_gaps.rs` —
    integration-level scenarios.
  - `tests/proof_signature_flow.rs` — end-to-end build → check →
    sign → wire → verify across every per-circuit proof module.
- Benchmarks: `benches/kernel.rs` (`required-features = ["helpers"]`)
  and `benches/fmd.rs` (`required-features = ["fmd-experimental"]`).
  The FMD bench is also a CT sanity check — at fixed precision the
  spread between true-positive / random-reject / tampered-y inputs
  is ≤ 6%, well within system noise.

## Known limitations / by design

- **External proof runtime is the user's choice.** cipher-clerk
  defines the proof shape (`Public` / `Secret` / `check` /
  `public_bytes`) and a built-in `Mode::Signature` baseline. Wiring
  Stwo / Risc0 / SP1 / etc. is a 1-line `Mode::External` substitution
  on the producer side plus a user-supplied verifier on the consumer
  side. By design — keeps cipher-clerk runtime-agnostic.
- **Persistent storage is out of scope by design.** `MemLedger` is
  the showcase backend; production deployments implement
  `LedgerState` against their preferred KV (sled, rkyv-files, sqlite,
  parent-VOS-actor-memory, …). The CLI's CSV layer is reload-on-every-
  command demo glue, not a deployment target.
- **`fmd-experimental` and `stealth-experimental` are unaudited** and
  not for value; the internal self-audit's conclusion is withdrawn.
  The flags stay on as structural reminders.
- **No published crate yet.** Library is publication-ready (LICENSE
  files, dry-run clean), but kept off crates.io until first real
  consumer (a VOS actor in a sibling repo) validates the API surface.

See [PLAN](PLAN.md) for what's next.
