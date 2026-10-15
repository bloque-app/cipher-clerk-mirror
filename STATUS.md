# Status

Live capability matrix for **CipherClerk** at the current `master`
HEAD. For what shipped when, see [CHANGELOG](CHANGELOG.md). For
what's next, see [PLAN](PLAN.md).

| | |
|---|---|
| Version | `0.3.0`: the v0.2 kernel surface (`docs/kernel-v2.md`) with randomness as a parameter; not tagged (last tag: `v0.2.0`) |
| Tests | **315 passing** (lib + integration + property + doc; workspace-wide, `--all-features`) |
| Build matrix | host workspace, `riscv32imac-unknown-none-elf` no_std, `cargo doc --all-features` — all build |
| VOS fit | `cargo test --manifest-path fit/Cargo.toml`: a guest for `riscv64em-vos` on the PVM interpreter VOS master pins, and no `getrandom` without `helpers` — passes |
| MSRV | edition 2024, `rust-version = "1.85"` |

## Not for value

The design and implementation review of 2026-10-15 found critical
flaws in the privacy stack and one in the kernel (F2, fixed in
v0.1.1); the self-audit's "no fundamental soundness flaws" is
withdrawn (see [docs/self-audit.md](docs/self-audit.md)). Build on
the transparent kernel only.

Two kernel gaps were open in v0.1.x
([docs/viability-plan.md](docs/viability-plan.md)): signatures are
required from debited accounts only, so a credit can drain a
debit-normal account without its owner (F25, a known issue of the 0.1
line); and finalizing a pending transfer skipped the negativity check,
so a reservation could fund a spend that never arrived (F26, checked
on a post since v0.1.2). v0.2.0 closes both: every entry needs its
owner but a push payment, and holds keep a flagged account's available
balance non-negative.

**Do not give users debit-normal accounts**, in v0.1.x or v2. The v2
rule trusts a debit-normal account's owner to vouch that its asset
grew, so such accounts belong to the operator or a custodian;
`conventions::Holder` refuses a user one, but the kernel cannot tell a
user from an operator.

These modules must not hold real value:

| Module | Why |
|---|---|
| `notes` | Owner binding and nullifier uniqueness are interim checks with no spend proof; inside one clerk it hides nothing from the operator, who holds the pool key and sees every seal and open (F18); the pool is a prototype that rebuilds its tree on every insert (F21). |
| `fmd` | An unaudited port whose need depends on an undecided note-discovery design. |
| `stealth` | An unaudited port, and a note sent to a stealth address has owner `pk_d`, which no spend key matches, so it cannot be spent (F8). |

## Solid — kernel + types

The kernel surface is the v0.2 one (`docs/kernel-v2.md`); its
encodings are pinned, so a behaviour or layout change is a breaking
release.

- **Kernel (v2, `docs/kernel-v2.md`)** — `apply_batch` and
  `apply_account_creations` over per-event `Authority`, with the
  authority rule, an optional account set narrowing it, the host
  marker for `IMPORTED` and the registrar for creation; every entry's
  `ledger` and `code` equal to its account's; per-`(ledger, layer)`
  zero-sum; holds and a non-negative available balance on flagged
  accounts; accounts that refuse pushes (`CREDITS_NEED_OWNER`); two
  balance layers (Settled / Pending); kernel-stamped
  strictly-monotonic timestamps; linked chains with atomic rollback;
  voiding via mirror entries with double-void protection; two-phase
  transfers the payee captures or releases, which expire after their
  timeout and can then only be voided, and which own the Pending
  layer; idempotency via `external_id`; `CLOSING_DEBIT` /
  `CLOSING_CREDIT`, refused on an account holding reservations.
- **Value** — the `ValueModel` seam and `Value(u64)`, the only model
  shipped; a confidential model is written up and postponed
  (`docs/confidential-value.md`).
- **Types** — `Account`, `Transfer`, `Entry`, `Journal`, `BalancePair`,
  generic over the value model, with canonical `Codec` encodings
  (`codec`): each record leads with a version byte, what is signed is
  a domain tag then the record, and `tests/encodings.rs` pins every
  layout and status number. rkyv derives only with the `transport`
  feature. Closed `EventStatus` taxonomy with a `transient()`
  classifier.
- **Signatures** (feature: `signatures`) — `Signed<T>`, the edge
  helper that turns Schnorr signatures into an `Authority`.
- **Crypto** — `AuthKey`, `Signature` (Schnorr-on-Ristretto with
  blake2b challenge and hedged nonces), `blake2b_256`, `blake2b_512`,
  `SCHNORR_DOMAIN`; Pedersen `Amount`, `Blinding` and `pedersen_h` for
  the note pool.
- **Conventions** — `AccountKind` (5-way), `Holder`, `Currency` trait
  + `Iso4217`, `AccountCode` trait + `BankCode`. Bring-your-own
  currency enums via blanket `impl Currency for u32`. `PseudoAccount`:
  `outgoing_to(peer)` and `incoming_from(peer)` per currency, with
  derived ids, owned by the operator; `client_external_id`, the
  namespace of client idempotency keys.
- **Payments between spaces** (`payment`) — the `Payment` message and
  both halves' transfers (`send`, `receive`), deduplicated by
  `Payment::external_id` through the external-id set.
- **Settlement between spaces** (feature: `settlement`) —
  `settlement::window`, the statement of what a space owes a peer over
  two anchors, derived from its pseudo-account rows with only the space
  and the anchors bound by the host, whose public output is a pinned
  `NetFlow`; `settlement::reconcile`, the JAM agent's bilateral check.
  The proof that carries a statement, the anchors and the JAM agent's
  aggregate are VOS's.
- **Predicates** (`predicates`) — `balance_at_least`,
  `balance_at_most` and `balance_within` over an account row's
  available balance, the Settled net less its holds.
- **State** — `LedgerState` of point reads and writes on single
  keys; the host owns roots, proofs and witnessed reads.
- **Helpers** (feature: `helpers`) — `MemLedger`, the reference store,
  `bootstrap_journal`, `account_history` (cursor-paginated).
- **Batch** — `TransferBatch` collector.
- **Merkle** — flat `merkle_root` over a leaf list with inclusion
  proofs, for the note pool.
- **Error taxonomy** — closed enum; the `transient()` classifier
  partitions retry-safe vs permanent failures.

## Solid — CLI showcase

Workspace member `cipherclerk-cli` (binary `cipherclerk`). A ledger
directory is one space, kept as CSV with each row's `Codec` encoding.
The CLI is the space's host: it holds every owner's key and signs each
event for the owners who act (the rule's, or `--by`'s), turning the
signatures into authorities through the `signatures` helper.

| Group | Commands |
|---|---|
| A space | `init`, `info`, `space` |
| Accounts | `account open` (through `Account::open`, with `--operator`, `--owner-of`, `--allow-negative`, `--refuse-pushes`), `account id`, `accounts` |
| Moving funds | `deposit`, `transfer [--by]`, `exchange [--fee]`, `close` |
| Two-phase | `pending [--timeout-ms]`, `post`, `void` |
| Voids | `reverse` (a settled transfer's mirror) |
| Reading | `balance`, `history`, `check at-least / at-most / within` |
| Between spaces | `pay`, `receive --from`, `anchor`, `window`, `reconcile` |
| Interactive | `repl` |

The shielded, FMD, stealth and audit commands are gone with D8.
`cli/tests/showcase.rs` runs the showcase command by command and
`examples/demo.sh` end to end.

## Privacy modules (feature-gated, not for value)

None of these holds real value; see [Not for value](#not-for-value).

`notes` ships its spend statement as a `proof` submodule with the
`Public` / `Secret` / `check` / `public_bytes` shape; no prover or
verifier is shipped:

- **`notes::proof`** — `check` verifies (1) per-input nullifier
  derivation, (2) per-output commitment binding, (3) per-asset value
  balance, (4) Merkle membership of each spent note's commitment at
  `public.anchor` via `MerkleInclusionProof`.

See [`docs/src/reference/fmd.md`](docs/src/reference/fmd.md) for the FMD addition.

| Feature | Capabilities |
|---|---|
| `viewing-keys` | `SpendKey` hierarchy (ivk/ovk/fvk + canonical byte round-trips, zero keys refused), ECDH-sealed `EncryptedEnvelope` (40-byte payload) and `EncryptedNoteEnvelope` (140-byte payload) under **ChaCha20-Poly1305** (RustCrypto) with caller-supplied associated data and separate key and nonce domains (`…/envelope-key/v3`, `…/envelope-nonce/v3`). Key types zeroize on drop. `FullViewingKey`: `to_bytes` / `from_bytes`. |
| `notes` | `Note::commitment` (Pedersen, one blinding canonicality check on host and `pvm-precompile`), `Note::nullifier` (blake2b over the spend key and the commitment, `…/nullifier/v2`); `NotePool` with double-spend detection, append-only distinct commitments (a repeated one is refused), and **anchor history** (`anchor_at(version)`, `prove_inclusion_at(commit_idx, anchor_version)`); `seal` / `open` kernel bridges plus `seal_many` for N-output L2 splits. `notes::proof::{Public, Secret, SpentInput, check, public_bytes}` enforces owner binding, nullifier derivation, commitment binding, distinct output `rho`, per-asset Σ-input == Σ-output balance, and **Merkle membership at `anchor`** via `MerkleInclusionProof`. |
| `fmd-experimental` | Two FMD constructions: standard S-FMD2 (Beck/Len/Miers/Green) with γ_max-independent secrets, and **compact** (port of Penumbra's `decaf377-fmd2` BIP32-HKD construction) with a 32-byte `CompactClueKey`. Variable precision γ ∈ 1..=24 (matches Penumbra's `decaf377-fmd2::MAX_PRECISION`; FP rate ceiling ≈ 1/16M). Shared 68-byte `Flag` wire (per-scheme; cross-scheme flags don't match). **EXPERIMENTAL — implementations unaudited.** See [`docs/src/reference/fmd.md`](docs/src/reference/fmd.md). |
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

- Workspace-wide with `--all-features`; the count is in the table at
  the top. Includes:
  - `tests/kernel/` — the kernel's specification, every rule stated
    once and run per value model, with property tests for zero-sum,
    negativity under holds, the two-phase lifecycle, voids, chains, the
    authority rule with account sets, determinism and malformed input.
  - `tests/encodings.rs` — every record's encoding pinned field by
    field, other versions refused, every status number pinned.
  - `tests/payments.rs` and `tests/settlement.rs` — payments and window
    statements between two spaces' stores, with the message, its ids
    and the `NetFlow` pinned.
  - `tests/signatures.rs` — the `signatures` helper and its payloads.
  - `tests/notes_seal_open.rs`, `tests/proptest_notes.rs`,
    `tests/wire_format_determinism.rs` — the note pool.
  - `tests/wire_format.rs`, `tests/proptest_fuzz_inputs.rs` — rkyv
    round-trips and fuzzing, with `transport`.
  - `cli/tests/showcase.rs` — the CLI command by command, two spaces'
    payments and windows, and `examples/demo.sh` end to end.
- The VOS fit check (`fit/`, its own workspace): host and PVM agree,
  witnessable point keys, no hash and no curve arithmetic linked, the
  heap per event, and fuzzing under `panic = "abort"`. The book's
  [Running inside VOS](docs/src/integration/vos.md) has its numbers
  and what each check does not show.
- Benchmarks: `benches/kernel.rs` (`required-features = ["helpers"]`)
  and `benches/fmd.rs` (`required-features = ["fmd-experimental"]`).
  The FMD bench is also a CT sanity check — at fixed precision the
  spread between true-positive / random-reject / tampered-y inputs
  is ≤ 6%, well within system noise.

## Known limitations / by design

- **Proofs are the host's.** Under VOS, attestable methods and the
  space's prover make the proofs that leave a space; cipher-clerk
  ships no proof envelope or signature-mode stand-in.
- **Persistent storage is out of scope by design.** `MemLedger` is
  the showcase backend; production deployments implement
  `LedgerState` against their preferred KV (sled, rkyv-files, sqlite,
  parent-VOS-actor-memory, …). The CLI's CSV layer is reload-on-every-
  command demo glue, not a deployment target.
- **`fmd-experimental` and `stealth-experimental` are unaudited** and
  not for value; the internal self-audit's conclusion is withdrawn.
  The flags stay on as structural reminders.
- **No published crate yet.** The library is kept off crates.io until
  its first consumer, VOS's Clerk agent, runs on the v0.2 surface;
  VOS's consumers still pin the 0.1 line.

See [PLAN](PLAN.md) for what's next.
