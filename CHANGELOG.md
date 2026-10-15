# Changelog

Reverse-chronological record of what shipped to `master`. For the
live capability matrix see [STATUS](STATUS.md); for forward-looking
work see [PLAN](PLAN.md).

The format is loosely [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer](https://semver.org/) once we hit 1.0.

## v0.3.0

Breaking: randomness is a parameter. Nothing in the library reads the
OS random source unless the caller passes it or uses a `helpers`
convenience; built without `helpers`, the library does not link
`getrandom`, which the fit check asserts on the dependency graph. A
VOS agent derives ids from its batch's seed, so every replica agrees,
and a PVM guest has no OS random source.

### Changed: breaking signatures

| Before | After |
|---|---|
| `Account::open(kind, journal, holder, ledger, code)` (`signing`) | `Account::open(id, kind, journal, holder, ledger, code)`, always |
| `Transfer::builder(journal)` (`signing`) | `Transfer::builder(id, journal)`, always |
| `MemLedger::bootstrap_journal(registrar, code)` | `MemLedger::bootstrap_journal(id, registrar, code)` |
| `AccountId::random()` and the other ids' (`signing`) | `random(rng)` and `from_os_rng()`, `helpers` only |
| `notes::seal(ledger, pool, journal, source, ..)`, `seal_many`, `open` (`signing`) | the transfer's id after `journal`, without `signing` |
| `SpendKey::generate()` | `SpendKey::generate(rng)` |
| `EncryptedEnvelope::seal(value, blinding, recipient, aad)` | `seal(value, blinding, recipient, aad, rng)` |
| `EncryptedNoteEnvelope::seal_note(.., aad)`, `seal_note_to_address(.., aad)` | `(.., aad, rng)` |
| `Keypair::generate()` | `Keypair::from_os_rng()`, `helpers` only |
| `Keypair::generate_with(rng)` | `Keypair::generate(rng)` |
| `Signed::sign(event, keys)` | removed; `Signed::sign_with(event, keys, rng)` |

- **Features:** `signing` no longer enables `rand_core/getrandom`;
  `helpers` does, for its conveniences. The private tier and
  `signatures` build for `riscv32imac-unknown-none-elf` without it.
- Already parameterized, unchanged: Schnorr signing with hedged
  nonces, `Blinding::random(rng)`, stealth `generate(rng)` and
  `sender_ecdh(rng)`, FMD `flag(precision, rng)`.
- The CLI draws its ids and keys through `from_os_rng` and signs with
  `sign_with`; the book's samples take fixed ids and say where ids come
  from.

### Added

- The fit check's `without_helpers_the_library_links_no_os_randomness`:
  every feature but `helpers` gives a dependency graph with `rand_core`
  and no `getrandom`, and `helpers` brings `getrandom` in.

## v0.2.0

Breaking: the v0.2 kernel surface (`docs/kernel-v2.md`), following
`docs/viability-plan.md`. It supersedes the 0.1 line's v0.1.1 and
v0.1.2 fixes: holds replace v0.1.2's check on a post (F26), and the
authority rule closes F25.

### Changed

- **The kernel is v2 (D1, D2).** Amounts go through the `ValueModel`
  seam; `Value(u64)` is the only model, with `Witness = ()`, `i128`
  nets and `OverflowsBalance` emitted. `LedgerState` is point reads
  and writes over its value model, with no oracle. Records are generic
  over the model: `Account.owner` and `Journal.registrar` are
  `Owner = [u8; 32]`, `Transfer` loses `signatures`, and `Entry` is
  `{ account_id, direction, layer, amount, ledger, code }`.
  `LedgerState::put_journal` goes: the host writes journals, and the
  kernel only reads them (`MemLedger::put_journal` stays).
- **Explicit encodings (D3).** Every record a host stores, logs, hashes
  or signs has one `Codec` layout that leads with its version byte
  (`codec::Record`): `Account`, `Transfer`, `Journal`, `EventResult`,
  the `PendingStatus` and `Marker` bookkeeping rows, and `Authorized`;
  the values nested in them (`Entry`, `BalancePair`, `Authority`)
  carry none. What is hashed or signed is a domain tag, then the record
  (`codec::Tagged`): the `signatures` payloads are now
  `cipher-clerk/transfer` and `cipher-clerk/account` followed by the
  versioned encoding, replacing `…/transfer/v2` and `…/account/v2`, and
  a logged transfer and a logged account creation hash under
  `cipher-clerk/input/transfer` and `…/input/account`.
  `EventStatus` gains `ALL`, `code` and `from_code`, and encodes as its
  `u32` number. `tests/encodings.rs` pins every layout and status
  number.
- **rkyv behind `transport` (D3, F17).** The rkyv derives on records,
  ids, flags, statuses and keys need the new `transport` feature, off
  by default; nothing hashed, signed or stored goes through rkyv. The
  CLI stores `Codec` rows.
- **Two balance layers (D3).** The Encumbrance layer goes: zero-sum per
  layer meant nothing could move Settled funds into it, so it was a
  parallel book that no consumer used. `Layer` is `Settled` or
  `Pending` (byte 2 reserved), `Account.balances` holds two pairs, and
  `NetKind` goes: `Net` is a flagged account's available balance.
  `Account::available` reads it.
- **Authority comes from the host, per event (D2).** `apply_batch`
  takes `Authorized<Transfer<V>, V::Witness>` events and
  `apply_account_creations` takes `Authorized<Account<V>>`; both return
  `Vec<EventResult>`. Every entry needs its owner except a credit to a
  credit-normal account, which closes F25; posting or voiding a
  pending needs the owners its credit entries name; `IMPORTED` needs
  the host marker (F15); creation needs the journal's registrar; every
  event needs one owner of an account it touches.
- **Holds (F26).** On a flagged account a pending entry on the
  reducing side holds its amount, a pending credit counts once posted,
  and the available balance stays non-negative, checked on creation,
  post and void. v0.1.1 skipped the check on finalization, so a
  reservation could fund a spend that never arrived; v0.1.2 checked a
  post, which holds make unnecessary.
- **The Pending layer is the two-phase lifecycle's:** only a `PENDING`
  transfer writes it (`PendingLayerRequiresPendingFlag`); a void never
  names a two-phase transfer and a reservation voids nothing
  (`VoidMustNotBeTwoPhase`); an account holding reservations does not
  close, and a reservation closes nothing
  (`ClosingRequiresNoPendingBalance`). Before, the payer could close
  its wallet under a live hold and strand the payee, and a mirror void
  could mark a reservation voided while it stayed postable.
- **Reservations expire.** A `PENDING` transfer carries a required,
  nonzero `timeout` and expires at its kernel timestamp plus it; other
  transfers carry none. Before expiry the payee posts or voids; at or
  after it a post is refused (`PendingTransferExpired`) and the payer,
  the payee or the host marker may void.
- **`conventions::Holder`:** a user cannot open a debit-normal
  account; `Account::open` takes a `Holder` and returns a `Result`, and
  is the one convention-keeping constructor: `Account::asset` and
  `Account::liability` go, and `Account::new` stays as the raw one.
- **Statuses:** `InvalidOwner`, `Unauthorized`, `ImportedRequiresHost`,
  `InvalidWitness` and `OverflowsBalance` (82) are new or back;
  `InvalidSignature`, `SignatureCountMismatch`, `InvalidAmount`,
  `RangeCheckFailed`, `BlindingMismatch`, `DuplicateEntryId`,
  `EntryTransferIdMismatch` and `InvalidAuthKey` go, their numbers
  reserved.
- **`notes`:** `seal`, `seal_many` and `open` run their transparent
  legs as kernel transfers under a caller-supplied `Authority`, on any
  `LedgerState<Value = Value>`, and report a refusal as
  `NotePoolError::Refused(status)`. `open` publishes the nullifier only
  once the kernel accepts the transfer.
- `MemLedger<V>` is the reference store; `TransferBatch<V>` holds
  events. `merkle` is compiled only with `notes`.
- **The CLI is a showcase of the transparent ledger and of payments
  between spaces (D8).** A ledger directory is one space with its id,
  journal, registrar and operator; the CLI is its host, signing each
  event for the owners who act (the rule's, or `--by`'s) and turning
  the signatures into authorities through the `signatures` helper.
  Accounts open through `Account::open` with their holder (`account
  open`, `--operator`, `--owner-of`, `--refuse-pushes`); `pending`
  takes a timeout, `post` and `void` act as the payee by default, and
  `reverse` voids a settled transfer with its mirror; `check` answers
  the predicates. Between spaces, `pay` and `receive --from` run
  `payment::send` and `receive` with the message in a file, `anchor`
  records a window's stand-in root and pseudo-account rows, `window`
  states a space's net and `reconcile` checks two statements.
  Exchanges go through the operator's `fx_position-*` accounts. Only
  `pay` and `receive` move a pseudo-account, and they sign as the agent
  does: the operator acting only for the accounts the payment moves.
  `pay` refuses a payer the operator owns, such as a vault. The CLI
  books no suspense, so a payment B refuses leaves the windows apart.
  `account create` is now `account open`, and `inspect accounts` is
  `accounts`. A space saves each file whole, the external-id set before
  the balances, and a payment saves before its message is written.
  0.1 ledger directories no longer load.
  `cli/tests/showcase.rs` runs it, and `examples/demo.sh` end to end.
- **Gone from the CLI:** `account ivk-pk`, `clerk-pubkey`, `audit
  export`, `fmd clue-key` / `detection-key` and `stealth address`,
  which nothing consumes since the voucher and scan commands went; and
  `shielded seal` / `open` / `list`. Those ran, but the pool they kept
  was not the pool `notes` builds: a reload dropped spent notes'
  commitments, and with them the anchor history and the duplicate
  check. One process held every key and every note's opening, so the
  showcase hid nothing (F18) for a module that is postponed and not
  for value (D7). The CLI now enables only `helpers`, `signatures` and
  `settlement`.

### Added

- **Payments between spaces (D5):** `payment::Payment
  { from_space, to_space, sequence, currency, amount, recipient }`, a
  versioned message tagged `cipher-clerk/payment`; `payment::send`
  builds space A's transfer (payer → `outgoing_to(B)`) beside the
  message, and `payment::receive` space B's (`incoming_from(A)` →
  recipient), refusing a payment whose `from_space` is not the sender
  the transport authenticated, or for another space. Neither half takes
  a pseudo-account as payer or recipient (`PseudoAccountAsParty`), and
  B credits only a recipient that takes a push
  (`RecipientRefusesPushes`): both halves run under the operator's
  authority, which owns every pseudo-account. Both carry
  `Payment::external_id`, a hash of the spaces and the sequence, so the
  external-id set credits each sequence once. `ids::SpaceId`.
- **Settlement windows (D5):** `settlement::window(space, anchor_i,
  anchor_j, reads)` derives what a space owes a peer over two anchors
  from its pseudo-account rows at each (`Reads { at_i, at_j }`),
  summed over its journals, taking only the space and the anchors from
  the host and refusing rows that disagree. An account the host proved
  absent at `anchor_i` (`at_i: None`) counts from zero, so a pair
  created inside a window nets in it, and a lone half counts without
  its twin. Its public output is `NetFlow { from_space, to_space,
  currency, anchor_i, anchor_j, net: i128 }`, version 1, tagged
  `cipher-clerk/net-flow`. `Anchor { window, root }`.
  `settlement::reconcile(a, b)` pairs two spaces' statements: the
  spaces pair, the currency and windows agree, the nets cancel.
- **Predicates (D6):** `predicates::{balance_at_least,
  balance_at_most, balance_within}`, pure functions of an account row
  over `Account::available`, the Settled net less the holds against
  it.
- **`conventions::PseudoAccount`:** the pseudo-accounts `outgoing_to`
  and `incoming_from` a peer in a currency, in a journal (codes
  `OUTGOING` = 500 and `INCOMING` = 501, the peer in `user_data`, the
  id derived from flow, journal, peer and currency, so every journal
  can hold a pair), owned by the space's operator; `PseudoAccount::of` reads a
  row back and refuses a decoy. `conventions::client_external_id` gives
  client idempotency keys a namespace apart from payments'.
- **`AccountFlags::CREDITS_NEED_OWNER`** (bit 3): every credit to the
  account needs its owner, so it takes no unsolicited push. `needs_owner`
  takes the account row to honour it. Pseudo-accounts carry it, so a
  user cannot credit `outgoing_to` outside a payment and wedge the
  pair's window; a payment's sending half needs the operator too.
- **`Authority::limited_to`:** an optional account set, so an
  authority acts for an account only when it holds the owner and names
  the account; narrowing never widens, and account creation under a
  narrowed registrar names the new account. `Authority` and
  `Authorized` encode, for the host's log of inputs.
- **`signatures`** (feature): `Signed<T>` turns Schnorr signatures over
  a domain-tagged canonical payload into an `Authority`, refusing the
  identity key (F13). The kernel never calls it.
- **`docs/confidential-value.md`:** the Zether-style `ValueModel`
  instance on paper, postponed with its requirements.
- **The VOS fit check (`fit/`),** its own workspace, run with
  `cargo test --manifest-path fit/Cargo.toml`. It depends only on the
  PVM interpreter and linker VOS master pins, and builds a guest for
  `riscv64em-vos` with VOS's guest toolchain. Host and PVM agree byte
  for byte on every status and row; every key the kernel touches is a
  point key its event names; the kernel links no hash and no curve
  arithmetic; its heap per event peaks near 5 KB against a handler's
  64 KiB; and fuzzing under `panic = "abort"`, natively and on the
  PVM, finds no panic. The book's "Running inside VOS" has the
  numbers and what each check does not show.
- **The book's "Running inside VOS":** the host's job (ingress into an
  `Authority`, committed maps as `LedgerState`, the window statement
  as an attestable method over witnessed rows, anchors) and the rules
  the Clerk and JAM agents enforce.

### Removed

- **The oracle-opened Pedersen model (D1):** `Oracle`, `Reveal`,
  `Opening`, `MemOracle`, `apply_batch_with_openings`,
  `precompute_negativity_openings`, `kernel::verify`, `CreateAccount`,
  `Transfer::signing_payload`, `Account::signing_payload`, `EntryId`,
  the unused `Error` and the `shadow` feature. `crypto::Amount` stays
  for the note pool.
- **`voucher`** (feature removed), with `fmd::voucher`
  (`FlaggedShieldedVoucher`) and `FullViewingKey::scan_voucher`. A
  voucher named no recipient and no sequence (F4, F6, F10); cross-space
  payments return as D5's `Payment` message. The CLI loses
  `cross send` / `cross receive`, `shielded send` / `shielded receive`,
  `audit scan`, `fmd flag` / `fmd prefilter` and `inspect voucher`;
  the `audit_handoff` and `cross_clerk_payment` examples and the
  v0.1 VOS integration and privacy-flow pages go with them.
  `settlement` no longer depends on it, and so no longer enables
  `viewing-keys`.
- **`disclosure`** (feature removed). Its statements compared values
  the prover supplied and read no ledger state (F5), and its signed
  claims are a credential format that belongs to VOS's attestation
  primitive; D6 brings back plain predicates over account rows. The
  CLI loses `prove` and `verify`.
- **`SettlementClaim`**, with its signing payload
  (`cipher-clerk/settlement/v2`), `SettlementError`,
  `reconcile_multi_peer` and `AggregatedNetFlow`, in favour of the
  window statement: a claim was a number its clerk chose (F5), with no
  sequence (F10). `settlement` leaves the not-for-value list. The CLI
  loses `settle file`, `settle verify` and `settle reconcile`, which
  D8 replaces with a settled window.
- **`settlement::proof`.** It only opened the claim's own commitment
  (F5).
- **Roots and witnesses (D4):** `state_root`, the depth-128
  `SparseMerkleTree` and `BatchProof` in `merkle`, `succinct`,
  `snapshot` (`VecLedger`, `OpeningsOracle`, `TransitionWitness`),
  `kernel::proof`, `refine` (`apply_batch_refine`, `StateDelta`),
  `SnapshotLedger`, `LedgerState::root`, `MerklePath` and
  `Oracle::merkle_path`. The host owns roots, proofs and witnessed
  reads; the kernel keeps point reads and writes. `merkle` keeps the
  note pool's flat tree. `MemLedger` drops its SMTs and
  `rebuild_smt_indexes`, and the CLI loses `inspect state-root`.
- **`proof`**, the `Proof { mode, bytes }` envelope with its
  `Mode::Signature` baseline: a second signature by the issuer's own
  key (F11). Proofs that leave a space are the host's (VOS attestable
  methods). `ShieldedTransfer.proof` is now plain bytes, and
  `Error::InvalidStateProof` goes with the roots it checked. The book
  loses the proof-envelope pages.

## v0.1.2

### Soundness fixes — kernel

- **F26:** a pending post range-checks the post-state Settled net of
  each account flagged `BALANCE_MUST_NOT_BE_NEGATIVE` that it moves
  against its normal side. Finalization skipped the check on the
  argument that the pending's creation had bounded it, which fails once
  a pending debit is offset by a pending credit: a flagged wallet the
  bank pended 100 could pend 100 onward and post that, ending with
  Settled at dr 100, cr 0, while a direct spend of the same money was
  refused. Releasing Pending, on a post or a void, stays unchecked:
  Pending is not spendable, and a check there would let other parties'
  Pending entries block a finalization.
- **`void_of` on a pending:** a mirror void naming a `PENDING` transfer
  reversed its entries but left it pending, so it could still be
  posted or voided. A pending now ends only by its own post or void.

No signature or wire change. Refusals that were accepts:

- a post that would leave a flagged account's Settled negative, which
  only a post moving that account against its normal side can do
  (`BalanceMustNotBeNegative`);
- `void_of` naming a `PENDING` transfer
  (`PendingFinalizationMustNotVoid`, the status a post or void carrying
  `void_of` already gets).

Openings: a post that moves a flagged account against its normal side
reveals that account's post-state Settled net, so a host that supplies
its own oracle openings supplies that one too;
`MemLedger::precompute_negativity_openings` and
`apply_batch_with_openings` record it. No other post or void reveals
anything, so a host whose pendings only move flagged accounts along
their normal side, such as a bank's pending to a user's wallet, needs
no new opening.

### Known issue — F25 (kernel authority)

The kernel requires a signature from each **debited** account only. A
credit to a debit-normal account (an asset, such as a bank's cash
account) lowers its balance, yet needs no signature from its owner: a
user can debit their own wallet and credit the bank's cash account,
recording a withdrawal the bank never agreed to. Fixing it in 0.1
would change which accounts sign a transfer, so 0.1 keeps it. Until
v2's rule (every entry needs its owner, except a credit to a
credit-normal account), the host must not apply a transfer that
credits a debit-normal account without that account's owner's
approval, and must not give users debit-normal accounts.

## v0.1.1

### Soundness fixes — the design and implementation review of 2026-10-15

The review found critical flaws this repository's self-audit missed
(F1–F3, F5). The self-audit's "no fundamental soundness flaws" and the
v0.3 "could plausibly run against real money" are withdrawn; STATUS
lists the modules that are not for value (`notes`, `fmd`, `stealth`,
`voucher`, `settlement`, `disclosure`).

- **F2 (kernel):** every entry's `ledger` and `code` must equal its
  account's, on transfers, voids and pending posts or voids; otherwise
  `EntryLedgerMismatch`. A debtor could previously convert currencies
  at 1:1 with only their own signature. An entry `transfer_id`
  mismatch now reports `EntryTransferIdMismatch`.
- **F13 (crypto):** the identity key is refused by `verify_signature`,
  by account creation (`InvalidAuthKey`), and as a zero
  `SecretKey` / `SpendKey`.
- **F14 (crypto, notes):** `Blinding::to_dalek`, behind the kernel's
  `verify_reveal` and `Amount::commit`, and `Note::commitment` run one
  canonical-blinding check on the host and `pvm-precompile` builds; the
  guest accepted blindings in `[ℓ, 2^255)` that the host refused.
- **F12 (voucher):** `ShieldedVoucher::verify_with_envelope` and `scan`
  require `amount_commit` to open to the sealed value.
- **F1, interim (notes):** `notes::proof::check` requires each spent
  note's owner to be the spend key's public key.
- **F3, interim (notes):** nullifiers derive over the note commitment
  (`cipher-clerk/nullifier/v2`); `notes::proof::check` refuses repeated
  `rho` among a transaction's outputs; `NotePool` refuses a commitment
  it already holds, so a later transaction cannot mint a copy that
  shares a nullifier with an earlier note.
- **F19 (kernel):** void mirrors compare `code`; account creation emits
  `LedgerMustNotBeZero`; the never-emitted statuses and the never-read
  `ISSUER` flag are removed.
- **F20 (crypto):** Schnorr nonces are hedged,
  `k = H(secret, entropy, msg)`.
- **F22, F7 (viewing keys):** envelopes take caller-supplied associated
  data; AEAD key and nonce derive under separate `…/v3` domains;
  `FullViewingKey::from_bytes` and `IncomingViewingKey::from_bytes`
  refuse zero keys; key types zeroize on drop, and derivations zeroize
  the secret bytes they hash.

Breaking changes, each required by its fix:

- `EventStatus`: added `EntryTransferIdMismatch` (44) and
  `InvalidAuthKey` (64); removed `AccountsMustBeDifferent` (5),
  `PendingTransferNotPending` (22), `LayerMismatchWithPending` (42) and
  `OverflowsBalance` (82), whose numbers stay reserved.
- `AccountFlags::ISSUER` removed; bit 1 stays reserved.
- `Note::nullifier` returns `Option<Nullifier>`.
- `NotePool::insert_commitment` returns `Result<(), NotePoolError>`;
  `NotePoolError` gains `DuplicateCommitment`.
- `EncryptedEnvelope::seal` / `open`,
  `EncryptedNoteEnvelope::seal_note` / `seal_note_to_address` /
  `open_note` take an `aad: &[u8]` argument.
- Wire: envelopes sealed under `cipher-clerk/envelope/v2` no longer
  open; nullifiers change value (`…/nullifier/v2`).
- Refusals that were accepts: mislabelled entries, identity auth keys,
  zero secret, spend and viewing keys, ledger 0 at account creation,
  non-canonical blinding openings in the guest, repeated output `rho`,
  non-owner spends, and a note commitment already in the pool.

Added: `AuthKey::is_identity`, `Voucher::envelope_aad`,
`ShieldedVoucher::envelope_aad`, `ENVELOPE_KEY_DOMAIN`,
`ENVELOPE_NONCE_DOMAIN`, `ZeroizeOnDrop` on every key type.


### Changed — `fmd::MAX_PRECISION` 14 → 24

Bumps γ_max to match Penumbra's `decaf377-fmd2::MAX_PRECISION = 24`.
FP rate ceiling drops from ≈ 1/16K (at γ=14) to ≈ 1/16M (at γ=24).

Wire-format breaks (acceptable pre-publish):

- Standard `Flag`: 67 → 68 bytes (`CIPHERTEXT_BYTES` 2 → 3).
- Standard `ClueKey::to_bytes`: 476 → 796 bytes
  (`28 + γ_max·32`).
- Compact `Flag` shares the same wire shape and follows.
- Cached-children arrays in `RootKey` and `CompactSecretKey` grow
  14 × 32 → 24 × 32 bytes.

Seed wire format unchanged (still 32 bytes); expansion is
deterministic from seed. CLI precision-range messages updated
`1..=14` → `1..=24` everywhere.

End-to-end smoke-tested at γ=24: 609-byte flagged voucher,
803-byte per-address detection key, prefilter matches as expected.
γ=25 cleanly rejected.

317 tests still pass (FP-rate tests are γ-parameterized; no test
count change).

### Added — per-address FMD detection-key handout

`CompactDetectionKey` gets canonical wire bytes:

- `to_bytes` / `from_bytes` with domain
  `cipher-clerk/fmd2/detection-key/v1`. Disjoint from
  `super::DetectionKey`'s `cipher-clerk/fmd/detection-key/v1` — the
  two forms cannot be swapped at the wire boundary.

CLI `account fmd-detection-key` gets `--address <bech>`:

- Default: writes the wallet-level standard-form dk (unchanged).
- With `--address`: writes the per-address compact-form dk derived
  via `IncomingViewingKey::compact_fmd_secret(d).detection_key(γ)`.
  Sanity-check that `address.ck_d` matches the holder's derivation
  before writing — handing in a different account's address fails
  with a clear error rather than silently writing an unusable key.

CLI `fmd-prefilter` auto-detects detection-key form by domain tag:

- Tries `DetectionKey::from_bytes` first; falls back to
  `CompactDetectionKey::from_bytes`. No new flag needed; the wire is
  self-describing. Prints `detection key: wallet-level` or
  `per-address (compact)` at the start of the run so the user can
  confirm.

End-to-end capability separation verified: a per-address dk for
`addr0` matches only the voucher targeted at `addr0` (`addr1`'s
voucher misses). Cross-scheme isolation verified: a wallet-level
standard dk gives 0 hits on compact-flagged vouchers.

4 new compact-detection-key tests cover round-trip, wrong-domain
rejection, invalid-precision rejection, and length-mismatch
rejection.

313 → 317 tests workspace-wide.

### Added — CLI: `shielded-send --fmd-precision`

Pairs with `--to-address`. When set, wraps the `ShieldedVoucher` in
a `FlaggedShieldedVoucher::new_compact` using the address's bundled
`ck_d`. One CLI call produces both halves of the L3 ladder
(encrypted note via `pk_d`, FMD flag via `ck_d`).

`shielded-receive` auto-detects via the
`cipher-clerk/flagged-shielded-voucher/v1` domain prefix; the bare-
voucher path is unchanged. Output annotates with `fmd: flagged at
γ=N` on both sides.

Validation:
- `--fmd-precision` requires `--to-address` (clap + runtime).
- Precision parsed via `Precision::new` (rejects 0 and γ > 14).
- ck_d decompression failures surface as clean errors.

Smoke-tested cross-clerk: 608-byte flagged voucher round-trips
through the pool.

### Added — v0.6: compact ck + 80-byte stealth Address

Ports Penumbra's `decaf377-fmd2` **BIP32-style HKD compact clue-key
construction** onto Ristretto255 and bundles it into the stealth
address as `ck_d`, matching Penumbra's 80-byte payment-address shape.

Construction (in `src/fmd/compact.rs`):

- `CompactSecretKey { dtk: Scalar, xs: [Scalar; γ_max] }` — master
  scalar plus pre-expanded HKD per-bit children
  `xs[i] = dtk + H_hkd(ck || i)`. Cached because `test()` walks them
  in order.
- `CompactClueKey(CompressedRistretto)` — 32-byte `ck = [dtk] · B`.
- `CompactDetectionKey` — precision-truncated view onto cached `xs`.

Per-bit derivation (BIP32-style HKD, identity `X_i = [x_i] · B` pinned
by `hkd_identity_holds`):
- Public:  `X_i = ck + [H_hkd(ck || i)] · B`
- Private: `x_i = dtk + H_hkd(ck || i)`

Senders compute `[r] X_i` directly from `ck`; receivers compute
`[x_i] P` from cached `xs`. Match correctness identical to the
existing standard S-FMD2 in `super::`. Capability separation across
precisions is given up — any one `xs[i]` reveals `dtk` — so detection
is all-or-nothing (Penumbra's deliberate tradeoff for compactness).

Wire format reuses `super::Flag` bytes. **Cross-scheme flags do NOT
match** — the per-bit `X_i` derivation differs, so a compact-scheme
flag tested against a standard detector lands at the natural FP rate
(≤3/50 at γ=8, pinned by `cross_scheme_flags_do_not_match`).

Stealth address bumped 48 → **80 bytes** to match Penumbra's
`(d, pk_d, ck_d)` shape:

- Per-address derivation:
  ```
  dtk_d = scalar_from_wide(blake2b_512(
            "cipher-clerk/fmd2/dtk-d/v1",
            [ivk_bytes, d.0]))
  ck_d  = [dtk_d] · B
  ```
- New method: `IncomingViewingKey::compact_fmd_secret(d)`.
- `Address::from_bytes` now returns `Option<Self>` (was `Self`)
  since `ck_d` may not decompress.
- `ADDRESS_BYTES` = 80; Bech32m HRP stays `cclerk`; encoded length
  76 → 128 chars.

Wire-format break (acceptable pre-publish): old 48-byte addresses no
longer parse via `from_bytes` / `from_bech32`.

`FlaggedShieldedVoucher` extended with compact-scheme constructor +
matcher:

- `FlaggedShieldedVoucher::new_compact(voucher, &CompactClueKey,
  prec, rng) -> Option<Self>` — the path used when the recipient was
  identified via a stealth address.
- `FlaggedShieldedVoucher::matches_compact(&CompactDetectionKey)
  -> bool`. Wire format unchanged from `new`; receiver must use the
  matching detection scheme.

CLI: `account stealth-address` automatically emits the 80-byte form
(~141 char Bech32m string); `shielded-send --to-address` parses
transparently. Cross-clerk smoke-test confirmed end-to-end:

```text
clerkB$ account stealth-address bob --index 0
        cclerk157aqv9s5ssaeqwfkr0a4400fk2lx0p637p7ayrgxyne4xc0zeza08ymdwm8...
clerkA$ shielded-send alice 250 --to-clerk <bob-clerk-pk> --to-address cclerk1...
        → voucher.bin
clerkB$ shielded-receive --from-clerk <alice-clerk-pk> voucher.bin
        → 250 USD added to local pool
```

**Domain tags** (distinct from standard form):
- `cipher-clerk/fmd2/master/v1`  (seed → master scalar)
- `cipher-clerk/fmd2/hkd/v1`     (per-bit child derivation)
- `cipher-clerk/fmd2/bit/v1`     (per-bit ciphertext hash)
- `cipher-clerk/fmd2/scalar/v1`  (challenge hash)
- `cipher-clerk/fmd2/dtk-d/v1`   (per-address detection-scalar PRF)

**Test guards** ported verbatim from Penumbra's source:
- Reject `P` that decompresses to identity.
- Reject `y == 0`.
- Reject precision mismatch (`flag.precision < dk.precision`).

24 new tests: 18 in `fmd::compact::tests` (HKD identity, FP-rate
scaling, three tampering checks, cross-scheme distinguishability,
malformed-input rejection, wire round-trips, deterministic seed +
scalar round-trips, distinct-keys/distinct-flags, identity-P guard,
zero-y guard, per-index distinctness); 4 in `stealth::tests`
(`from_bytes_rejects_non_canonical_ck_d`,
`ck_d_matches_compact_fmd_secret`, `ck_d_diverges_per_address`,
`end_to_end_flag_and_detect_via_address`); 2 in `fmd::voucher::tests`
(compact constructor + wire round-trip with compact detection).

289 → 313 tests workspace-wide.

**EXPERIMENTAL** — same `fmd-experimental` and `stealth-experimental`
gates. Construction is a port of `penumbra-zone/penumbra` master
(`crates/crypto/decaf377-fmd/`); line-by-line mapping in
`src/fmd/compact.rs` module docs. Flag stays on until external
review or first-real-deployment self-validation.

### Added — FMD: full Ristretto-native S-FMD2 (experimental)

The `fmd-experimental` feature gates a complete Ristretto port of the
Beck/Len/Miers/Green Fuzzy Message Detection scheme (the variant
Penumbra ships as `decaf377-fmd`). Lets a recipient hand a detection
key to a remote scanner, who prefilters at FP rate `2^-γ` without
seeing message bodies. See `docs/src/reference/fmd.md` for the full construction,
paper-line-by-code-line mapping, and discipline rules.

Module: `cipher_clerk::fmd`.

- **`RootKey`**: 32-byte seed; γ_max scalars cached internally.
  `generate(rng)`, `from_seed(&[u8; 32])`, `seed_bytes() -> [u8; 32]`.
- **`ClueKey`**: γ_max × 32 = 448-byte wire form (compressed
  Ristretto points). `to_bytes` / `from_bytes`.
- **`DetectionKey`**: precision-determined wire form
  (33 + 1 + γ × 32 bytes). `to_bytes` / `from_bytes`. Constant-time
  `test()`.
- **`Flag`**: 67-byte wire form. `to_bytes` / `from_bytes`.
- **`Precision`**: bounded `1..=MAX_PRECISION` (= 14 today).
  Receiver and sender each pick a precision; detector requires
  `flag.precision >= self.precision`.
- **`SpendKey::fmd_root_key()`** (in viewing_keys): derives an FMD
  root deterministically from a spend scalar via blake2b-512 with
  `cipher-clerk/fmd/root-derive/v1` domain.
- **`fmd::voucher::FlaggedShieldedVoucher`**: bundles a
  `ShieldedVoucher` with a `Flag` for delegated-scanner prefiltering.
  Wrapper, not a wire-format change to `ShieldedVoucher`.
- **CLI**: `account fmd-clue-key`, `account fmd-detection-key`,
  `fmd-flag`, `fmd-prefilter` subcommands. Each prints
  "EXPERIMENTAL — scheme unaudited" reminders.
- **Benchmark**: `cargo bench --features fmd-experimental` covers
  test() runtime across (true-pos, false-pos, tampered) inputs.
  At γ=8 the categories agree within ~6%, confirming the
  Choice-accumulator no-early-return CT property holds at -O2.

~33 tests across `fmd::tests`, `fmd::voucher::tests`, and
`viewing_keys::tests`. Statistical FP-rate validation (K=500
unrelated keys, ≤15 hits at γ=8). Tampering tests use multi-trial
acceptance bounds (≤3/50) to absorb the inherent 2^-γ statistical
leakage. Domain tags pinned: `cipher-clerk/fmd/{bit, scalar,
root-derive, clue-key, detection-key}/v1`,
`cipher-clerk/flagged-shielded-voucher/v1`.

**EXPERIMENTAL** — implementation is unaudited. Lifting the
`fmd-experimental` feature suffix is a separate explicit decision,
gated on external review.

### Added — FMD phase 1 (experimental, superseded by the entry above)

- **`cipher_clerk::fmd`** module behind the `fmd-experimental` feature.
  Direct port of S-FMD2 (Beck/Len/Miers/Green, IACR 2021/089) onto
  Ristretto255. Lets a recipient hand a `DetectionKey` to a remote
  scanner; the scanner prefilters at FP rate `2^-γ` without learning
  which messages truly belong to the recipient.
- Phase-1 fixes γ = 8 (FP rate ≈ 0.39%). 65-byte `Flag` wire format
  (`P || y || ciphertext`).
- Types: `RootKey`, `ClueKey`, `DetectionKey`, `Flag`. Operations:
  `RootKey::{generate, clue_key, detection_key}`,
  `ClueKey::flag(rng)`, `DetectionKey::test(&Flag)`,
  `Flag::{to_bytes, from_bytes}`.
- Hash domains: `cipher-clerk/fmd/bit/v1` (per-bit derivation) and
  `cipher-clerk/fmd/scalar/v1` (challenge derivation). Constant-time
  test loop via `subtle::Choice` accumulation.
- 10 unit tests including statistical FP-rate validation
  (K=500 unrelated keys, ≤15 hits accepted).
- **`docs/src/reference/fmd.md`** — full construction with a paper-line-by-code-line
  mapping, security argument, implementation discipline, and a
  ledger of what's deferred to phase 2 (variable precision, behavioral
  oracle vs. Penumbra, envelope integration, CLI).

**EXPERIMENTAL**: the implementation is unaudited. The
`fmd-experimental` feature flag is structural — it exists so users
can't accidentally enable FMD without explicitly opting in.

### Added — L3 stealth addresses (experimental)

- **`cipher_clerk::stealth`** module behind `stealth-experimental`.
  Direct port of Penumbra's diversifier-based payment-address scheme
  onto Ristretto255. A single `FullViewingKey` produces unlinkable
  addresses; observers cannot tell two addresses share a holder
  without the FVK. Combined with FMD, completes the L3 privacy
  ladder (amount + graph + payee).
- Types: `Diversifier(pub [u8; 16])`, `DiversifierKey`,
  `Address { d, pk_d }` with 48-byte canonical wire format.
- Operations: `DiversifierKey::generate / from_bytes / to_bytes`,
  `derive_from_ivk(&ivk)` (deterministic, blake2b under
  `cipher-clerk/stealth/dk-derive/v1`), `diversify(index: u32) ->
  Diversifier` (blake2b-256 truncated to 16 bytes under
  `cipher-clerk/stealth/diversify/v1`), `Diversifier::basepoint() ->
  RistrettoPoint` (hash-to-group via `from_uniform_bytes` under
  `cipher-clerk/stealth/basepoint/v1`), `Address::new(&ivk, &dk,
  index)`, `sender_ecdh(&address, rng)`.
- `EncryptedNoteEnvelope::seal_note_to_address(asset, value,
  blinding, rho, transfer_blinding, address)` — bundles
  `sender_ecdh` + AEAD into one call. Sets `owner = address.pk_d`
  automatically. Same wire format as `seal_note`; difference is
  sender-side: ephemeral on diversified basepoint instead of the
  standard Ristretto generator.
- **Bech32m encoding.** `Address::{to_bech32, from_bech32}` with
  HRP `cclerk` — encoded strings start with `cclerk1...`. Bech32m's
  checksum catches single-character typos. New optional `bech32`
  dep gated under the same `stealth-experimental` feature.
- **CLI.** `cipherclerk account stealth-address <name>
  --index <i>` publishes a Bech32m address from the holder's spend
  authority; `cipherclerk shielded-send --to-address <cclerk1...>`
  spends toward one. `--to-address` and `--to-ivk-pk` are mutually
  exclusive flags on `shielded-send`. End-to-end smoke-tested
  across two clerks: alice pays bob's stealth address, bob's
  receive path (`shielded-receive`) is unchanged because ECDH
  collapses to `r * pk_d` regardless of basepoint.
- 16 tests across `stealth::tests` and `viewing_keys::tests`
  (including Bech32m round-trips and HRP-mismatch rejection).
- `docs/src/reference/stealth.md` walks the construction line-by-line against
  the published Penumbra spec, the unlinkability argument, and the
  same implementation discipline as FMD.

Only deferred extension is per-address `ck_d` (FMD-clue bundling
into a Penumbra-shape 80-byte `Address`), gated on a compact
32-byte `ClueKey` design first — today's `ClueKey` at 448 bytes
would bloat the address past usefulness.

EXPERIMENTAL — implementation is unaudited. The
`stealth-experimental` feature flag stays as a structural reminder
until external review or first-real-deployment self-validation.

### Added — self-audit pass

- **`docs/src/reference/self-audit.md`** — internal review of every privacy- or
  soundness-claiming module. 14 findings logged: 1 🔴 fixed, 4 🟡
  (3 fixed, 1 deferred), 9 🟢 documented as design choices or
  future-caller recommendations. No fundamental soundness flaws
  surfaced.
- 🔴 #1 fixed: `disclosure::proof::transfer_amount_equals::DOMAIN`
  was stale at v1 while legacy bumped to v2 — broke CLI verify of
  legacy files end-to-end. Aligned + test pin updated.
- 🟡 #2 fixed: two `mini-clerk/...` legacy domain tags
  (`SCHNORR_DOMAIN`, `pedersen_h`) renamed to `cipher-clerk/...`.
  Wire-format break (every signature byte and every Pedersen commit
  changes) — acceptable pre-publish.
- 🟡 #5 fixed: misleading `TimestampMustBeZero` error reuse for
  `IMPORTED-needs-nonzero` — new variant
  `ImportedTimestampMustBeNonzero = 122`.
- 🟡 #11 fixed: `notes::open` accepted any `spend_key` without
  binding to `note.owner`. Library-level attack required
  `pool_secret` access (clerk-operator privilege), but defense-in-
  depth check at the library boundary is cheap and right.
- 🟢 findings (#3, #4, #6, #7, #8, #9, #10, #12, #13, #14)
  documented for future maintainers and callers.

### Changed — review-driven cleanup

- **`RefinedBatch.root_after: Option<[u8; 32]>`** — was `[u8; 32]`
  silently set to `root_before` for non-empty batches. Forces
  consumers to handle the placeholder via the type system. New
  `apply_batch_refine_clone<S: Clone, O: Clone>` variant fills it in
  via `applied.root()` after delta-replay against a snapshot copy.
- **Wire-format pins for v0.2 proof domains** — six new tests in
  `tests/wire_format_determinism.rs` cover `voucher-proof`,
  `settlement-proof`, `shielded-spend-proof`, `kernel-proof`,
  the four `disclosure/{shape}` tags, and `proof::Mode` byte tags.
- **CLI verify migration completed** — `cross-receive` and
  `shielded-receive` now also route the inner `Proof` through
  `proof::signature::verify`, dispatching on `Mode` so external-mode
  proofs slot in cleanly. `cross-send` / `shielded-send` populate
  the inner Proof with a real signing-mode signature over
  `voucher::proof::public_bytes`. Two parallel signature checks now
  run on receive; the outer covers the wire payload, the inner
  covers the integrity-rule public bytes.
- **`disclosure::transfer-amount-equals` wire v2 with amount_commit.**
  Bumped from v1 to v2 with the on-chain `amount_commit` Pedersen
  point included in the public-input bytes. `prove_*`/`verify_*`/
  `parse_*` gain an `amount_commit: Amount` parameter; the latter
  returns a 4-tuple (was 3). CLI verify drops its special-case and
  routes through `disclosure::proof::transfer_amount_equals::public_bytes`
  uniformly with the other shapes.
- **`kernel::proof::Secret<S, O>` generic over backend.** Was
  concrete `Secret { snapshot: MemLedger, oracle: MemOracle }`,
  feature-gated to `helpers`. Now `Secret<S: LedgerState + Clone,
  O: Oracle + Clone>` with no module-level feature gate; users with
  any clone-able backend can call `kernel::proof::check`.

### Added — v0.4 privacy-depth start

- **`notes::seal_many(notes)`** — multi-output L2 splits in one
  kernel debit. Emits N notes (all asset_tag-equal) from one
  `source → shielded_pool` transfer for `Σ values`. Existing `seal`
  is now a thin wrapper. 4 integration tests including 3-note split
  with anchor-history checks, empty-input rejection, mixed-asset
  rejection, and seal_many ↔ seal equivalence on single-note input.
- **CLI: crypto-symbol parsing.** `--currency` now accepts USDC /
  USDT / DAI / PYUSD / EUROC (200_xxx peg namespace) plus BTC / ETH /
  SOL / ADA / DOT / WETH (201_xxx native namespace) alongside the
  fiat ISO 4217 set. New `currency_display` helper used across all
  CLI label sites; account-name generators (vault, pool, outgoing/
  incoming, fx_revenue) emit symbols for crypto too. 6 unit tests.
- **Auditor flow.** `FullViewingKey::{to_bytes, from_bytes,
  scan_voucher}` give an audit-grade 64-byte handoff key + a
  one-call decrypt path. CLI gains `account audit-export <name>`
  (prints fvk hex) and `audit-scan --fvk <hex> --issuer <hex>
  <files>...` (trial-decrypts each voucher; prints decrypted
  value/asset/note-commit/state-root for hits and summarizes).
  6 unit tests for fvk/ivk/ovk byte round-trips and end-to-end
  scan_voucher.
- **`ShieldedVoucher::scan(issuer, ivks, expected_root)`** —
  wallet-side trial-decrypt primitive. Takes an iterator of candidate
  `IncomingViewingKey`s; returns the first match (signature-verifying
  + AEAD-opening + commitment-binding) or `PublicInputMismatch` if
  none fit. Privacy-preserving: AEAD failures and commitment
  mismatches are indistinguishable to callers from "no match." CLI's
  `shielded-receive` refactored to use this primitive (~30 LOC
  removed). 5 unit tests.
- **`NotePool` anchor history** — every `insert_commitment` records
  the resulting Merkle root in a private `anchors` field. New
  methods `anchor_at(version)`, `version_count()`, and
  `prove_inclusion_at(commit_idx, anchor_version)` let callers
  produce inclusion witnesses against any past anchor. A note
  created at version `v` carries a witness against `anchor_at(v)`
  even after later inserts have moved the live root forward — the
  property a real shielded-spend circuit needs. 5 unit tests.

### Added — closing v0.2

- **`tests/proof_signature_flow.rs`** — end-to-end test exercising
  `Public` + `Secret` build → `check` → `proof::signature::sign` →
  wire round-trip → `proof::signature::verify` for voucher,
  settlement, notes, and two disclosure shapes; plus negative cases
  (tampered signature, wrong-mode envelope).
- **CLI `verify` routed through `proof::signature::verify`** —
  parses the legacy disclosure file, rebuilds the
  `disclosure::proof::*::Public`, computes `public_bytes`, and
  verifies via the new envelope API. Same wire format. The
  `disclosure::proof::*::DOMAIN` constants now match the legacy
  `prove_*` headers (drop the `-proof/` suffix); the wire
  remains pairwise prefix-non-overlapping.
- **`notes::proof` anchor membership** — added Merkle-witness
  verification at `anchor`. New `merkle::{MerkleInclusionProof,
  prove_inclusion}` helpers. `notes::proof::SpentInput` gains an
  `anchor_witness` field; `check` rejects on missing or tampered
  membership. Shielded-spend integrity rules now cover all four
  load-bearing pieces: nullifier derivation, commitment binding,
  per-asset balance, and pool-tree membership.

### Changed — wire-format v2 (breaking)

- **Voucher and ShieldedVoucher carry `proof: Proof`** — the unified
  envelope from `cipher_clerk::proof` replaces the per-record
  `ZkProof { bytes }` and `ShieldedProof { bytes }` carrier types.
  Wire format adds a Mode tag byte (`0x01` Signature / `0x02`
  External) before the proof length, so a receiver can dispatch
  without out-of-band coordination.
- **Domain tags bumped:**
  - `cipher-clerk/voucher/v1` → `cipher-clerk/voucher/v2`
  - `cipher-clerk/shielded-voucher/v1` → `cipher-clerk/shielded-voucher/v2`
- **`ZkProof` and `ShieldedProof` types removed.** All callers
  construct `Proof::default()` (= `Mode::Signature, bytes: []`) for
  the today-stub / `Proof { mode: External, bytes }` for runtime-
  produced proofs.
- **`ShieldedTransfer.proof: ShieldedProof` → `ShieldedTransfer.proof:
  Proof`.** Matching change for the kernel-side note-transfer record.
- **Wire-format determinism test updated** — the voucher domain check
  asserts `v2` and the layout includes the new mode tag byte.

Migration: anything that called `ZkProof::default()` becomes
`Proof::default()`. `ZkProof { bytes }` becomes `Proof { mode:
Mode::Signature, bytes }`. v1 voucher / shielded-voucher files no
longer round-trip through `from_bytes`.

### Added — kernel state-transition circuit

- **`cipher_clerk::kernel::proof`** — the load-bearing circuit that
  ties `root_before` and `root_after` to an actual batch of transfers.
  `Public { root_before, root_after, events_digest,
  event_results_digest, batch_seed_timestamp }`,
  `Secret { snapshot, oracle, events }`,
  `check(public, secret)` runs `apply_batch_refine` against the
  secret snapshot and verifies the resulting root, events digest,
  and event-results digest match the public claims. Helpers
  `digest_events` / `digest_event_results` produce the canonical
  digests for callers constructing `Public`. Gated behind the
  `helpers` feature because `Secret` carries concrete `MemLedger` /
  `MemOracle`. 10 unit tests. The per-circuit modules (voucher /
  settlement / notes / disclosure) each anchor against the same
  `(root_before, root_after)` pair, so one kernel proof per batch
  discharges the state-root half of every other proof in that batch.

### Changed — proof API (replaces `proof_system`)

- **`cipher_clerk::proof`** — new top-level module replacing
  `proof_system`. Trait-light shape: `Proof { mode, bytes }` envelope,
  `ProofMode { Signature, External }` enum with a wire-stable u8 tag,
  `ProofError` taxonomy. `proof::signature::{sign, verify}` ship the
  built-in baseline (clerk-signed public bytes). The `HasProofBackend`
  marker trait is removed — it was unused and added trait noise without
  buying anything; all wire-format types still carry their proof bytes
  in their existing fields.
- **Per-circuit `proof` submodules** — every privacy module now ships
  the trait-light `Public` / `Secret` / `check` / `public_bytes` shape:
  - `voucher::proof` — `Public { issuer, amount_commit,
    state_root_before, state_root_after }`, `Secret { amount,
    amount_blinding, sender_balance_before }`, `check` enforces
    `amount_commit ↔ Pedersen(amount, blinding)` plus
    no-underflow on the local debit. (6 tests.)
  - `settlement::proof` — `Public { claimant, peer, currency, window
    bounds, net_flow_commit }`, `Secret { net_flow_value,
    claimant_owes, blinding }`, `check` enforces `net_flow_commit ==
    ±Pedersen(value, blinding)` per the sign bit. (6 tests.)
  - `notes::proof` — `Public { spent_nullifiers, created_commitments,
    anchor }`, `Secret { spent_inputs, created_outputs }`, `check`
    enforces nullifier derivation, commitment binding, and per-asset
    `Σ input == Σ output` value balance. (8 tests.) `Secret` and
    `SpentInput` deliberately do not derive `Debug` because
    `spend_key` is sensitive.
  - `disclosure::proof` — four sub-modules, one per claim shape:
    `balance_at_least` (≥ threshold), `transfer_existed` (no-op
    today; Merkle membership lands later), `transfer_amount_equals`
    (Pedersen open), `aggregate_in_window` (claim's commit opens to
    `claimed_value`, and `actual_aggregate` satisfies the named
    relation). (17 tests, including pairwise prefix-non-overlap of
    the four domain tags.)
- **Module moves** — `src/{voucher,settlement,notes,disclosure}.rs` →
  `src/{voucher,settlement,notes,disclosure}/{mod.rs, proof.rs}`. Wire
  formats unchanged.
- **`viewing_keys::SpendKey: Clone`** — minor side-effect of moving
  `SpendKey` by value into `notes::proof::SpentInput`.
- **`docs/src/reference/proofs.md`** — accessible (no zk vocabulary) walkthrough of
  the public/secret/check/mode model with adapter snippets for both
  signature and external modes; lists all four circuits as shipped.

### Added — VOS integration scaffolding

- **`apply_batch_refine`** — VOS-style refine-phase apply.
  `apply_batch_refine(snapshot, events, oracle, ts) -> RefinedBatch
  { results, delta, root_before, root_after }` runs the kernel
  against `&S: LedgerState` (immutable borrow), captures the
  proposed mutations into a `StateDelta`, and returns the per-event
  results plus root anchors. `StateDelta::apply(&mut state,
  &mut oracle)` is the parent's accumulate-phase replay primitive.
  No separate `LedgerStateRead` trait split was needed — Rust's
  borrow checker already enforces the read-only property because
  `put_*` methods take `&mut self`. 3 unit tests.
- **`settlement::reconcile_multi_peer`** — bundle reconciliation
  for one claimant against N peers. Verifies each bilateral pair
  via `reconcile`, asserts shared `(claimant, window)`, and
  returns per-currency `AggregatedNetFlow` (Pedersen sum of the
  claimant's net-flow commitments segregated by currency). The
  aggregate is what chain settlement needs — match it against the
  claimant's pseudo-account treasury delta. 6 unit tests.
- **`SnapshotLedger`** read-only `LedgerState` adapter. Wraps an
  existing state, passes reads through, panics on every write.
  Catches host bugs in VOS-style refine-phase sub-actors that
  should not mutate shared state. Re-exported from prelude. 3
  unit tests.
- **`docs/src/reference/vos-integration.md`** — parent-agent / sub-actor
  lifecycle, what VOS must guarantee (read-only snapshots,
  deterministic timestamps, witness replay, cross-actor
  atomicity, state-root binding, per-actor keys, settlement
  aggregation), what VOS must NOT do (clock reads, fresh
  randomness, async in refine, cross-actor messages mid-refine,
  post-construction record mutation), and what cipher-clerk
  provides.

### Added — CLI

- **`cipherclerk close <account> <to> <amount>`** — final transfer
  with `CLOSING_DEBIT`; the account is atomically marked CLOSED on
  apply, and subsequent debits get `DebitAccountAlreadyClosed`.

### Performance

- **Incremental SMT-based `MemLedger::root()`.** Replaces the
  walk-and-rebuild root with three sub-SMTs (one per record kind)
  maintained on `put_*`. `root()` is O(1) given an O(log N)
  per-write update; `rebuild_smt_indexes()` is the matching helper
  for bulk-load paths (CLI's CSV state loader uses it). The empty-
  subtree-hash chain is memoized per `root()` call, eliminating the
  per-empty-subtree blake2b chain that would otherwise dominate at
  depth 128.

### Added — wire-format and crate metadata

- **`cipher_clerk::proof_system`** — `ProofBackend` (Signing /
  Stwo) + `HasProofBackend` trait + `ProofError`. Voucher,
  ShieldedVoucher, DisclosureProof, SettlementClaim, ShieldedTransfer
  all return `ProofBackend::Signing` today; v0.2 adds the Stwo case.
- **Wire-format determinism tests** — pinned domain tags + payload
  lengths for Account / Transfer / Voucher / SettlementClaim /
  DisclosureProof. Catches silent rkyv layout drift.
- **Crate metadata** — `rust-version = "1.85"`, `repository`,
  `documentation`, `keywords`, `categories` on both crates;
  `description` tightened with concrete shape.

### Changed — AEAD

- `EncryptedEnvelope` and `EncryptedNoteEnvelope` swapped from
  blake2b counter-mode + blake2b MAC to **ChaCha20-Poly1305**
  (RustCrypto). Domain tag bumped from
  `cipher-clerk/envelope/v1` to `…/v2`; v1 envelopes are no longer
  decryptable. AEAD tag drops from 32 to 16 bytes — voucher
  ciphertexts are smaller.

### Added

- **Sparse Merkle Tree** (`merkle::SparseMerkleTree`) — depth-128,
  blake2b, inclusion + non-inclusion proofs.
- **Real `MemLedger::root()`** — deterministic blake2b commitment
  over accounts + transfers + journals (was a stub).
- **Cross-clerk shielded notes** — `ShieldedVoucher` + CLI's
  `shielded-send` / `shielded-receive`. Note ownership rooted in IVK
  pubkey; trial-decrypt at receiver.
- **Anchored voucher verification** — `Voucher::verify_against` and
  `Voucher::verify_with_envelope` (binds note_commit to envelope).
- **Settlement aggregation** — `SettlementClaim` + `reconcile`
  (signature + bilateral pairing + sum-of-commits identity check).
- **L2 notes** — Pedersen `Note::commitment` (validates blinding),
  blake2b `Note::nullifier`, in-memory `NotePool` with double-spend
  detection, `seal` / `open` kernel bridges through a shielded-pool
  pseudo-account, CLI surface.
- **Disclosure proofs** — four claim shapes
  (`prove_balance_at_least`, `prove_transfer_existed`,
  `prove_transfer_amount_equals`, `prove_aggregate_in_window`); CLI
  `prove` / `verify`. Self-describing via `DisclosureKind` + `parse_*`.
- **Voucher** — sign / verify_signature / verify_against;
  canonical wire encoding with bounded-length parsers (rejects
  attacker-supplied length overflow).
- **Viewing keys** — `SpendKey` hierarchy (ivk/ovk/fvk),
  `EncryptedEnvelope` (40-byte payload) and `EncryptedNoteEnvelope`
  (140-byte payload) sealed via ECDH + blake2b counter-mode + MAC.
- **Multi-currency exchange** — 4-entry transfer with per-(ledger,
  layer) zero-sum independently per currency; `--fee` adds a 5-entry
  variant with `fx_revenue-{currency}` accounts.
- **Two-phase transfers in CLI** — `pending` / `post` / `void`.
- **Solvency flag in CLI** — `BALANCE_MUST_NOT_BE_NEGATIVE` default-on
  with `--allow-negative` opt-out.
- **Typed conventions** — `AccountKind` (5-way), `Currency` trait +
  `Iso4217`, `AccountCode` trait + `BankCode`. Bring-your-own
  currency enums via blanket `impl Currency for u32`.
- **Convenience helpers** — `TransferBatch`,
  `MemLedger::account_history` cursor pagination,
  `apply_batch_with_openings` (incremental precompute, LINKED
  fallback), `SecretKey::to_bytes()`, `MemOracle::strict()`.
- **CSV-backed CLI showcase** — `cipherclerk-cli` workspace member
  with the full v0.1 surface; `examples/demo.sh` walks every feature.
- **Tests** — 117 total: lib unit, kernel happy-path / flags / chains
  / voiding / multi-entry / cross-feature / replay / edge cases /
  pending-flagged invariants, wire-format, shadow-mode property,
  chain rollback, determinism, fuzz inputs, notes seal/open property,
  settlement bilateral reconcile property, multi-currency exchange
  integration, cross-clerk flow integration, convenience helpers.

### Changed

- Renamed `mini-clerk` → `cipher-clerk` / CipherClerk.
- `MemOracle::reveal_amount` no longer panics on unknown amounts;
  returns a synthetic non-matching opening so the kernel rejects
  cleanly via `BalanceMustNotBeNegative`. Strict mode (`MemOracle::strict()`)
  panics for diagnostic builds.
- `EncryptedEnvelope` keystream switched from single-block to
  counter-mode (supports the wider 140-byte note-envelope payload).
- `Transfer::signing_payload` and `Account::signing_payload` now
  return `Vec<u8>` directly (previously `Option<Vec<u8>>`); the
  Option was vestigial.
- `TransferBuilder::signed_with` panics on missing key as before;
  added `try_signed_with` returning `Result<Transfer, AccountId>` for
  untrusted signer slices.
- `Note::commitment()` now returns `Option<Amount>` — silently
  returning `Amount::ZERO` for non-canonical blindings could collide
  two ill-formed notes on the same pool slot.
- `MemLedger::root()` is now a real Merkle root rather than a stub.
- `MemOracle::merkle_path` panics with a clear message instead of
  returning an empty path.

### Soundness fixes (audit response)

- `Voucher::from_bytes` / `ShieldedVoucher::from_bytes` parsers
  refactored through bounded byte-stream readers using
  `usize::try_from` and `checked_add`. On 32-bit targets, an
  attacker-supplied 64-bit length field of `u64::MAX` would have
  truncated past the bound check; new tests confirm rejection.
- `apply_batch_with_openings` now precomputes incrementally
  (one transfer at a time) for non-LINKED batches, so post/void
  auto-derived effects from earlier transfers in the batch are
  visible to later transfers' precompute.
- `settlement::reconcile` now asserts `sum_commits(a.net_flow,
  b.net_flow) == identity` — the doc previously claimed bilateral
  cancellation but only checked signatures + pairing.
- Domain-tag prefix-uniqueness for `disclosure::DisclosureKind`
  pinned by a unit test.
- `Layer::as_byte()` enumerates u8 conversion explicitly (the
  previous `as u8` truncation was safe for 3 variants but fragile).
- `Voucher::verify_with_envelope` packages signature + state-root +
  envelope-commitment-binding into one library-side helper, so
  callers can't accidentally skip the `note_commit` ↔ envelope check.

## v0.1.0

Initial public release: kernel + types + helpers + 70 baseline tests
under the `mini-clerk` name.
