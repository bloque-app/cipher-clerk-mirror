# Glossary

Project-specific terminology. General cryptographic terms (Pedersen
commitment, ECDH, AEAD, Schnorr, blake2b) are out of scope.

**Account.** A row in a [`Journal`]. Carries identity, an `AuthKey`,
accounting metadata (`ledger`, `code`, `normal_balance`), kernel
flags, and a `BalancePair` per `Layer`.

**`AccountId`.** 16-byte newtype. Used as a key in the per-account
SMT.

**Anchor.** A Merkle root of the [`NotePool`] at a specific point in
time. Notes spent later carry a witness against the anchor at the
moment of their commitment-insert (not the live root). Preserved
via `NotePool::anchor_at(version)`.

**`AuthKey`.** 32-byte Ristretto-compressed public key. Used by the
kernel to verify spend signatures.

**`BalancePair`.** Two `Amount` commitments per account per layer:
the rolling debit total and the rolling credit total. Net balance
is `cr - dr` (or `dr - cr` depending on `normal_balance`).

**Bech32m.** Human-readable encoding for stealth addresses. HRP
`cclerk` (so addresses look like `cclerk1...`); checksum catches
single-character typos.

**Clerk.** A single instance of a cipher-clerk deployment. One
clerk holds one or more journals; cross-clerk vouchers move value
between clerks.

**Clue key (`ClueKey` / `CompactClueKey`).** Public side of an FMD
key pair. Senders use it to attach a `Flag` to a flagged voucher.

**Compact form (FMD).** Penumbra's `decaf377-fmd2` BIP32-style HKD
construction. 32-byte clue key suitable for embedding in a payment
address. Tradeoff: capability separation across precisions is given
up (any per-bit child secret recovers the master).

**Cross-clerk.** A flow that crosses clerk boundaries. Outgoing /
incoming peer-bound pseudo-accounts keep the books balanced; the
voucher carries the value commitment + envelope across the boundary.

**Detection key (`DetectionKey` / `CompactDetectionKey`).** Receiver-
side scanning capability. A holder hands one to a delegated
scanner. Tests every `Flag` it sees; matches at FP rate `2^-γ`.

**Diversifier (`d`).** 16-byte public handle that distinguishes one
stealth address from another. Two addresses with different `d`
produce unlinkable transmission keys.

**`DiversifierKey` (`dk`).** 32-byte symmetric secret. Used to
deterministically derive diversifiers from indices. Hand to a
helper that generates new addresses without exposing `ivk`.

**Entry.** One side of a double-entry transfer. A `Transfer`
carries 2..N entries; the kernel enforces zero-sum per
`(ledger, layer)`.

**FMD.** Fuzzy Message Detection. Probabilistic prefilter that lets
a delegated scanner narrow down "which transfers might be for this
recipient" without learning anything beyond a chosen FP rate.

**Flag.** A sender-attached probabilistic claim "this transfer
might be for the recipient corresponding to this clue key." 68-byte
wire shape; tested with a `DetectionKey`.

**`FullViewingKey` (fvk).** 64-byte audit-grade key (ovk + ivk).
Hand to a regulator for full-traffic audit; cannot sign anything.

**`IncomingViewingKey` (ivk).** Receiver-side ECDH scalar.
Decrypts incoming envelopes. One-way derived from `SpendKey`;
holder gives the public form (`ivk_pk`) to senders.

**Journal.** Accounting scope. One journal, one set of accounts,
one registrar, one timestamp clock.

**Layer.** One of three balance partitions: `Settled`, `Pending`,
`Encumbrance`. Kernel enforces zero-sum per `(ledger, layer)`
independently.

**Ledger.** Disambiguation: in this codebase "ledger" can mean (a)
a `LedgerState` storage backend, or (b) the `u32` currency / sub-
ledger tag on an `Account`. Context determines which.

**Linked chain.** A run of `Transfer`s in one batch carrying
`TransferFlags::LINKED`. Atomic: if any one fails, the kernel rolls
back the whole chain.

**Note.** A shielded value-bearing record. Lives in a
[`NotePool`] as a Pedersen commitment; spent by publishing a
nullifier derived from the spend key. The L2 unit of value.

**Nullifier.** 32-byte derived value that prevents double-spend of
a `Note`. Computed from the note's `rho` and the holder's spend
key; published on spend; checked against the pool's nullifier set.

**`NotePool`.** Append-only Merkle tree of note commitments + a set
of revealed nullifiers. Anchor history preserved.

**Oracle.** The trait that supplies private inputs (commitment
openings, Merkle witnesses) to the kernel. In a host-VM deployment,
a `BTreeMap` populated by the driver. In a zkVM deployment, the
witness data.

**`pk_d` (transmission key).** 32-byte public key bound to a
diversifier: `pk_d = ivk · B_d`. The recipient half of ECDH for
stealth-targeted envelopes.

**Precision (`γ`).** FMD parameter: the number of bits checked.
Higher γ → lower FP rate (`2^-γ`) → tighter prefilter → less
privacy for the scanner (more confidence per match). Bounded
`1..=24` matching Penumbra's `decaf377-fmd2::MAX_PRECISION`.

**Refine.** VOS-style apply against an immutable snapshot.
Captures writes into a `StateDelta` for the parent's accumulate
phase. See `apply_batch_refine`.

**Registrar.** The authority that may create new accounts in a
journal. Bootstrapped off-kernel; stored on `Journal`.

**`rho`.** 32-byte uniqueness nonce on a `Note`. Differentiates two
notes with otherwise-identical `(asset_tag, value, owner,
note_blinding)`. Also used in nullifier derivation.

**Standard form (FMD).** Beck/Len/Miers/Green's S-FMD2 with
γ_max-independent secret scalars. Larger clue key (γ_max × 32
bytes) but full capability separation across precisions.

**Stealth address.** An unlinkable payment address `(d, pk_d,
ck_d)`. 80 bytes; Bech32m-encoded as `cclerk1...`.

**`SpendKey`.** The root of a holder's key hierarchy. Owns the
spend authority. Derives `ivk`, `ovk`, `fvk`, `fmd_root_key`. Never
exposed to remote parties.

**Voucher.** Cross-clerk shielded transfer record. Signed by the
issuing clerk; binds an amount commitment to a state-root pair to
an envelope.

**Witness.** Generic term for whatever the oracle returns when the
kernel asks for a private input. Could be a Pedersen opening, a
Merkle path, etc.
