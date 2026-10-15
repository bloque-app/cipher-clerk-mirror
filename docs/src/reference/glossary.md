# Glossary

Project-specific terminology. General cryptographic terms (Pedersen
commitment, ECDH, AEAD, Schnorr, blake2b) are out of scope.

**Account.** A row in a [`Journal`]. Carries identity, an `owner`,
accounting metadata (`ledger`, `code`, `normal_balance`), kernel
flags, and a `BalancePair` per `Layer`.

**`AccountId`.** 16-byte newtype; the key of an account's row.

**Anchor.** In settlement, a point of a space's root chain: the
window it closes, on the schedule spaces share, and the space's root
there. A window statement runs between two. In the note pool, a
Merkle root of the `NotePool` at one version
(`NotePool::anchor_at(version)`), which a spent note's witness
proves membership against.

**`AuthKey`.** 32-byte Ristretto-compressed public key. The
`signatures` helper verifies signatures under it; standalone, it owns
accounts by its bytes.

**Authority.** The owners an event's caller proved it holds, and
whether the event is a system input (the host marker). The host
builds one per event; the kernel checks it against the rule.

**Available balance.** What a flagged account can spend: its Settled
net less the holds of pending reservations on its reducing side.

**`BalancePair`.** Two values per account per layer: the rolling
debit total and the rolling credit total. Net balance is `cr - dr`
(or `dr - cr` depending on `normal_balance`).

**Bech32m.** Human-readable encoding for stealth addresses. HRP
`cclerk` (so addresses look like `cclerk1...`); checksum catches
single-character typos.

**Clerk.** A single instance of a cipher-clerk deployment, holding
one or more journals; under VOS, a space's Clerk agent.

**Clue key (`ClueKey` / `CompactClueKey`).** Public side of an FMD
key pair. Senders use it to attach a `Flag` to what they send.

**Compact form (FMD).** Penumbra's `decaf377-fmd2` BIP32-style HKD
construction. 32-byte clue key suitable for embedding in a payment
address. Tradeoff: capability separation across precisions is given
up (any per-bit child secret recovers the master).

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

**External id.** A transfer's idempotency key: the kernel applies
one transfer per external id. A payment's is a hash of its spaces and
sequence; a client's comes from `client_external_id`, in a namespace
of its own.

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

**Layer.** One of two balance partitions: `Settled`, and `Pending`,
which only reservations write. Kernel enforces zero-sum per
`(ledger, layer)` independently.

**Ledger.** Disambiguation: in this codebase "ledger" can mean (a)
a `LedgerState` storage backend, or (b) the `u32` currency / sub-
ledger tag on an `Account`. Context determines which.

**Linked chain.** A run of `Transfer`s in one batch carrying
`TransferFlags::LINKED`. Atomic: if any one fails, the kernel rolls
back the whole chain.

**`NetFlow`.** A window statement's public output: what one space
owes a peer in a currency between two anchors, net.

**Note.** A shielded value-bearing record. Lives in a
[`NotePool`] as a Pedersen commitment; spent by publishing a
nullifier derived from the spend key. The L2 unit of value.

**Nullifier.** 32-byte derived value that prevents double-spend of
a `Note`. Computed from the holder's spend key and the note's
commitment; published on spend; checked against the pool's nullifier
set.

**`NotePool`.** Append-only Merkle tree of note commitments + a set
of revealed nullifiers. Anchor history preserved.

**Owner.** Who an account belongs to: an identity id under VOS, a
public key standalone. 32 bytes, never zero.

**Payment** (between spaces). The message space A sends space B beside
the transfer that debits its payer: `(from_space, to_space, sequence,
currency, amount, recipient)`. B credits the recipient from its
`incoming_from(A)` once per sequence.

**`pk_d` (transmission key).** 32-byte public key bound to a
diversifier: `pk_d = ivk · B_d`. The recipient half of ECDH for
stealth-targeted envelopes.

**Precision (`γ`).** FMD parameter: the number of bits checked.
Higher γ → lower FP rate (`2^-γ`) → tighter prefilter → less
privacy for the scanner (more confidence per match). Bounded
`1..=24` matching Penumbra's `decaf377-fmd2::MAX_PRECISION`.

**Pseudo-account.** One space's running balance with a peer, in one
currency, direction and journal: `outgoing_to(peer)`, what it owes the
peer, and `incoming_from(peer)`, what the peer owes it. Operator-owned,
with an id derived from what it is.

**Reconcile.** The JAM agent's check of two spaces' window
statements: the spaces pair, the currency and windows agree, and the
nets cancel.

**Registrar.** Who may create new accounts in a journal: a role or
grant under VOS. Written by the host; stored on `Journal`.

**Reservation.** A `PENDING` transfer: it holds the payer's funds on
the Pending layer until the payee posts or voids it, or it expires.

**`rho`.** 32-byte uniqueness nonce on a `Note`. Differentiates two
notes with otherwise-identical `(asset_tag, value, owner,
note_blinding)`. Also used in nullifier derivation.

**Standard form (FMD).** Beck/Len/Miers/Green's S-FMD2 with
γ_max-independent secret scalars. Larger clue key (γ_max × 32
bytes) but full capability separation across precisions.

**Space.** One VOS space, with its own ledger and operators; spaces
pay each other and settle by window statements. Its id is a
`SpaceId`, 32 bytes.

**Stealth address.** An unlinkable payment address `(d, pk_d,
ck_d)`. 80 bytes; Bech32m-encoded as `cclerk1...`.

**`SpendKey`.** The root of a holder's key hierarchy. Owns the
spend authority. Derives `ivk`, `ovk`, `fvk`, `fmd_root_key`. Never
exposed to remote parties.

**Value model.** How a ledger represents amounts, behind the
`ValueModel` trait. `Value(u64)` is the only model shipped.

**Window statement.** `settlement::window`: what a space owes a peer
over a window, from its pseudo-account rows read at the window's two
anchors, with an account absent at the first proven absent there.

**Witness.** What a value model needs beside an event's amounts to
check them, one per event; `()` for plain values. Also: a Merkle path
proving a note is in the pool; and, under VOS, a read the host proves
against a root.
