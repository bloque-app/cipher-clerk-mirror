# L2 — Hidden sender↔recipient graph

**Adds:** unlinkability between the source of a payment and its
destination. An observer sees something move into a shielded pool
and something later leave it, but cannot match input to output.

**Feature:** `notes` (depends on `viewing-keys`). A prototype, not
for value: with no spend proof, the transparent legs of a seal and an
open link them by amount and timing, and inside one clerk the
operator sees every seal and open.

## Why L1 is not enough

Even with hidden amounts, the kernel transfer graph is still
visible: alice → bob, alice → carol, bob → dave. Traffic analysis
on this graph reveals payment flows even when values are
commitments.

## The L2 model

Replace "alice sends N to bob" with a **shielded pool**:

1. **Seal.** Alice's transparent debit goes to a pseudo-account
   `shielded-pool`. The pool credits a fresh note commitment —
   never Bob's account directly.
2. **Pool persists.** The note sits in the pool, indistinguishable
   from every other note.
3. **Open.** Bob spends the note: a transparent credit to his
   regular account, with a nullifier that prevents double-spend.
   The nullifier is derived from Bob's spend key (which never
   appears on the ledger), so it does not link back to the note's
   creation.

An observer sees alice fund the pool and bob withdraw from the
pool, but cannot prove it was the same slot.

## Note structure

A `Note` carries:

- `asset_tag: u32` — the ledger / currency.
- `value: u64` — the amount (private, never persisted).
- `owner: AuthKey` — the public key of the only spend key that can
  spend it.
- `blinding: Blinding` — the Pedersen blinding for the commitment.
- `rho: [u8; 32]` — uniqueness nonce; differentiates two notes
  with identical asset/value/owner. A spend refuses two outputs with
  the same `rho`.

The commitment `C = Pedersen(asset, value, owner, blinding, rho)`
gets inserted into the pool. The nullifier `N = blake2b(spend_key,
C)` gets published on spend, so notes that differ in any field have
different nullifiers. Two identical notes would share one, so the pool
refuses a commitment it already holds.

## NotePool with anchor history

`NotePool` is a Merkle tree of note commitments plus a set of
revealed nullifiers. Each `insert_commitment` records the resulting
root, so a note created at version `v` carries a Merkle witness
against `anchor_at(v)` even after later inserts have moved the live
root forward — the property a shielded-spend circuit needs.

## Code path

```rust,ignore
use cipher_clerk::notes::{Note, NotePool, seal, open};

let mut pool = NotePool::new();

// Alice seals 250 USD into a note Bob's spend key owns. The
// transparent leg debits her wallet and credits the shielded pool, an
// asset the operator holds: both agree.
let note = Note {
    asset_tag: 840,
    value: 250,
    owner: bob_spend.public(),
    blinding: Blinding::random(&mut rand_core::OsRng),
    rho: rand_rho(),
};
seal(
    &mut ledger, &mut pool, journal, seal_id, // the transfer's id, from the host
    &alice_wallet, &shielded_pool,
    Authority::of([alice_wallet.owner, operator]),
    note.clone(), ts,
)?;

// ... time passes ...

// Bob spends it: the pool pays him on the operator's authority, and
// the nullifier is published once the kernel accepts the transfer.
open(
    &mut ledger, &mut pool, journal, open_id,
    &note,
    &bob_spend,        // must own the note
    &shielded_pool, &bob_wallet,
    Authority::of([operator]),
    ts2,
)?;
```

## Multi-output via `seal_many`

A single transparent debit can produce N notes:

```rust,ignore
use cipher_clerk::notes::seal_many;

let notes = vec![note_a, note_b, note_c]; // all asset_tag-equal
seal_many(
    &mut ledger, &mut pool, journal, seal_many_id,
    &alice_wallet, &shielded_pool,
    Authority::of([alice_wallet.owner, operator]),
    notes, ts,
)?;
```

One kernel transfer for `Σ values`, three notes inserted into the
pool, all anchored against the post-insert root.

## What L2 protects

- With a spend proof (Phase 3), the linkage between a deposit (seal)
  and a withdrawal (open); without one, only which pool slot was
  spent.
- Double-spend is prevented by nullifier publication.

## What L2 does not protect

- Activity on an account is still observable: when Bob's account
  receives a transparent credit from the pool, an observer
  monitoring all accounts learns Bob got a payment.
- Timing of pool deposits and withdrawals leaks. Same-second
  seal/open patterns are suspicious; longer-window timing analysis
  still applies.

The activity leak is addressed by [L3 metadata
(FMD)](l3-metadata.md).
