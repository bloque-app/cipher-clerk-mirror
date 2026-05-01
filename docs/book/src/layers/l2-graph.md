# L2 — Hidden sender↔recipient graph

**Adds:** unlinkability between the source of a payment and its
destination. An on-chain observer sees that *something* moved into
a shielded pool, and that *something* later left it, but cannot
match input to output.

**Features:** `notes` (depends on `viewing-keys` + `voucher`).

## Why L1 isn't enough

Even with L1's hidden amounts, the kernel transfer graph is still
visible: alice → bob, alice → carol, bob → dave. Traffic analysis
on this graph reveals payment flows even when amounts are
commitments.

## The L2 model

Replace the "alice sends N to bob" abstraction with a **shielded
pool**:

1. **Seal.** Alice's transparent debit goes to a pseudo-account
   (`shielded-pool`). The pool credits a fresh **note**
   commitment — not Bob's account.
2. **Pool persists.** The note sits in the pool, indistinguishable
   from every other note.
3. **Open.** Bob spends the note: a transparent credit to his
   regular account, with a **nullifier** that prevents
   double-spend. The nullifier doesn't link back to the note's
   creation (it's derived from Bob's spend key, which the chain
   never sees).

Result: an observer sees alice fund the pool and bob pull from the
pool, but cannot prove it was the *same* pool slot.

## Note structure

A [`Note`](https://docs.rs/cipher-clerk/latest/cipher_clerk/notes/struct.Note.html) carries:

- `asset_tag: u32` — the ledger / currency.
- `value: u64` — the amount (private, never persisted).
- `owner: AuthKey` — who can spend it (the recipient's `ivk_pk`).
- `note_blinding: Blinding` — the Pedersen blinding for the
  commitment.
- `rho: [u8; 32]` — uniqueness nonce; differentiates two notes with
  identical asset/value/owner.

The commitment `C = Pedersen(asset, value, owner, blinding, rho)` is
what gets inserted into the pool. The nullifier `N = blake2b(rho,
spend_key)` is what gets published on spend.

## NotePool with anchor history

The [`NotePool`](https://docs.rs/cipher-clerk/latest/cipher_clerk/notes/struct.NotePool.html) is a Merkle tree of note commitments plus a
set of revealed nullifiers. Anchor history is preserved — every
`insert_commitment` records the resulting root. A note created at
version `v` carries a Merkle witness against `anchor_at(v)` even
after later inserts move the live root forward, which is what a
real shielded-spend circuit needs.

## Code path

```rust,ignore
use cipher_clerk::notes::{Note, NotePool, seal, open};

let mut pool = NotePool::new();

// Alice seals 250 USD into a note targeted at Bob.
let note = Note {
    asset_tag: 840,
    value: 250,
    owner: bob_ivk_pk,
    note_blinding: Blinding::random(&mut rand_core::OsRng),
    rho: rand_rho(),
};
seal(
    &mut state, &mut pool, &mut oracle,
    journal, &alice_acc, &alice_secret,
    note.asset_tag, note.value, &note.note_blinding,
)?;

// ... time passes ...

// Bob spends it: nullifier published, transparent credit applied.
open(
    &mut state, &mut pool, &mut oracle,
    journal,
    &note,
    &bob_spend,        // proves spend authority
    &shielded_pool,
    &pool_secret,      // pool's clerk-managed key
    &bob_acc,
)?;
```

## Multi-output via `seal_many`

A single transparent debit can produce N notes:

```rust,ignore
use cipher_clerk::notes::seal_many;

let notes = vec![note_a, note_b, note_c]; // all asset_tag-equal
seal_many(
    &mut state, &mut pool, &mut oracle, journal,
    &alice_acc, &alice_secret, &shielded_pool,
    notes,
)?;
```

One kernel transfer for `Σ values`, three notes inserted into the
pool. The kernel circuit anchors all three commitments against
the post-insert root.

## Threat model — what L2 protects

- **Hides** the linkage between a deposit (seal) and a withdrawal
  (open).
- **Prevents** double-spend via nullifier publication.

## What L2 does NOT protect

- The **fact of activity** for an account is still observable. If
  bob's account suddenly receives a transparent credit from the
  pool, an attacker monitoring all accounts learns "bob got a
  payment of (some commitment value)."
- The **timing** of pool deposits/withdrawals leaks. Same-second
  seal/open is suspicious; long-tail timing analysis still applies.

→ The activity-leak is L3 metadata's job. [L3: Hidden metadata
(FMD)](l3-metadata.md).
