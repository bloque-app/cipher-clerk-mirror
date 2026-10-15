# L1 — Hidden amounts (postponed)

**Would add:** value privacy from the operator. An observer, the
operator included, sees that alice paid bob but not how much.

**Status:** postponed. The kernel's amounts are plain `Value`s, and
the operator reads them. A confidential value model, written up in
`docs/confidential-value.md`, would put Pedersen commitments behind
the same `ValueModel` seam with client range proofs. Its building
blocks below, viewing keys and sealed envelopes, ship under the
`viewing-keys` feature; the model itself does not.

## The cryptographic move

Under the confidential model every amount is a Pedersen commitment
`C = value · G + blinding · H` over Ristretto255. The openings
`(value, blinding)` never reach the ledger: each account's owner
tracks the blindings behind its balances, proves with them that what
it spends stays non-negative, and learns an incoming credit's
opening from an envelope sealed to its viewing key.

## Viewing keys

A holder's spend authority is a single `SpendKey`. From it derive:

```text
SpendKey
├── IncomingViewingKey (ivk)  — decrypts incoming envelopes
├── OutgoingViewingKey (ovk)  — decrypts outgoing envelopes (audit)
└── FullViewingKey (fvk)      — both; audit-grade handoff
```

Each derivation is one-way. Hand `ivk` to a wallet, `fvk` to a
regulator, and keep `SpendKey` private.

## Sealed envelopes

A sender would prepare a transfer by:

1. Committing the amount (`Amount::commit(value, &blinding)`).
2. Sealing `(value, blinding)` into an `EncryptedEnvelope` under
   the recipient's `ivk` public form (ECDH +
   ChaCha20-Poly1305).
3. Posting the transfer with the envelope attached.

The recipient scans incoming transfers, trial-decrypts envelopes
with their `ivk`, and recovers `(value, blinding)` on a match. They
can then re-derive `Amount::commit(value, &blinding)` and confirm
it matches the on-ledger commitment.

## Code path

```rust,ignore
use cipher_clerk::viewing_keys::{SpendKey, EncryptedEnvelope};

// Bob publishes ivk_pk so Alice can seal to him.
let bob_spend = SpendKey::generate(&mut rand_core::OsRng);
let bob_ivk = bob_spend.incoming_viewing_key();
let bob_ivk_pk = bob_ivk.public(); // hex-shareable

// Alice seals. The associated data binds the envelope to the record
// it travels with; the opener must pass the same bytes. The ephemeral
// key comes from the rng she passes, as all randomness does.
let amount = 250u64;
let blinding = Blinding::random(&mut rand_core::OsRng);
let envelope = EncryptedEnvelope::seal(
    amount,
    &blinding,
    &bob_ivk_pk,
    /*aad=*/ &on_ledger_commit.0,
    &mut rand_core::OsRng,
)?;

// ... envelope rides along the transfer ...

// Bob, on receive:
let (amount, blinding) = envelope.open(&bob_ivk, &on_ledger_commit.0)?;
// Independently re-derive and check:
assert_eq!(Amount::commit(amount, &blinding), on_ledger_commit);
```

## What L1 would protect

- The value `amount` is hidden from any observer without `ivk`.
- The opening `(value, blinding)` is bound to the on-ledger
  commitment without being recoverable from it.

## What L1 would not protect

- The fact of a transfer between alice and bob is still public; a
  graph observer can count traffic between accounts.
- The set of accounts that receive transfers is still public.

Both are addressed by [L2](l2-graph.md).
