# L1 — Hidden amounts

**Adds:** value privacy. An observer sees that alice paid bob but
not how much.

**Features:** `viewing-keys` (key hierarchy and ECDH-sealed
envelopes) and `voucher` (cross-clerk shielded value transfer).

## The cryptographic move

Every `Amount` on the wire is already a Pedersen commitment
`C = value · G + blinding · H` over Ristretto255. The openings
`(value, blinding)` are never persisted on the ledger; at L0 the
host's oracle holds them so the kernel can verify ranges.

What L1 changes is who holds the openings. Instead of the host's
oracle, **only the recipient** holds them — via their viewing key.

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

A sender prepares a transfer by:

1. Committing the amount as before
   (`Amount::commit(value, &blinding)`).
2. Sealing `(value, blinding)` into an `EncryptedEnvelope` under
   the recipient's `ivk` public form (ECDH +
   ChaCha20-Poly1305).
3. Posting the transfer with the envelope attached.

The recipient scans incoming transfers, trial-decrypts envelopes
with their `ivk`, and recovers `(value, blinding)` on a match. They
can then re-derive `Amount::commit(value, &blinding)` and confirm
it matches the on-ledger commitment.

## Vouchers — cross-clerk shielded value

The above works inside one clerk. To send shielded value from clerk
A to clerk B, the bundle is a `Voucher` (or `ShieldedVoucher` for
envelope-attached form): a signed package binding the issuing
clerk's commitment to the proof envelope, plus the encrypted
envelope with the openings for the recipient.

The wire format carries a `Proof` envelope with a `Mode` tag
(`Signature` for the built-in signing baseline; `External` for a
privacy-preserving runtime). See [Proofs and external
runtimes](../integration/proofs.md) for the pattern.

## Code path

```rust,ignore
use cipher_clerk::viewing_keys::{SpendKey, EncryptedEnvelope};

// Bob publishes ivk_pk so Alice can seal to him.
let bob_spend = SpendKey::generate();
let bob_ivk = bob_spend.incoming_viewing_key();
let bob_ivk_pk = bob_ivk.public(); // hex-shareable

// Alice seals.
let amount = 250u64;
let blinding = Blinding::random(&mut rand_core::OsRng);
// The associated data binds the envelope to the record it travels
// with; the opener must pass the same bytes.
let envelope = EncryptedEnvelope::seal(
    amount,
    &blinding,
    &bob_ivk_pk,
    /*aad=*/ &on_ledger_commit.0,
)?;

// ... envelope rides along the transfer ...

// Bob, on receive:
let (amount, blinding) = envelope.open(&bob_ivk, &on_ledger_commit.0)?;
// Independently re-derive and check:
assert_eq!(Amount::commit(amount, &blinding), on_ledger_commit);
```

## What L1 protects

- The value `amount` is hidden from any observer without `ivk`.
- The opening `(value, blinding)` is bound to the on-ledger
  commitment without being recoverable from it.

## What L1 does not protect

- The fact of a transfer between alice and bob is still public; a
  graph observer can count traffic between accounts.
- The set of accounts that receive transfers is still public.

Both are addressed by [L2](l2-graph.md).
