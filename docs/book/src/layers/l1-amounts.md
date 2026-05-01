# L1 — Hidden amounts

**Adds:** value privacy. An on-chain observer sees that alice paid
bob, but **not how much**.

**Features:** `viewing-keys` (key hierarchy + ECDH-sealed envelopes)
and `voucher` (cross-clerk shielded value transfer).

## The cryptographic move

Every `Amount` on the wire is already a **Pedersen commitment**
`C = value · G + blinding · H` over Ristretto255. At L0 the host
keeps the openings `(value, blinding)` in the oracle so the kernel
can verify ranges; the openings are **never persisted on the
ledger**. So the ledger never had value plaintexts to begin with —
L0 just kept them in oracle memory.

What L1 changes is who has the openings. Instead of the host's
oracle holding every opening, **only the recipient** holds them, via
their viewing key.

## Viewing keys

A holder's spend authority is a single [`SpendKey`](https://docs.rs/cipher-clerk/latest/cipher_clerk/viewing_keys/struct.SpendKey.html). From it derive:

```text
SpendKey
├── IncomingViewingKey (ivk)  — decrypts incoming envelopes
├── OutgoingViewingKey (ovk)  — decrypts outgoing envelopes (audit)
└── FullViewingKey (fvk)      — both; audit-grade handoff
```

Each is one-way: knowing `ivk` doesn't recover `SpendKey`. Hand out
`ivk` to a wallet, `fvk` to a regulator, never expose `SpendKey`.

## Sealed envelopes

A sender prepares a transfer by:

1. Committing the amount as before (`Amount::commit(value, &blinding)`).
2. Sealing `(value, blinding)` into an [`EncryptedEnvelope`](https://docs.rs/cipher-clerk/latest/cipher_clerk/viewing_keys/struct.EncryptedEnvelope.html)
   under the recipient's `ivk` public form (ECDH +
   ChaCha20-Poly1305).
3. Posting the transfer with the envelope attached.

The recipient scans incoming transfers, trial-decrypts envelopes
with their `ivk`, and recovers `(value, blinding)` for whatever
matches. They can then independently re-derive
`Amount::commit(value, &blinding)` and confirm it matches the
on-ledger commitment.

## Vouchers — cross-clerk shielded value

The above works inside one clerk. To send shielded value from
clerk A to clerk B, the bundle is a [`Voucher`](https://docs.rs/cipher-clerk/latest/cipher_clerk/voucher/struct.Voucher.html) (or
[`ShieldedVoucher`](https://docs.rs/cipher-clerk/latest/cipher_clerk/voucher/struct.ShieldedVoucher.html) for envelope-attached form): a signed
package binding the issuing clerk's commitment to the wire-stable
proof envelope, plus the encrypted envelope with the openings for
the recipient.

Both wire formats are at v2 — they carry a [`Proof`](https://docs.rs/cipher-clerk/latest/cipher_clerk/proof/struct.Proof.html) envelope with
a `Mode` tag (Signature for the built-in signing baseline; External
for a privacy-preserving runtime). See the
[Proofs](../integration/proofs.md) chapter for that pattern.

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
let envelope = EncryptedEnvelope::seal(
    amount,
    &bob_ivk_pk,
    &blinding,
    /*aad=*/ &transfer_id_bytes,
)?;

// ... envelope rides along the transfer ...

// Bob, on receive:
let (amount, blinding) = envelope.open(&bob_ivk)?;
// Independently re-derive and check:
assert_eq!(Amount::commit(amount, &blinding), on_ledger_commit);
```

## Threat model — what L1 protects

- **Hides** the value `amount` from any observer without `ivk`.
- **Hides** the linkage between `(value, blinding)` and the
  `Amount` commitment to anyone without the openings.

## What L1 does NOT protect

- The **fact of a transfer** between alice and bob is still public.
  A graph observer counts traffic between accounts even without
  values.
- The **set of accounts** receiving any transfer is public. An
  observer learns which accounts are active.

→ Both are L2's job. [L2: Hidden graph](l2-graph.md).
