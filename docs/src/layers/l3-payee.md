# L3 — Hidden payee (stealth addresses)

**Adds:** a holder publishes one or more unlinkable payment
addresses. Two addresses from the same holder look random to
anyone without the FVK.

**Feature:** `stealth-experimental` (depends on `viewing-keys` and
`fmd-experimental`). Detailed construction is in
[Stealth-address construction](../reference/stealth.md).

> **Experimental.** The stealth-address scheme has not been
> independently audited. Do not deploy with real value until
> reviewed.

## What stealth addresses give you

Suppose Bob runs a coffee shop. If he publishes his `ivk_pk` once
and lets customers seal payments to it, every customer's seal goes
to the same key — a passive observer learns the customer just
paid the entity behind that key. Even with hidden amounts (L1) and
an unlinkable graph (L2), the destination is a stable identifier
that ties customers to a merchant.

Stealth addresses break this. Bob hands each customer a fresh
address. Each address contains:

- A 16-byte `Diversifier` (`d`) — public.
- A 32-byte transmission key (`pk_d = ivk · B_d`) where `B_d` is a
  diversified basepoint derived from `d`.
- A 32-byte compact FMD clue key (`ck_d`) bound to the same `d`.

Total: 80 bytes, encoded with Bech32m as `cclerk1...`.

Two addresses from the same holder share `ivk` and the diversifier
key `dk` but produce different `(d, pk_d, ck_d)` triples. Without
`ivk`, an observer cannot tell they belong to the same holder.

## Why decryption stays cheap

The recipient's decryption is **diversifier-independent**. ECDH on
a stealth-targeted envelope:

```
shared = ivk · epk
       = ivk · (r · B_d)
       = r · (ivk · B_d)
       = r · pk_d
```

`B_d` cancels. Bob scans every incoming envelope with one `ivk`
regardless of which of his addresses it was sent to — one scan per
recipient, regardless of address count.

## Sender code path

```rust,ignore
use cipher_clerk::stealth::Address;

// Bob hands Alice a Bech32m address.
let addr_str = "cclerk1...";
let addr = Address::from_bech32(addr_str)
    .ok_or("malformed address")?;

// Seal a note to the address. The diversified basepoint is used
// for the ephemeral keypair; the recipient's decryption is
// independent of which basepoint was used.
let envelope = EncryptedNoteEnvelope::seal_note_to_address(
    asset_tag, value,
    &note_blinding, &rho, &transfer_blinding,
    &addr,
    /*aad=*/ &record_bytes,
)?;

// Optionally attach an FMD flag against the address's bundled
// clue key; a delegated scanner with the matching detection key
// can prefilter without reading the body.
let flag = addr.ck_d.flag(Precision::new(8).unwrap(), &mut rand_core::OsRng);
```

## Recipient code path

```rust,ignore
// Standard L1+L2 receive, unchanged. ECDH collapses to r * pk_d
// regardless of basepoint.
let (asset, value, owner, ...) = envelope.open_note(&bob_ivk, &record_bytes)?;

// To recover per-address FMD detection capability:
let secret = bob_ivk.compact_fmd_secret(&addr.d);
let dk = secret.detection_key(prec);
// Hand `dk` to a scanner — they get detection authority for THIS
// address only. They cannot link to other addresses or recover ivk.
```

## Address generation

```rust,ignore
use cipher_clerk::stealth::{Address, DiversifierKey};

let bob_ivk = bob_spend.incoming_viewing_key();
let bob_dk = DiversifierKey::derive_from_ivk(&bob_ivk);

// One address per "channel" / customer.
let addr_alice = Address::new(&bob_ivk, &bob_dk, /*index=*/ 0);
let addr_carol = Address::new(&bob_ivk, &bob_dk, /*index=*/ 1);

// addr_alice.to_bech32() starts with "cclerk1..."
// addr_alice and addr_carol are unlinkable without ivk.
```

The diversifier index is just a `u32`. Reuse the same index to get
the same address (deterministic); pick a fresh index per
counterparty for unlinkability.

## Capability handoff

A holder can hand out detection capability scoped to one address:

- `compact_fmd_secret(d).detection_key(γ).to_bytes()` is a `dk_d`
  payload — at most ~800 bytes at γ=24.
- The scanner prefilters only flags addressed to that specific
  stealth address.
- The scanner cannot link to any other address held by the same
  account, nor recover `ivk`.

This is the most fine-grained authorization the system supports.

## What L3 payee protects

- An observer with full ledger view cannot link two of Bob's
  addresses to the same holder.
- A scanner with `dk_d` for one of Bob's addresses learns nothing
  about Bob's other addresses.

## What L3 payee does not protect

- Whoever holds Bob's `ivk` has full decryption authority.
- Whoever holds Bob's `dk` (the diversifier key) can generate and
  link every address Bob produces.
- Side channels above the protocol layer (Bob's CRM tagging the
  address with the customer's name) are out of scope.

## Putting it all together

A single CLI command produces a transfer that's amount-private,
graph-private, metadata-private, and payee-private:

```sh
cipherclerk -p clerkA shielded send alice 250 \
    --to-clerk <bob-clerk-pubkey> \
    --to-address cclerk1... \
    --fmd-precision 8 \
    --out voucher.bin
```

The [CLI privacy chapter](../cli/privacy.md) walks through the full
flow.
