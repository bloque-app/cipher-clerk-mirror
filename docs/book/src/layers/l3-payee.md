# L3 — Hidden payee (stealth addresses)

**Adds:** a holder publishes one or more **unlinkable** payment
addresses. Two addresses from the same holder look random to anyone
without the FVK.

**Feature:** `stealth-experimental` (depends on `viewing-keys`).
Bundles `fmd-experimental` for the per-address clue key.
**Unaudited port** — see
[`docs/stealth.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/stealth.md).

## What stealth addresses give you

Suppose Bob runs a coffee shop. He could publish his `ivk_pk` once
and let customers seal payments to it — but every customer's seal
goes to the same key, so a passive observer learns "the customer
just paid the entity behind that ivk_pk." Even without knowing the
amount (L1) or breaking the graph (L2), the *destination address*
is a stable identifier that ties customers to a merchant.

Stealth addresses break this. Bob hands each customer a fresh
address. Each address contains:

- A 16-byte `Diversifier` (`d`) — public.
- A 32-byte transmission key (`pk_d = ivk · B_d`) where `B_d` is a
  diversified basepoint derived from `d`.
- A 32-byte compact FMD clue key (`ck_d`) bound to the same `d`.

Total: 80 bytes, encoded with Bech32m as `cclerk1...`.

Two addresses from the same holder share `ivk` and `dk` (the
diversifier-key) but produce **different** `(d, pk_d, ck_d)`
triples. Without `ivk`, an observer cannot tell they share a
holder.

## Why decryption stays cheap

The clever bit: the recipient's decryption is **diversifier-
independent**. ECDH on a stealth-targeted envelope:

```
shared = ivk · epk
       = ivk · (r · B_d)
       = r · (ivk · B_d)
       = r · pk_d
```

The `B_d` cancels. So Bob scans every incoming envelope with one
`ivk`, regardless of which of his addresses it was sent to. **One
scan per recipient regardless of address count.**

## Sender code path

```rust,ignore
use cipher_clerk::stealth::Address;

// Bob hands Alice a Bech32m address.
let addr_str = "cclerk1...";
let addr = Address::from_bech32(addr_str)
    .ok_or("malformed address")?;

// Alice seals a note to this address.
// EncryptedNoteEnvelope::seal_note_to_address uses B_d as the
// ephemeral basepoint (instead of the standard generator).
let envelope = EncryptedNoteEnvelope::seal_note_to_address(
    asset_tag, value,
    &note_blinding, &rho, &transfer_blinding,
    &addr,
)?;

// Optionally, attach an FMD flag against the bundled ck_d:
let flagged = FlaggedShieldedVoucher::new_compact(
    voucher,
    &addr.ck_d,                 // the address bundles this!
    Precision::new(8).unwrap(),
    &mut rand_core::OsRng,
).expect("ck_d is canonical");
```

## Recipient code path

```rust,ignore
// Standard L1+L2 receive, unchanged. ECDH collapses to r * pk_d
// regardless of basepoint.
let (asset, value, owner, ...) = envelope.open_note(&bob_ivk)?;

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

- `compact_fmd_secret(d).detection_key(γ).to_bytes()` is a
  ~803-byte (at γ=24) `dk_d` payload.
- Hand it to a scanner. They prefilter only flags addressed to that
  specific stealth address.
- They cannot link to any other address held by the same account,
  nor recover `ivk`.

This is the most fine-grained authorization the system supports.

## Threat model

**Protects against** an observer linking two of Bob's addresses
to the same holder, even with full ledger view.

**Protects against** a scanner with `dk_d` for one of Bob's
addresses learning anything about Bob's other addresses.

**Does not protect against**:

- Whoever holds Bob's `ivk` (full decryption authority).
- Whoever holds Bob's `dk` (the diversifier key — generates all of
  Bob's addresses and links them).
- Side channels at the application level (Bob's CRM might tag the
  address with the customer's name).

## Audit status

**Unaudited.** Construction is a Ristretto-port of Penumbra's
diversifier scheme + their `decaf377-fmd2` compact form. See
[`docs/stealth.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/stealth.md)
for the line-by-line spec mapping and
[`docs/self-audit.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/self-audit.md)
for findings.

The `stealth-experimental` flag stays on until external review or a
first-real-deployment self-validation.

## Putting it all together

A single CLI command produces a transfer that's amount-private,
graph-private, metadata-private, and payee-private:

```sh
cipherclerk -p clerkA shielded-send alice 250 \
    --to-clerk <bob-clerk-pubkey> \
    --to-address cclerk1... \
    --fmd-precision 8 \
    --out voucher.bin
```

That's the full L3 stack in one CLI call. The book's [CLI
chapter](../cli/privacy.md) has the full walkthrough.
