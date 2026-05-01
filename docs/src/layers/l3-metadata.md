# L3 — Hidden metadata (FMD)

**Adds:** whether anything happened is hidden from anyone except
the recipient (or a delegated scanner the recipient explicitly
authorizes).

**Feature:** `fmd-experimental`. The detailed construction is in
[FMD construction](../reference/fmd.md).

> **Experimental.** The FMD scheme has not been independently
> audited. Do not deploy with real value until reviewed.

## The problem L3 metadata solves

L2 makes individual transfers unlinkable, but a wallet scanner
still has to look at every shielded transfer to know which one is
addressed to its user. The choices are:

- **Trial-decrypt every transfer.** Costs are proportional to
  total system traffic per recipient.
- **Outsource scanning to a server with the viewing key.** The
  server then learns every transfer belonging to the user — full
  metadata leak.

Fuzzy Message Detection (FMD) sits between the two: a recipient
hands out a **detection key** to a delegated scanner that
prefilters transfers at a chosen false-positive rate. The scanner
learns "this transfer might be for the user" with probability
`2^-γ`, never with certainty. The wallet still does the real
decryption work, but on a much smaller set.

## Two constructions

Two forms of FMD are available, picked by use case:

- **Standard.** Larger clue key, full capability separation between
  precision levels. Used for wallet-level detection (a single FMD
  identity per holder).
- **Compact.** 32-byte clue key — small enough to embed in a
  payment address. All-or-nothing detection (any per-bit secret
  reveals the master). Used for per-address detection at L3 payee.

Both expose the same `Flag` wire shape and the same `Precision`
parameter.

## Sender code path

Senders need the recipient's clue key. With L3 payee privacy
(stealth addresses), it's bundled into the address; without it,
it's an out-of-band exchange.

```rust,ignore
use cipher_clerk::fmd::{Precision, RootKey, voucher::FlaggedShieldedVoucher};

// Recipient's clue key — obtained out of band.
let recipient_clue_key = /* given to us by recipient */;
let prec = Precision::new(8).unwrap(); // FP rate 2^-8 ≈ 1/256

let flagged = FlaggedShieldedVoucher::new(
    voucher,                  // a ShieldedVoucher from L2
    &recipient_clue_key,
    prec,
    &mut rand_core::OsRng,
);
let wire = flagged.to_bytes();
```

`FlaggedShieldedVoucher` wraps the voucher with a `Flag` — the
sender's commitment to the recipient's clue. The wire-stable form
is the inner voucher length-prefixed plus the 68-byte flag.

## Recipient / scanner code path

```rust,ignore
use cipher_clerk::fmd::{DetectionKey, voucher::FlaggedShieldedVoucher};

// The holder hands out a precision-truncated detection key.
let dk = root.detection_key(prec);

// The scanner runs over all flagged vouchers:
for bytes in incoming {
    let Some(flagged) = FlaggedShieldedVoucher::from_bytes(&bytes)
        else { continue };
    if flagged.matches(&dk) {
        // Forward to the wallet for full L1+L2 decryption.
    }
    // Else: definitely not for this recipient (modulo FP rate).
}
```

A match is **not** a confirmation — at γ=8 about 1 in 256 unrelated
transfers will match by chance. The wallet still has to do the
real decryption work; FMD's job is just to shrink the candidate
set.

## Capability separation

The standard form's per-precision detection keys are independent:
giving out a `DetectionKey` at γ=4 to one scanner does not affect
what a γ=8 key handed to a different scanner reveals.

The compact form gives this up — knowing any per-bit child secret
recovers the master. In exchange, the clue key fits in 32 bytes,
which is what makes per-address FMD possible. Use the compact form
for stealth-address bundling and the standard form for wallet-level
FMD.

## What L3 metadata protects

A delegated scanner with the matching detection key learns nothing
beyond the per-precision false-positive rate.

## What L3 metadata does not protect

- Whoever holds the actual viewing key trivially learns
  everything.
- A scanner with multiple detection keys for the same recipient
  can intersect them to improve its guess.
- The count of flagged matches still leaks: an active recipient
  produces more matches than an inactive one even when the scanner
  cannot tell which matches are real.

→ [L3: Hidden payee (stealth addresses)](l3-payee.md).
