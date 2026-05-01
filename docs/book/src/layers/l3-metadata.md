# L3 — Hidden metadata (FMD)

**Adds:** *whether anything happened* is hidden from anyone except
the recipient (or a delegated scanner the recipient explicitly
authorizes).

**Feature:** `fmd-experimental`. **Unaudited port** — see
[`docs/fmd.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/fmd.md)
for the construction and audit notes.

## The problem L3 metadata solves

L2 makes individual transfers unlinkable, but a **wallet scanner**
still has to look at every shielded transfer to know which one is
addressed to its user. Either:

- **Naïve mode**: the wallet downloads every transfer and trial-
  decrypts each one. This costs O(total system traffic) per
  recipient.
- **Trust mode**: the wallet outsources scanning to a server and
  hands over the viewing key. Now the server knows which transfers
  belong to this user — full metadata leak.

Fuzzy Message Detection (FMD) is the in-between: a recipient hands
out a **detection key** to a delegated scanner that prefilters
transfers at a chosen false-positive rate. The scanner learns "this
transfer might be for the user" with probability `2^-γ`, never with
certainty. The recipient still has to trial-decrypt the prefilter
output, but on a much smaller set.

## The construction

We ship two FMD constructions:

- **Standard S-FMD2** (Beck/Len/Miers/Green): a γ_max-point clue
  key, full capability separation between precision levels. Used
  for wallet-level detection (a single FMD identity for a holder).
- **Compact** (port of Penumbra's `decaf377-fmd2`): a 32-byte clue
  key derived via BIP32-style HKD. All-or-nothing detection (any
  child secret reveals the master), but small enough to fit in a
  payment address. Used for per-address detection.

Both expose the same `Flag` wire shape and the same
[`Precision`](https://docs.rs/cipher-clerk/latest/cipher_clerk/fmd/struct.Precision.html)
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
giving out a `DetectionKey` at γ=4 lets the holder hand out a
*different* `DetectionKey` at γ=8 to a different scanner without
either learning anything about the other.

The compact form **gives this up** — knowing any per-bit child
secret recovers the master. The tradeoff is the 32-byte address
footprint. Use the compact form for stealth-address bundling, the
standard form for wallet-level FMD.

## Threat model

**Protects against** delegated scanners with the matching detection
key learning anything beyond the per-precision FP rate.

**Does not protect against**:

- Whoever holds the actual viewing key (they trivially learn
  everything).
- A scanner with multiple detection keys covering the same
  recipient — they can intersect and improve their guess (this is
  why precision is global per holder, not per scanner).
- Traffic analysis on flagged-voucher *count* — if a wallet scans N
  matches per day, the scanner learns the user has roughly that
  level of activity even without knowing which specific matches
  are real.

## Audit status

**Unaudited.** The implementation is a Ristretto-port of
`penumbra-zone/decaf377-fmd`. Construction matches line-by-line
([`docs/self-audit.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/self-audit.md)
findings #15–#17 cover the deltas). The `fmd-experimental` flag
stays on until external review.

→ [L3: Hidden payee (stealth addresses)](l3-payee.md).
