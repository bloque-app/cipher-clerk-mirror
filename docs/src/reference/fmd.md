# FMD construction

> **Experimental.** Behind the `fmd-experimental` cargo feature.
> The scheme math is published and analyzed; the Rust port to
> Ristretto255 has not been independently audited. Do not deploy
> with real value until reviewed.

## What it is

Fuzzy Message Detection lets a recipient hand a *detection key* to
a remote scanner. The scanner prefilters a stream of flagged
messages, identifying about one in `2^γ` as candidates. Some are
real recipients, the rest are random false positives — the scanner
cannot tell which is which. Only the holder of the matching
`RootKey` (or a viewing key tied to it) can finish decryption.

Two concrete benefits over a naïve trial-decrypt scan:

1. **Bandwidth.** A wallet that owns 5 IVKs in a network producing
   50K vouchers per day no longer downloads all 50K to trial-
   decrypt. It downloads ~200 prefilter positives and trial-
   decrypts those locally.
2. **Audit gradient.** Hand a detection key to a scanning service:
   the service learns "did *something* happen for this account this
   window" but not the bodies. With a full viewing key, the holder
   sees everything; with a detection key, the scanner only sees
   metadata.

## Module surface

| Type | Purpose |
|---|---|
| `Precision` | Bounded `1..=MAX_PRECISION` newtype. Picked at flag/extract time. |
| `RootKey` | Master FMD secret. `MAX_PRECISION` scalars. |
| `ClueKey` | Public side; senders use this to flag. `MAX_PRECISION` Ristretto points. |
| `DetectionKey` | Receiver/scanner side at some precision γ ≤ MAX. γ scalars. |
| `Flag` | Wire-format flag (`P`, `y`, `precision`, `ciphertext`). 68 bytes. |

```rust,ignore
use cipher_clerk::fmd::{Precision, RootKey};

let root = RootKey::generate(&mut rng);
let clue_key = root.clue_key();

// Receiver picks detection precision. Lower γ → higher FP rate
// → lighter scanner load + more privacy on what the scanner can
// flag for selective decryption.
let detection_key = root.detection_key(Precision::new(8).unwrap());

// Sender picks flag precision (must be ≥ detector's precision).
let flag = clue_key.flag(Precision::new(8).unwrap(), &mut rng);
let wire = flag.to_bytes();

// Scanner / receiver:
let received = Flag::from_bytes(&wire)?;
if detection_key.test(&received) {
    // Candidate. AEAD-open to distinguish true positive from FP.
}
```

`MAX_PRECISION = 24` (FP rate at full precision ≈ 1/16M),
matching Penumbra's `decaf377-fmd2`.

## The scheme: S-FMD2

Direct port of Beck/Len/Miers/Green (IACR 2021/089), specifically
the S-FMD2 variant Penumbra ships as `decaf377-fmd`. Same
construction moved from Decaf377 to Ristretto255. Both groups are
prime-order, and the security argument only uses prime-order
properties.

### Key generation

Pick γ independent secret scalars `x_1, …, x_γ` ∈ Z_q. Form the
public points `X_i = x_i · B` where `B` is the Ristretto basepoint.

- `RootKey` = `(x_1, …, x_γ)`
- `ClueKey` = `(X_1, …, X_γ)`
- `DetectionKey` = first γ_d scalars from `RootKey` for some
  γ_d ≤ MAX

### Flag (sender)

Given a clue key `(X_1, …, X_γ)`:

```text
1. r ← Z_q                         (uniform random)
   P ← r · B
2. z ← Z_q                         (uniform random, independent)
   Q ← z · B
3. for i in 0..γ:
     k_i ← H_bit(P, r·X_i, Q)      // 0 or 1
     ct_i ← k_i ⊕ 1                // forces all-1s for legit recipient
     ciphertext_byte |= ct_i << i
4. m ← H_scalar(P, γ, ciphertext_byte)
5. y ← (z − m) · r⁻¹
6. emit Flag { P, y, precision, ciphertext }
```

### Test (scanner / receiver)

Given a detection key `(x_1, …, x_γ_d)` and a flag `(P, y, ct)`:

```text
1. Reject if y = 0, P decodes to identity, or
   flag.precision < dk.precision.
2. m ← H_scalar(P, flag.precision, ct)
3. Q ← y · P + m · B               // chameleon-hash recovery
4. all_match ← 1
   for i in 0..γ_d:
     k_i ← H_bit(P, x_i · P, Q)
     decrypted_i ← (ct >> i & 1) ⊕ k_i
     all_match &= (decrypted_i == 1)
5. accept iff all_match == 1
```

The `y = 0` and `P = identity` rejections close an attack where a
malformed clue would match any detection key (the per-bit hash
collapses).

### Why it works

For a legit recipient (the holder of the matching `RootKey`):

- `r · X_i = r · (x_i · B) = x_i · (r · B) = x_i · P`, so the
  per-bit hashes computed on each side agree.
- The sender stores `ct_i = k_i ⊕ 1`. The receiver computes
  `decrypted_i = ct_i ⊕ k_i = 1`. All bits land on 1 → accept.

For an unrelated detection key:

- `x_i' · P` and `r · X_i` are independent group elements.
- The per-bit hash output is uniform over `{0, 1}` (random oracle
  on blake2b).
- Each `decrypted_i` is uniform over `{0, 1}` independently.
- Test accepts only if all γ bits are 1 → probability `2^-γ`.

For a maliciously-tampered flag:

- Tampering `ct` changes `m`, which changes the recovered `Q`,
  which changes every `k_i`, so the bits decrypt randomly — same
  `2^-γ` ceiling.
- The Schnorr-like response `y = (z − m) · r⁻¹` ties `(P, m, z)`
  together via a chameleon hash. Without knowing `r`, an attacker
  can't construct a flag that recovers a chosen `Q`, so the per-
  bit `k_i` cannot be steered independently.

### Hash function definitions

Both hashes use blake2b with `cipher-clerk/fmd/...` personalization
tags so they cannot collide with any other hash in the crate.

| Hash | Domain tag | Inputs | Output |
|---|---|---|---|
| `H_bit` | `cipher-clerk/fmd/bit/v1` | three 32-byte CompressedRistretto encodings | LSB of blake2b-256 output |
| `H_scalar` | `cipher-clerk/fmd/scalar/v1` | `P` encoding (32) ‖ `γ` (1) ‖ ciphertext | blake2b-512 reduced mod scalar order |

## Compact form (BIP32-HKD)

The standard scheme above ships γ_max-independent secret scalars
and a γ_max × 32 = 768-byte public clue key. That doesn't fit in a
stealth payment address. The compact construction is a port of
Penumbra's `decaf377-fmd2` BIP32-style HKD form, giving a 32-byte
public clue key (`CompactClueKey`) that bundles directly into the
80-byte stealth `Address` as `ck_d`.

**Construction:**

- Pick `dtk ← Z_q`. Set `ck = [dtk] · B` (32 bytes).
- Per-bit derivation (BIP32-style HKD):
  - Public side (sender): `X_i = ck + [H_hkd(ck || i)] · B`
  - Private side (holder of `dtk`): `x_i = dtk + H_hkd(ck || i)`
  - Identity: `X_i = [x_i] · B`.
- Flag and test math are identical to standard S-FMD2 — only the
  per-bit `X_i` derivation changes.

**Tradeoff vs. standard form.** Capability separation across
precisions is given up. Knowing any one `xs[i]` recovers
`dtk = x_i - H_hkd(ck || i)`, so a holder hands out the full `dtk`
(or the precision-truncated `CompactDetectionKey` derived from it)
as an all-or-nothing detection capability. The standard form keeps
the per-bit secrets independent and supports selective disclosure
of `(x_1, …, x_γ)` without revealing `dtk`. Use the standard form
for wallet-level FMD; use the compact form for stealth-address
bundling.

**Cross-scheme distinguishability.** Flags from the compact scheme
have the same wire bytes as standard-scheme flags, but the per-bit
`X_i` derivation differs, so testing a compact flag against a
standard `DetectionKey` (or vice versa) lands at the natural
`2^-γ` rate.

**Domain tags** (distinct from the standard form):

| Use | Tag |
|---|---|
| Master scalar derivation from seed | `cipher-clerk/fmd2/master/v1` |
| Per-bit child derivation (HKD) | `cipher-clerk/fmd2/hkd/v1` |
| Per-bit ciphertext hash | `cipher-clerk/fmd2/bit/v1` |
| Challenge-scalar hash | `cipher-clerk/fmd2/scalar/v1` |
| Per-address detection-scalar PRF (used in `Address::ck_d`) | `cipher-clerk/fmd2/dtk-d/v1` |

## References

- Beck, Len, Miers, Green. *Fuzzy Message Detection.* IACR ePrint
  2021/089. <https://eprint.iacr.org/2021/089>
- Penumbra spec, S-FMD2 construction:
  <https://protocol.penumbra.zone/main/crypto/fmd/construction.html>
- Penumbra implementation, `decaf377-fmd`:
  <https://rustdoc.penumbra.zone/main/decaf377_fmd/index.html>
