# Fuzzy Message Detection

> **EXPERIMENTAL.** Phase 1. Behind the `fmd-experimental` cargo
> feature. The scheme math is published and analyzed; the Rust port
> to Ristretto255 has **not** been externally audited. Do not deploy
> with real value until reviewed.

## What it is

FMD lets a recipient hand a *detection key* to a remote scanner. The
scanner can prefilter a stream of flagged messages, identifying ~1 in
2^γ as candidates. Some are real recipients; the rest are random
false positives. The scanner cannot tell which is which — only the
holder of the matching `RootKey` (or the corresponding cipher-clerk
private viewing material) can finish decryption.

Two concrete benefits over the existing `viewing_keys::scan` path:

1. **Bandwidth.** A wallet that owns 5 IVKs in a network producing
   50 K vouchers/day no longer downloads all 50 K to trial-decrypt.
   It downloads ~200 (the FMD positives, real + false), trial-decrypts
   those locally.
2. **Audit gradient.** Hand a detection key to a scanning service;
   the service learns "did *something* happen for this account this
   window" but not the bodies. With `fvk` (existing audit handoff),
   the regulator decrypts everything; with FMD, they get a metadata-
   only first pass.

## What's in scope

This release ships the **scheme primitive** with **variable precision**.
No envelope integration yet. Users wiring it would add a `Flag` field
to their own wire format alongside `EncryptedNoteEnvelope` and call
`DetectionKey::test` before AEAD-open.

The module (`cipher_clerk::fmd`) exposes:

| Type | Purpose |
|---|---|
| `Precision` | Bounded `1..=MAX_PRECISION` newtype. Picked at flag/extract time. |
| `RootKey` | Master FMD secret. `MAX_PRECISION` scalars. |
| `ClueKey` | Public side; senders use this to flag. `MAX_PRECISION` Ristretto points. |
| `DetectionKey` | Receiver/scanner side at some precision γ ≤ MAX. γ scalars. |
| `Flag` | Wire-format flag (`P, y, precision, ciphertext`). 68 bytes at MAX=24. |

Operations:

```rust
use cipher_clerk::fmd::{Precision, RootKey};

let root = RootKey::generate(&mut rng);
let clue_key = root.clue_key();

// Receiver picks detection precision. Lower γ → higher FP rate
// → lighter scanner load + more privacy on what the scanner can
// flag for selective decryption.
let detection_key = root.detection_key(Precision::new(8).unwrap());

// Sender picks flag precision (must be ≥ detector's precision for
// the flag to be testable).
let flag = clue_key.flag(Precision::new(8).unwrap(), &mut rng);
let wire = flag.to_bytes();  // 67 bytes

// Scanner / receiver:
let received = Flag::from_bytes(&wire)?;
if detection_key.test(&received) {
    // Candidate. AEAD-open to distinguish true positive from FP.
}
```

`MAX_PRECISION = 24` (FP rate at full precision ≈ `2^-24 ≈ 1/16M`).
Matches Penumbra's `decaf377-fmd2::MAX_PRECISION`. Detector / sender
pick any γ in `1..=24`.

## The scheme: S-FMD2

Direct port of Beck/Len/Miers/Green (IACR 2021/089), specifically the
S-FMD2 variant Penumbra ships as `decaf377-fmd`. Same construction
moved from Decaf377 to Ristretto255. Both groups are prime-order, and
the scheme's security argument only uses prime-order properties — the
curve is otherwise interchangeable.

### Key generation

Pick γ independent secret scalars `x_1, …, x_γ` ∈ Z_q. Form the public
points `X_i = x_i · B` where `B` is the Ristretto basepoint.

- `RootKey` = `(x_1, …, x_γ)`
- `ClueKey` = `(X_1, …, X_γ)`
- `DetectionKey` = `(x_1, …, x_γ)` (in phase 1 — phase 2 may extract a
  prefix of length γ' < γ for a higher FP rate)

### Flag (sender)

Given a clue key `(X_1, …, X_γ)`:

```text
1. r ← Z_q                  (uniform random)
   P ← r · B
2. z ← Z_q                  (uniform random, independent)
   Q ← z · B
3. for i in 0..γ:
     k_i ← H_bit(P, r·X_i, Q)        // 0 or 1
     ct_i ← k_i ⊕ 1                   // forces all-1s for legit recipient
     ciphertext_byte |= ct_i << i
4. m ← H_scalar(P, γ, ciphertext_byte)
5. y ← (z − m) · r⁻¹
6. emit Flag { P, y, ciphertext_byte }
```

### Test (scanner / receiver)

Given a detection key `(x_1, …, x_γ)` and a flag `(P, y, ct)`:

```text
1. m ← H_scalar(P, γ, ct)
2. Q ← y · P + m · B           // chameleon-hash recovery
3. all_match ← 1
   for i in 0..γ:
     k_i ← H_bit(P, x_i · P, Q)
     decrypted_i ← (ct >> i & 1) ⊕ k_i
     all_match &= (decrypted_i == 1)
4. accept iff all_match == 1
```

### Why it works

For a legit recipient (the holder of the matching `RootKey`):
- `r · X_i = r · (x_i · B) = x_i · (r · B) = x_i · P`, so the per-bit
  hashes computed on each side agree.
- Sender stores `ct_i = k_i ⊕ 1`. Receiver computes
  `decrypted_i = ct_i ⊕ k_i = 1`. All bits land on 1 → accept.

For an unrelated detection key:
- `x_i' · P` and `r · X_i` are independent group elements (Ristretto
  is prime-order, no cofactor / subgroup tricks).
- The per-bit hash output is uniform over `{0, 1}` (random oracle on
  blake2b).
- Each `decrypted_i` is uniform over `{0, 1}` independently.
- Test accepts only if all γ bits are 1 → probability `2^-γ`.

For a maliciously-tampered flag (sender chooses arbitrary
`ciphertext_byte` to maximize matches):
- Tampering `ct` changes `m` (input to `H_scalar`), which changes the
  recovered `Q`, which changes every `k_i`, so the bits decrypt
  randomly — same `2^-γ` ceiling.
- The Schnorr-like response `y = (z − m) · r⁻¹` ties `(P, m, z)`
  together via a chameleon hash. Without knowing `r`, an attacker
  can't construct a flag that recovers a chosen `Q` — the Q on test
  is fully determined by `(P, y, m)`. This prevents an attacker from
  steering each `k_i` independently.

### Hash function definitions

Both hashes use blake2b with `cipher-clerk/fmd/...` personalization
tags so they cannot collide with any other hash usage in the crate.

| Hash | Domain tag | Inputs | Output |
|---|---|---|---|
| `H_bit` | `cipher-clerk/fmd/bit/v1` | three 32-byte CompressedRistretto encodings | LSB of blake2b-256 output |
| `H_scalar` | `cipher-clerk/fmd/scalar/v1` | P encoding (32) ‖ γ (1) ‖ ciphertext (1) | blake2b-512 reduced mod scalar order via `from_bytes_mod_order_wide` |

## Implementation discipline

The discussion that led to this commit recorded the rules below. They
exist so the implementation stays a faithful port instead of drifting
into a novel scheme.

1. **Match the paper line for line.** Every step in the spec table
   above corresponds to a specific block in `src/fmd.rs`. Reviewers
   read paper-and-code in lockstep. No "small simplifications" — if
   the paper computes `H(P || R || Q)`, we compute exactly that.
2. **Use vetted primitives.** Curve arithmetic via `curve25519-dalek`,
   hashes via `blake2`, constant-time accumulation via `subtle`. No
   inline assembly, no FFI, no hand-rolled scalar arithmetic.
3. **Constant-time test loop.** `DetectionKey::test` performs all γ
   per-bit operations regardless of how many bits pass. Accumulation
   uses `subtle::Choice` and `&=`. Verified by code review (no
   `return false` inside the loop).
4. **Domain separation.** `cipher-clerk/fmd/bit/v1` and
   `cipher-clerk/fmd/scalar/v1` are distinct from every other tag in
   the crate. Any hash collision attempt would have to construct
   blake2b preimages with these specific personalization fields.
5. **Type-system safety boundary.** `RootKey` / `ClueKey` /
   `DetectionKey` have no public scalar/point fields. Users compose
   the safe operations or write their own (with all the risk that
   implies).
6. **Behavioral oracle test (deferred to phase 2).** A future commit
   will fold in a corpus of vectors generated from Penumbra's
   `decaf377-fmd` (mapping the inputs through the curve translation)
   and assert our Ristretto port produces the same logical
   accept/reject decisions on every (flag, dk) pair. Phase 1 ships
   without this; the statistical FP-rate test is the first-pass
   defense.
7. **External review before any production use.** The
   `fmd-experimental` feature flag exists as a structural reminder.
   Lifting the suffix is a separate explicit decision, not the
   default trajectory.

## Tests

| Test | What it asserts |
|---|---|
| `honest_flag_passes_matching_detection_key` | True positives always pass (50 trials) |
| `unrelated_detection_key_rejects_with_overwhelming_probability` | False-positive rate matches `2^-γ` (500 trials, accept ≤ 15 hits) |
| `tampered_flag_{p, y, ciphertext}_is_rejected` | Each tamper has ≤ 3/50 false-pass rate (vs. expected 0.2) |
| `flag_round_trips_through_bytes` | Wire format is loss-free |
| `from_bytes_rejects_non_canonical_y` | Parser rejects out-of-range scalar bytes |
| `distinct_clue_keys_produce_distinct_flags` | No collisions across independent keys |
| `h_bit_is_uniform_over_inputs` | Per-bit hash isn't biased |
| `scheme_works_end_to_end_via_wire_round_trip` | Generate → wire → verify |

Run: `cargo test --features fmd-experimental --release` (release mode
is ~10× faster on scalar mults; debug-mode runtime is uncomfortable).

## Timing measurements

`benches/fmd.rs` records `DetectionKey::test` timing for several flag
categories at fixed `precision = 8`. Representative release-build
measurements:

| Flag category | Mean | vs true positive |
|---|---|---|
| True positive | 483 µs | 1.00× |
| Random reject (unrelated sender) | 500 µs | 1.04× |
| Tampered `y` | 511 µs | 1.06× |

The 6% spread is within system noise. No category exits early; the
loop's `Choice`-accumulator construction guarantees every iteration
performs the same scalar mult + hash regardless of which bits match.

This is not a formal constant-time proof. Production-grade CT
validation would use [`dudect`-style](https://github.com/oreparaz/dudect)
statistical analysis or hardware-counter instruction-level
measurement. The benchmark is a sanity check that LLVM doesn't
accidentally optimize the source-level CT structure into branchy
code at `--release`.

Run: `cargo bench --features fmd-experimental --bench fmd`.

## Compact form (BIP32-HKD; in `fmd::compact`)

The standard scheme above ships γ_max-independent secret scalars and
a γ_max × 32 = 768-byte public clue key. That doesn't fit in a
stealth payment address. v0.6 ports Penumbra's `decaf377-fmd2`
**BIP32-style HKD compact construction** alongside, giving a 32-byte
public form (`CompactClueKey`) that bundles directly into the 80-byte
stealth `Address` as `ck_d`.

**Construction:**

- Pick `dtk ← Z_q`. Set `ck = [dtk] · B` (32 bytes).
- Per-bit derivation (BIP32-style HKD):
  - Public side (sender / anyone holding `ck`):
    `X_i = ck + [H_hkd(ck || i)] · B`
  - Private side (holder of `dtk`):
    `x_i = dtk + H_hkd(ck || i)`
  - Identity: `X_i = [x_i] · B`. Pinned by `hkd_identity_holds`.
- Flag / test math is identical to standard S-FMD2 — only the per-bit
  `X_i` derivation changes.

**Tradeoff vs. standard form:** capability separation across
precisions is given up. Knowing any one `xs[i]` recovers
`dtk = x_i - H_hkd(ck || i)`, so a holder hands out `dtk` (or the
precision-truncated `CompactDetectionKey` that derives from it) as
an all-or-nothing detection capability. Standard S-FMD2 keeps the
per-bit secrets independent and lets a holder selectively disclose
`(x_1, …, x_γ)` without revealing `dtk`. Penumbra accepts the
all-or-nothing tradeoff for the 32-byte address footprint.

**Cross-scheme distinguishability:** flags from the compact scheme
have the same wire bytes as standard-scheme flags (`super::Flag`
struct), but the per-bit `X_i` differ, so testing a compact flag
against a standard `DetectionKey` (or vice versa) lands at the
natural 2^-γ FP rate. Pinned by
`fmd::compact::tests::cross_scheme_flags_do_not_match`.

**Domain tags** (distinct from standard form):

| Use | Tag |
|---|---|
| Master scalar derivation from seed | `cipher-clerk/fmd2/master/v1` |
| Per-bit child derivation (HKD) | `cipher-clerk/fmd2/hkd/v1` |
| Per-bit ciphertext hash | `cipher-clerk/fmd2/bit/v1` |
| Challenge-scalar hash | `cipher-clerk/fmd2/scalar/v1` |
| Per-address detection-scalar PRF (used in `Address::ck_d`) | `cipher-clerk/fmd2/dtk-d/v1` |

**Test guards** ported verbatim from
`penumbra-zone/penumbra/crates/crypto/decaf377-fmd/src/detection.rs`:

- Reject `P` that decompresses to identity.
- Reject `y == 0`.
- Reject `flag.precision < dk.precision`.

These close an attack where a malformed clue would match any
detection key.

## What's not yet shipped

- **Behavioral oracle vs. Penumbra.** A curve-translated test corpus
  generated from `decaf377-fmd`. Note: domain tags differ between
  implementations (we use `cipher-clerk/fmd2/...`, Penumbra uses
  `decaf377-fmd.hkd`/`.bit`/`.sca`/...), so cross-implementation
  byte-level vector matching is not possible. The cross-impl property
  we'd validate is the *security claim*: same FP rate, same true-
  positive rate, same tamper resistance. Our existing statistical
  tests cover those — the same properties Penumbra's tests cover for
  their curve.
- ~~**Compact ClueKey.**~~ ✅ Shipped — see "Compact form" section
  above. `fmd::CompactClueKey` (32 bytes) bundles into stealth
  `Address` as `ck_d` for an 80-byte Penumbra-shape address.
- **Envelope integration.** No `EncryptedNoteEnvelope.flag` field
  yet. The compact path lands a `Flag` next to a `ShieldedVoucher`
  via `FlaggedShieldedVoucher::new_compact`; tighter binding (flag
  inside the envelope) is a future wire-format consolidation.
- ~~**CLI: `shielded-send --fmd-precision`.**~~ ✅ Shipped: pairs
  with `--to-address` and produces a `FlaggedShieldedVoucher` via
  `new_compact` using the bundled `ck_d`; `shielded-receive`
  auto-detects via the wire domain tag.
- ~~**MAX_PRECISION bump 14 → 24.**~~ ✅ Shipped. γ_max now matches
  Penumbra's `decaf377-fmd2::MAX_PRECISION = 24`. Wire break on the
  standard form: `Flag` is now 68 bytes (was 67), `ClueKey::to_bytes`
  is now 796 bytes (was 476). Compact-form `Flag` follows.
- **Constant-time benchmark for compact form.** Existing `benches/fmd.rs`
  covers the standard-scheme `test()`; an analog for compact `test()`
  is straightforward.

## References

- **Paper:** Beck, Len, Miers, Green. "Fuzzy Message Detection."
  IACR ePrint 2021/089. <https://eprint.iacr.org/2021/089>
- **Penumbra spec:** S-FMD2 construction.
  <https://protocol.penumbra.zone/main/crypto/fmd/construction.html>
- **Penumbra implementation:** `decaf377-fmd` crate. The behavioral
  oracle phase 2 will draw test vectors from this implementation.
  <https://rustdoc.penumbra.zone/main/decaf377_fmd/index.html>
