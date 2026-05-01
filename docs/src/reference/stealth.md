# Stealth addresses

> **EXPERIMENTAL.** Behind the `stealth-experimental` cargo feature.
> The scheme is a port of Penumbra's diversifier-based stealth-address
> construction onto Ristretto255. The math is published; the curve
> substitution preserves the security argument because both groups are
> prime-order. The Rust port has **not** been externally audited. Do
> not deploy with real value until reviewed.

## What stealth addresses give you

A single account holder publishes many *unlinkable* payment
addresses derived from one [`FullViewingKey`](../src/viewing_keys.rs).
An observer cannot tell whether two addresses share the same holder
without the FVK. Combined with [FMD](fmd.md) for metadata privacy,
this completes the L3 privacy ladder:

| Layer | What's hidden | Component |
|---|---|---|
| L1 | Amounts | Pedersen commits + `viewing_keys` |
| L2 | Graph (sender ↔ recipient relationship) | `notes` + nullifiers |
| L3 metadata | Whether *anything* happened for an account | `fmd-experimental` |
| L3 payee | Which address belongs to which holder | `stealth-experimental` (this module) |

## What's in scope

The full payee-anonymity surface is shipped: types, derivation,
envelope integration via `seal_note_to_address`, Bech32m encoding,
and CLI subcommands. The only deferred extension is per-address
`ck_d` (FMD-clue bundling into a Penumbra-shape 80-byte address),
which is gated on a compact 32-byte `ClueKey` design first.

The module (`cipher_clerk::stealth`) exposes:

| Type | Purpose |
|---|---|
| `Diversifier` | Public 16-byte handle that distinguishes one stealth address from another. |
| `DiversifierKey` | 32-byte symmetric secret. Holder uses this to deterministically derive diversifiers from indices. Drop zeroizes. |
| `Address` | `(d, pk_d, ck_d)` payment address. **80-byte** wire encoding (matches Penumbra's payment-address shape); Bech32m human form `cclerk1...` via `to_bech32` / `from_bech32`. |

Operations:

```rust
use cipher_clerk::stealth::{Address, DiversifierKey};
use cipher_clerk::viewing_keys::SpendKey;

let sk = SpendKey::generate();
let ivk = sk.incoming_viewing_key();
let dk = DiversifierKey::derive_from_ivk(&ivk);

// Holder publishes one address per "channel."
let addr_alice = Address::new(&ivk, &dk, /*index=*/ 0);
let addr_bob   = Address::new(&ivk, &dk, /*index=*/ 1);

// addr_alice and addr_bob are unlinkable without ivk.
let bytes = addr_alice.to_bytes();  // 48 bytes
```

## Construction

Direct port of Penumbra's diversifier scheme. Both groups are
prime-order; the proof only uses prime-order properties, so the
curve substitution is a parameterization.

### Diversifier derivation

Given a `DiversifierKey` `dk` (32 bytes) and an index `i: u32`:

```text
d ← blake2b_256(b"cipher-clerk/stealth/diversify/v1", [dk_bytes, i_le_4])[..16]
```

`d` is 16 bytes. Two distinct (`dk`, `i`) pairs produce different
diversifiers (collision-resistance of blake2b). An observer with `d`
but not `dk` cannot recover `i` (preimage resistance).

Penumbra uses AES-128 for this step instead of blake2b-256 truncated
to 16 bytes. Same security claim (PRF on `(dk, i)`); we use blake2b
to avoid pulling in an AES dep. Behavioral compatibility with
Penumbra's wire is NOT a goal of this port.

### Diversified basepoint

Given a diversifier `d`:

```text
B_d ← RistrettoPoint::from_uniform_bytes(
        blake2b_512(b"cipher-clerk/stealth/basepoint/v1", d))
```

`from_uniform_bytes` is dalek's standard hash-to-group map. Output
is uniform over the prime-order group. Anyone with `d` can compute
`B_d` — public function.

### Transmission key

Given an `IncomingViewingKey` `ivk` and a diversifier `d`:

```text
pk_d = ivk.scalar * B_d
```

`pk_d` is a Ristretto point (32-byte compressed encoding). Bound
to both `ivk` and `B_d`. Two `pk_d` values from different `d` look
random to anyone without `ivk`.

### Address shape

```text
Address = d (16 bytes) || pk_d (32 bytes) || ck_d (32 bytes) = 80 bytes
```

Matches Penumbra's payment-address layout. `ck_d` is the per-address
compact FMD clue key (`fmd::CompactClueKey`). Bech32m HRP is `cclerk`
— encoded strings start with `cclerk1...` and are ~141 chars.

**`ck_d` derivation:**

```text
dtk_d = scalar_from_wide(blake2b_512(
          b"cipher-clerk/fmd2/dtk-d/v1",
          [ivk.to_bytes(), d.0]))
ck_d  = [dtk_d] · B
```

Bound to both `ivk` and `d`. Different diversifiers from the same
holder produce unlinkable `ck_d` values (PRF on `(ivk, d)`); same
ivk + same d is reproducible by the holder, which is how the receiver
recovers detection capability for a specific address.

**Receiver path:** `IncomingViewingKey::compact_fmd_secret(d)` runs
the same derivation and returns a `fmd::CompactSecretKey` from which
the holder builds a `fmd::CompactDetectionKey` at any precision
γ ∈ 1..=24. Capability handoff (handing `dtk_d` to a remote scanner)
gives detection authority for ONE address — no leak to other
addresses, no leak of `ivk`.

### Sender ECDH

Given an `Address` `(d, pk_d)`:

```text
1. r ← Z_q (random)
2. B_d ← d.basepoint()                  // public; sender derives locally
3. epk ← r * B_d                         // ephemeral pub on diversified basepoint
4. shared ← r * pk_d                     // ECDH-style shared secret
5. emit (epk, AEAD(KDF(shared), plaintext))
```

### Recipient ECDH

```text
shared = ivk.scalar * epk
       = ivk * (r * B_d)
       = r * (ivk * B_d)
       = r * pk_d
```

The recipient's computation is INDEPENDENT of `B_d`. They scan every
incoming envelope with a single `ivk` regardless of which address
the sender targeted. This is the load-bearing scaling property —
why stealth addresses scale (one scan per recipient regardless of
address count).

## Unlinkability argument

Two addresses `(d_1, pk_d_1)` and `(d_2, pk_d_2)` from the same
holder:

- `d_1, d_2` are uniform pseudorandom outputs of blake2b-256 truncated
  on `(dk, i_1)` and `(dk, i_2)`. Without `dk`, an observer cannot
  tell they came from the same holder. (PRF security of blake2b.)
- `pk_d_i = ivk * B_d_i`. For uniformly random `B_d_i` (which is
  what hash-to-group produces) and any fixed `ivk`, the products
  `pk_d_i` look uniform over the group. Without `ivk`, an observer
  cannot link two `pk_d` values to a common `ivk`. (DDH-like
  argument over Ristretto255.)

A holder who reveals `dk` to an auditor reveals all their addresses
— `dk` is the linking secret. They can selectively disclose by
giving out specific `(d, index)` pairs without revealing `dk`.

## Implementation discipline

Same rules as the FMD port (recorded in `docs/src/reference/fmd.md`):

1. **Match the published spec line by line.** Every step in this
   doc corresponds to a specific block in `src/stealth.rs`.
   Reviewers read paper-and-code in lockstep.
2. **Use vetted primitives.** Curve arithmetic via
   `curve25519-dalek`; hashes via `blake2`. No FFI, no inline
   assembly, no hand-rolled scalar arithmetic.
3. **Domain separation.** All hashes use distinct
   `cipher-clerk/stealth/...` personalization tags, disjoint from
   every other tag in the crate.
4. **Type-system safety boundary.** `DiversifierKey`, `Address` have
   no public scalar/point fields (apart from the 16-byte
   `Diversifier(pub [u8; 16])` which is public-by-design). Users
   compose safe operations or write their own (with the
   corresponding risk).
5. **External review before lifting `experimental`.** The
   `stealth-experimental` feature flag stays as a structural
   reminder until reviewed.

## What's shipped

- ✅ **Phase 1: types and derivation.** `Diversifier`,
  `DiversifierKey`, `Address`, `dk` derivation from `ivk`,
  `diversify(index)`, `Diversifier::basepoint()`, `Address::new`.
- ✅ **Phase 2: envelope integration.**
  `EncryptedNoteEnvelope::seal_note_to_address` uses `B_d` as the
  ephemeral basepoint; recipient's `open_note(ivk)` is unchanged
  because ECDH collapses to `r * pk_d` regardless of basepoint
  (one scan per recipient regardless of address count).
- ✅ **Phase 3: human encoding + CLI.**
  `Address::{to_bech32, from_bech32}` with HRP `cclerk`. Bech32m's
  checksum catches single-character typos. CLI: `cipherclerk account
  stealth-address <name> --index <i>` to publish; `cipherclerk
  shielded-send --to-address <cclerk1...>` to spend toward.
- ✅ **v0.6: ck_d bundling (80-byte Penumbra-shape Address).**
  `Address` carries `ck_d` (`fmd::CompactClueKey`) derived from
  `(ivk, d)` via `cipher-clerk/fmd2/dtk-d/v1`. Receiver recovers
  detection capability via `IncomingViewingKey::compact_fmd_secret`.
  Library helper for ck_d-bundled flagging:
  `FlaggedShieldedVoucher::new_compact / matches_compact`.

## Follow-ups

- ✅ **CLI: `shielded-send --fmd-precision <γ>`.** Shipped. Wraps
  the voucher in `FlaggedShieldedVoucher::new_compact` using the
  bundled `ck_d`. `shielded-receive` auto-detects the flagged form
  via the wire domain tag.
- ✅ **CLI: `account fmd-detection-key --address <bech>`.** Shipped.
  Hands out per-address compact-form detection capability without
  revealing `ivk`. `fmd-prefilter` auto-detects the form via wire
  domain tag.

## References

- **Penumbra spec, addresses & keys:**
  <https://protocol.penumbra.zone/main/addresses_keys/addresses.html>
- **Penumbra spec, viewing keys:**
  <https://protocol.penumbra.zone/main/addresses_keys/viewing_keys.html>
- **Underlying Decaf377 group operations** (the source curve we
  ported away from): <https://github.com/penumbra-zone/decaf377>
