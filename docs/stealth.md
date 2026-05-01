# Stealth addresses

> **EXPERIMENTAL.** Phase 1. Behind the `stealth-experimental` cargo
> feature. The scheme is a port of Penumbra's diversifier-based
> stealth-address construction onto Ristretto255. The math is
> published; the curve substitution preserves the security argument
> because both groups are prime-order. The Rust port has **not** been
> externally audited. Do not deploy with real value until reviewed.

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

Phase 1 ships **types and derivation only**. No envelope integration
yet. Phase 2 wires `Address` into a stealth-tagged variant of
`EncryptedNoteEnvelope` that uses `B_d` as the ephemeral basepoint.

The module (`cipher_clerk::stealth`) exposes:

| Type | Purpose |
|---|---|
| `Diversifier` | Public 16-byte handle that distinguishes one stealth address from another. |
| `DiversifierKey` | 32-byte symmetric secret. Holder uses this to deterministically derive diversifiers from indices. Drop zeroizes. |
| `Address` | `(d, pk_d)` payment address. 48-byte wire encoding. |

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
Address = d (16 bytes) || pk_d (32 bytes) = 48 bytes
```

Phase 2 extends to `(d, pk_d, ck_d)` where `ck_d` is an FMD clue
key bound to the same diversifier (80 bytes total, matching Penumbra).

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

Same rules as the FMD port (recorded in `docs/fmd.md`):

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

## What's not in phase 1

- **Envelope integration.** No stealth-tagged
  `EncryptedNoteEnvelope` yet. Phase 2 adds:
  - `seal_to_address(address, value, blinding) -> envelope` using
    `B_d` as the ephemeral basepoint.
  - The recipient's `open_note(ivk)` already works for stealth-
    sealed envelopes (decryption is diversifier-independent), so the
    receive path doesn't change.
- **CLI integration.** `cipherclerk account stealth-address
  --index <i>` and `cipherclerk shielded-send --to-address
  <addr-bech>` land in phase 3 alongside envelope integration.
- ~~**Bech32m encoding.**~~ ✅ Shipped: `Address::to_bech32` /
  `from_bech32` with HRP `cclerk` (encoded strings start with
  `cclerk1...`). Bech32m's checksum catches single-character
  typos.
- **`ck_d` (clue-key-per-address).** Each address could carry its
  own FMD clue key, letting the holder hand out per-address detection
  keys. Phase 2 extends `Address` to include it.

## References

- **Penumbra spec, addresses & keys:**
  <https://protocol.penumbra.zone/main/addresses_keys/addresses.html>
- **Penumbra spec, viewing keys:**
  <https://protocol.penumbra.zone/main/addresses_keys/viewing_keys.html>
- **Underlying Decaf377 group operations** (the source curve we
  ported away from): <https://github.com/penumbra-zone/decaf377>
