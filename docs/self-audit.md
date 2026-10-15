# Self-audit

> **Conclusion withdrawn.** This audit concluded that it found "no
> fundamental soundness flaws", and the v0.3 milestone in PLAN that a
> third party "could plausibly run `cipher-clerk` against real
> money". Both claims are withdrawn. The design and implementation
> review of 2026-10-15 found flaws this audit missed:
>
> - **F1** — the shielded-spend statement never tied a spent note's
>   owner to the spend key, so anyone who knew a note's plaintext,
>   its sender included, could spend it.
> - **F2** — the kernel never checked an entry's currency or code
>   against its account, so a debtor could convert one currency into
>   another at 1:1 with only their own signature.
> - **F3** — a nullifier was `H(spend key, rho)` with `rho` chosen by
>   the sender, so two notes could share one and only one of them
>   could be spent (Faerie Gold).
> - **F5** — the disclosure and settlement statements read no ledger
>   state (`transfer_existed::check` is empty), so even an external
>   proof of them proves nothing about the ledger.
>
> v0.1.1 fixes F2 in the kernel and adds interim fixes for F1 (the
> owner check) and F3 (nullifiers over the note commitment, distinct
> output `rho`, and a pool that refuses a commitment it already
> holds). F5 is not fixed. v0.1.2 fixes F26: posting a pending
> transfer skipped the negativity check on Settled, so a flagged
> account could be overdrawn; the kernel review below passed pending
> finalize as clean. [STATUS](../STATUS.md)
> lists the modules that are not for value. The findings below are
> kept as they were recorded, with later fixes noted.

Internal review of every privacy- or soundness-claiming module. The
five questions, applied per-module:

1. **Soundness invariants** — does every accept path require what it
   claims? Witness shape (length, range, canonicality)?
2. **Domain separation** — every `blake2b_*` call has a distinct
   pinned tag? Two distinct usages cannot collide on identical
   input bytes?
3. **Constant-time properties** — secret-dependent comparisons CT?
   Where is timing observable to a network adversary?
4. **Wire-format ambiguity** — can two distinct logical states
   produce the same canonical bytes? Length-prefixed parsers safe
   on 32-bit targets?
5. **Trusting trust** — what does each `verify_*` actually verify?
   Where does signature presence stand in for cryptographic check?

Severity:
- 🔴 fix-before-deploy (real soundness or correctness break)
- 🟡 worth-fixing (defense-in-depth, ergonomics, foot-gun avoidance)
- 🟢 informational (design choice or known limitation)

## 🔴 Findings

### #15 — `fmd::DetectionKey::test` missing identity-P / zero-y rejection

**Found:** 2026-05-01 (compact-vs-Penumbra audit, after v0.6 ship)
**Fixed:** 2026-05-01

The standard S-FMD2 detector accepted malformed flags that the
compact form already rejects. Penumbra's `decaf377-fmd::detection.rs`
references the OpenPrivacy `fuzzytags` advisory: `P = 0` or `y = 0`
allow a clue to match every detection key.

**The attack:** with `P = identity`, `[x_i] · P = 0` regardless of
the detection-key scalar `x_i`, so `Q = [y] · 0 + [m] · B = [m] · B`,
and the per-bit hash `H_1(P, [x_i]P, Q) = H_1(0, 0, [m]B)` becomes
identical for every detection key. A malicious sender picks `P = 0`,
then chooses ciphertext bits matching that single hash, producing a
clue that matches *every* detection key in the system. Same logic
for `y = 0` collapsing the Schnorr-like binding.

Honest senders essentially never produce these (`r`, `z` come from
wide reduction of 64 random bytes; collision probability ≈ 2⁻²⁵²).
The exposure is from an attacker crafting flag bytes directly.

The compact form at `src/fmd/compact.rs::CompactDetectionKey::test`
already had the guards, ported from Penumbra. The standard form was
not updated when the compact form added them.

**Fix:** added the two pre-loop guards to `DetectionKey::test`
(matching the compact form line-by-line):

```rust
if flag.y == Scalar::ZERO { return false; }
let Some(p_point) = flag.p.decompress() else { return false; };
if p_point.is_identity().into() { return false; }
```

Plus regression tests `zero_y_is_rejected` and `identity_p_is_rejected`
mirroring the compact form's tests.

### #1 — `disclosure::proof::transfer_amount_equals::DOMAIN` was stale at v1 while legacy bumped to v2

**Found:** 2026-05-01
**Fixed:** 2026-05-01 (commit pending)

Wire-format v2 of `transfer-amount-equals` (commit `0d4c833`) bumped
the legacy `DOMAIN_TX_AMT` to include `amount_commit` in the public
bytes. The matching `disclosure::proof::transfer_amount_equals::DOMAIN`
constant was left at v1 — the commit message claimed alignment but
didn't actually update both sides.

CLI `verify` routes through the new module's `public_bytes`. So:
- Legacy `prove_transfer_amount_equals` signs over v2 bytes.
- CLI `verify` reconstructs v1 bytes via the new module.
- Signature check fails: `verification FAILED: BadSignature`.

End-to-end repro before fix:
```
$ cipherclerk -p data prove transfer-amount-equals <tid> 50 -o proof.bin
$ cipherclerk -p data verify proof.bin --clerk <pk>
Error: verification FAILED: BadSignature
```

End-to-end after fix:
```
$ cipherclerk -p data verify proof.bin --clerk <pk>
verified transfer-amount-equals:
  transfer:   ...
  value:      50
  amount_commit: ...
```

**Why the wire-format determinism test didn't catch it:** the test at
`tests/wire_format_determinism.rs:396` pinned the wrong domain (v1)
matching the wrong constant — so it asserted the bug rather than the
intended behavior. Fixed both the constant and the test pin.

**Lesson:** wire-format pins should be cross-checked with end-to-end
flow tests. Domain-tag drift across a public/private boundary needs
both sides exercised in a single test, not pinned independently.

## 🟡 Findings

### #16 — `fmd::Flag::from_bytes` validates `y` canonical but lazy on `P` decompression

**Found:** 2026-05-01 (compact-vs-Penumbra audit)
**Status:** documented, intentional Penumbra-parity

`Flag::from_bytes` (and its compact-shared wire shape) validates `y`
via `Scalar::from_canonical_bytes` and `precision` via
`Precision::new`, but stores `P` as a raw `CompressedRistretto` —
decompression is checked lazily inside `test()`, which returns
`false` on failure. Penumbra's `decaf377-fmd::Clue` makes the same
choice: 68 raw bytes, validate at examine-time.

A malformed `P` cannot cause a match either way (test() returns
false). What's lost: `Flag` does not represent a "syntactically
valid" object — a caller that holds a parsed `Flag` and never calls
`test()` cannot rely on `P` being a valid Ristretto encoding.

**Status:** added a doc note to `Flag::to_bytes` documenting the
choice. Not fixed because Penumbra's choice is defensible: the cost
of decompress-on-parse is paid for every flag a scanner sees, but
only matching flags need the work in test(). Defense-in-depth would
say validate at parse, but parity with the published spec wins.

### #17 — `fmd::Precision::new(0)` rejected; Penumbra accepts it

**Found:** 2026-05-01 (compact-vs-Penumbra audit)
**Status:** documented, intentional divergence

Penumbra's `decaf377-fmd::Precision::new` accepts `bits = 0` (only
guard is `> MAX_PRECISION`); `Precision::default()` returns 0 — the
"every flag matches" case. We reject `bits = 0`.

Honest senders pick γ ≥ 1; a 0-bit clue has no defensible privacy
interpretation in our system (matches every detection key, becomes
a server-side broadcast vector). Documented as an intentional
footgun-avoidance divergence in the `Precision::new` doc comment.

### #12 — fmd: degenerate flag if RNG returns r=0

**Found:** 2026-05-01
**Status:** documented, no fix

`ClueKey::flag` calls `r.invert()` after deriving `r` from
`Scalar::from_bytes_mod_order_wide(rng_64_bytes)`. If r happens to be
zero (probability ~2⁻²⁵² with a CSPRNG), dalek's `invert()` returns 0
(documented as undefined behavior for zero, but in 4.1.x produces 0
in practice).

The resulting Flag has `y = (z - m) * 0 = 0`. On the verifier side,
`Q_recovered = y * P + m * G = 0 * 0 + m * G = m * G`, but the
sender's actual `Q = z * G ≠ m * G` (different scalar). Per-bit
hashes diverge → flag fails verification.

**Why this isn't exploitable:**
- Probability with a real CSPRNG: 2⁻²⁵². Astronomical.
- Even if hit (deterministic-RNG misuse), the resulting flag fails
  to verify — no false-positive boost.
- An attacker can't *cause* an honest sender to produce r=0 without
  controlling their RNG entropy source.

**Defensive option, not taken:** retry-loop on r==0. Not added
because (a) probability is negligible, (b) the loop would barely
exercise itself in practice, (c) failure mode is benign rejection,
not exploitation. Tracked here so a future maintainer porting to a
different curve (where invert(0) might actually panic) doesn't miss
the question.

### #14 — stealth: 16-byte diversifier truncation has 128-bit collision space

**Found:** 2026-05-01
**Status:** documented, by design

`DiversifierKey::diversify(index)` truncates a 32-byte blake2b output
to 16 bytes. The collision space is 2^128 — birthday-bound, two
random `(dk, i)` pairs collide with probability ~2^-64 across 2^32
distinct indices.

For a single-holder use case (one `dk`, indices in 0..2^32), this is
fine: the holder controls all indices and never reuses one.

For a multi-tenant deployment where addresses cross some shared
namespace, 2^128 is plenty (matches Penumbra's AES-128 choice,
which has the same 128-bit collision space).

**Recommendation:** if a future scenario needs more than 2^32 indices
per holder OR the namespace expands, expand the diversifier to 24
or 32 bytes. Wire-format break, not a security issue.

### #13 — fmd: per-index byte in `from_seed` wraps at MAX_PRECISION ≥ 256

**Found:** 2026-05-01
**Status:** documented, no fix at current MAX_PRECISION = 24
(raised from 14 in v0.6; still well below 256)

`RootKey::from_seed` uses `(i as u8).to_le_bytes()` as the per-index
domain byte for blake2b. With `MAX_PRECISION = 24`, indices 0-23 fit
in u8. If a future version raises MAX_PRECISION to 256, index 255 is
fine but index 256 wraps to 0 — collision with index 0's derivation,
producing TWO identical scalars in the root.

**Recommendation:** if MAX_PRECISION is ever raised above 255, the
per-index encoding must change to `(i as u16).to_le_bytes()` (or
similar). A const_assert at module scope would catch the regression
at compile time.

### #11 — notes::open accepted any spend_key without owner-binding check

**Found:** 2026-05-01
**Fixed:** 2026-05-01

`notes::open(note, spend_key, …)` derived a nullifier via
`note.nullifier(spend_key)` without first verifying that
`spend_key.public() == note.owner`. A library-level caller (host
code outside the CLI) could pass a mismatched `spend_key` and the
pool would accept the resulting nullifier (which is different from
the legitimate owner's nullifier).

**Attack scenario** (assumes the attacker has somehow obtained
`note.rho` and access to `pool_secret`):
1. Attacker crafts an arbitrary `spend_key` (any random scalar).
2. Calls `open(note, fake_spend_key, …, attacker_account)`.
3. `pool.contains_commitment` ✓ (real note is in the pool).
4. `note.nullifier(fake_spend_key)` produces a fresh nullifier
   that hasn't been seen before (different from what the legit
   owner would derive).
5. `pool.spend(fake_nullifier)` accepts.
6. Kernel transfer debits `shielded_pool`, credits
   `attacker_account` for `note.value`.
7. Legit holder later tries to spend → their nullifier is also
   unseen → pool accepts → kernel transfer attempts to debit
   shielded_pool → `BalanceMustNotBeNegative` (assuming flagged) →
   legit spend rejected. Attacker's spend already committed.

**Severity:** 🟡 — only exploitable by a privileged caller. The CLI
shells through to `open` only after looking up the holder's secret
key from `state.secrets[note.owner]`, so the CLI path is safe. But
a library caller writing their own host code (a future VOS actor,
say) could trip this.

**Fix:** one-line check before nullifier derivation:
```rust
if spend_key.public() != note.owner {
    return Err(NotePoolError::InvalidProof);
}
```

**Missed:** the same rule was absent from `notes::proof::check`, the
statement a spend circuit would prove (review finding F1). v0.1.1
adds it there.

The `pool_secret` privilege requirement scoped the attack to
clerk-operator-level threats, but defense-in-depth at the library
boundary is cheap and right.

**Discovery method:** notes module audit. Walked through "what does
each accept-path actually verify" for every `verify_*` and the
seal/open functions. Noticed that nullifier derivation didn't bind
to owner.

### #10 — settlement: `sum_commits` permits non-canonical net_flow bytes

**Found:** 2026-05-01
**Status:** documented, by design

`settlement::sum_commits(a, b)` decompresses each `Amount.0`
permissively:

```rust
let pa = a.to_point().unwrap_or_else(RistrettoPoint::identity);
let pb = b.to_point().unwrap_or_else(RistrettoPoint::identity);
Amount::from_point(&(pa + pb))
```

A non-canonical 32-byte net_flow value decompresses to None and gets
silently treated as the identity point. This means a maliciously-
crafted claim with bogus bytes that doesn't represent any real
Pedersen commitment is interpreted as "zero" for the cancellation
check.

**Attack analysis:**
- Honest A vs. malicious B with bogus bytes: A's real point + identity
  ≠ identity → `NetFlowDoesNotCancel`. Honest party protected.
- Both malicious with bogus bytes: identity + identity = identity →
  reconcile passes. But the semantic outcome ("both sides agreed to
  zero net flow") is a self-consistent claim — a chain settlement
  layer reading this would credit both with "no obligation." Both
  parties cooperated to lie about having no business; the lie is
  internally consistent.

**Why it's by design:** the cryptographic primitive's contract is
"these two byte strings sum to identity in the group." Permissive on
encoding is consistent. Strict byte-level checks are a settlement-
layer concern (the chain-bound consumer can add `.to_point()
.ok_or(InvalidNetFlow)?` if they need it).

**Recommendation for downstream:** chain settlement code consuming
`reconcile`'s OK should additionally verify `net_flow.to_point()` is
`Some` for both claims, OR verify that `net_flow_a.0 ==
-net_flow_b.0` at the byte level (which excludes the bogus-bogus
case).

### #8 — voucher: no `issuer` field in wire format; receivers track via context

**Found:** 2026-05-01
**Status:** documented, by design

`Voucher` and `ShieldedVoucher` don't carry an issuer pubkey field.
Verification requires the receiver to know which clerk's key to
verify against, supplied as a parameter to `verify_signature`,
`verify_against`, `verify_with_envelope`, and `scan`. CLI's
`cross-receive` takes `--from-clerk <hex>` explicitly.

**Why this is fine:** cross-clerk vouchers ride context-bound
channels; the receiver always knows which sender they're expecting.
Embedding the issuer in the wire format would be redundant for
known-pair flows and would slightly leak issuer identity in
public-archival scenarios.

**Why a future change might add it:** for "voucher dropped on a
chain" use cases where multiple senders post to a shared inbox, the
receiver scans without knowing the sender in advance. Today this
isn't supported by the wire format. `voucher::proof::Public.issuer`
already includes the field — a future wire bump could lift it from
proof-public to wire-format-direct.

### #9 — voucher: library-side verify methods don't dispatch on `proof.mode`

**Found:** 2026-05-01
**Status:** documented, by design

`Voucher::verify_signature` and friends check the OUTER
`self.signature` over the canonical wire payload. They do NOT inspect
or verify `self.proof.mode`. For `Mode::Signature`, the inner
proof's signature verification is a separate `proof::signature::
verify` call against `voucher::proof::public_bytes`. For
`Mode::External`, dispatch is the caller's responsibility (route to
their privacy-runtime verifier).

CLI's `cross-receive` and `shielded-receive` do dispatch correctly
(commit `f169a7c`). Library users who only call `verify_signature`
and skip the inner-proof verify are accepting the outer signature as
the entire trust check — fine when issuer is trusted, weaker than
the inner-proof construction's intent.

Documented in `docs/src/reference/proofs.md`. Worth re-emphasizing in
`docs/voucher` if/when a `voucher` doc lands.

### #6 — viewing_keys: AEAD key/nonce derivation share the ENVELOPE_DOMAIN tag

**Found:** 2026-05-01
**Fixed:** v0.1.1 — the key derives under `cipher-clerk/envelope-key/v3`
and the nonce under `cipher-clerk/envelope-nonce/v3`; v2 envelopes no
longer open.

`derive_aead_key(shared, e_pk)` and `derive_aead_nonce(e_pk)` both
hash under `ENVELOPE_DOMAIN = b"cipher-clerk/envelope/v2"`,
distinguishing themselves only by the structural difference of the
input parts:

```rust
fn derive_aead_key(shared, e_pk)  → blake2b_256(D, [shared, e_pk])
fn derive_aead_nonce(e_pk)        → blake2b_256(D, [b"nonce", e_pk])
```

Stylistically, two distinct derivations from the same domain tag
relying on input shape for separation is a code smell. In practice
safe:

- The two hash inputs have different total byte lengths (64 vs 37),
  and blake2b internalizes length so the states differ.
- A collision between `H(D || shared32 || epk32)` and
  `H(D || "nonce"5 || epk32)` would require finding 32-byte
  `shared` whose first 5 bytes are `"nonce"` AND whose remaining
  bytes hash collide with the no-shared-prefix variant — preimage-
  resistance covers it.

**Cleaner alternative** for future hardening: separate domains
(`cipher-clerk/envelope/key/v2` and `cipher-clerk/envelope/nonce/v2`).
Wire-format break (every existing envelope ciphertext / nonce
changes), so deferred. Tracked here so a future maintainer doesn't
miss the question.

### #7 — viewing_keys: OutgoingViewingKey is currently dead code

**Found:** 2026-05-01
**Status:** documented, by design

`OutgoingViewingKey` and the `ovk` half of `FullViewingKey` are
derived but unused — nothing in the codebase produces or consumes an
"outgoing-tagged" envelope. The crypto exists for a future
expansion (Zcash-style outgoing-side scanning); today's audit handoff
via `FullViewingKey` only exercises the `ivk` half.

**Implication:** auditors who receive an `fvk` cannot scan
*outgoing* shielded vouchers (notes the holder *sent*) — only
incoming. Documented explicitly in `STATUS.md` and the
`account audit-export` CLI help text. Not a bug.

**To unlock:** a future commit adds `EncryptedNoteEnvelope::seal_outgoing`
that produces ovk-tagged envelopes alongside the ivk-tagged ones,
plus matching scan helpers using the `ovk`. Then `FullViewingKey` is
fully audit-functional.

### #5 — Misleading `TimestampMustBeZero` error code for IMPORTED-needs-nonzero

**Found:** 2026-05-01
**Fixed:** 2026-05-01

`apply_one` and `apply_pending_finalize` both contained:
```rust
if imported && event.timestamp == 0 {
    return EventStatus::TimestampMustBeZero;
}
```

The condition is "IMPORTED transfer must have nonzero timestamp" but
the error code says the OPPOSITE. A user debugging would set the
timestamp to zero (matching what the error code implies) and the
transfer would still fail.

**Fix:** new error variant `EventStatus::ImportedTimestampMustBeNonzero
= 122` (slot was open). Both call sites updated.

**Severity:** 🟡 — not a soundness issue (the transfer is rejected
either way), but a documentation/UX foot-gun. A real deployment's
support team would chase phantom bugs from this.

**Discovery method:** kernel module audit, reading `apply_one` and
`apply_pending_finalize` line by line for branches that return
EventStatus values. Cross-referenced against the EventStatus enum's
documented meaning.

### #2 — Two `mini-clerk/...` legacy domain tags survived the rename

**Found:** 2026-05-01
**Fixed:** 2026-05-01

`crypto/sig.rs` had `SCHNORR_DOMAIN: &[u8] = b"mini-clerk/schnorr/v1"`.
`crypto/commit.rs` had `pedersen_h()` derived from the domain
`b"mini-clerk/pedersen/H/v1"`. Both should be `cipher-clerk/...`
matching every other tag in the codebase.

**Implications:**
- Soundness: not broken. Tags are unique within the project.
- Wholesale-rename hygiene: signals incomplete sweep when the
  project was renamed `mini-clerk` → `cipher-clerk`.
- Forward interop risk: a hypothetical future "mini-clerk" project
  could accidentally validate / fail-to-validate against our
  signatures or commitments because we share its prefix.

**Fix:** rename to `cipher-clerk/schnorr/v1` and
`cipher-clerk/pedersen/H/v1`. This is a wire-format break — every
existing signature byte and every existing Pedersen commit byte
changes. Acceptable because cipher-clerk hasn't published yet.

**Bonus sweep:** the docs
`docs/src/reference/privacy-flows.md`, `docs/src/reference/zkvm-integration.md`) had 19+ prose
references to "mini-clerk." Renamed to "cipher-clerk" via sed.

**Discovery method:** enumerated every `b"cipher-clerk/..."` and
`b"mini-clerk/..."` literal in the codebase as part of the audit's
domain-separation pass.

## 🟢 Findings

### #4 — Flat `merkle_root`: odd-leaf duplication (CVE-2012-2459 family)

**Found:** 2026-05-01
**Status:** documented, no fix needed for current usage

`merkle_root([a, b, c])` and `merkle_root([a, b, c, c])` produce the
same root because of how odd-length levels are handled:
```rust
let b = if chunk.len() == 2 { &chunk[1] } else { &chunk[0] };
```

The famous Bitcoin CVE-2012-2459 attack: an adversary submits a
duplicated transaction list with the same merkle root, causing the
verifier to accept a different "real" set of items.

**Why current cipher-clerk usage is safe:**

- `MemLedger::root()` sorts leaves before calling `merkle_root`. With
  sorted distinct leaves, an attacker cannot insert a duplicate
  without it sorting next to its origin (and the adversary doesn't
  control the kernel-side leaf set anyway — it's the merkle of
  rkyv-archived account/transfer records).
- `NotePool::anchor()` uses insertion-order commitments. An attacker
  cannot make two different commitments hash to the same leaf
  (collision-resistance of blake2b at the leaf-hash step), so they
  cannot exploit the duplicate-padding without literally inserting
  the same commitment twice — which is just a duplicate insertion,
  not a Merkle confusion.
- `notes::proof::check`'s `anchor_witness.verify` recomputes a root
  from a leaf + path. To forge a witness against an honest anchor an
  attacker needs a blake2b preimage; CVE-2012-2459 doesn't help.
- Domain separation between `MERKLE_LEAF` and `MERKLE_NODE` tags
  prevents the trivial "leaf == anchor" attack when the tree has
  exactly one element (the special case `leaves.len() == 1` returns
  the leaf directly, but that's a 32-byte leaf hash rather than a
  node hash, so an attacker can't substitute a leaf-of-anchor in a
  larger-tree context).

**When this finding would matter:**

- A future caller using `merkle_root` to commit to *attacker-supplied*
  leaf data (e.g., a transaction list in a block) would need to add
  defense-in-depth: include the leaf count in the root, or use the
  SparseMerkleTree variant which doesn't have this issue.

**No code change.** Recommendation: future callers committing to
attacker-influenced leaves should encode the leaf count alongside
the root, or migrate to the SparseMerkleTree shape.

### #3 — `blake2b_256/512` API doesn't enforce unambiguous part separation

**Found:** 2026-05-01
**Status:** documented, no fix

`blake2b_*(domain, parts)` concatenates domain bytes followed by each
part with no separator or length prefix between parts. So
`blake2b_256(D, &[a, b])` produces the same digest as
`blake2b_256(D, &[ab, ""])` — the boundary between `a` and `b` is
invisible.

**Why the current callers are safe:**
- Every existing call uses one of two patterns:
  1. **All fixed-length parts** (e.g. `H_bit(P, R, Q)` with three
     32-byte CompressedRistretto inputs). Boundaries are implicit
     in the fixed lengths.
  2. **Fixed-length parts followed by ONE variable-length part at the
     end** (e.g. Schnorr `H(SCHNORR_DOMAIN, [r_32, pk_32, msg_var])`).
     A length-extension-style attack would require finding two
     distinct `(r_32, pk_32, msg)` triples that hash equally, which
     blake2b's collision resistance prevents.

**Why a future caller could trip up:**
- Two variable-length parts in the middle of a call would create
  ambiguity. E.g. `H(D, [user_input1, fixed_separator, user_input2])`
  where `user_input1 = "AX"` and `user_input2 = "Y"` collides with
  `user_input1 = "A"` and `user_input2 = "XY"` (with appropriate
  surrounding bytes).

**Recommendation:** when adding new `blake2b_*` callers, use
fixed-length-or-tail-variable patterns, or length-prefix the parts
explicitly. Don't change the helper API itself — that would break
every existing hash output (signatures, commits, Merkle roots,
nullifiers, FMD bits, FMD scalars, …) for no soundness gain over
the current invariant.

A future safer-by-construction helper could be added alongside
(`blake2b_256_lp(domain, parts)` with per-part length prefixes) for
new callers. Not done — tracked here for awareness.

## Audit progress

- [x] `crypto` (Pedersen commit, Schnorr-on-Ristretto, blake2b helpers)
- [x] `merkle` (flat + SMT) — finding #4 documented
- [x] `kernel` (apply_batch, signature verification, balance checks) — finding #5 surfaced + fixed; signing path / linked-chain rollback / void mirror / pending finalize / closure check all reviewed clean
- [x] `viewing_keys` (ivk/ovk/fvk derivation, ECDH envelopes, AEAD) — findings #6, #7 documented; ECDH/AEAD/CT/from_bytes paths reviewed clean
- [x] `voucher` (cross-clerk wire format) — findings #8, #9 documented; from_bytes parser overflow-safe; verify_with_envelope binding check protects against substitution attacks; signature-first order ensures fail-fast
- [x] `disclosure` — finding #1 surfaced + fixed; legacy prove_/verify_ helpers reviewed clean (header-equality check is defensive but redundant with signature check; signed bytes match documented layout)
- [x] `settlement` (per-peer net-flow + bilateral reconcile) — finding #10 documented; signing payload, claimant-clerk self-binding, peer-pairing in reconcile, multi-peer aggregation all reviewed clean
- [x] `notes` (commitment, nullifier, NotePool, seal/open, anchor history) — finding #11 surfaced + fixed; commitment+nullifier preimage-resistance reviewed clean; seal_many overflow-safe; pool's O(N²) anchor recompute documented in PLAN as performance concern (not soundness)
- [x] `proof` (envelope, signature mode) — small wrapper around `crypto::sign/verify_signature`; mode/length checks before sig parsing; reviewed clean
- [x] `fmd` (S-FMD2 + compact BIP32-HKD port to Ristretto255) —
      findings #12 (r=0 degenerate flag), #13 (per-index byte wrap
      at MAX_PRECISION ≥ 256), #15 (standard test() missing identity-P
      / zero-y guards — fixed), #16 (lazy P validation in
      Flag::from_bytes — intentional Penumbra-parity, documented),
      #17 (Precision::new(0) rejection — intentional divergence,
      documented). Compact construction audited line-by-line against
      Penumbra's `decaf377-fmd2`: HKD identity holds, hash inputs in
      same order, output sizes correct, bit extraction identical
      (`h[0] & 1`), constant-time loop stricter than Penumbra
      (no early exit), ck_d binding is PRF-on-(ivk, d) shape-equivalent
      to Penumbra's keyed-Blake2b. MAX_PRECISION=24 parity. CT loop
      in `test()` verified by benchmarks; FlaggedShieldedVoucher
      parser overflow-safe via checked_add + try_from.
- [x] cross-cutting: parser overflow safety, panic surfaces in
      `verify_*` paths, RNG usage — reviewed across modules; voucher's bounded-stream parsers (`read_u64_as_usize` via `usize::try_from`, `checked_add`) are the canonical safe pattern; settlement / disclosure / fmd parsers use exact-length checks; no `unwrap` on user-input paths in privacy-sensitive code
- [x] `stealth` (Ristretto-native diversifier scheme) — finding #14
      documented; `diversify` + hash-to-group + Address::new construction
      reviewed against the published Penumbra spec; ECDH round-trip math
      verified; sender_ecdh + seal_note_to_address tested end-to-end via
      open_note (decryption is diversifier-independent as designed)

## Methodology

For each module, the auditor (1) reads the source top-to-bottom,
(2) walks the five questions, (3) tries to construct a witness for
any vulnerability suspected, (4) writes a finding (or a positive
"reviewed clean" entry) before moving on.

The fixes ride as separate commits; this doc grows as findings
accumulate.

## Conclusion

All 10 modules reviewed. 13 findings logged:

| Severity | Count | Resolution |
|---|---|---|
| 🔴 | 1 | Fixed (#1: disclosure transfer-amount-equals domain mismatch — was breaking CLI verify of legacy files end-to-end) |
| 🟡 | 4 | Fixed: #2 (mini-clerk legacy domain rename), #5 (TimestampMustBeZero error reuse), #11 (notes::open spend_key↔owner check) — all surfaced fixable issues. #6 (AEAD key/nonce share ENVELOPE_DOMAIN) was deferred as a wire break and is fixed in v0.1.1. |
| 🟢 | 8 | Documented as design choices or recommendations for future callers (#3, #4, #7, #8, #9, #10, #12, #13) |

This audit reported no fundamental soundness flaws. **That conclusion
is withdrawn:** the design and implementation review of 2026-10-15
found F1, F2, F3 and F5, summarised at the top of this document. The
findings above were split between (a) actual bugs (3 fixed, 1
deferred), (b) UX/error-clarity issues (1 fixed), and (c)
documented-design-choice clarity notes that surface gotchas for
future callers.

**Lifting `fmd-experimental` consideration:** the FMD module surfaced
two 🟢-level findings (#12 r=0 degenerate, #13 per-index byte wrap),
both informational with clear recommendations. The scheme port,
constant-time loop, and wire format are reviewed clean. Lifting the
`experimental` suffix is justified once a real consumer (the planned
VOS actor in a sibling repo) exercises the API end-to-end and
nothing surfaces in production-shape testing.

**Recommended pre-publication checklist** (in order):
1. ✅ Self-audit complete — this doc. It missed F1–F3 and F5.
2. All 🔴 findings fixed. This audit's one was; the review's F5 is
   open, and F1 and F3 have interim fixes only.
3. ✅ All in-scope 🟡 findings fixed (3 of 4; one deferred with
   rationale).
4. First real-world consumer (VOS actor) exercises the API.
5. Lift `fmd-experimental` based on (4)'s findings.
6. Bump version, regenerate test fixtures, `cargo publish`.
