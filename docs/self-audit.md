# Self-audit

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

**Bonus sweep:** the docs (`docs/privacy-levels.md`,
`docs/privacy-flows.md`, `docs/zkvm-integration.md`) had 19+ prose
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
- [ ] `viewing_keys` (ivk/ovk/fvk derivation, ECDH envelopes, AEAD)
- [ ] `voucher` (cross-clerk wire format)
- [x] `disclosure` — finding #1 surfaced + fixed; deeper review still pending
- [ ] `settlement` (per-peer net-flow + bilateral reconcile)
- [ ] `notes` (commitment, nullifier, NotePool, seal/open, anchor history)
- [ ] `proof` (envelope, signature mode)
- [ ] `fmd` (S-FMD2 port to Ristretto255)
- [ ] cross-cutting: parser overflow safety, panic surfaces in
      `verify_*` paths, RNG usage

## Methodology

For each module, the auditor (1) reads the source top-to-bottom,
(2) walks the five questions, (3) tries to construct a witness for
any vulnerability suspected, (4) writes a finding (or a positive
"reviewed clean" entry) before moving on.

The fixes ride as separate commits; this doc grows as findings
accumulate. When all modules are reviewed and remaining 🔴/🟡 items
are addressed, lifting `fmd-experimental` becomes consideration-
worthy.
