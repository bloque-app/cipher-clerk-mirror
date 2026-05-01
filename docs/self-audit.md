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

(none yet)

## 🟢 Findings

(none yet)

## Audit progress

- [ ] `crypto` (Pedersen commit, Schnorr-on-Ristretto, blake2b helpers)
- [ ] `merkle` (flat + SMT)
- [ ] `kernel` (apply_batch, signature verification, balance checks)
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
