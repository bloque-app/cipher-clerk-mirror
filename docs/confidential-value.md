# A confidential value model, on paper

D1 of `docs/viability-plan.md` keeps a seam, `ValueModel`, so a space
can choose amounts its operator cannot read. This page writes the
Zether-style instance against the seam as built (`docs/kernel-v2.md`),
to check the seam can carry it. It is **postponed**: nothing here is
implemented, and its requirements are listed at the end.

The model sits between "trust the operator" (`Value`, shipped) and the
private tier (notes, postponed in Phase 3). Balances are Pedersen
commitments that clients open and the operator does not; the operator
verifies proofs about what it cannot read. The graph stays visible.

## The instance

```rust
/// C = v·G + r·H on Ristretto255, compressed.
pub struct Committed([u8; 32]);

pub struct Proofs {
    entries: RangeProof,          // aggregated: every entry amount in [0, 2^64)
    balances: Vec<RangeProof>,    // one per net the event reduced, in the kernel's order
}

impl ValueModel for Committed {
    type Witness = Proofs;        // Codec: proof bytes, length-prefixed
    const ENCODED_LEN: usize = 32;
    fn zero() -> Self;            // the identity point
    fn add(&self, rhs: &Self) -> Option<Self>;   // point addition; always Some
    fn sub(&self, rhs: &Self) -> Option<Self>;   // point subtraction; always Some
    fn check_zero_sum(entries, w) -> Result<(), EventStatus>;
    fn check_non_negative(nets, w) -> Result<(), EventStatus>;
}
```

- **`check_zero_sum`** verifies `w.entries` against the entry
  commitments, then checks that each `(ledger, layer)` group's debit
  commitments sum to its credit commitments. The sum is homomorphic and
  needs no witness: the client picks blindings that cancel within each
  group. Without the range proofs, an entry committing to a negative
  amount would balance its group and drain an unflagged account, so
  they are not optional.
- **`add` and `sub`** are point operations and never fail:
  `OverflowsBalance` is unreachable. The range lives in the proofs, and
  a side's sum cannot wrap in practice (the group order is about
  2^252).
- **`check_non_negative`** walks the nets the kernel hands it. For one
  that is not `reduced` it does nothing: the net was non-negative after
  the event that last reduced it, and nothing since lowered it. For a
  reduced one it computes the net's commitment from the account's
  balance pairs and verifies the next proof in `w.balances` against
  it:
  - `Available = settled[N] − settled[R] − pending[R]`, where `N` is the
    account's normal side and `R` the other;
  - `Encumbered = encumbrance[N] − encumbrance[R]`.

  Both are linear in commitments, so each is one point the proof is
  about.
- **Statuses:** a proof that does not parse, or is missing, is
  `InvalidWitness`; a proof that parses but fails is
  `UnbalancedTransfer` or `BalanceMustNotBeNegative`.

## Checking the seam

Each place the kernel touches amounts, against this instance:

| Kernel touchpoint | What the model needs | The seam gives |
|---|---|---|
| zero-sum, once per event | the entries and their range proofs | `entries`, the witness |
| deltas | point addition and subtraction | `add`, `sub` |
| negativity, once per event | each reduced net's commitment and a proof for it | `Net` (the account's three pairs, its normal side, `reduced`), the witness |
| storage and logging | fixed-width values, an encodable witness | `ENCODED_LEN`, `Witness: Codec` |
| hosts | records and witnesses as bytes | `Codec` throughout |

Nothing in the kernel's signatures has to change. Two properties of the
kernel make the instance workable, and are worth keeping:

1. **`reduced` comes from the deltas, summed per entry.** A post
   releases a hold and settles the same amount in one entry, so it
   leaves `Available` where it was; the kernel reports it unreduced and
   the model asks for no proof.
2. **A reduction has its owner present.** A balance proof is made from
   the blindings behind the account's commitments, which only its owner
   tracks. Every entry that lowers a net is on the account's reducing
   side, and the authority rule makes such an entry need its owner. A
   post or void lowers no net: the hold was taken, and proven, when the
   pending was created by the debtor. So the party who can make a proof
   is always the party the event already needs. A payee who posts never
   needs the payer's blindings.

Without holds (F26) the second property would fail: checking each
layer on its own, a post that settles a pending debit lowers the
payer's Settled net while only the payee is present.

## What resuming it requires

- **Client range proofs:** Bulletproofs over Ristretto255, entry proofs
  aggregated per event; a proving library the clients can run.
- **Balance-blinding tracking:** each owner keeps the running blinding
  sum of every balance side of its accounts, across every entry that
  touched them.
- **Envelope delivery of blindings:** a credit's blinding reaches its
  recipient sealed to their viewing key (`viewing_keys` has the
  envelope); without it a payee cannot later prove what it may spend.
- **A negativity proof on the debtor's post-balance:** the client
  computes the reduced nets it will be asked about, in the kernel's
  order, before submitting.
- **The Ristretto precompile:** verification is curve arithmetic, which
  the kernel's host otherwise lacks; `pvm-precompile` already routes
  scalar multiplication to it.
- **The graph stays visible:** accounts, directions, layers and timing
  are public to the operator. Hiding them is the private tier's work
  (Phase 3).

Until then a space that wants amounts its operator cannot read has no
supported option; `Value` is the only model shipped.
