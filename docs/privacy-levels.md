# Privacy levels — a flexible toolkit

cipher-clerk is a kernel for confidential double-entry. The v0.1 surface
hides values from the public chain and from non-participating clerks
but leaves the operating clerk fully able to see its own users'
balances, transfers, and graph. That's the right default for a
regulated bank but not for a cypherpunk wallet. This doc lays out a
**ladder of privacy levels** users (or clerk policies) can opt into,
how each affects the existing cross-clerk and settlement flows, and
what cipher-clerk would need to grow to support each.

## The ladder

Each level is what a user gets *against their own clerk*. The chain
and other clerks see the same hidden picture at every level — only
the clerk's view changes.

| Level | Amount hidden from clerk? | Graph hidden from clerk? | Payee hidden from clerk? |
|---|---|---|---|
| **L0** — current v0.1 | No | No | No |
| **L1** — user-oracle | Yes | No | No |
| **L2** — notes/nullifiers | Yes | Yes | No |
| **L3** — FMD/stealth | Yes | Yes | Yes |

### L0 — clerk knows everything (today's v0.1)

The clerk runs the kernel with the full oracle: knows all values,
all balances, full graph. Privacy holds against the chain and against
other clerks but not against the operator.

**Fits:** regulated banks with KYC obligations; corporate internal
ledgers; auditable-by-default deployments.

**Cost:** none beyond the v0.1 baseline.

### L1 — amount privacy from the clerk

User holds blindings; clerk only sees commitments. Transfer amounts
and account balances are hidden from the clerk *as values*. The clerk
still sees the graph (which accounts a transfer touched).

**How:**
- Oracle role shifts from "clerk persists openings" to "user supplies
  openings per-transfer."
- Each transfer attaches an *encrypted oracle envelope* readable only
  by the clerk during `apply_batch`. The clerk runs the verify-and-
  apply path, then discards the envelope. Persistent storage holds
  only commitments + transfer records, never plaintext values.
- The user's wallet maintains a parallel "blinding ledger" — the
  running sum of blindings the user has contributed to each account's
  balance — so the wallet can prove or decrypt later.
- Per-account viewing keys (a separate cross-cutting feature) let
  the user's wallet decrypt rolling balance commitments without
  asking the clerk.

**Crucially, no kernel changes.** The `Oracle` trait already abstracts
"where does private input come from." A wallet-supplied-oracle impl
plus an envelope format is enough.

**Cost:**
- Wallet carries more state (its own blinding ledger).
- Each transfer is heavier: encrypted oracle envelope (~96 bytes per
  amount + per-balance opening).
- Range proofs for negative-balance protection are user-provided; the
  clerk just verifies via the supplied opening.
- A regulator audit needs the user's viewing key, not the clerk's.

**Fits:** "the bank processes my payments but doesn't get to see my
balance." Most plausible cypherpunk use of a bank-style ledger.

### L2 — graph privacy from the clerk (notes/nullifiers)

The clerk also doesn't learn which accounts touched which transfer.
Zcash/Penumbra/Aztec model on top of cipher-clerk.

**How:**
- A parallel **note + nullifier** layer beside the account model.
  Each value-holding "thing" is an unspent note
  `(account_tag, value, owner_pk, rho)` committed as `cm = Commit(...)`.
- Spending a note publishes its nullifier
  `nf = PRF(spend_key, rho)` — unlinkable to `cm` but deterministic
  per note, so double-spends are detectable.
- The clerk maintains an append-only Merkle tree of note commitments
  and a nullifier set. Both are public-style state inside the clerk.
- A "transfer" becomes: spend N old notes (publish their nullifiers),
  create M new notes (publish their commitments), and produce a single
  ZK proof asserting:
  - Each spent note's commitment is in the Merkle tree at the current
    root.
  - Each spent note's nullifier was correctly derived.
  - The spender knows each note's spend key.
  - `Σ input values = Σ output values` per asset.

**The clerk learns:** that *some* notes were spent and others created.
Not which underlying account/user, not the value.

**Cost:**
- New `mini_clerk::notes` module (significant code: types, Merkle,
  nullifier scheme, spend proof).
- Each transfer carries a real ZK proof. zkpvm produces it as a
  per-transfer program; cycle cost is meaningful (~Pedersen+blake2b
  Merkle inclusion proof, much cheaper than the application-layer
  apply_batch though).
- Wallets must scan the chain to find their incoming notes (trial
  decryption via viewing keys, or FMD if L3 is on).
- "Balance" stops being a single account record — it's "sum of my
  unspent notes." Wallet UX changes accordingly.

**Fits:** maximum-privacy cypherpunk use; unlinkable payments inside a
single clerk; cash-like properties.

### L3 — payee anonymity (FMD / stealth)

L2 plus: even the recipient is hidden until they detect their own
incoming notes via probabilistic scanning. Penumbra's Fuzzy Message
Detection covers this.

**How:** stealth-address derivation or FMD diversifiers; sender
encrypts to a "viewing tag" only the intended recipient can detect
without the clerk learning sender↔receiver.

**Cost:** more involved viewing-key hierarchy, FMD parameter tuning.
On Ristretto we'd need to either add Decaf377 as an alt curve (to
reuse Penumbra's `decaf377-fmd`) or implement FMD natively on
Ristretto.

**Fits:** activist payments, donor anonymity, leak-resistant payouts.

## Coexistence

Levels coexist within a single clerk. Storage holds:
- Account records (L0/L1 use these directly)
- Note pool: commitment Merkle tree + nullifier set (L2/L3 use these)

A single clerk can offer transparent accounts AND a shielded note
pool. Users move value between them via:
- **Seal** (account → note): debit the account, mint a fresh note.
- **Open** (note → account): spend the note, credit an account.

This is the Zcash transparent ↔ shielded pool generalized to the
cipher-clerk model. Useful for bridging between regulated counterparties
(transparent accounts) and private peer payments (notes).

## Effect on the cross-clerk + settlement flows

The flows from `docs/privacy-flows.md` change *almost not at all*
across levels — only the prover identity shifts.

### Funds availability

| Level | Internal asker | External asker |
|---|---|---|
| L0 | native (clerk answers) | clerk runs zkpvm disclosure proof |
| L1 | wallet answers (clerk doesn't know) | wallet runs zkpvm disclosure proof |
| L2/L3 | wallet sums own notes | wallet runs zkpvm disclosure proof over notes |

The disclosure-proof shape stays the same; the prover moves from
clerk to wallet at higher levels.

### Cross-clerk payment

| Level | Local debit at C1 | Voucher production | Local credit at C2 |
|---|---|---|---|
| L0 | native, clerk-oracle | zkpvm, clerk witness | native, clerk-oracle |
| L1 | native, user-oracle envelope | zkpvm, user-supplied witness | native, user-oracle envelope |
| L2 | spend a note in C1's pool | zkpvm, note-spend proof + voucher | mint a note in C2's pool for recipient |
| L3 | as L2 | as L2 | as L2 + stealth-address recipient |

**The cross-clerk voucher format is invariant across all levels.**
It's always `(amount_commit, encrypted_blinding, state_root_pair,
proof, signature)`. What changes is what produces the proof inside
the clerk — clerk's apply_batch (L0), apply_batch with user oracle
(L1), or note-spend proof (L2/L3).

This is a load-bearing property: **a single inter-clerk protocol works
regardless of each clerk's internal privacy posture.** A regulated L0
bank and a fully-shielded L3 wallet can transact through the same
voucher format. Each clerk picks its own privacy level for internal
operations; the wire format between clerks is uniform.

### Settlement on chain

**Unchanged at every level.** Settlement is over inter-vault
commitments; the chain doesn't need to know how each clerk maintains
its internal state. Each clerk's settlement proof is the same shape,
and the inter-vault double-entry zero-sum closes naturally.

### Audit / regulator

- L0: clerk hands plaintext.
- L1: regulator gets a viewing key from the user (or from the clerk
  if the user opted in to escrow with the clerk).
- L2/L3: regulator gets viewing keys to decrypt notes; sees "this
  stealth address received N at time T."

Compliance angle: a clerk can require users to escrow viewing keys
with the clerk for regulatory-delivery purposes, while still not
seeing the values in normal operation. "Clerk doesn't see, regulator
does on warrant."

## What cipher-clerk would need to grow

Per level. Each builds on the prior.

### For L1 (amount privacy):

1. **Move oracle ownership from clerk to wallet.** The `Oracle` trait
   already abstracts this. Add a `WalletOracle` impl that reads from
   user-supplied envelopes.
2. **Encrypted oracle envelope** wire format: per-transfer payload
   carrying the openings for that transfer's amounts, encrypted to a
   per-transfer ephemeral key.
3. **Per-account viewing keys** (load-bearing once L1 is on): so the
   wallet can decrypt rolling balance commitments without the clerk's
   help.
4. **Wallet-side blinding ledger**: the wallet maintains its own
   running sum of contributed blindings per account.

**No kernel changes.** All wallet + envelope + viewing-key work.

### For L2 (notes/nullifiers):

1. `mini_clerk::notes` module — parallel to `mini_clerk::types`.
2. `Note { account_tag, value, owner_pk, rho }` with commit/decommit.
3. Nullifier scheme: `nf = blake2b_512("nullifier" || spend_key || rho)`
   reduced mod ℓ.
4. Spend proof: ZK proof of (Merkle membership + nullifier derivation
   + spend-key knowledge + sum-balance). Compiles to a zkpvm program.
5. Account ↔ Note bridges: `seal()` and `open()` operations as
   first-class transfer flag combinations.
6. Wallet scanning: trial-decrypt note ciphertexts using viewing key.

**Zero changes to the v0.1 kernel.** The notes module is a sibling.

### For L3 (FMD):

Add to L2:
1. FMD diversifier scheme on Ristretto (or import Decaf377 as alt
   curve).
2. Stealth address derivation.
3. Wallet's note-scanning becomes FMD-driven instead of trial-decrypt.

## Toolkit shape

```toml
[features]
default = ["accounts"]

# L0: persistent accounts, current v0.1 — the always-on baseline
accounts = []

# L1: wallet-supplied oracle + encrypted envelopes
user-oracle = []

# L2: parallel notes pool with nullifiers
notes = ["user-oracle"]

# L3: payee anonymity via fuzzy message detection
fmd = ["notes"]

# Cross-cutting: per-account / per-transfer disclosure keys
viewing-keys = []
```

Profiles:

- **Regulated bank**: `accounts + viewing-keys` (regulator key
  mandatory at account creation).
- **Privacy-conscious wallet**: `accounts + user-oracle + viewing-keys`.
- **Cypherpunk wallet**: `accounts + user-oracle + viewing-keys + notes + fmd`.
- **Test/prototype**: `helpers + signing` (everything off, full
  transparency, fastest).

## Cost picture across levels

Order-of-magnitude per-transfer cost (assumes Ristretto precompile
in zkpvm):

| Level | Native cost (clerk) | zkpvm proof cost (when crossing trust boundary) |
|---|---|---|
| L0 | ~100 µs (release) | ~100-200K cycles |
| L1 | ~150 µs (decryption + verify) | ~100-200K cycles |
| L2 | n/a (wallet does most of it) | ~200-400K cycles (added Merkle membership + spend-key knowledge) |
| L3 | n/a | ~250-500K cycles (added FMD scanning logic in wallet, not in proof) |

L1 is essentially free vs L0; the encrypted envelope decryption is a
single ChaCha20Poly1305 operation. L2 doubles the proof cost because
of the Merkle inclusion + spend-key knowledge; L3 adds little to the
*proof* (FMD overhead is in wallet scanning, not in the proof itself).

## Recommended sequencing

If actually delivering this:

1. **Viewing keys** (per-account ivk/ovk; cross-cutting)
2. **L1: user-oracle / encrypted envelopes** — small additive, big UX
   win, no kernel change
3. **Disclosure-proof helpers** — useful at every level
4. **Voucher type + cross-clerk flow** (from `docs/privacy-flows.md`)
5. **Settlement aggregation**
6. **L2: notes module** — biggest single project; only worth it after
   the simpler levels are working in production
7. **L3: FMD** — polish on L2

**L0 + L1 + viewing keys + voucher + settlement covers ~95% of
practical use cases.** L2/L3 is the cypherpunk extension.

## What stays invariant across all levels

The kernel. Every level uses the same `apply_batch`,
`apply_account_creations`, the same per-`(ledger, layer)` zero-sum
check, the same Pedersen-commitment Amount type, the same Schnorr
auth, the same rolling balance commitments. Privacy levels are
*compositional layers above* the kernel:

```
┌─────────────────────────────────────┐
│ L3: FMD payee anonymity              │
├─────────────────────────────────────┤
│ L2: Notes + nullifiers (parallel    │
│     to accounts; spend = ZK proof)  │
├─────────────────────────────────────┤
│ L1: User-oracle + encrypted envelope│
│     (clerk verifies, doesn't store) │
├─────────────────────────────────────┤
│ L0: Pedersen commitments + Schnorr  │
│     + per-(ledger,layer) zero-sum   │
│     == cipher-clerk v0.1 kernel       │
└─────────────────────────────────────┘
```

The kernel never moves. Wallet, envelope, viewing-key, and notes
machinery layer on top.
