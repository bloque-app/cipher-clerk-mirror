# Introduction

CipherClerk is a `no_std + alloc` confidential double-entry ledger
written in Rust. It targets two execution environments: a normal
`riscv32imac` VM (the "host" running the kernel today) and a separate
zkVM that re-executes the kernel under a privacy-preserving runtime
to produce integrity proofs.

**The promise.** Take an ordinary financial-grade double-entry ledger
(per-account balances, transfers, journals, registrar-signed account
creation) and bolt on opt-in privacy without changing the accounting
semantics. Every privacy level is a cargo feature; default builds
ship a transparent kernel and nothing else.

**This book.** A tutorial path through the library, layered like the
privacy levels themselves. Read it top to bottom on first contact;
come back to specific chapters when you're adding the corresponding
feature to your own project.

## The privacy ladder

| Layer | What's hidden | Feature(s) |
|---|---|---|
| L0 | Nothing — transparent accounting | (always on) |
| L1 | Amount values | `viewing-keys` + `voucher` |
| L2 | Sender ↔ recipient graph | `notes` |
| L3 metadata | Whether *anything* arrived for an account | `fmd-experimental` |
| L3 payee | Which address belongs to which holder | `stealth-experimental` |

Each layer depends on the ones below it. You can stop wherever your
threat model sits — there's no "all-or-nothing" privacy gate. The
library compiles cleanly with any subset of features enabled.

## Who this book is for

- **Engineers integrating cipher-clerk** as the ledger inside a
  larger system (a payments app, a clearing system, a wallet
  backend). Read [Quickstart](quickstart.md) and the layer chapters
  matching your privacy targets.
- **Contributors** picking up a piece of the codebase. Read
  [Reference: Module index](reference/modules.md) for the map; each
  layer chapter doubles as an architecture explainer for that piece.
- **Reviewers and auditors** validating a deployment's privacy
  properties. Each layer chapter pairs the construction with its
  threat model and what it does *not* protect against.

## What this book is **not**

- A cryptography reference. We point at published constructions
  (Pedersen commitments, Schnorr-on-Ristretto, FMD2, Penumbra's
  diversifier scheme) and rely on them. The detailed math lives in
  [`docs/fmd.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/fmd.md)
  and [`docs/stealth.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/stealth.md).
- A deployment guide. Production deployments need their own
  threat-model review, audited storage layer, and host integration
  decisions that fall outside the library's scope.
- A finished product. Several modules are gated behind
  `*-experimental` features. The flags stay on until external review
  or a first-real-deployment validation. **Do not deploy with real
  value before that.**

## How to read

The shortest path: [Quickstart](quickstart.md) gives you a working
transparent ledger in five minutes. Then pick the privacy layer you
need from the sidebar.

The longest path: read in order. Each layer chapter assumes the
previous one. By the end you'll have built the same example up
through L3 — a transfer that's amount-private, graph-private,
metadata-private, and payee-private.

The "I'm here to fix a bug" path: [Reference: Module
index](reference/modules.md) lists every module with its purpose
and entry points.
