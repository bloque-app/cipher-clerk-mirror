# Introduction

CipherClerk is a double-entry ledger written in Rust. Its kernel runs
in `no_std` environments, inside a VOS agent as is, and an opt-in
privacy stack sits on top of it. The privacy modules are prototypes,
not for value.

The accounting model is ordinary: per-account balances in a journal,
double-entry transfers authorized by their accounts' owners,
registrar-gated account creation. Between spaces, a payment leaves one
space as a message and lands in another, and each space's window
statement over its pseudo-accounts settles the sum. Every privacy
property is a separate cargo feature, so you only pay for what you
turn on.

## The privacy ladder

| Layer | What's hidden | Feature |
|---|---|---|
| L0 | Nothing — public accounting | (always on) |
| L1 | Amount values | postponed: `docs/confidential-value.md` |
| L2 | Sender ↔ recipient graph | `notes` |
| L3 metadata | Whether anything happened for an account | `fmd-experimental` |
| L3 payee | Which address belongs to which holder | `stealth-experimental` |

Each layer builds on the ones below it. Stop wherever your threat
model sits.

## How to read this book

If you're new to the library, work through the chapters in order:
[Quickstart](quickstart.md) gets you a working transparent ledger,
then the layer chapters introduce one privacy property at a time
with a worked example.

If you're integrating cipher-clerk into a larger system, the
[Integration](integration/embedding.md) chapter covers the storage
trait, authority and the driver, and
[Running inside VOS](integration/vos.md) what a VOS host and its
agents do around the kernel.

If you're already in the codebase, the
[Module index](reference/modules.md) and
[Glossary](reference/glossary.md) are the quickest entry points.
