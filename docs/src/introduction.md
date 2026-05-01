# Introduction

CipherClerk is a confidential double-entry ledger written in Rust.
It runs in `no_std` environments — embedded VMs and zkVMs — and
ships an opt-in privacy stack on top of a small, deterministic
kernel.

The accounting model is ordinary: per-account balances in a journal,
double-entry transfers verified by signatures, registrar-gated
account creation. What's different is that every privacy property
is a separate cargo feature, so you only pay for what you turn on.

## The privacy ladder

| Layer | What's hidden | Feature |
|---|---|---|
| L0 | Nothing — public accounting | (always on) |
| L1 | Amount values | `viewing-keys` + `voucher` |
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
[Integration](integration/embedding.md) chapters cover the storage
and oracle traits, the proof envelope, and the VOS actor pattern.

If you're already in the codebase, the
[Module index](reference/modules.md) and
[Glossary](reference/glossary.md) are the quickest entry points.
