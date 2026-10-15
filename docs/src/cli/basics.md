# CLI basics

The `cipherclerk` binary drives the full library surface from the
shell, backed by a state directory at `--path`. Everyday transparent
operations live at the top level; advanced privacy and diagnostic
flows are grouped under verb subcommands (`shielded`, `settle`,
`audit`, `fmd`, `stealth`, `inspect`). The CLI holds every account's
key, so it acts as their host: each command runs under the authority
of the owners the kernel's rule asks for.

## Bootstrap

```sh
cipherclerk -p ./mystate init
```

Creates a journal with a freshly generated registrar key. State
lives under `./mystate/`.

## Accounts

```sh
cipherclerk -p ./mystate account create alice
cipherclerk -p ./mystate account create vault --kind asset --currency USD

# Print the IVK pubkey (hex) — share with senders.
cipherclerk -p ./mystate account ivk-pk alice

# Print the clerk's signing pubkey (hex) — used by peer clerks.
cipherclerk -p ./mystate clerk-pubkey
```

Default kind is `liability` (a customer balance you owe). Use
`--kind asset` for vaults and `--kind expense`/`revenue`/`equity`
for the rest of the chart of accounts.

## Money in, money around, money out

```sh
# Deposit 1000 to alice from the standing vault.
cipherclerk -p ./mystate deposit alice 1000

# Transfer alice → bob.
cipherclerk -p ./mystate transfer alice bob 250

# Two-phase: reserve, then post or void.
cipherclerk -p ./mystate pending alice bob 250 --out reserve.id
cipherclerk -p ./mystate post $(cat reserve.id)
# or
cipherclerk -p ./mystate void $(cat reserve.id)

# Multi-currency exchange (4-entry, plus optional --fee).
cipherclerk -p ./mystate exchange alice 100 USD bob 95 EUR --fee 5

# Close an account (final transfer + sets CLOSED flag).
cipherclerk -p ./mystate close alice carol 100
```

## Reading

```sh
cipherclerk -p ./mystate balance alice
cipherclerk -p ./mystate history alice
cipherclerk -p ./mystate inspect accounts
```

## REPL

For repeated commands, drop into a session:

```sh
cipherclerk -p ./mystate repl
```

Each line is parsed as a regular subcommand. `:save` writes to
disk, `:quit` exits with auto-save, `:exit` exits without saving,
`:help` lists builtins.

→ Privacy commands (shielded, FMD, stealth, audit, settlement) are
in [Privacy commands](privacy.md).
