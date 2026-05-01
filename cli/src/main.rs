//! CipherClerk CLI showcase.
//!
//! Walks through bootstrapping a journal, creating accounts, posting
//! transfers with hidden amounts, and reading balances + paginated
//! history — all backed by CSV files on disk.
//!
//! ```text
//!   cipherclerk init
//!   cipherclerk account create alice --kind asset --code 100
//!   cipherclerk account create bob   --kind liability --code 200
//!   cipherclerk transfer alice bob 100
//!   cipherclerk balance alice
//!   cipherclerk history alice --limit 20
//!   cipherclerk list
//! ```

mod state;

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use cipher_clerk::prelude::*;
use state::State;

/// Parse a currency from either an ISO 4217 name, a built-in crypto
/// symbol, or a raw u32 ledger id. Used by clap's `value_parser` so
/// `--currency USD`, `--currency USDC`, and `--currency 840` all
/// work.
///
/// The built-in registry covers a handful of common assets; any
/// currency not listed is still addressable by its raw u32 id.
/// Namespaces:
///
/// - `0..=999`: ISO 4217 fiat (840 = USD, 978 = EUR, …).
/// - `200_000..=200_999`: USD-pegged / stablecoin namespace
///   (`200_840` = USDC, …).
/// - `201_000..=201_999`: native-crypto namespace (`201_000` = BTC, …).
/// - everything else: bring-your-own.
fn parse_currency(s: &str) -> std::result::Result<u32, String> {
    if let Ok(n) = s.parse::<u32>() {
        return Ok(n);
    }
    let upper = s.to_ascii_uppercase();
    match upper.as_str() {
        // ISO 4217 fiat
        "USD" => Ok(840),
        "EUR" => Ok(978),
        "GBP" => Ok(826),
        "JPY" => Ok(392),
        "CHF" => Ok(756),
        "CAD" => Ok(124),
        // Stablecoins (200_xxx — pegged to a fiat where the lower
        // three digits match the ISO 4217 of the peg currency).
        "USDC" => Ok(200_840),
        "USDT" => Ok(200_841),
        "DAI" => Ok(200_842),
        "PYUSD" => Ok(200_843),
        "EUROC" => Ok(200_978),
        // Native crypto (201_xxx)
        "BTC" => Ok(201_000),
        "ETH" => Ok(201_001),
        "SOL" => Ok(201_002),
        "ADA" => Ok(201_003),
        "DOT" => Ok(201_004),
        "WETH" => Ok(201_005),
        _ => Err(format!(
            "unknown currency `{s}` — try a fiat (USD/EUR/GBP/JPY/CHF/CAD), \
             a built-in crypto (USDC/USDT/DAI/PYUSD/EUROC/BTC/ETH/SOL/ADA/DOT/WETH), \
             or a u32 ledger id"
        )),
    }
}

/// User-facing label for a currency: the registered symbol if known,
/// otherwise the raw ledger id as a string. Use this everywhere a
/// currency appears in CLI output.
fn currency_display(currency: u32) -> String {
    currency_label(currency)
        .map(String::from)
        .unwrap_or_else(|| currency.to_string())
}

/// Inverse of [`parse_currency`] — returns a human label for a known
/// ledger id, or `None` if it's not in the built-in registry.
fn currency_label(currency: u32) -> Option<&'static str> {
    Some(match currency {
        // ISO 4217 fiat (mirrors `Iso4217::from_ledger_id`).
        840 => "USD",
        978 => "EUR",
        826 => "GBP",
        392 => "JPY",
        756 => "CHF",
        124 => "CAD",
        // Stablecoins (200_xxx).
        200_840 => "USDC",
        200_841 => "USDT",
        200_842 => "DAI",
        200_843 => "PYUSD",
        200_978 => "EUROC",
        // Native crypto (201_xxx).
        201_000 => "BTC",
        201_001 => "ETH",
        201_002 => "SOL",
        201_003 => "ADA",
        201_004 => "DOT",
        201_005 => "WETH",
        _ => return None,
    })
}

#[cfg(test)]
mod parse_currency_tests {
    use super::*;

    #[test]
    fn fiat_round_trips() {
        for sym in ["USD", "EUR", "GBP", "JPY", "CHF", "CAD"] {
            let id = parse_currency(sym).unwrap();
            assert_eq!(currency_label(id), Some(sym));
        }
    }

    #[test]
    fn crypto_round_trips() {
        for sym in [
            "USDC", "USDT", "DAI", "PYUSD", "EUROC", "BTC", "ETH", "SOL", "ADA", "DOT", "WETH",
        ] {
            let id = parse_currency(sym).unwrap();
            assert_eq!(currency_label(id), Some(sym));
        }
    }

    #[test]
    fn case_insensitive() {
        assert_eq!(parse_currency("usdc").unwrap(), parse_currency("USDC").unwrap());
        assert_eq!(parse_currency("Btc").unwrap(), parse_currency("BTC").unwrap());
    }

    #[test]
    fn raw_u32_passthrough() {
        assert_eq!(parse_currency("840").unwrap(), 840);
        assert_eq!(parse_currency("999999").unwrap(), 999_999);
    }

    #[test]
    fn unknown_label_rejected() {
        assert!(parse_currency("XYZ").is_err());
        assert!(parse_currency("not_a_currency").is_err());
    }

    #[test]
    fn unregistered_id_has_no_label() {
        assert_eq!(currency_label(999_999), None);
    }
}

/// Local CLI mirror of `AccountKind` for clap's ValueEnum derive.
/// Shipped at the CLI layer so we don't put a clap dep on the lib.
#[derive(Clone, Copy, ValueEnum)]
enum CliKind {
    Asset,
    Liability,
    Equity,
    Revenue,
    Expense,
}

impl From<CliKind> for AccountKind {
    fn from(c: CliKind) -> Self {
        match c {
            CliKind::Asset     => AccountKind::Asset,
            CliKind::Liability => AccountKind::Liability,
            CliKind::Equity    => AccountKind::Equity,
            CliKind::Revenue   => AccountKind::Revenue,
            CliKind::Expense   => AccountKind::Expense,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "cipherclerk",
    version,
    about = "Confidential double-entry ledger CLI showcase"
)]
struct Cli {
    /// Path to the ledger directory (created on first use).
    #[arg(short, long, default_value = "./ledger")]
    path: PathBuf,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Bootstrap a fresh journal in the ledger directory.
    Init {
        /// Application-defined journal code (e.g. tenant id).
        #[arg(long, default_value_t = 1)]
        code: u16,
    },
    /// Account-management subcommands.
    #[command(subcommand)]
    Account(AccountCmd),
    /// Close an account by draining it via a final transfer.
    ///
    /// Issues a transfer that debits `account` and credits `to`,
    /// with the kernel's `CLOSING_DEBIT` flag set so `account` is
    /// atomically marked CLOSED at the end of the transfer.
    /// Subsequent transfers touching `account` will be rejected by
    /// the kernel.
    Close {
        /// Account to close (debited; gets CLOSED flag set).
        account: String,
        /// Recipient of the remaining balance.
        to: String,
        /// Amount to drain (typically the account's current balance).
        amount: u64,
    },
    /// Apply a transfer from one account to another.
    ///
    /// Semantics: debits `from`, credits `to`. For two customer-style
    /// liability accounts (the default), this means `from`'s balance
    /// decreases and `to`'s increases — the natural consumer-banking
    /// flow. The kernel requires the debited account holder to sign.
    Transfer {
        /// Account name being debited (must exist).
        from: String,
        /// Account name being credited (must exist).
        to: String,
        /// Plaintext amount. The CLI commits and hides it on write.
        amount: u64,
    },
    /// Introduce new value into the ledger by funding an account from
    /// the vault. Models real-world flows like fiat → stablecoin: the
    /// clerk's asset reserve grows (vault dr+) and the customer's
    /// liability balance grows (clerk now owes them that much).
    /// Created automatically by `init` as account "vault".
    Deposit {
        /// Account to credit (must exist).
        account: String,
        /// Amount to deposit.
        amount: u64,
    },
    /// Authorize a payment without settling it (two-phase first leg).
    /// Posts entries on `Layer::Pending`. Note: this puts the source's
    /// pending-layer balance into a hold, which trips the
    /// non-negative flag — `pending` requires the source account to
    /// have been created with `--allow-negative`.
    Pending {
        from: String,
        to: String,
        amount: u64,
    },
    /// Finalize a prior `pending` by releasing its hold and posting
    /// to `Layer::Settled`. Pass any unique prefix of the pending
    /// transfer's id (12 chars usually suffices).
    Post {
        pending_id_prefix: String,
    },
    /// Cancel a prior `pending` by releasing its hold without
    /// settling. Pass any unique prefix of the pending transfer's id.
    Void {
        pending_id_prefix: String,
    },
    /// Cross-currency exchange via a 4-entry transfer that satisfies
    /// the kernel's per-(ledger, layer) zero-sum invariant for *each*
    /// currency independently.
    ///
    /// Posts: debit `from`, credit `vault-{from-currency}`, debit
    /// `vault-{to-currency}`, credit `to`. The destination vault is
    /// auto-created if missing. Both `from` and the destination vault
    /// are debited, so both must sign.
    ///
    /// With `--fee N`: 5-entry variant. The clerk takes N from the
    /// `from`-currency side: debit `from` for `from_amount + fee`
    /// instead, and credit a `fx_revenue-{from-currency}` account
    /// (auto-created, liability/equity-style) by `fee`. Per-currency
    /// zero-sum still holds: total debits = total credits in each
    /// currency.
    Exchange {
        /// Source account (debited in its own currency).
        from: String,
        /// Destination account (credited in its own currency).
        to: String,
        /// Amount given up in `from`'s currency (before fee).
        from_amount: u64,
        /// Amount received in `to`'s currency.
        to_amount: u64,
        /// Optional fee in the `from` currency taken by the clerk.
        #[arg(long, default_value_t = 0)]
        fee: u64,
    },
    /// Print the local clerk's signing pubkey (the registrar key).
    /// Hand this to a peer clerk so they can verify vouchers we emit.
    ClerkPubkey,
    /// Audit-grade scan: given a full viewing key (hex), trial-decrypt
    /// each shielded voucher file. Prints decrypted notes' value /
    /// asset / state-root. Skips vouchers the fvk can't open.
    ///
    /// Pair with `account audit-export` on the holder's side to
    /// obtain the fvk.
    AuditScan {
        /// 64-byte hex full viewing key.
        #[arg(long)]
        fvk: String,
        /// Issuer (sending clerk's) signing pubkey, used to verify
        /// each voucher's signature before decryption.
        #[arg(long)]
        issuer: String,
        /// One or more `.bin` shielded-voucher files to scan.
        files: Vec<PathBuf>,
    },
    /// Wrap a shielded voucher with an FMD flag for delegated-
    /// scanner prefiltering. Output is a `FlaggedShieldedVoucher`
    /// file. EXPERIMENTAL — the FMD scheme is unaudited.
    FmdFlag {
        /// Path to the input `.bin` shielded-voucher file.
        voucher: PathBuf,
        /// Path to the recipient's clue key (from
        /// `account fmd-clue-key`).
        #[arg(long)]
        clue_key: PathBuf,
        /// FMD precision γ — false-positive rate is `2^-γ`. Default 8.
        #[arg(long, default_value_t = 8)]
        precision: u8,
        /// Output file path.
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// FMD prefilter: test one or more flagged-voucher files against
    /// a detection key and print the matches. Cannot decrypt the
    /// underlying voucher — that requires the recipient's full key.
    /// EXPERIMENTAL.
    FmdPrefilter {
        /// Path to a detection key file (from
        /// `account fmd-detection-key`).
        #[arg(long)]
        detection_key: PathBuf,
        /// One or more `.flagged.bin` files to test.
        files: Vec<PathBuf>,
    },
    /// Cross-clerk send: locally debit `from`, credit a peer-bound
    /// pseudo-account, and emit a signed voucher file the peer clerk
    /// can verify and post on its end. Sealed envelope is encrypted
    /// to `--to-ivk-pk` (the recipient account's incoming-viewing-key
    /// pubkey, fetched via `account ivk-pk` on the peer side).
    CrossSend {
        /// Local source account (debited).
        from: String,
        /// Amount in `from`'s currency.
        amount: u64,
        /// Recipient clerk's pubkey (hex).
        #[arg(long)]
        to_clerk: String,
        /// Recipient account's IVK pubkey (hex).
        #[arg(long)]
        to_ivk_pk: String,
        /// Output path for the voucher file.
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Cross-clerk receive: read a voucher file produced by a peer
    /// clerk's `cross-send`, verify its signature against the issuing
    /// clerk's pubkey, decrypt the sealed envelope using the local
    /// recipient's incoming viewing key, and post the local credit.
    CrossReceive {
        /// Local destination account (credited).
        to: String,
        /// Path to the voucher file.
        #[arg(long)]
        voucher: PathBuf,
        /// Issuing clerk's pubkey (hex). The voucher signature is
        /// checked against this.
        #[arg(long)]
        from_clerk: String,
        /// Optional: assert the voucher's state_root_before matches
        /// this hex root (e.g. the previous voucher's state_root_after).
        /// Skipped if absent.
        #[arg(long)]
        expected_root_before: Option<String>,
    },
    /// Produce a signed settlement claim for net flow vs a peer clerk
    /// in one currency. Reads the local outgoing-to-{peer} liability
    /// and incoming-from-{peer} asset, computes their commitment
    /// difference (Pedersen-homomorphic), signs, writes to file.
    Settle {
        /// Peer clerk's pubkey (hex).
        #[arg(long)]
        peer: String,
        /// Currency / sub-ledger tag (ISO 4217 name or u32 id).
        #[arg(long, default_value = "USD", value_parser = parse_currency)]
        currency: u32,
        /// Window start timestamp (currently informational; v0.2 zk
        /// proof will tie it to actual transfer timestamps).
        #[arg(long, default_value_t = 0)]
        window_start: u64,
        /// Window end timestamp.
        #[arg(long, default_value_t = u64::MAX)]
        window_end: u64,
        /// Output path for the claim file.
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Verify a settlement claim file: signature + claim metadata.
    /// Pair with `reconcile` for bilateral validation.
    SettleVerify {
        /// Path to the claim file.
        path: PathBuf,
    },
    /// Reconcile two bilateral claims (e.g. mine vs the peer's).
    /// Checks both signatures plus that each claim's claimant matches
    /// the other's peer field, currencies match, and windows match.
    SettleReconcile {
        /// Path to claim A.
        a: PathBuf,
        /// Path to claim B.
        b: PathBuf,
    },
    /// Produce a signed disclosure proof attesting a claim about
    /// local ledger state. Today's body is a clerk-key signature; v0.2
    /// upgrades to a stwo zk proof at the same wire shape.
    #[command(subcommand)]
    Prove(ProveCmd),
    /// Verify a self-describing disclosure proof file. Dispatches on
    /// the embedded domain tag; checks the signature against
    /// `--clerk`. Prints the parsed claim on success.
    Verify {
        proof: PathBuf,
        /// Asserting clerk's pubkey (hex).
        #[arg(long)]
        clerk: String,
    },
    /// Move value from a transparent account into the note pool (L2).
    /// Debits `from` by `amount`; credits the standing `pool-{currency}`
    /// asset account; mints a fresh note owned by `to`'s account
    /// auth_key. Each note has a freshly-drawn rho and blinding.
    Seal {
        /// Source account (debited; must be `--allow-negative` if it
        /// participates in pending too).
        from: String,
        /// Recipient account (its pubkey owns the new note; can be
        /// the same as `from` for self-shielding).
        to: String,
        /// Plaintext amount.
        amount: u64,
    },
    /// Move value from the note pool back to a transparent account.
    /// Resolves the note by commitment-hex prefix; uses the
    /// owner-account's secret as the spend key for nullifier
    /// derivation. Posts a kernel transfer debiting the standing
    /// `pool-{currency}` and crediting `dest`.
    Open {
        /// Note commitment prefix (hex).
        commit_prefix: String,
        /// Destination account (credited with the note's value).
        dest: String,
    },
    /// List unspent and spent notes in the local pool.
    NotesList,
    /// Print the metadata of a voucher file: amount commit, ephemeral
    /// pubkey, state roots, signature. Does NOT verify the signature
    /// (use `cross-receive` for full verification + posting).
    /// Diagnostic / transparency tool.
    VoucherInspect {
        path: PathBuf,
    },
    /// Print the current ledger Merkle root (a deterministic
    /// blake2b commitment over all accounts + transfers + journals).
    /// Useful for sanity-checking voucher state-anchor fields.
    StateRoot,
    /// Cross-clerk *shielded* send: locally debit `from` and credit a
    /// peer-bound pseudo-account, mint a fresh note for the
    /// recipient pubkey, encrypt the full note (asset_tag, value,
    /// owner, blinding, rho) under the recipient's IVK, sign and
    /// emit a ShieldedVoucher file. Receiver inserts the note's
    /// commit into its local pool.
    ShieldedSend {
        /// Local source account (debited).
        from: String,
        /// Amount in `from`'s currency.
        amount: u64,
        /// Recipient clerk's pubkey (hex).
        #[arg(long)]
        to_clerk: String,
        /// Recipient account's IVK pubkey (hex). Mutually exclusive
        /// with `--to-address`. The note is sealed under this; only
        /// its holder can decrypt.
        #[arg(long, conflicts_with = "to_address")]
        to_ivk_pk: Option<String>,
        /// Recipient stealth address (Bech32m, `cclerk1...`).
        /// Mutually exclusive with `--to-ivk-pk`. The note is sealed
        /// using the address's diversified basepoint; the recipient
        /// can match the decrypted note back to this address by its
        /// `pk_d` value. EXPERIMENTAL — stealth scheme is unaudited.
        #[arg(long)]
        to_address: Option<String>,
        /// Attach an FMD flag at this precision (γ ∈ 1..=24, FP rate
        /// `2^-γ`). Requires `--to-address` (the bundled `ck_d` is
        /// the FMD clue key the flag commits to). Output is a
        /// `FlaggedShieldedVoucher` instead of a bare voucher;
        /// `shielded-receive` auto-detects either form. EXPERIMENTAL.
        #[arg(long, requires = "to_address")]
        fmd_precision: Option<u8>,
        /// Output path for the shielded-voucher file.
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Cross-clerk *shielded* receive: verifies the sender's clerk
    /// signature, tries each local account's IVK to decrypt the
    /// envelope (the one that succeeds is the note's owner), inserts
    /// the note's commit into the local pool, posts an incoming-from-
    /// peer kernel transfer to keep books balanced.
    ShieldedReceive {
        /// Path to the shielded-voucher file.
        voucher: PathBuf,
        /// Issuing clerk's pubkey (hex). Signature is checked against this.
        #[arg(long)]
        from_clerk: String,
    },
    /// Show the current balance for an account.
    Balance {
        name: String,
    },
    /// Page through transfer history for an account, newest first.
    History {
        name: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// List every account in the journal.
    List,
    /// Interactive shell. State is held in memory across commands;
    /// mutations are saved on `:save` or `:quit` (or auto-saved on
    /// EOF). Useful for showcase + interactive auditing where the
    /// per-command CSV reload/rewrite is overhead.
    Repl,
}

#[derive(Subcommand)]
enum ProveCmd {
    /// "Account `<name>`'s settled-layer balance is ≥ threshold."
    /// Refuses to sign if the balance is actually below threshold.
    BalanceAtLeast {
        /// Local account name.
        name: String,
        /// Threshold to claim against.
        threshold: u64,
        /// Output path for the proof file.
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// "Transfer `<id-prefix>` exists at the current state root."
    TransferExisted {
        /// Any unique prefix of the transfer id.
        id_prefix: String,
        /// Output path for the proof file.
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// "Transfer `<id-prefix>`'s underlying value equals N." Refuses
    /// to sign if the local oracle's recorded opening doesn't match.
    TransferAmountEquals {
        /// Any unique prefix of the transfer id.
        id_prefix: String,
        /// Claimed plaintext value.
        value: u64,
        /// Output path for the proof file.
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum AccountCmd {
    /// Print the account's incoming-viewing-key pubkey (hex). Hand
    /// this to a peer-clerk sender so they can seal an envelope to
    /// you in a `cross-send`.
    IvkPk {
        name: String,
    },
    /// Print the account's full viewing key (64 bytes, hex).
    ///
    /// Audit-grade: lets a regulator scan + decrypt all incoming
    /// shielded vouchers targeted at this account, but cannot sign
    /// transfers. Hand to the auditor; pair with `audit-scan` on
    /// their side.
    AuditExport {
        name: String,
    },
    /// Write the account's FMD clue key to a file. Hand to senders
    /// who want to attach an FMD flag to a shielded voucher targeted
    /// at this account — see `flag` and `prefilter`.
    ///
    /// EXPERIMENTAL — the FMD scheme is unaudited.
    FmdClueKey {
        name: String,
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Write the account's FMD detection key at the given precision
    /// to a file. Hand to a delegated scanner so they can prefilter
    /// flagged vouchers without seeing the bodies.
    ///
    /// Two modes:
    /// - **Wallet-level (default).** Writes the standard-form
    ///   detection key derived from `SpendKey::fmd_root_key`. Pairs
    ///   with `fmd-prefilter` (no `--compact`).
    /// - **Per-address (`--address`).** Writes the compact-form
    ///   detection key bound to a single stealth address (only that
    ///   address's flags will match). Capability separation: the
    ///   scanner can prefilter for one address without learning ivk
    ///   or other addresses' detection keys. Pairs with
    ///   `fmd-prefilter --compact`.
    ///
    /// EXPERIMENTAL.
    FmdDetectionKey {
        name: String,
        #[arg(long, default_value_t = 8)]
        precision: u8,
        /// Restrict detection to one stealth address (Bech32m,
        /// `cclerk1...`). The address must have been generated by
        /// this account (`account stealth-address <name> --index N`);
        /// the diversifier in the address is what scopes the
        /// derivation. EXPERIMENTAL.
        #[arg(long)]
        address: Option<String>,
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Print a fresh stealth payment address for this account at
    /// the given diversifier index. Bech32m-encoded (`cclerk1...`);
    /// senders use this as the destination. Two addresses with
    /// different indices from the same account are unlinkable to
    /// anyone without the FVK.
    ///
    /// EXPERIMENTAL — the stealth scheme is unaudited.
    StealthAddress {
        name: String,
        /// Diversifier index. Pick any u32; reusing the same index
        /// with the same account always produces the same address.
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
    /// Create a new account in the journal.
    ///
    /// Defaults to `liability` — the standard bank-customer pattern,
    /// where the account holds money the clerk owes its user. Pick
    /// `asset` for vault-style accounts (clerk's reserves, escrows).
    Create {
        name: String,
        #[arg(long, value_enum, default_value_t = CliKind::Liability)]
        kind: CliKind,
        /// Application-defined account-type code (kernel does not
        /// interpret it). Defaults to BankCode::Checking (100).
        #[arg(long, default_value_t = 100)]
        code: u16,
        /// Currency / sub-ledger tag — ISO 4217 name (USD, EUR, GBP,
        /// JPY, CHF, CAD) or a raw u32 ledger id (e.g. 840 = USD,
        /// 200_840 for crypto / custom namespaces). Two accounts with
        /// different currency values cannot transact directly.
        #[arg(long, default_value = "USD", value_parser = parse_currency)]
        currency: u32,
        /// Allow this account to go negative. Default: false (kernel
        /// enforces non-negativity via the BALANCE_MUST_NOT_BE_NEGATIVE
        /// flag — overdrafts are rejected).
        #[arg(long, default_value_t = false)]
        allow_negative: bool,
    },
}

fn main() -> Result<()> {
    let args = Cli::parse();
    let mut state = State::load(&args.path).context("load state")?;

    if matches!(args.cmd, Cmd::Repl) {
        return repl_loop(&mut state, &args.path);
    }

    dispatch(args.cmd, &mut state, Some(&args.path))
}

/// Execute a parsed `Cmd` against `state`.
///
/// `save_path` controls auto-save behavior:
/// - `Some(path)`: arms that mutate state save to `path` afterwards.
///   Matches one-shot CLI semantics.
/// - `None`: the caller is responsible for saving (used by the repl,
///   which holds state across commands and saves on `:save` / `:quit`).
fn dispatch(cmd: Cmd, state: &mut State, save_path: Option<&Path>) -> Result<()> {
    let save = |state: &State| -> Result<()> {
        if let Some(p) = save_path {
            state.save(p).context("save state")?;
        }
        Ok(())
    };

    match cmd {
        Cmd::Repl => bail!("nested repl not supported; type :quit to exit the current repl"),
        Cmd::Init { code } => {
            init(state, code)?;
            save(state)?;
        }
        Cmd::Account(AccountCmd::Create { name, kind, code, currency, allow_negative }) => {
            account_create(state, &name, kind, code, currency, allow_negative)?;
            save(state)?;
        }
        Cmd::Account(AccountCmd::IvkPk { name }) => account_ivk_pk(state, &name)?,
        Cmd::Account(AccountCmd::AuditExport { name }) => account_audit_export(state, &name)?,
        Cmd::Account(AccountCmd::FmdClueKey { name, out }) => {
            account_fmd_clue_key(state, &name, &out)?
        }
        Cmd::Account(AccountCmd::FmdDetectionKey { name, precision, address, out }) => {
            account_fmd_detection_key(state, &name, precision, address.as_deref(), &out)?
        }
        Cmd::Account(AccountCmd::StealthAddress { name, index }) => {
            account_stealth_address(state, &name, index)?
        }
        Cmd::Transfer { from, to, amount } => {
            transfer(state, &from, &to, amount)?;
            save(state)?;
        }
        Cmd::Close { account, to, amount } => {
            close_account(state, &account, &to, amount)?;
            save(state)?;
        }
        Cmd::Deposit { account, amount } => {
            deposit(state, &account, amount)?;
            save(state)?;
        }
        Cmd::Pending { from, to, amount } => {
            pending(state, &from, &to, amount)?;
            save(state)?;
        }
        Cmd::Post { pending_id_prefix } => {
            post_or_void(state, &pending_id_prefix, true)?;
            save(state)?;
        }
        Cmd::Void { pending_id_prefix } => {
            post_or_void(state, &pending_id_prefix, false)?;
            save(state)?;
        }
        Cmd::Exchange { from, to, from_amount, to_amount, fee } => {
            exchange(state, &from, &to, from_amount, to_amount, fee)?;
            save(state)?;
        }
        Cmd::ClerkPubkey => clerk_pubkey(state)?,
        Cmd::AuditScan { fvk, issuer, files } => audit_scan(&fvk, &issuer, &files)?,
        Cmd::FmdFlag { voucher, clue_key, precision, out } => {
            fmd_flag(&voucher, &clue_key, precision, &out)?
        }
        Cmd::FmdPrefilter { detection_key, files } => {
            fmd_prefilter(&detection_key, &files)?
        }
        Cmd::CrossSend { from, amount, to_clerk, to_ivk_pk, out } => {
            cross_send(state, &from, amount, &to_clerk, &to_ivk_pk, &out)?;
            save(state)?;
        }
        Cmd::CrossReceive { to, voucher, from_clerk, expected_root_before } => {
            cross_receive(
                state,
                &to,
                &voucher,
                &from_clerk,
                expected_root_before.as_deref(),
            )?;
            save(state)?;
        }
        Cmd::Settle { peer, currency, window_start, window_end, out } => {
            settle(state, &peer, currency, window_start, window_end, &out)?;
        }
        Cmd::SettleVerify { path } => settle_verify(&path)?,
        Cmd::SettleReconcile { a, b } => settle_reconcile(&a, &b)?,
        Cmd::Prove(ProveCmd::BalanceAtLeast { name, threshold, out }) => {
            prove_balance_at_least(state, &name, threshold, &out)?;
        }
        Cmd::Prove(ProveCmd::TransferExisted { id_prefix, out }) => {
            prove_transfer_existed_cli(state, &id_prefix, &out)?;
        }
        Cmd::Prove(ProveCmd::TransferAmountEquals { id_prefix, value, out }) => {
            prove_transfer_amount_equals_cli(state, &id_prefix, value, &out)?;
        }
        Cmd::Verify { proof, clerk } => verify_disclosure(&proof, &clerk)?,
        Cmd::Seal { from, to, amount } => {
            seal_note(state, &from, &to, amount)?;
            save(state)?;
        }
        Cmd::Open { commit_prefix, dest } => {
            open_note(state, &commit_prefix, &dest)?;
            save(state)?;
        }
        Cmd::NotesList => notes_list(state)?,
        Cmd::VoucherInspect { path } => voucher_inspect(&path)?,
        Cmd::StateRoot => println!("{}", hex::encode(state.ledger.root())),
        Cmd::ShieldedSend { from, amount, to_clerk, to_ivk_pk, to_address, fmd_precision, out } => {
            shielded_send(
                state,
                &from,
                amount,
                &to_clerk,
                to_ivk_pk.as_deref(),
                to_address.as_deref(),
                fmd_precision,
                &out,
            )?;
            save(state)?;
        }
        Cmd::ShieldedReceive { voucher, from_clerk } => {
            shielded_receive(state, &voucher, &from_clerk)?;
            save(state)?;
        }
        Cmd::Balance { name } => show_balance(state, &name)?,
        Cmd::History { name, limit } => show_history(state, &name, limit)?,
        Cmd::List => list_accounts(state)?,
    }
    Ok(())
}

/// Interactive shell. Reads commands from stdin, dispatches them
/// against an in-memory `State` that persists across commands.
/// State saves to `save_path` only on `:save` or `:quit`.
///
/// Built-in `:` commands:
///   :save           — flush state to disk now
///   :quit  / :q     — save and exit
///   :exit           — exit WITHOUT saving (changes since last :save are lost)
///   :help  / :?     — print this help
///
/// Anything else is parsed as a regular `cipherclerk` subcommand
/// (`init`, `account create`, `transfer`, etc.). Tokenization is
/// whitespace-split — quoted args don't get special handling. For
/// shell-like parsing run `cipherclerk` per-command instead.
fn repl_loop(state: &mut State, save_path: &Path) -> Result<()> {
    use std::io::{BufRead, Write};

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut line = String::new();
    let mut dirty = false;

    println!(
        "cipherclerk repl — state: {}\n  type :help for built-ins, :quit to exit",
        save_path.display()
    );

    loop {
        if dirty {
            print!("(unsaved) ❯ ");
        } else {
            print!("❯ ");
        }
        stdout.flush().ok();

        line.clear();
        let n = input.read_line(&mut line).context("read stdin")?;
        if n == 0 {
            // EOF — treat as :quit.
            if dirty {
                state.save(save_path).context("save state")?;
                println!("(saved on EOF)");
            }
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Built-in `:` commands.
        if let Some(rest) = trimmed.strip_prefix(':') {
            match rest.trim() {
                "save" => {
                    state.save(save_path).context("save state")?;
                    dirty = false;
                    println!("saved");
                }
                "quit" | "q" => {
                    if dirty {
                        state.save(save_path).context("save state")?;
                        println!("saved");
                    }
                    return Ok(());
                }
                "exit" => return Ok(()),
                "help" | "?" => {
                    println!("built-ins:");
                    println!("  :save            flush state to disk");
                    println!("  :quit / :q       save and exit");
                    println!("  :exit            exit WITHOUT saving");
                    println!("  :help / :?       this message");
                    println!("\nor any cipherclerk subcommand without the `cipherclerk` prefix:");
                    println!("  init / account create / transfer / list / balance / ...");
                }
                _ => println!("unknown built-in `:{rest}` (try :help)"),
            }
            continue;
        }

        // Regular subcommand. Tokenize, prepend "cipherclerk" as
        // argv[0], and re-parse via clap.
        let mut argv: Vec<String> = vec!["cipherclerk".to_string()];
        argv.extend(trimmed.split_whitespace().map(String::from));

        match Cli::try_parse_from(&argv) {
            Ok(parsed) => {
                if matches!(parsed.cmd, Cmd::Repl) {
                    println!("nested repl not supported (already in one)");
                    continue;
                }
                // Track mutation by checking if the command is one
                // that auto-save would trigger.
                let mutates = command_mutates_state(&parsed.cmd);
                match dispatch(parsed.cmd, state, None) {
                    Ok(()) => {
                        if mutates {
                            dirty = true;
                        }
                    }
                    Err(e) => println!("error: {e}"),
                }
            }
            Err(e) => {
                // clap prints usage; suppress the "Usage:" wall in
                // repl mode by stripping clap's exit-code formatting.
                println!("{}", e.kind().as_str().unwrap_or("parse error"));
                println!("{e}");
            }
        }
    }
}

/// Whether a `Cmd` mutates `State` (so the repl knows to mark dirty).
/// Read-only commands (Balance, List, History, NotesList, ClerkPubkey,
/// StateRoot, AccountCmd::IvkPk / AuditExport / FmdClueKey /
/// FmdDetectionKey, the `Verify` family, audit + fmd dispatch) never
/// flip the dirty bit; everything else does.
fn command_mutates_state(cmd: &Cmd) -> bool {
    !matches!(
        cmd,
        Cmd::Account(AccountCmd::IvkPk { .. })
            | Cmd::Account(AccountCmd::AuditExport { .. })
            | Cmd::Account(AccountCmd::FmdClueKey { .. })
            | Cmd::Account(AccountCmd::FmdDetectionKey { .. })
            | Cmd::Account(AccountCmd::StealthAddress { .. })
            | Cmd::ClerkPubkey
            | Cmd::AuditScan { .. }
            | Cmd::FmdFlag { .. }
            | Cmd::FmdPrefilter { .. }
            | Cmd::Settle { .. }
            | Cmd::SettleVerify { .. }
            | Cmd::SettleReconcile { .. }
            | Cmd::Prove(_)
            | Cmd::Verify { .. }
            | Cmd::NotesList
            | Cmd::VoucherInspect { .. }
            | Cmd::StateRoot
            | Cmd::Balance { .. }
            | Cmd::History { .. }
            | Cmd::List
            | Cmd::Repl
    )
}

/// Reserved name prefix for per-currency standing vault accounts.
const VAULT_PREFIX: &str = "vault-";

/// Compute the standing vault name for a currency. Pretty-prints the
/// currency symbol when the registry recognizes it (fiat + built-in
/// crypto), falls back to the numeric ledger id otherwise.
fn vault_name(currency: u32) -> String {
    format!("{VAULT_PREFIX}{}", currency_display(currency))
}

fn init(state: &mut State, code: u16) -> Result<()> {
    if state.journal_id.is_some() {
        bail!("ledger already initialized; delete the directory to start over");
    }
    let registrar = Keypair::generate();
    let journal = state.ledger.bootstrap_journal(registrar.public, code);
    state.journal_id = Some(journal);
    state.registrar_secret = Some(registrar.secret);
    println!("initialized journal {} (code {})", hex::encode(journal.0), code);

    // Bootstrap a USD vault as the default standing account; further
    // currencies get vaults auto-created on first `deposit`/`exchange`.
    ensure_vault(state, Iso4217::USD.as_ledger_id())?;
    Ok(())
}

/// Look up (or create) the standing vault asset account for a given
/// currency. Idempotent — returns the existing one if present, else
/// generates a keypair, builds an asset account with `BankCode::Vault`,
/// kernel-creates it, and inserts into the name + secrets indexes.
/// Vaults intentionally don't carry `BALANCE_MUST_NOT_BE_NEGATIVE` —
/// they're the asset side and may legitimately shrink during exchanges.
fn ensure_vault(state: &mut State, currency: u32) -> Result<Account> {
    let name = vault_name(currency);
    if let Some(id) = state.names.get(&name).copied() {
        return state
            .ledger
            .accounts
            .get(&id.0)
            .cloned()
            .ok_or_else(|| anyhow!("`{name}` in name index but missing in ledger"));
    }
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized — run `cipherclerk init` first"))?;
    let registrar = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;
    let kp = Keypair::generate();
    let vault =
        Account::open(AccountKind::Asset, journal, kp.public, currency, BankCode::Vault);
    let create = CreateAccount::signed(vault.clone(), registrar);
    let results = cipher_clerk::apply_account_creations(
        &mut state.ledger,
        &[create],
        &mut state.oracle,
        timestamp_seed(),
    );
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected vault creation for `{name}`: {:?}", results[0].status);
    }
    state.names.insert(name.clone(), vault.id);
    state.secrets.insert(vault.id.0, kp.secret);
    println!("created standing vault account `{name}` ({})", hex::encode(vault.id.0));
    Ok(vault)
}

fn account_create(
    state: &mut State,
    name: &str,
    kind: CliKind,
    code: u16,
    currency: u32,
    allow_negative: bool,
) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized — run `cipherclerk init` first"))?;
    if name.starts_with(VAULT_PREFIX) {
        bail!("`{VAULT_PREFIX}*` names are reserved for standing vault accounts");
    }
    if state.names.contains_key(name) {
        bail!("account named `{name}` already exists");
    }
    let registrar = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing — re-init"))?;
    let kp = Keypair::generate();
    let kind: AccountKind = kind.into();
    let mut account = Account::open(kind, journal, kp.public, currency, code);
    if !allow_negative {
        account = account.with_flags(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE);
    }
    let create = CreateAccount::signed(account.clone(), registrar);
    let results = cipher_clerk::apply_account_creations(
        &mut state.ledger,
        &[create],
        &mut state.oracle,
        timestamp_seed(),
    );
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected account creation: {:?}", results[0].status);
    }
    state.names.insert(name.to_string(), account.id);
    state.secrets.insert(account.id.0, kp.secret);
    let currency_label = currency_display(currency);
    println!(
        "created {kind:?} `{name}` ({}, {currency_label}, code={code})",
        hex::encode(account.id.0),
    );
    Ok(())
}

fn close_account(state: &mut State, account: &str, to: &str, amount: u64) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(account)?.clone();
    let to_acc = state.account_by_name(to)?.clone();
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{account}`"))?
        .clone();

    let amt = state.oracle.commit(amount);
    let t = Transfer::builder(journal)
        .flags(TransferFlags::CLOSING_DEBIT)
        .debit(&from_acc, Layer::Settled, amt)
        .credit(&to_acc, Layer::Settled, amt)
        .signed_with(&[(&from_acc, &from_secret)]);
    let transfer_id = t.id;

    let results =
        state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!("kernel rejected close: {:?}", r.status);
    }
    println!(
        "closed `{account}` (drained {amount} → `{to}`, transfer {}, ts {})",
        hex::encode(transfer_id.0),
        r.timestamp,
    );
    Ok(())
}

fn transfer(state: &mut State, from: &str, to: &str, amount: u64) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(from)?.clone();
    let to_acc = state.account_by_name(to)?.clone();
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{from}`"))?
        .clone();

    let amt = state.oracle.commit(amount);
    let t = Transfer::builder(journal)
        .debit(&from_acc, Layer::Settled, amt)
        .credit(&to_acc, Layer::Settled, amt)
        .signed_with(&[(&from_acc, &from_secret)]);
    let transfer_id = t.id;

    let results = state.ledger.apply_batch_with_openings(
        &[t],
        &mut state.oracle,
        timestamp_seed(),
    );
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!("kernel rejected transfer: {:?}", r.status);
    }
    println!(
        "transferred {amount} from `{from}` to `{to}` (transfer {}, ts {})",
        hex::encode(transfer_id.0),
        r.timestamp,
    );
    Ok(())
}

fn deposit(state: &mut State, account: &str, amount: u64) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized — run `cipherclerk init` first"))?;
    if account.starts_with(VAULT_PREFIX) {
        bail!("cannot deposit into a vault account");
    }
    let target = state.account_by_name(account)?.clone();
    let vault = ensure_vault(state, target.ledger)?;
    let vault_secret = state
        .secrets
        .get(&vault.id.0)
        .ok_or_else(|| anyhow!("no secret on file for the vault account"))?
        .clone();

    let amt = state.oracle.commit(amount);
    let t = Transfer::builder(journal)
        .debit(&vault, Layer::Settled, amt)
        .credit(&target, Layer::Settled, amt)
        .signed_with(&[(&vault, &vault_secret)]);
    let transfer_id = t.id;

    let results = state.ledger.apply_batch_with_openings(
        &[t],
        &mut state.oracle,
        timestamp_seed(),
    );
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!("kernel rejected deposit: {:?}", r.status);
    }
    println!(
        "deposited {amount} → `{account}` (transfer {}, ts {})",
        hex::encode(transfer_id.0),
        r.timestamp,
    );
    Ok(())
}

/// Reserved name prefix for cross-clerk pseudo-accounts.
const OUTGOING_PREFIX: &str = "outgoing-to-";
const INCOMING_PREFIX: &str = "incoming-from-";

/// Pseudo-account name for the local "outgoing to peer clerk" account.
/// The peer clerk's pubkey is keyed by its first 12 hex chars to keep
/// names readable.
fn outgoing_account_name(peer_clerk_pub: &AuthKey, currency: u32) -> String {
    let prefix = &hex::encode(peer_clerk_pub.0)[..12];
    let cur_label = currency_display(currency);
    format!("{OUTGOING_PREFIX}{prefix}-{cur_label}")
}

fn incoming_account_name(peer_clerk_pub: &AuthKey, currency: u32) -> String {
    let prefix = &hex::encode(peer_clerk_pub.0)[..12];
    let cur_label = currency_display(currency);
    format!("{INCOMING_PREFIX}{prefix}-{cur_label}")
}

/// Look up (or create) a peer-bound pseudo-account.
/// `outgoing` accounts are credit-normal liabilities (clerk owes peer);
/// `incoming` accounts are debit-normal assets (clerk's claim on peer).
fn ensure_peer_account(
    state: &mut State,
    name: String,
    kind: AccountKind,
    currency: u32,
) -> Result<Account> {
    if let Some(id) = state.names.get(&name).copied() {
        return state
            .ledger
            .accounts
            .get(&id.0)
            .cloned()
            .ok_or_else(|| anyhow!("`{name}` in name index but missing in ledger"));
    }
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let registrar = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;
    let kp = Keypair::generate();
    let account = Account::open(kind, journal, kp.public, currency, BankCode::Vault);
    let create = CreateAccount::signed(account.clone(), registrar);
    let results = cipher_clerk::apply_account_creations(
        &mut state.ledger,
        &[create],
        &mut state.oracle,
        timestamp_seed(),
    );
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected peer-account creation `{name}`: {:?}", results[0].status);
    }
    state.names.insert(name.clone(), account.id);
    state.secrets.insert(account.id.0, kp.secret);
    println!("created peer-bound account `{name}` ({})", hex::encode(account.id.0));
    Ok(account)
}

fn clerk_pubkey(state: &State) -> Result<()> {
    let registrar = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let pk = registrar.public_key();
    println!("{}", hex::encode(pk.0));
    Ok(())
}

fn account_ivk_pk(state: &State, name: &str) -> Result<()> {
    use cipher_clerk::viewing_keys::SpendKey;
    let account = state.account_by_name(name)?;
    let secret = state
        .secrets
        .get(&account.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{name}`"))?;
    // Reuse the account's signing scalar as its spend key.
    let spend = SpendKey::from_bytes(secret.to_bytes())
        .ok_or_else(|| anyhow!("non-canonical secret for `{name}`"))?;
    let ivk_pk = spend.incoming_viewing_key().public();
    println!("{}", hex::encode(ivk_pk.0));
    Ok(())
}

fn account_audit_export(state: &State, name: &str) -> Result<()> {
    use cipher_clerk::viewing_keys::SpendKey;
    let account = state.account_by_name(name)?;
    let secret = state
        .secrets
        .get(&account.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{name}`"))?;
    let spend = SpendKey::from_bytes(secret.to_bytes())
        .ok_or_else(|| anyhow!("non-canonical secret for `{name}`"))?;
    let fvk = spend.full_viewing_key();
    println!("{}", hex::encode(fvk.to_bytes()));
    Ok(())
}

fn account_fmd_clue_key(state: &State, name: &str, out: &std::path::Path) -> Result<()> {
    use cipher_clerk::viewing_keys::SpendKey;
    let account = state.account_by_name(name)?;
    let secret = state
        .secrets
        .get(&account.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{name}`"))?;
    let spend = SpendKey::from_bytes(secret.to_bytes())
        .ok_or_else(|| anyhow!("non-canonical secret for `{name}`"))?;
    let ck = spend.fmd_root_key().clue_key();
    std::fs::write(out, ck.to_bytes())
        .context(format!("write {}", out.display()))?;
    println!(
        "FMD clue key for `{name}` → {}\n  (EXPERIMENTAL — scheme unaudited)",
        out.display()
    );
    Ok(())
}

fn account_fmd_detection_key(
    state: &State,
    name: &str,
    precision: u8,
    address_bech: Option<&str>,
    out: &std::path::Path,
) -> Result<()> {
    use cipher_clerk::fmd::Precision;
    use cipher_clerk::stealth::Address;
    use cipher_clerk::viewing_keys::SpendKey;
    let prec = Precision::new(precision)
        .ok_or_else(|| anyhow!("precision must be 1..=24, got {precision}"))?;
    let account = state.account_by_name(name)?;
    let secret = state
        .secrets
        .get(&account.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{name}`"))?;
    let spend = SpendKey::from_bytes(secret.to_bytes())
        .ok_or_else(|| anyhow!("non-canonical secret for `{name}`"))?;

    let (bytes, scope) = if let Some(s) = address_bech {
        // Per-address (compact) detection key. The address scopes
        // detection to one stealth identity — the scanner cannot
        // prefilter for any other address held by this account.
        let addr = Address::from_bech32(s)
            .ok_or_else(|| anyhow!("malformed stealth address"))?;
        let ivk = spend.incoming_viewing_key();
        let dtk = ivk.compact_fmd_secret(&addr.d);
        // Sanity: address's bundled ck_d must match this account's
        // derivation. Catches "wrong account for this address" mistakes.
        if dtk.clue_key() != addr.ck_d {
            bail!(
                "address ck_d does not match `{name}`'s derivation — \
                 was the address generated by a different account?"
            );
        }
        let dk = dtk.detection_key(prec);
        (dk.to_bytes(), format!("address {}…", &s[..16.min(s.len())]))
    } else {
        // Wallet-level (standard) detection key.
        let dk = spend.fmd_root_key().detection_key(prec);
        (dk.to_bytes(), "wallet-level".to_string())
    };

    std::fs::write(out, &bytes)
        .context(format!("write {}", out.display()))?;
    println!(
        "FMD detection key for `{name}` ({scope}, γ={precision}, FP rate ≈ 1/{}) → {}\n  (EXPERIMENTAL)",
        1u32 << precision,
        out.display()
    );
    Ok(())
}

fn account_stealth_address(state: &State, name: &str, index: u32) -> Result<()> {
    use cipher_clerk::stealth::{Address, DiversifierKey};
    use cipher_clerk::viewing_keys::SpendKey;
    let account = state.account_by_name(name)?;
    let secret = state
        .secrets
        .get(&account.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{name}`"))?;
    let spend = SpendKey::from_bytes(secret.to_bytes())
        .ok_or_else(|| anyhow!("non-canonical secret for `{name}`"))?;
    let ivk = spend.incoming_viewing_key();
    let dk = DiversifierKey::derive_from_ivk(&ivk);
    let addr = Address::new(&ivk, &dk, index);
    println!(
        "{}\n  account: {name}\n  index:   {index}\n  (EXPERIMENTAL — scheme unaudited)",
        addr.to_bech32()
    );
    Ok(())
}

fn fmd_flag(
    voucher_path: &std::path::Path,
    clue_key_path: &std::path::Path,
    precision: u8,
    out: &std::path::Path,
) -> Result<()> {
    use cipher_clerk::fmd::voucher::FlaggedShieldedVoucher;
    use cipher_clerk::fmd::{ClueKey, Precision, CLUE_KEY_BYTES};
    use cipher_clerk::voucher::ShieldedVoucher;

    let prec = Precision::new(precision)
        .ok_or_else(|| anyhow!("precision must be 1..=24, got {precision}"))?;
    let voucher_bytes = std::fs::read(voucher_path)
        .context(format!("read {}", voucher_path.display()))?;
    let voucher = ShieldedVoucher::from_bytes(&voucher_bytes)
        .ok_or_else(|| anyhow!("malformed shielded voucher"))?;
    let ck_bytes_v = std::fs::read(clue_key_path)
        .context(format!("read {}", clue_key_path.display()))?;
    if ck_bytes_v.len() != CLUE_KEY_BYTES {
        bail!(
            "clue key file: expected {CLUE_KEY_BYTES} bytes, got {}",
            ck_bytes_v.len()
        );
    }
    let mut ck_buf = [0u8; CLUE_KEY_BYTES];
    ck_buf.copy_from_slice(&ck_bytes_v);
    let ck = ClueKey::from_bytes(&ck_buf)
        .ok_or_else(|| anyhow!("malformed clue key"))?;

    let flagged = FlaggedShieldedVoucher::new(voucher, &ck, prec, &mut rand_core::OsRng);
    std::fs::write(out, flagged.to_bytes())
        .context(format!("write {}", out.display()))?;
    println!(
        "FMD-flagged voucher → {} (γ={precision})\n  scanners can prefilter; full scan still requires the recipient's IVK",
        out.display()
    );
    Ok(())
}

fn fmd_prefilter(
    detection_key_path: &std::path::Path,
    files: &[PathBuf],
) -> Result<()> {
    use cipher_clerk::fmd::voucher::FlaggedShieldedVoucher;
    use cipher_clerk::fmd::{CompactDetectionKey, DetectionKey};

    let dk_bytes = std::fs::read(detection_key_path)
        .context(format!("read {}", detection_key_path.display()))?;

    // Auto-detect detection-key form by domain tag. The standard and
    // compact wire shapes are disjoint by their first 30+ bytes, so
    // there's no ambiguity. We hold an enum and dispatch matching at
    // each per-flag call site.
    enum DkForm {
        Standard(DetectionKey),
        Compact(CompactDetectionKey),
    }
    let dk = if let Some(d) = DetectionKey::from_bytes(&dk_bytes) {
        DkForm::Standard(d)
    } else if let Some(d) = CompactDetectionKey::from_bytes(&dk_bytes) {
        DkForm::Compact(d)
    } else {
        bail!("malformed detection key (neither standard nor compact form)")
    };
    let scope = match &dk {
        DkForm::Standard(_) => "wallet-level",
        DkForm::Compact(_) => "per-address (compact)",
    };
    println!("  detection key: {scope}");

    if files.is_empty() {
        bail!("no flagged-voucher files to prefilter");
    }
    let mut hits = 0usize;
    let mut misses = 0usize;
    let mut malformed = 0usize;
    for path in files {
        let bytes =
            std::fs::read(path).context(format!("read {}", path.display()))?;
        match FlaggedShieldedVoucher::from_bytes(&bytes) {
            Some(flagged) => {
                let matched = match &dk {
                    DkForm::Standard(d) => flagged.matches(d),
                    DkForm::Compact(d) => flagged.matches_compact(d),
                };
                if matched {
                    println!("  match:    {}", path.display());
                    hits += 1;
                } else {
                    misses += 1;
                }
            }
            None => {
                println!("  malformed: {}", path.display());
                malformed += 1;
            }
        }
    }
    let precision_bits = match &dk {
        DkForm::Standard(d) => d.precision().as_u8(),
        DkForm::Compact(d) => d.precision().as_u8(),
    };
    println!(
        "fmd-prefilter: {hits} match, {misses} miss, {malformed} malformed (of {})\n  (FP rate at this precision ≈ 1/{}; some matches are false positives)",
        files.len(),
        1u32 << precision_bits
    );
    Ok(())
}

fn audit_scan(fvk_hex: &str, issuer_hex: &str, files: &[PathBuf]) -> Result<()> {
    use cipher_clerk::viewing_keys::FullViewingKey;
    use cipher_clerk::voucher::{ShieldedVoucher, VoucherError};

    let fvk_bytes_v = hex::decode(fvk_hex.trim()).context("hex decode fvk")?;
    if fvk_bytes_v.len() != 64 {
        bail!("fvk: expected 64-byte hex, got {} bytes", fvk_bytes_v.len());
    }
    let mut fvk_bytes = [0u8; 64];
    fvk_bytes.copy_from_slice(&fvk_bytes_v);
    let fvk = FullViewingKey::from_bytes(&fvk_bytes)
        .ok_or_else(|| anyhow!("non-canonical fvk bytes"))?;
    let issuer = parse_pubkey("issuer", issuer_hex)?;

    if files.is_empty() {
        bail!("no voucher files to scan");
    }
    let mut hits = 0usize;
    let mut misses = 0usize;
    for path in files {
        let bytes =
            std::fs::read(path).context(format!("read {}", path.display()))?;
        let voucher = match ShieldedVoucher::from_bytes(&bytes) {
            Some(v) => v,
            None => {
                println!("  {}: malformed (skipped)", path.display());
                misses += 1;
                continue;
            }
        };
        match fvk.scan_voucher(&voucher, &issuer) {
            Ok(decrypted) => {
                let cur_label = currency_display(decrypted.note.asset_tag);
                println!(
                    "  {}: {} {cur_label}\n      note_commit: {}\n      state_root: {}",
                    path.display(),
                    decrypted.note.value,
                    hex::encode(voucher.note_commit.0),
                    hex::encode(voucher.state_root_after),
                );
                hits += 1;
            }
            Err(VoucherError::PublicInputMismatch) => {
                misses += 1;
            }
            Err(e) => {
                println!("  {}: voucher error: {e:?}", path.display());
                misses += 1;
            }
        }
    }
    println!(
        "audit-scan: {hits} decrypted, {misses} skipped (out of {})",
        files.len()
    );
    Ok(())
}

fn parse_pubkey(label: &str, hex_str: &str) -> Result<AuthKey> {
    let v = hex::decode(hex_str.trim()).context(format!("hex decode {label}"))?;
    if v.len() != 32 {
        bail!("{label}: expected 32-byte hex, got {} bytes", v.len());
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&v);
    Ok(AuthKey(buf))
}

fn cross_send(
    state: &mut State,
    from: &str,
    amount: u64,
    to_clerk_hex: &str,
    to_ivk_pk_hex: &str,
    out_path: &std::path::Path,
) -> Result<()> {
    use cipher_clerk::viewing_keys::EncryptedEnvelope;
    use cipher_clerk::voucher::Voucher;
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let to_clerk = parse_pubkey("to-clerk", to_clerk_hex)?;
    let to_ivk_pk = parse_pubkey("to-ivk-pk", to_ivk_pk_hex)?;
    let from_acc = state.account_by_name(from)?.clone();
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{from}`"))?
        .clone();
    let outgoing = ensure_peer_account(
        state,
        outgoing_account_name(&to_clerk, from_acc.ledger),
        AccountKind::Liability,
        from_acc.ledger,
    )?;

    // Snapshot the pre-debit ledger root so the voucher can pin its
    // claim to a specific state.
    let root_before = state.ledger.root();

    // Local debit: from_acc → outgoing-to-peer (in `from`'s currency).
    let amt = state.oracle.commit(amount);
    let t = Transfer::builder(journal)
        .debit(&from_acc, Layer::Settled, amt)
        .credit(&outgoing, Layer::Settled, amt)
        .signed_with(&[(&from_acc, &from_secret)]);
    let local_id = t.id;

    let results =
        state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected local debit: {:?}", results[0].status);
    }

    // Snapshot the post-debit root.
    let root_after = state.ledger.root();
    let blinding = state
        .oracle
        .openings
        .get(&amt.0)
        .map(|(_, b)| *b)
        .ok_or_else(|| anyhow!("opening missing for committed amount"))?;
    let envelope = EncryptedEnvelope::seal(amount, &blinding, &to_ivk_pk)
        .ok_or_else(|| anyhow!("failed to seal envelope (recipient ivk_pk decoding)"))?;
    let issuer_secret = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;

    // Populate the inner Proof using the trait-light proof API.
    // For Mode::Signature (today's baseline) this is a Schnorr sig
    // over voucher::proof::public_bytes; an external runtime would
    // produce External-mode bytes here instead. Either way, the
    // outer Voucher.signature continues to bind the whole wire
    // payload — the two checks complement each other.
    let issuer_pub = issuer_secret.public_key();
    let vp_public = cipher_clerk::voucher::proof::Public {
        issuer: issuer_pub,
        amount_commit: amt,
        state_root_before: root_before,
        state_root_after: root_after,
    };
    let inner_proof = cipher_clerk::proof::signature::sign(
        &cipher_clerk::voucher::proof::public_bytes(&vp_public),
        issuer_secret,
    );

    let voucher = Voucher::sign(
        amt,
        envelope,
        root_before,
        root_after,
        inner_proof,
        issuer_secret,
    );

    std::fs::write(out_path, voucher.to_bytes()).context(format!("write {}", out_path.display()))?;
    println!(
        "cross-send {amount} {} from `{from}` → voucher {}\n  local transfer: {}",
        currency_display(from_acc.ledger),
        out_path.display(),
        hex::encode(local_id.0),
    );
    Ok(())
}

fn cross_receive(
    state: &mut State,
    to: &str,
    voucher_path: &std::path::Path,
    from_clerk_hex: &str,
    expected_root_before_hex: Option<&str>,
) -> Result<()> {
    use cipher_clerk::voucher::Voucher;
    use cipher_clerk::viewing_keys::SpendKey;
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_clerk = parse_pubkey("from-clerk", from_clerk_hex)?;
    let bytes = std::fs::read(voucher_path)
        .context(format!("read {}", voucher_path.display()))?;
    let voucher = Voucher::from_bytes(&bytes)
        .ok_or_else(|| anyhow!("malformed voucher file"))?;
    let expected_root_before = match expected_root_before_hex {
        Some(s) => {
            let bytes = hex::decode(s.trim()).context("hex decode expected-root-before")?;
            if bytes.len() != 32 {
                bail!("expected-root-before must be 32 bytes hex, got {} bytes", bytes.len());
            }
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&bytes);
            Some(buf)
        }
        None => None,
    };
    voucher
        .verify_against(&from_clerk, expected_root_before)
        .map_err(|e| anyhow!("voucher outer-signature verification failed: {e:?}"))?;

    // Inner-Proof verification — routes through proof::signature for
    // Mode::Signature (today's baseline). For Mode::External, dispatch
    // to the user's runtime verifier here instead of bailing.
    {
        let vp_public = cipher_clerk::voucher::proof::Public {
            issuer: from_clerk,
            amount_commit: voucher.amount_commit,
            state_root_before: voucher.state_root_before,
            state_root_after: voucher.state_root_after,
        };
        let pub_bytes = cipher_clerk::voucher::proof::public_bytes(&vp_public);
        match voucher.proof.mode {
            cipher_clerk::proof::Mode::Signature => {
                cipher_clerk::proof::signature::verify(
                    &pub_bytes,
                    &from_clerk,
                    &voucher.proof,
                )
                .map_err(|e| anyhow!("voucher inner-proof verification failed: {e:?}"))?;
            }
            cipher_clerk::proof::Mode::External => {
                bail!(
                    "voucher carries Mode::External proof; CLI has no \
                     external-runtime verifier wired. Use a host-side \
                     verifier or downgrade to Mode::Signature."
                );
            }
        }
    }

    let to_acc = state.account_by_name(to)?.clone();
    let to_secret = state
        .secrets
        .get(&to_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{to}`"))?
        .clone();
    let to_spend = SpendKey::from_bytes(to_secret.to_bytes())
        .ok_or_else(|| anyhow!("non-canonical secret for `{to}`"))?;
    let to_ivk = to_spend.incoming_viewing_key();
    let (value, blinding) = voucher
        .envelope
        .open(&to_ivk)
        .ok_or_else(|| anyhow!("envelope MAC failed — wrong recipient or tampered voucher"))?;

    // Re-record the (commit, opening) so subsequent local operations
    // can sum/reveal it (e.g. balance_value walking history).
    state
        .oracle
        .openings
        .insert(voucher.amount_commit.0, (value, blinding));

    // Verify the opening actually opens amount_commit.
    let recommit = cipher_clerk::crypto::Amount::commit(value, &blinding);
    if recommit.0 != voucher.amount_commit.0 {
        bail!("decrypted opening does not match voucher amount_commit");
    }

    // Local credit: incoming-from-peer (asset) → to_acc.
    let incoming = ensure_peer_account(
        state,
        incoming_account_name(&from_clerk, to_acc.ledger),
        AccountKind::Asset,
        to_acc.ledger,
    )?;
    let incoming_secret = state
        .secrets
        .get(&incoming.id.0)
        .ok_or_else(|| anyhow!("no secret for incoming pseudo-account"))?
        .clone();
    let t = Transfer::builder(journal)
        .debit(&incoming, Layer::Settled, voucher.amount_commit)
        .credit(&to_acc, Layer::Settled, voucher.amount_commit)
        .signed_with(&[(&incoming, &incoming_secret)]);
    let local_id = t.id;
    let results =
        state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected local credit: {:?}", results[0].status);
    }
    let cur_label = currency_display(to_acc.ledger);
    println!(
        "cross-receive {value} {cur_label} → `{to}` (local transfer {})",
        hex::encode(local_id.0),
    );
    Ok(())
}

fn settle(
    state: &State,
    peer_hex: &str,
    currency: u32,
    window_start: u64,
    window_end: u64,
    out_path: &std::path::Path,
) -> Result<()> {
    use cipher_clerk::settlement::SettlementClaim;
    use curve25519_dalek::ristretto::RistrettoPoint;
    use curve25519_dalek::traits::Identity;
    let claimant_secret = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let claimant_pub = claimant_secret.public_key();
    let peer = parse_pubkey("peer", peer_hex)?;

    // Find the local outgoing-to-peer + incoming-from-peer accounts
    // for this currency, if they exist. Either may be absent (one-way
    // flow); zero out the missing side.
    let outgoing_name = outgoing_account_name(&peer, currency);
    let incoming_name = incoming_account_name(&peer, currency);
    let outgoing_pt = state
        .names
        .get(&outgoing_name)
        .and_then(|id| state.ledger.accounts.get(&id.0))
        .map(|a| {
            let cr = a.balances[Layer::Settled.as_index()].cr.to_point().unwrap_or_else(RistrettoPoint::identity);
            let dr = a.balances[Layer::Settled.as_index()].dr.to_point().unwrap_or_else(RistrettoPoint::identity);
            cr - dr
        })
        .unwrap_or_else(RistrettoPoint::identity);
    let incoming_pt = state
        .names
        .get(&incoming_name)
        .and_then(|id| state.ledger.accounts.get(&id.0))
        .map(|a| {
            let dr = a.balances[Layer::Settled.as_index()].dr.to_point().unwrap_or_else(RistrettoPoint::identity);
            let cr = a.balances[Layer::Settled.as_index()].cr.to_point().unwrap_or_else(RistrettoPoint::identity);
            dr - cr
        })
        .unwrap_or_else(RistrettoPoint::identity);
    let net_flow_pt = outgoing_pt - incoming_pt;
    let net_flow = cipher_clerk::crypto::Amount::from_point(&net_flow_pt);

    let claim = SettlementClaim::sign(
        claimant_pub,
        peer,
        currency,
        window_start,
        window_end,
        net_flow,
        claimant_secret,
    );
    std::fs::write(out_path, claim.to_bytes())
        .context(format!("write {}", out_path.display()))?;
    let cur_label = currency_display(currency);
    println!(
        "settlement claim → {}\n  claimant: {}\n  peer:     {}\n  currency: {cur_label}\n  window:   [{window_start}, {window_end}]",
        out_path.display(),
        hex::encode(claimant_pub.0),
        hex::encode(peer.0),
    );
    Ok(())
}

fn settle_verify(path: &std::path::Path) -> Result<()> {
    use cipher_clerk::settlement::SettlementClaim;
    let bytes = std::fs::read(path).context(format!("read {}", path.display()))?;
    let claim = SettlementClaim::from_bytes(&bytes)
        .ok_or_else(|| anyhow!("malformed settlement claim"))?;
    claim
        .verify_signature()
        .map_err(|e| anyhow!("settlement signature failed: {e:?}"))?;
    let cur_label = currency_display(claim.currency);
    println!(
        "verified settlement claim:\n  claimant: {}\n  peer:     {}\n  currency: {cur_label}\n  window:   [{}, {}]",
        hex::encode(claim.claimant_clerk.0),
        hex::encode(claim.peer_clerk.0),
        claim.window_start,
        claim.window_end,
    );
    Ok(())
}

fn settle_reconcile(a_path: &std::path::Path, b_path: &std::path::Path) -> Result<()> {
    use cipher_clerk::settlement::{reconcile, sum_commits, SettlementClaim};
    let a_bytes = std::fs::read(a_path).context(format!("read {}", a_path.display()))?;
    let b_bytes = std::fs::read(b_path).context(format!("read {}", b_path.display()))?;
    let a = SettlementClaim::from_bytes(&a_bytes).ok_or_else(|| anyhow!("malformed claim A"))?;
    let b = SettlementClaim::from_bytes(&b_bytes).ok_or_else(|| anyhow!("malformed claim B"))?;
    reconcile(&a, &b).map_err(|e| anyhow!("reconcile failed: {e:?}"))?;
    let sum = sum_commits(&a.net_flow, &b.net_flow);
    println!(
        "reconciled bilateral claims:\n  A claimant: {}  → owes peer (net commit)\n  B claimant: {}  → owes peer (net commit)\n  sum-of-commits: {}\n  (sum-of-commits opens to identity iff the underlying values cancel and blindings sum to zero — a v0.2 zk check)",
        hex::encode(a.claimant_clerk.0),
        hex::encode(b.claimant_clerk.0),
        hex::encode(sum.0),
    );
    Ok(())
}

/// Reserved name prefix for per-currency shielded-pool pseudo-accounts.
const POOL_PREFIX: &str = "pool-";

fn pool_name(currency: u32) -> String {
    format!("{POOL_PREFIX}{}", currency_display(currency))
}

/// Look up (or create) the standing shielded-pool asset account for a
/// currency. Mirrors the note pool's total balance — debited on `open`,
/// credited on `seal`.
fn ensure_pool(state: &mut State, currency: u32) -> Result<Account> {
    let name = pool_name(currency);
    if let Some(id) = state.names.get(&name).copied() {
        return state
            .ledger
            .accounts
            .get(&id.0)
            .cloned()
            .ok_or_else(|| anyhow!("`{name}` in name index but missing in ledger"));
    }
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let registrar = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;
    let kp = Keypair::generate();
    let account =
        Account::open(AccountKind::Asset, journal, kp.public, currency, BankCode::Vault);
    let create = CreateAccount::signed(account.clone(), registrar);
    let results = cipher_clerk::apply_account_creations(
        &mut state.ledger,
        &[create],
        &mut state.oracle,
        timestamp_seed(),
    );
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected pool-account creation `{name}`: {:?}", results[0].status);
    }
    state.names.insert(name.clone(), account.id);
    state.secrets.insert(account.id.0, kp.secret);
    println!("created shielded-pool account `{name}` ({})", hex::encode(account.id.0));
    Ok(account)
}

fn seal_note(
    state: &mut State,
    from: &str,
    to: &str,
    amount: u64,
) -> Result<()> {
    use rand_core::RngCore;
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(from)?.clone();
    let to_acc = state.account_by_name(to)?.clone();
    if from_acc.ledger != to_acc.ledger {
        bail!("seal requires source and recipient on the same currency");
    }
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{from}`"))?
        .clone();
    let pool_acc = ensure_pool(state, from_acc.ledger)?;

    let mut rho = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut rho);
    let blinding = Blinding::random(&mut rand_core::OsRng);
    // The note's owner is the recipient account's IVK pubkey (the
    // derivation root they'll use to scan + later open). For local
    // seals we have the recipient account's secret on hand, so we
    // derive their IVK pubkey directly. For cross-clerk shielded
    // sends, the sender obtains it via `account ivk-pk` on the peer.
    let to_secret = state
        .secrets
        .get(&to_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{to}` (note owner)"))?
        .clone();
    let to_spend_for_ivk = cipher_clerk::viewing_keys::SpendKey::from_bytes(to_secret.to_bytes())
        .ok_or_else(|| anyhow!("non-canonical secret for `{to}`"))?;
    let to_ivk_pk = to_spend_for_ivk.incoming_viewing_key().public();
    let note = cipher_clerk::notes::Note {
        asset_tag: from_acc.ledger,
        value: amount,
        owner: to_ivk_pk,
        blinding,
        rho,
    };
    let stx = cipher_clerk::notes::seal(
        &mut state.ledger,
        &mut state.note_pool,
        &mut state.oracle,
        journal,
        &from_acc,
        &from_secret,
        &pool_acc,
        note.clone(),
        timestamp_seed(),
    )
    .map_err(|e| anyhow!("seal failed: {e:?}"))?;
    let commit = stx.created[0];
    state.notes.insert(commit.0, note);
    let cur_label = currency_display(from_acc.ledger);
    println!(
        "sealed {amount} {cur_label} from `{from}` → note for `{to}` (commit {})",
        hex::encode(commit.0),
    );
    Ok(())
}

fn open_note(state: &mut State, commit_prefix: &str, dest: &str) -> Result<()> {
    use cipher_clerk::viewing_keys::SpendKey;
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let dest_acc = state.account_by_name(dest)?.clone();

    // Resolve the commitment prefix to a unique unspent note.
    let prefix_bytes = hex::decode(commit_prefix.trim()).context("commit-prefix hex decode")?;
    let mut hits: Vec<&[u8; 32]> = state
        .notes
        .keys()
        .filter(|k| k.starts_with(&prefix_bytes))
        .collect();
    if hits.is_empty() {
        bail!("no note matches commit prefix `{commit_prefix}`");
    }
    if hits.len() > 1 {
        bail!("ambiguous prefix `{commit_prefix}`: matches {} notes", hits.len());
    }
    let commit_bytes = *hits.remove(0);
    let note = state.notes.get(&commit_bytes).cloned().unwrap();

    if note.asset_tag != dest_acc.ledger {
        bail!(
            "currency mismatch: note is in {} but dest `{dest}` is in {}",
            note.asset_tag,
            dest_acc.ledger
        );
    }

    // Find the owner account by matching its derived IVK pubkey
    // against the note's owner field. The owner's secret is its
    // SpendKey for nullifier derivation.
    let mut owner_secret_opt: Option<SecretKey> = None;
    for secret in state.secrets.values() {
        if let Some(spend_candidate) = SpendKey::from_bytes(secret.to_bytes())
            && spend_candidate.incoming_viewing_key().public().0 == note.owner.0 {
                owner_secret_opt = Some(secret.clone());
                break;
            }
    }
    let owner_secret = owner_secret_opt
        .ok_or_else(|| anyhow!("no local account's IVK pubkey matches the note's owner"))?;
    let spend = SpendKey::from_bytes(owner_secret.to_bytes())
        .ok_or_else(|| anyhow!("non-canonical owner secret"))?;

    let pool_acc = ensure_pool(state, dest_acc.ledger)?;
    let pool_secret = state
        .secrets
        .get(&pool_acc.id.0)
        .ok_or_else(|| anyhow!("no secret for pool account"))?
        .clone();

    let _stx = cipher_clerk::notes::open(
        &mut state.ledger,
        &mut state.note_pool,
        &mut state.oracle,
        journal,
        &note,
        &spend,
        &pool_acc,
        &pool_secret,
        &dest_acc,
        timestamp_seed(),
    )
    .map_err(|e| anyhow!("open failed: {e:?}"))?;

    // Drop the now-spent note from the side index.
    state.notes.remove(&commit_bytes);

    let cur_label = currency_display(dest_acc.ledger);
    println!(
        "opened note → `{dest}` (+{} {cur_label}, commit {})",
        note.value,
        hex::encode(commit_bytes),
    );
    Ok(())
}

fn notes_list(state: &State) -> Result<()> {
    if state.notes.is_empty() && state.note_pool.nullifiers.is_empty() {
        println!("no notes");
        return Ok(());
    }
    if !state.notes.is_empty() {
        println!("{:<14} {:>10} {:<10} {:<14}", "COMMIT", "VALUE", "CURRENCY", "OWNER");
        for (commit, note) in &state.notes {
            let owner_name = state
                .ledger
                .accounts
                .iter()
                .find(|(_, a)| a.auth_key.0 == note.owner.0)
                .and_then(|(id, _)| state.name_by_id(&AccountId(*id)))
                .map(|s| s.to_string())
                .unwrap_or_else(|| hex::encode(&note.owner.0[..6]));
            let cur = currency_display(note.asset_tag);
            println!(
                "{:<14} {:>10} {:<10} {:<14}",
                &hex::encode(commit)[..12],
                note.value,
                cur,
                owner_name,
            );
        }
    }
    if !state.note_pool.nullifiers.is_empty() {
        println!("\nspent (nullifiers):");
        for nf in &state.note_pool.nullifiers {
            println!("  {}", hex::encode(nf));
        }
    }
    Ok(())
}

fn shielded_send(
    state: &mut State,
    from: &str,
    amount: u64,
    to_clerk_hex: &str,
    to_ivk_pk_hex: Option<&str>,
    to_address_bech: Option<&str>,
    fmd_precision: Option<u8>,
    out_path: &std::path::Path,
) -> Result<()> {
    use cipher_clerk::fmd::voucher::FlaggedShieldedVoucher;
    use cipher_clerk::fmd::Precision;
    use cipher_clerk::notes::Note;
    use cipher_clerk::stealth::Address;
    use cipher_clerk::viewing_keys::EncryptedNoteEnvelope;
    use cipher_clerk::voucher::ShieldedVoucher;
    use rand_core::RngCore;

    if fmd_precision.is_some() && to_address_bech.is_none() {
        bail!("--fmd-precision requires --to-address (the bundled ck_d is the FMD clue key)");
    }

    let journal = state.journal_id.ok_or_else(|| anyhow!("ledger not initialized"))?;
    let to_clerk = parse_pubkey("to-clerk", to_clerk_hex)?;

    // Resolve recipient: either a Bech32m stealth address (preferred
    // path) or a raw IVK pubkey (legacy). Exactly one must be set;
    // clap's `conflicts_with` enforces the at-most-one side.
    let stealth_dest = to_address_bech
        .map(|s| Address::from_bech32(s).ok_or_else(|| anyhow!("malformed stealth address")))
        .transpose()?;
    let to_ivk_pk = match (to_ivk_pk_hex, &stealth_dest) {
        (Some(hex), None) => Some(parse_pubkey("to-ivk-pk", hex)?),
        (None, Some(_)) => None,
        (None, None) => bail!("specify either --to-ivk-pk or --to-address"),
        (Some(_), Some(_)) => unreachable!("clap rejects both"),
    };

    let from_acc = state.account_by_name(from)?.clone();
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{from}`"))?
        .clone();
    let outgoing = ensure_peer_account(
        state,
        outgoing_account_name(&to_clerk, from_acc.ledger),
        AccountKind::Liability,
        from_acc.ledger,
    )?;

    let root_before = state.ledger.root();

    // Local debit: from_acc → outgoing-to-peer. We commit the value
    // with a fresh blinding so we can re-encrypt that blinding for
    // the recipient (they need it to open the kernel transfer's
    // amount_commit on their side).
    let transfer_blinding = Blinding::random(&mut rand_core::OsRng);
    let amt = cipher_clerk::crypto::Amount::commit(amount, &transfer_blinding);
    state.oracle.openings.insert(amt.0, (amount, transfer_blinding));
    let t = Transfer::builder(journal)
        .debit(&from_acc, Layer::Settled, amt)
        .credit(&outgoing, Layer::Settled, amt)
        .signed_with(&[(&from_acc, &from_secret)]);
    let local_id = t.id;
    let results = state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected local debit: {:?}", results[0].status);
    }
    let root_after = state.ledger.root();

    // Mint the note locally; envelope encrypts to recipient's
    // viewing key (legacy path) or to a stealth address (preferred
    // path).
    let mut rho = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut rho);
    let note_blinding = Blinding::random(&mut rand_core::OsRng);

    // Owner is set from the chosen destination — IVK pubkey for
    // legacy, address.pk_d for stealth. Stealth's seal_note_to_address
    // re-derives this internally; we pre-build the Note with the same
    // owner so its commitment matches what the recipient will compute.
    let owner = match (&to_ivk_pk, &stealth_dest) {
        (Some(pk), _) => *pk,
        (None, Some(addr)) => addr.pk_d,
        _ => unreachable!(),
    };
    let note = Note {
        asset_tag: from_acc.ledger,
        value: amount,
        owner,
        blinding: note_blinding,
        rho,
    };
    let note_commit = note
        .commitment()
        .ok_or_else(|| anyhow!("note's blinding is non-canonical (internal error)"))?;

    let envelope = match (&to_ivk_pk, &stealth_dest) {
        (Some(pk), _) => EncryptedNoteEnvelope::seal_note(
            note.asset_tag,
            note.value,
            &note.owner,
            &note.blinding,
            &note.rho,
            &transfer_blinding,
            pk,
        )
        .ok_or_else(|| anyhow!("envelope seal failed"))?,
        (None, Some(addr)) => EncryptedNoteEnvelope::seal_note_to_address(
            note.asset_tag,
            note.value,
            &note.blinding,
            &note.rho,
            &transfer_blinding,
            addr,
        )
        .ok_or_else(|| anyhow!("stealth envelope seal failed"))?,
        _ => unreachable!(),
    };

    let issuer_secret = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;

    // Inner Proof: signing-mode signature over voucher::proof::public_bytes,
    // covering (issuer, amount_commit, state_roots). Mirrors cross-send.
    let issuer_pub = issuer_secret.public_key();
    let vp_public = cipher_clerk::voucher::proof::Public {
        issuer: issuer_pub,
        amount_commit: amt,
        state_root_before: root_before,
        state_root_after: root_after,
    };
    let inner_proof = cipher_clerk::proof::signature::sign(
        &cipher_clerk::voucher::proof::public_bytes(&vp_public),
        issuer_secret,
    );

    let voucher = ShieldedVoucher::sign(
        amt,
        note_commit,
        envelope,
        root_before,
        root_after,
        inner_proof,
        issuer_secret,
    );

    // If --fmd-precision was set, wrap the voucher in a
    // FlaggedShieldedVoucher using the address's bundled ck_d.
    // The wire bytes the receiver sees auto-detect by domain tag.
    let (bytes, fmd_note) = match (fmd_precision, &stealth_dest) {
        (Some(gamma), Some(addr)) => {
            let prec = Precision::new(gamma)
                .ok_or_else(|| anyhow!("--fmd-precision must be 1..=24, got {gamma}"))?;
            let flagged = FlaggedShieldedVoucher::new_compact(
                voucher,
                &addr.ck_d,
                prec,
                &mut rand_core::OsRng,
            )
            .ok_or_else(|| anyhow!("address ck_d does not decompress"))?;
            (flagged.to_bytes(), Some(format!("flagged at γ={gamma} (FP rate 2^-{gamma})")))
        }
        _ => (voucher.to_bytes(), None),
    };

    std::fs::write(out_path, &bytes)
        .context(format!("write {}", out_path.display()))?;
    let cur_label = currency_display(from_acc.ledger);
    println!(
        "shielded-send {amount} {cur_label} from `{from}` → voucher {}\n  local transfer: {}\n  note commit:    {}",
        out_path.display(),
        hex::encode(local_id.0),
        hex::encode(note_commit.0),
    );
    if let Some(note) = fmd_note {
        println!("  fmd:            {note}");
    }
    Ok(())
}

fn shielded_receive(
    state: &mut State,
    voucher_path: &std::path::Path,
    from_clerk_hex: &str,
) -> Result<()> {
    use cipher_clerk::fmd::voucher::{
        FlaggedShieldedVoucher, FLAGGED_SHIELDED_VOUCHER_DOMAIN,
    };
    use cipher_clerk::viewing_keys::{IncomingViewingKey, SpendKey};
    use cipher_clerk::voucher::ShieldedVoucher;

    let journal = state.journal_id.ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_clerk = parse_pubkey("from-clerk", from_clerk_hex)?;
    let bytes = std::fs::read(voucher_path)
        .context(format!("read {}", voucher_path.display()))?;

    // Auto-detect the wire form: FlaggedShieldedVoucher prefixes with
    // its own domain tag. We don't act on the flag here (the wallet
    // already has ivk and can decrypt directly); we just unwrap to
    // get at the inner ShieldedVoucher and surface the precision in
    // the output.
    let (voucher, flag_note) = if bytes.starts_with(FLAGGED_SHIELDED_VOUCHER_DOMAIN) {
        let flagged = FlaggedShieldedVoucher::from_bytes(&bytes)
            .ok_or_else(|| anyhow!("malformed flagged-shielded-voucher"))?;
        let prec = flagged.flag().precision.as_u8();
        let (v, _f) = flagged.into_parts();
        (v, Some(format!("flagged at γ={prec}")))
    } else {
        let v = ShieldedVoucher::from_bytes(&bytes)
            .ok_or_else(|| anyhow!("malformed shielded voucher"))?;
        (v, None)
    };

    // Wallet-side scan: collect every locally-derivable IVK and let
    // ShieldedVoucher::scan find the one that decrypts. Returns
    // BadSignature / StateRootMismatch / PublicInputMismatch (no
    // matching IVK) on the first failure encountered.
    let ivks: Vec<IncomingViewingKey> = state
        .secrets
        .values()
        .filter_map(|s| SpendKey::from_bytes(s.to_bytes()))
        .map(|sk| sk.incoming_viewing_key())
        .collect();
    let decrypted = voucher
        .scan(&from_clerk, ivks.iter(), None)
        .map_err(|e| match e {
            cipher_clerk::voucher::VoucherError::BadSignature => {
                anyhow!("voucher outer-signature verification failed")
            }
            cipher_clerk::voucher::VoucherError::PublicInputMismatch => anyhow!(
                "no local IVK could decrypt the envelope (envelope MAC failed for every candidate)"
            ),
            other => anyhow!("voucher scan failed: {other:?}"),
        })?;
    let note = decrypted.note;
    let transfer_blinding = decrypted.transfer_blinding;

    // Inner-Proof verification — mirrors cross-receive. Mode::External
    // would dispatch to the user's runtime verifier; today's CLI bails.
    {
        let vp_public = cipher_clerk::voucher::proof::Public {
            issuer: from_clerk,
            amount_commit: voucher.amount_commit,
            state_root_before: voucher.state_root_before,
            state_root_after: voucher.state_root_after,
        };
        let pub_bytes = cipher_clerk::voucher::proof::public_bytes(&vp_public);
        match voucher.proof.mode {
            cipher_clerk::proof::Mode::Signature => {
                cipher_clerk::proof::signature::verify(
                    &pub_bytes,
                    &from_clerk,
                    &voucher.proof,
                )
                .map_err(|e| {
                    anyhow!("shielded-voucher inner-proof verification failed: {e:?}")
                })?;
            }
            cipher_clerk::proof::Mode::External => {
                bail!(
                    "shielded-voucher carries Mode::External proof; CLI has no \
                     external-runtime verifier wired."
                );
            }
        }
    }

    // Per-currency-pool credit + incoming-from-peer debit.
    let pool = ensure_pool(state, note.asset_tag)?;
    let incoming = ensure_peer_account(
        state,
        incoming_account_name(&from_clerk, note.asset_tag),
        AccountKind::Asset,
        note.asset_tag,
    )?;
    let incoming_secret = state
        .secrets
        .get(&incoming.id.0)
        .ok_or_else(|| anyhow!("no secret for incoming pseudo-account"))?
        .clone();

    // Record the cross-clerk transfer's opening so kernel range
    // checks succeed. The transfer_blinding came in the encrypted
    // envelope; combined with the note's plaintext value it opens the
    // voucher's amount_commit.
    state
        .oracle
        .openings
        .insert(voucher.amount_commit.0, (note.value, transfer_blinding));

    // Apply the kernel transfer. We use the voucher's amount_commit
    // for both entries so per-currency zero-sum holds (their sum is
    // 0 because both reference the same Pedersen point with opposite
    // direction tags).
    let t = Transfer::builder(journal)
        .debit(&incoming, Layer::Settled, voucher.amount_commit)
        .credit(&pool, Layer::Settled, voucher.amount_commit)
        .signed_with(&[(&incoming, &incoming_secret)]);
    let local_id = t.id;
    let results = state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected local credit: {:?}", results[0].status);
    }

    // Insert the note in the local pool + side index.
    state.note_pool.insert_commitment(voucher.note_commit);
    state.notes.insert(voucher.note_commit.0, note.clone());

    let cur_label = currency_display(note.asset_tag);
    println!(
        "shielded-receive: note for {} {cur_label} added to local pool\n  note commit:    {}\n  local transfer: {}",
        note.value,
        hex::encode(voucher.note_commit.0),
        hex::encode(local_id.0),
    );
    if let Some(note) = flag_note {
        println!("  fmd:            {note}");
    }
    println!("  (the note's owner can later `open` it to credit a transparent account)");
    Ok(())
}

fn voucher_inspect(path: &std::path::Path) -> Result<()> {
    use cipher_clerk::voucher::Voucher;
    let bytes = std::fs::read(path).context(format!("read {}", path.display()))?;
    let voucher = Voucher::from_bytes(&bytes)
        .ok_or_else(|| anyhow!("malformed voucher file"))?;
    println!("voucher inspection:");
    println!("  file size:           {} bytes", bytes.len());
    println!("  amount commit:       {}", hex::encode(voucher.amount_commit.0));
    println!("  ephemeral pubkey:    {}", hex::encode(voucher.envelope.ephemeral_pub.0));
    println!("  envelope ciphertext: {} bytes ({})", voucher.envelope.ciphertext.len(), hex::encode(&voucher.envelope.ciphertext));
    println!("  state_root_before:   {}", hex::encode(voucher.state_root_before));
    println!("  state_root_after:    {}", hex::encode(voucher.state_root_after));
    println!("  proof bytes:         {} bytes", voucher.proof.bytes.len());
    println!("  signature.r:         {}", hex::encode(voucher.signature.r));
    println!("  signature.s:         {}", hex::encode(voucher.signature.s));
    println!("\n  (run `cross-receive` to verify signature + decrypt envelope + post locally)");
    Ok(())
}

fn prove_balance_at_least(
    state: &State,
    name: &str,
    threshold: u64,
    out_path: &std::path::Path,
) -> Result<()> {
    let account = state.account_by_name(name)?;
    let balance = state.balance_value(account)?;
    if balance < threshold as i64 {
        bail!(
            "refusing to attest: `{name}` settled balance is {balance}, below threshold {threshold}"
        );
    }
    let secret = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;
    let state_root = state.ledger.root();
    let proof = cipher_clerk::disclosure::prove_balance_at_least(
        account.id,
        Layer::Settled,
        threshold,
        state_root,
        secret,
    );
    std::fs::write(out_path, &proof.bytes)
        .context(format!("write {}", out_path.display()))?;
    println!(
        "disclosure proof → {}\n  claim: balance(`{name}` @ Settled) ≥ {threshold}\n  state_root: {}\n  clerk:      {}",
        out_path.display(),
        hex::encode(state_root),
        hex::encode(secret.public_key().0),
    );
    Ok(())
}

fn prove_transfer_existed_cli(
    state: &State,
    id_prefix: &str,
    out_path: &std::path::Path,
) -> Result<()> {
    let transfer = find_transfer_by_prefix(&state.ledger, id_prefix)?;
    let secret = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;
    let state_root = state.ledger.root();
    let proof = cipher_clerk::disclosure::prove_transfer_existed(
        transfer.id,
        state_root,
        secret,
    );
    std::fs::write(out_path, &proof.bytes)
        .context(format!("write {}", out_path.display()))?;
    println!(
        "disclosure proof → {}\n  claim: transfer {} exists\n  state_root: {}\n  clerk:      {}",
        out_path.display(),
        hex::encode(transfer.id.0),
        hex::encode(state_root),
        hex::encode(secret.public_key().0),
    );
    Ok(())
}

fn prove_transfer_amount_equals_cli(
    state: &State,
    id_prefix: &str,
    value: u64,
    out_path: &std::path::Path,
) -> Result<()> {
    let transfer = find_transfer_by_prefix(&state.ledger, id_prefix)?;
    // Refuse to attest if any of the transfer's entry values doesn't
    // match the claim. (For multi-entry transfers, all entries on the
    // settled layer should share the same value.)
    let mut found = false;
    let mut amount_commit: Option<cipher_clerk::crypto::Amount> = None;
    for entry in &transfer.entries {
        if let Some((v, _)) = state.oracle.openings.get(&entry.amount.0).copied() {
            if v != value {
                bail!(
                    "refusing to attest: transfer {}'s entry value is {v}, not {value}",
                    hex::encode(transfer.id.0)
                );
            }
            found = true;
            amount_commit.get_or_insert(entry.amount);
        }
    }
    if !found {
        bail!("refusing to attest: no openings found for transfer entries");
    }
    let amount_commit = amount_commit.expect("found implies at least one entry");
    let secret = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;
    let state_root = state.ledger.root();
    let proof = cipher_clerk::disclosure::prove_transfer_amount_equals(
        transfer.id,
        value,
        amount_commit,
        state_root,
        secret,
    );
    std::fs::write(out_path, &proof.bytes)
        .context(format!("write {}", out_path.display()))?;
    println!(
        "disclosure proof → {}\n  claim: transfer {} amount = {value}\n  state_root: {}\n  clerk:      {}",
        out_path.display(),
        hex::encode(transfer.id.0),
        hex::encode(state_root),
        hex::encode(secret.public_key().0),
    );
    Ok(())
}

/// Verify a disclosure proof file.
///
/// Routes through the new `proof::signature::verify` API:
///
/// 1. Read the legacy `DisclosureProof.bytes` (= public_bytes || sig_64).
/// 2. Detect the claim shape via `DisclosureProof::kind`.
/// 3. Parse the public inputs and rebuild the matching
///    `disclosure::proof::*::Public` struct.
/// 4. Compute `disclosure::proof::*::public_bytes(&public)`.
/// 5. Build a `Proof { mode: Signature, bytes: sig_64 }` envelope.
/// 6. Call `proof::signature::verify(&public_bytes, &clerk, &proof)`.
///
/// Same wire format as before — the new module's domain tags
/// intentionally match the legacy ones, so a file produced by the
/// legacy `prove_*` helpers verifies through the new envelope path
/// without changes. An external runtime would just substitute step (5)
/// to pass `Mode::External` bytes; everything else stays identical.
fn verify_disclosure(proof_path: &std::path::Path, clerk_hex: &str) -> Result<()> {
    use cipher_clerk::disclosure::proof as dp;
    use cipher_clerk::disclosure::{DisclosureKind, DisclosureProof};
    use cipher_clerk::proof::{signature, Mode, Proof};

    let bytes = std::fs::read(proof_path).context(format!("read {}", proof_path.display()))?;
    let proof_record = DisclosureProof { bytes };
    let clerk = parse_pubkey("clerk", clerk_hex)?;

    // The legacy file format is `public_bytes || sig_64` — the trailing
    // 64 bytes are the signature.
    if proof_record.bytes.len() < 64 {
        bail!("disclosure proof file too short");
    }
    let sig_start = proof_record.bytes.len() - 64;
    let sig_bytes = proof_record.bytes[sig_start..].to_vec();
    let envelope = Proof {
        mode: Mode::Signature,
        bytes: sig_bytes,
    };

    match proof_record.kind() {
        Some(DisclosureKind::BalanceAtLeast) => {
            let (account, layer, threshold, state_root) = proof_record
                .parse_balance_at_least()
                .ok_or_else(|| anyhow!("malformed balance proof"))?;
            let public = dp::balance_at_least::Public {
                account,
                layer,
                threshold,
                state_root,
            };
            let public_bytes = dp::balance_at_least::public_bytes(&public);
            signature::verify(&public_bytes, &clerk, &envelope)
                .map_err(|e| anyhow!("verification FAILED: {e:?}"))?;
            println!(
                "verified balance-at-least:\n  account:    {}\n  layer:      {layer:?}\n  threshold:  {threshold}\n  state_root: {}\n  clerk:      {}",
                hex::encode(account.0),
                hex::encode(state_root),
                hex::encode(clerk.0),
            );
        }
        Some(DisclosureKind::TransferExisted) => {
            let (tid, state_root) = proof_record
                .parse_transfer_existed()
                .ok_or_else(|| anyhow!("malformed transfer-existed proof"))?;
            let public = dp::transfer_existed::Public {
                transfer_id: tid,
                state_root,
            };
            let public_bytes = dp::transfer_existed::public_bytes(&public);
            signature::verify(&public_bytes, &clerk, &envelope)
                .map_err(|e| anyhow!("verification FAILED: {e:?}"))?;
            println!(
                "verified transfer-existed:\n  transfer:   {}\n  state_root: {}\n  clerk:      {}",
                hex::encode(tid.0),
                hex::encode(state_root),
                hex::encode(clerk.0),
            );
        }
        Some(DisclosureKind::TransferAmountEquals) => {
            // Wire v2: legacy public bytes now match the new module's
            // `transfer_amount_equals::public_bytes` exactly, so the
            // verify path goes through the typed Public struct just
            // like the other claim shapes.
            let (tid, value, amount_commit, state_root) = proof_record
                .parse_transfer_amount_equals()
                .ok_or_else(|| anyhow!("malformed transfer-amount-equals proof"))?;
            let public = dp::transfer_amount_equals::Public {
                transfer_id: tid,
                value,
                amount_commit,
                state_root,
            };
            let public_bytes = dp::transfer_amount_equals::public_bytes(&public);
            signature::verify(&public_bytes, &clerk, &envelope)
                .map_err(|e| anyhow!("verification FAILED: {e:?}"))?;
            println!(
                "verified transfer-amount-equals:\n  transfer:   {}\n  value:      {value}\n  amount_commit: {}\n  state_root: {}\n  clerk:      {}",
                hex::encode(tid.0),
                hex::encode(amount_commit.0),
                hex::encode(state_root),
                hex::encode(clerk.0),
            );
        }
        Some(DisclosureKind::AggregateInWindow) => {
            bail!("aggregate-in-window verification not yet wired into CLI");
        }
        None => bail!("unknown disclosure kind"),
    }
    Ok(())
}

/// Reserved name prefix for FX revenue accounts (clerk's earnings on
/// exchanges).
const FX_REVENUE_PREFIX: &str = "fx_revenue-";

fn fx_revenue_name(currency: u32) -> String {
    format!("{FX_REVENUE_PREFIX}{}", currency_display(currency))
}

/// Look up (or create) the standing FX-revenue liability account for a
/// currency. Liability/equity-style: clerk's accumulated earnings in
/// that currency.
fn ensure_fx_revenue(state: &mut State, currency: u32) -> Result<Account> {
    let name = fx_revenue_name(currency);
    if let Some(id) = state.names.get(&name).copied() {
        return state
            .ledger
            .accounts
            .get(&id.0)
            .cloned()
            .ok_or_else(|| anyhow!("`{name}` in name index but missing in ledger"));
    }
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let registrar = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing"))?;
    let kp = Keypair::generate();
    let acct = Account::open(
        AccountKind::Equity,
        journal,
        kp.public,
        currency,
        BankCode::Equity,
    );
    let create = CreateAccount::signed(acct.clone(), registrar);
    let results = cipher_clerk::apply_account_creations(
        &mut state.ledger,
        &[create],
        &mut state.oracle,
        timestamp_seed(),
    );
    if results[0].status != EventStatus::Created {
        bail!("kernel rejected fx-revenue creation `{name}`: {:?}", results[0].status);
    }
    state.names.insert(name.clone(), acct.id);
    state.secrets.insert(acct.id.0, kp.secret);
    println!("created standing FX-revenue account `{name}` ({})", hex::encode(acct.id.0));
    Ok(acct)
}

fn exchange(
    state: &mut State,
    from: &str,
    to: &str,
    from_amount: u64,
    to_amount: u64,
    fee: u64,
) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(from)?.clone();
    let to_acc = state.account_by_name(to)?.clone();
    if from_acc.ledger == to_acc.ledger {
        bail!(
            "exchange requires accounts in different currencies; use `transfer` for same-currency moves"
        );
    }
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{from}`"))?
        .clone();
    let from_vault = ensure_vault(state, from_acc.ledger)?;
    let to_vault = ensure_vault(state, to_acc.ledger)?;
    let to_vault_secret = state
        .secrets
        .get(&to_vault.id.0)
        .ok_or_else(|| anyhow!("no secret on file for vault `{}`", vault_name(to_acc.ledger)))?
        .clone();

    if fee == 0 {
        // 4-entry exchange (no fee).
        let from_amt = state.oracle.commit(from_amount);
        let to_amt = state.oracle.commit(to_amount);
        let t = Transfer::builder(journal)
            .debit(&from_acc, Layer::Settled, from_amt)
            .credit(&from_vault, Layer::Settled, from_amt)
            .debit(&to_vault, Layer::Settled, to_amt)
            .credit(&to_acc, Layer::Settled, to_amt)
            .signed_with(&[(&from_acc, &from_secret), (&to_vault, &to_vault_secret)]);
        let transfer_id = t.id;
        let results =
            state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
        let r = &results[0];
        if r.status != EventStatus::Created {
            bail!("kernel rejected exchange: {:?}", r.status);
        }
        let from_label = currency_display(from_acc.ledger);
        let to_label = currency_display(to_acc.ledger);
        println!(
            "exchanged {from_amount} {from_label} from `{from}` for {to_amount} {to_label} into `{to}` (transfer {}, ts {})",
            hex::encode(transfer_id.0),
            r.timestamp,
        );
        return Ok(());
    }

    // 5-entry exchange with FX-revenue fee.
    // Per-currency zero-sum on USD: alice's debit (total_from, b1)
    // must point-equal the sum of the two credits ((from_amount, b2)
    // + (fee, b3)). For values that's automatic (total = from + fee).
    // For blindings we need b1 = b2 + b3, so we compose b1 explicitly
    // from two fresh draws.
    let fx_revenue = ensure_fx_revenue(state, from_acc.ledger)?;
    let total_from = from_amount.checked_add(fee).ok_or_else(|| anyhow!("from + fee overflow"))?;
    let payout_blinding = Blinding::random(&mut rand_core::OsRng);
    let fee_blinding = Blinding::random(&mut rand_core::OsRng);
    let total_blinding = {
        use curve25519_dalek::scalar::Scalar;
        let p = Scalar::from_canonical_bytes(payout_blinding.0).into_option().unwrap();
        let f = Scalar::from_canonical_bytes(fee_blinding.0).into_option().unwrap();
        Blinding((p + f).to_bytes())
    };
    let from_total_amt = state.oracle.commit_with_blinding(total_from, total_blinding);
    let from_payout_amt = state.oracle.commit_with_blinding(from_amount, payout_blinding);
    let fee_amt = state.oracle.commit_with_blinding(fee, fee_blinding);
    let to_amt = state.oracle.commit(to_amount);

    let t = Transfer::builder(journal)
        .debit(&from_acc, Layer::Settled, from_total_amt)
        .credit(&from_vault, Layer::Settled, from_payout_amt)
        .credit(&fx_revenue, Layer::Settled, fee_amt)
        .debit(&to_vault, Layer::Settled, to_amt)
        .credit(&to_acc, Layer::Settled, to_amt)
        .signed_with(&[(&from_acc, &from_secret), (&to_vault, &to_vault_secret)]);
    let transfer_id = t.id;
    let results =
        state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!("kernel rejected exchange: {:?}", r.status);
    }
    let from_label = currency_display(from_acc.ledger);
    let to_label = currency_display(to_acc.ledger);
    println!(
        "exchanged {from_amount} {from_label} from `{from}` for {to_amount} {to_label} into `{to}` (+{fee} {from_label} fee → fx_revenue) (transfer {}, ts {})",
        hex::encode(transfer_id.0),
        r.timestamp,
    );
    Ok(())
}

fn pending(state: &mut State, from: &str, to: &str, amount: u64) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(from)?.clone();
    let to_acc = state.account_by_name(to)?.clone();
    let from_secret = state
        .secrets
        .get(&from_acc.id.0)
        .ok_or_else(|| anyhow!("no secret on file for `{from}`"))?
        .clone();

    let amt = state.oracle.commit(amount);
    let t = Transfer::builder(journal)
        .flags(TransferFlags::PENDING)
        .debit(&from_acc, Layer::Pending, amt)
        .credit(&to_acc, Layer::Pending, amt)
        .signed_with(&[(&from_acc, &from_secret)]);
    let pending_id = t.id;

    let results =
        state.ledger.apply_batch_with_openings(&[t], &mut state.oracle, timestamp_seed());
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!("kernel rejected pending: {:?}", r.status);
    }
    let prefix = &hex::encode(pending_id.0)[..12];
    println!(
        "pending {amount} from `{from}` to `{to}` (id {}, ts {}) — finalize with `post {prefix}` or `void {prefix}`",
        hex::encode(pending_id.0),
        r.timestamp,
    );
    Ok(())
}

fn post_or_void(state: &mut State, pending_id_prefix: &str, is_post: bool) -> Result<()> {
    use cipher_clerk::ids::TxTemplateId;
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let pending = find_transfer_by_prefix(&state.ledger, pending_id_prefix)?;

    // Collect debited accounts in first-appearance order.
    let mut debited: Vec<AccountId> = Vec::new();
    for e in &pending.entries {
        if e.direction == Direction::Debit && !debited.contains(&e.account_id) {
            debited.push(e.account_id);
        }
    }
    let secrets: Vec<SecretKey> = debited
        .iter()
        .map(|id| {
            state
                .secrets
                .get(&id.0)
                .cloned()
                .ok_or_else(|| anyhow!("no secret for debited account {}", hex::encode(id.0)))
        })
        .collect::<Result<_>>()?;

    let flags = if is_post {
        TransferFlags::POST_PENDING_TRANSFER
    } else {
        TransferFlags::VOID_PENDING_TRANSFER
    };
    let mut t = Transfer::default();
    t.id = TransferId::random();
    t.journal_id = journal;
    t.tx_template_id = TxTemplateId::random();
    t.correlation_id = t.id;
    t.pending_id = Some(pending.id);
    t.flags = flags;

    let msg = t.signing_payload();
    use rand_core::OsRng;
    t.signatures = secrets.iter().map(|sk| sk.sign(&msg, &mut OsRng)).collect();

    let results = state.ledger.apply_batch_with_openings(
        &[t.clone()],
        &mut state.oracle,
        timestamp_seed(),
    );
    let r = &results[0];
    if r.status != EventStatus::Created {
        bail!(
            "kernel rejected {}: {:?}",
            if is_post { "post" } else { "void" },
            r.status
        );
    }
    println!(
        "{} pending {} (transfer {}, ts {})",
        if is_post { "posted" } else { "voided" },
        hex::encode(pending.id.0),
        hex::encode(t.id.0),
        r.timestamp,
    );
    Ok(())
}

fn find_transfer_by_prefix(
    ledger: &cipher_clerk::helpers::MemLedger,
    prefix: &str,
) -> Result<Transfer> {
    let bytes = hex::decode(prefix.trim()).map_err(|_| anyhow!("invalid hex prefix"))?;
    let mut hits: Vec<&Transfer> = ledger
        .transfers
        .values()
        .filter(|t| t.id.0.starts_with(&bytes))
        .collect();
    if hits.is_empty() {
        bail!("no transfer found matching `{prefix}`");
    }
    if hits.len() > 1 {
        bail!("ambiguous prefix `{prefix}`: matches {} transfers", hits.len());
    }
    Ok(hits.remove(0).clone())
}

fn show_balance(state: &State, name: &str) -> Result<()> {
    let account = state.account_by_name(name)?;
    let value = state.balance_value(account)?;
    let kind = match account.normal_balance {
        Direction::Debit => "asset",
        Direction::Credit => "liability",
    };
    println!("{name}: {value}  ({kind}, currency {})", account.ledger);
    Ok(())
}

fn show_history(state: &State, name: &str, limit: usize) -> Result<()> {
    let account = state.account_by_name(name)?;
    let page = state.ledger.account_history(&account.id, None, limit);
    if page.transfers.is_empty() {
        println!("{name}: no transfers yet");
        return Ok(());
    }
    println!("{:<12} {:<14} {:<10} {:<10} {:>10}", "TRANSFER", "TIMESTAMP", "FROM", "TO", "VALUE");
    for transfer in &page.transfers {
        let mut from = "?".to_string();
        let mut to = "?".to_string();
        let mut value: u64 = 0;
        for entry in &transfer.entries {
            let n = state.name_by_id(&entry.account_id).unwrap_or("?").to_string();
            match entry.direction {
                Direction::Debit => from = n,
                Direction::Credit => to = n,
            }
            if let Some((v, _)) = state.oracle.openings.get(&entry.amount.0) {
                value = *v;
            }
        }
        let id_short = &hex::encode(transfer.id.0)[..12];
        println!("{:<12} {:<14} {:<10} {:<10} {:>10}", id_short, transfer.timestamp, from, to, value);
    }
    if page.next_cursor.is_some() {
        println!("\n... more results — increase --limit to see them");
    }
    Ok(())
}

fn list_accounts(state: &State) -> Result<()> {
    if state.names.is_empty() {
        println!("no accounts");
        return Ok(());
    }
    println!("{:<16} {:<14} {:<10} {:<10} {:>10}", "NAME", "ID", "KIND", "CURRENCY", "BALANCE");
    for (name, id) in &state.names {
        let account = state.ledger.accounts.get(&id.0).expect("name index → ledger");
        let value = state.balance_value(account).unwrap_or(0);
        let kind = match account.normal_balance {
            Direction::Debit => "asset",
            Direction::Credit => "liability",
        };
        let currency = currency_display(account.ledger);
        println!(
            "{:<16} {:<14} {:<10} {:<10} {:>10}",
            name,
            &hex::encode(id.0)[..12],
            kind,
            currency,
            value,
        );
    }
    Ok(())
}

/// Real systems read a wall-clock ms timestamp; for the demo we step
/// from a fixed epoch using a counter file in the ledger dir would be
/// fine, but a single-shot CLI invocation can't share state between
/// commands. So we just use the current time in ms; the kernel still
/// stamps strictly-monotonic per-event timestamps internally.
fn timestamp_seed() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}
