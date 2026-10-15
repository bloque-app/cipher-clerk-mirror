//! CipherClerk CLI showcase.
//!
//! Walks through bootstrapping a journal, creating accounts, posting
//! transfers, and reading balances + paginated history — all backed by
//! CSV files on disk. The CLI holds every account's key, so it acts as
//! their host: each command runs under exactly the authority of the
//! owners the kernel's rule asks for. It therefore never meets
//! `Unauthorized`; the kernel's tests exercise the rule.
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

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};

use cipher_clerk::crypto::Blinding;
use cipher_clerk::helpers::MemLedger;
use cipher_clerk::kernel::needs_owner;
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
        assert_eq!(
            parse_currency("usdc").unwrap(),
            parse_currency("USDC").unwrap()
        );
        assert_eq!(
            parse_currency("Btc").unwrap(),
            parse_currency("BTC").unwrap()
        );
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
            CliKind::Asset => AccountKind::Asset,
            CliKind::Liability => AccountKind::Liability,
            CliKind::Equity => AccountKind::Equity,
            CliKind::Revenue => AccountKind::Revenue,
            CliKind::Expense => AccountKind::Expense,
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

/// Top-level commands. The flat surface (init, deposit, transfer, etc.)
/// covers everyday transparent operations; advanced privacy and
/// diagnostic surfaces are grouped into subcommands (`shielded`,
/// `settle`, `audit`, `fmd`, `stealth`, `inspect`).
#[derive(Subcommand)]
enum Cmd {
    /// Bootstrap a fresh journal in the ledger directory.
    Init {
        /// Application-defined journal code (e.g. tenant id).
        #[arg(long, default_value_t = 1)]
        code: u16,
    },
    /// Account management — create, share IVK pubkey.
    #[command(subcommand)]
    Account(AccountCmd),
    /// Print the local clerk's signing pubkey. Hand to peer clerks so
    /// they can verify the settlement claims we emit.
    ClerkPubkey,

    // ---------- everyday transparent flows ----------
    /// Introduce new value by funding an account from the vault.
    Deposit {
        /// Account to credit.
        account: String,
        /// Amount to deposit.
        amount: u64,
    },
    /// Apply a transparent transfer between two local accounts.
    Transfer {
        /// Account being debited.
        from: String,
        /// Account being credited.
        to: String,
        /// Amount, in the currency's smallest unit.
        amount: u64,
    },
    /// Authorize a payment without settling it (two-phase first leg).
    /// The reservation holds what a never-negative source may spend.
    Pending {
        from: String,
        to: String,
        amount: u64,
        /// How long the reservation lives, in milliseconds. After it
        /// expires it can only be voided, by either side.
        #[arg(long, default_value_t = 86_400_000)]
        timeout_ms: u64,
    },
    /// Finalize a prior `pending` (release hold; post to Settled).
    /// Pass any unique prefix of the pending transfer's id.
    Post { pending_id_prefix: String },
    /// Cancel a prior `pending` (release hold without settling).
    Void { pending_id_prefix: String },
    /// Close an account by draining it via a final transfer with
    /// `CLOSING_DEBIT` set; subsequent debits get DebitAccountAlreadyClosed.
    Close {
        /// Account to close.
        account: String,
        /// Recipient of the remaining balance.
        to: String,
        /// Amount to drain.
        amount: u64,
    },
    /// Cross-currency exchange (4-entry, or 5-entry with `--fee N`
    /// taking N in the `from` currency to a `fx_revenue-...` account).
    /// Per-currency zero-sum holds in both forms.
    Exchange {
        from: String,
        to: String,
        from_amount: u64,
        to_amount: u64,
        #[arg(long, default_value_t = 0)]
        fee: u64,
    },
    /// Show the current settled balance for an account.
    Balance { name: String },
    /// Page through transfer history for an account, newest first.
    History {
        name: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },

    // ---------- grouped advanced commands ----------
    /// Local note-pool ops (L2).
    #[command(subcommand)]
    Shielded(ShieldedCmd),
    /// Bilateral settlement claims and reconciliation.
    #[command(subcommand)]
    Settle(SettleCmd),
    /// Audit-grade key handoff.
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Fuzzy Message Detection (L3 metadata privacy). EXPERIMENTAL.
    #[command(subcommand)]
    Fmd(FmdCmd),
    /// Stealth payment addresses (L3 payee privacy). EXPERIMENTAL.
    #[command(subcommand)]
    Stealth(StealthCmd),
    /// Diagnostic / read-only inspection.
    #[command(subcommand)]
    Inspect(InspectCmd),

    /// Interactive shell. State is held in memory across commands;
    /// mutations are saved on `:save` or `:quit` (auto-saved on EOF).
    Repl,
}

#[derive(Subcommand)]
enum AccountCmd {
    /// Create a new account in the journal.
    ///
    /// Defaults to `liability` — the standard bank-customer pattern.
    /// Pick `asset` for vault-style accounts.
    Create {
        name: String,
        #[arg(long, value_enum, default_value_t = CliKind::Liability)]
        kind: CliKind,
        /// Application-defined account-type code (kernel does not interpret it).
        #[arg(long, default_value_t = 100)]
        code: u16,
        /// Currency / sub-ledger tag — ISO 4217 name (USD, EUR, …) or a raw u32 ledger id.
        #[arg(long, default_value = "USD", value_parser = parse_currency)]
        currency: u32,
        /// Allow this account to go negative. Default: false.
        #[arg(long, default_value_t = false)]
        allow_negative: bool,
    },
    /// Print the account's incoming-viewing-key pubkey (hex). Hand
    /// to a peer-clerk sender so they can seal an envelope to you.
    IvkPk { name: String },
}

/// Local note-pool ops (L2). Pair with `fmd` for L3 metadata privacy
/// and `stealth` for L3 payee privacy.
#[derive(Subcommand)]
enum ShieldedCmd {
    /// Move value from a transparent account into the local note
    /// pool (L2). Debits `from`; credits the standing
    /// `pool-{currency}`; mints a fresh note owned by `to`'s pubkey.
    Seal {
        from: String,
        to: String,
        amount: u64,
    },
    /// Move value from the local note pool back to a transparent
    /// account. Resolves the note by commitment-prefix; uses
    /// `dest`'s account secret as the spend key.
    Open { commit_prefix: String, dest: String },
    /// List unspent and spent notes in the local pool.
    List,
}

/// Bilateral settlement claims between two clerks.
#[derive(Subcommand)]
enum SettleCmd {
    /// Produce a signed settlement claim for net flow vs a peer
    /// clerk in one currency.
    File {
        #[arg(long)]
        peer: String,
        #[arg(long, default_value = "USD", value_parser = parse_currency)]
        currency: u32,
        #[arg(long, default_value_t = 0)]
        window_start: u64,
        #[arg(long, default_value_t = u64::MAX)]
        window_end: u64,
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Verify a settlement claim file: signature + claim metadata.
    Verify { path: PathBuf },
    /// Reconcile two bilateral claims (e.g. mine vs the peer's).
    /// Checks both signatures, peer↔claimant pairing, currency, and
    /// window equivalence.
    Reconcile { a: PathBuf, b: PathBuf },
}

/// Audit-grade key handoff.
#[derive(Subcommand)]
enum AuditCmd {
    /// Print the account's full viewing key (64 bytes, hex). Hand
    /// to an auditor.
    Export { name: String },
}

/// Fuzzy Message Detection — L3 metadata privacy. EXPERIMENTAL.
#[derive(Subcommand)]
enum FmdCmd {
    /// Write the account's FMD clue key. Hand to senders who want
    /// to attach a flag.
    ClueKey {
        name: String,
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Write the account's FMD detection key at the given precision.
    /// Default: wallet-level standard-form. With `--address <bech>`:
    /// per-address compact-form (capability separation per address).
    DetectionKey {
        name: String,
        #[arg(long, default_value_t = 8)]
        precision: u8,
        #[arg(long)]
        address: Option<String>,
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
}

/// Stealth payment addresses — L3 payee privacy. EXPERIMENTAL.
#[derive(Subcommand)]
enum StealthCmd {
    /// Print a fresh stealth payment address for `name` at
    /// `--index`. Bech32m-encoded (`cclerk1...`).
    Address {
        name: String,
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
}

/// Diagnostic / read-only inspection.
#[derive(Subcommand)]
enum InspectCmd {
    /// List every account in the journal.
    Accounts,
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
        Cmd::ClerkPubkey => clerk_pubkey(state)?,

        Cmd::Account(AccountCmd::Create {
            name,
            kind,
            code,
            currency,
            allow_negative,
        }) => {
            account_create(state, &name, kind, code, currency, allow_negative)?;
            save(state)?;
        }
        Cmd::Account(AccountCmd::IvkPk { name }) => account_ivk_pk(state, &name)?,

        Cmd::Deposit { account, amount } => {
            deposit(state, &account, amount)?;
            save(state)?;
        }
        Cmd::Transfer { from, to, amount } => {
            transfer(state, &from, &to, amount)?;
            save(state)?;
        }
        Cmd::Pending {
            from,
            to,
            amount,
            timeout_ms,
        } => {
            pending(state, &from, &to, amount, timeout_ms)?;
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
        Cmd::Close {
            account,
            to,
            amount,
        } => {
            close_account(state, &account, &to, amount)?;
            save(state)?;
        }
        Cmd::Exchange {
            from,
            to,
            from_amount,
            to_amount,
            fee,
        } => {
            exchange(state, &from, &to, from_amount, to_amount, fee)?;
            save(state)?;
        }
        Cmd::Balance { name } => show_balance(state, &name)?,
        Cmd::History { name, limit } => show_history(state, &name, limit)?,

        // ----- grouped advanced -----
        Cmd::Shielded(ShieldedCmd::Seal { from, to, amount }) => {
            seal_note(state, &from, &to, amount)?;
            save(state)?;
        }
        Cmd::Shielded(ShieldedCmd::Open {
            commit_prefix,
            dest,
        }) => {
            open_note(state, &commit_prefix, &dest)?;
            save(state)?;
        }
        Cmd::Shielded(ShieldedCmd::List) => notes_list(state)?,

        Cmd::Settle(SettleCmd::File {
            peer,
            currency,
            window_start,
            window_end,
            out,
        }) => {
            settle(state, &peer, currency, window_start, window_end, &out)?;
        }
        Cmd::Settle(SettleCmd::Verify { path }) => settle_verify(&path)?,
        Cmd::Settle(SettleCmd::Reconcile { a, b }) => settle_reconcile(&a, &b)?,

        Cmd::Audit(AuditCmd::Export { name }) => account_audit_export(state, &name)?,

        Cmd::Fmd(FmdCmd::ClueKey { name, out }) => account_fmd_clue_key(state, &name, &out)?,
        Cmd::Fmd(FmdCmd::DetectionKey {
            name,
            precision,
            address,
            out,
        }) => account_fmd_detection_key(state, &name, precision, address.as_deref(), &out)?,

        Cmd::Stealth(StealthCmd::Address { name, index }) => {
            account_stealth_address(state, &name, index)?
        }

        Cmd::Inspect(InspectCmd::Accounts) => list_accounts(state)?,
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
/// Returns `false` for read-only / file-output commands; `true` for
/// kernel-applying commands.
fn command_mutates_state(cmd: &Cmd) -> bool {
    !matches!(
        cmd,
        Cmd::Account(AccountCmd::IvkPk { .. })
            | Cmd::ClerkPubkey
            | Cmd::Balance { .. }
            | Cmd::History { .. }
            | Cmd::Settle(_)
            | Cmd::Audit(_)
            | Cmd::Fmd(_)
            | Cmd::Stealth(_)
            | Cmd::Inspect(_)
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
    println!(
        "initialized journal {} (code {})",
        hex::encode(journal.0),
        code
    );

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
fn ensure_vault(state: &mut State, currency: u32) -> Result<Account<Value>> {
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
    let kp = Keypair::generate();
    let vault = Account::open(
        AccountKind::Asset,
        journal,
        Holder::Operator(kp.public.0),
        currency,
        BankCode::Vault,
    )
    .map_err(|e| anyhow!("{e:?}"))?;
    create_account(state, &vault).context(format!("vault `{name}`"))?;
    state.names.insert(name.clone(), vault.id);
    state.secrets.insert(vault.id.0, kp.secret);
    println!(
        "created standing vault account `{name}` ({})",
        hex::encode(vault.id.0)
    );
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
    let kp = Keypair::generate();
    let kind: AccountKind = kind.into();
    // Debit-normal accounts are the operator's: their owner vouches
    // for assets arriving.
    let holder = match kind.normal_balance() {
        Direction::Debit => Holder::Operator(kp.public.0),
        Direction::Credit => Holder::User(kp.public.0),
    };
    let mut account =
        Account::open(kind, journal, holder, currency, code).map_err(|e| anyhow!("{e:?}"))?;
    if !allow_negative {
        account = account.with_flags(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE);
    }
    create_account(state, &account)?;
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

    let t = Transfer::builder(journal)
        .flags(TransferFlags::CLOSING_DEBIT)
        .debit(&from_acc, Layer::Settled, Value(amount))
        .credit(&to_acc, Layer::Settled, Value(amount))
        .build();
    let transfer_id = t.id;

    let r = apply(state, t);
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

    let t = Transfer::builder(journal)
        .debit(&from_acc, Layer::Settled, Value(amount))
        .credit(&to_acc, Layer::Settled, Value(amount))
        .build();
    let transfer_id = t.id;

    let r = apply(state, t);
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

    let t = Transfer::builder(journal)
        .debit(&vault, Layer::Settled, Value(amount))
        .credit(&target, Layer::Settled, Value(amount))
        .build();
    let transfer_id = t.id;

    let r = apply(state, t);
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
    std::fs::write(out, ck.to_bytes()).context(format!("write {}", out.display()))?;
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
        let addr = Address::from_bech32(s).ok_or_else(|| anyhow!("malformed stealth address"))?;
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

    std::fs::write(out, &bytes).context(format!("write {}", out.display()))?;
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

fn parse_pubkey(label: &str, hex_str: &str) -> Result<AuthKey> {
    let v = hex::decode(hex_str.trim()).context(format!("hex decode {label}"))?;
    if v.len() != 32 {
        bail!("{label}: expected 32-byte hex, got {} bytes", v.len());
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&v);
    Ok(AuthKey(buf))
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
    let claimant_secret = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let claimant_pub = claimant_secret.public_key();
    let peer = parse_pubkey("peer", peer_hex)?;

    // The local outgoing-to-peer (what we owe) and incoming-from-peer
    // (what we are owed) accounts for this currency, if they exist.
    // Either may be absent (one-way flow).
    let settled = |name: String| {
        state
            .names
            .get(&name)
            .and_then(|id| state.ledger.accounts.get(&id.0))
            .map_or(0, |a| a.net(Layer::Settled))
    };
    let net_flow = settled(outgoing_account_name(&peer, currency))
        - settled(incoming_account_name(&peer, currency));

    let claim = SettlementClaim::sign(
        claimant_pub,
        peer,
        currency,
        window_start,
        window_end,
        net_flow,
        claimant_secret,
    );
    std::fs::write(out_path, claim.to_bytes()).context(format!("write {}", out_path.display()))?;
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
    let claim =
        SettlementClaim::from_bytes(&bytes).ok_or_else(|| anyhow!("malformed settlement claim"))?;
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
    use cipher_clerk::settlement::{SettlementClaim, reconcile};
    let a_bytes = std::fs::read(a_path).context(format!("read {}", a_path.display()))?;
    let b_bytes = std::fs::read(b_path).context(format!("read {}", b_path.display()))?;
    let a = SettlementClaim::from_bytes(&a_bytes).ok_or_else(|| anyhow!("malformed claim A"))?;
    let b = SettlementClaim::from_bytes(&b_bytes).ok_or_else(|| anyhow!("malformed claim B"))?;
    reconcile(&a, &b).map_err(|e| anyhow!("reconcile failed: {e:?}"))?;
    println!(
        "reconciled bilateral claims:\n  A claimant: {}  owes peer {}\n  B claimant: {}  owes peer {}\n  (the two net flows cancel)",
        hex::encode(a.claimant_clerk.0),
        a.net_flow,
        hex::encode(b.claimant_clerk.0),
        b.net_flow,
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
fn ensure_pool(state: &mut State, currency: u32) -> Result<Account<Value>> {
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
    let kp = Keypair::generate();
    let account = Account::open(
        AccountKind::Asset,
        journal,
        Holder::Operator(kp.public.0),
        currency,
        BankCode::Vault,
    )
    .map_err(|e| anyhow!("{e:?}"))?;
    create_account(state, &account).context(format!("pool account `{name}`"))?;
    state.names.insert(name.clone(), account.id);
    state.secrets.insert(account.id.0, kp.secret);
    println!(
        "created shielded-pool account `{name}` ({})",
        hex::encode(account.id.0)
    );
    Ok(account)
}

fn seal_note(state: &mut State, from: &str, to: &str, amount: u64) -> Result<()> {
    use rand_core::RngCore;
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(from)?.clone();
    let to_acc = state.account_by_name(to)?.clone();
    if from_acc.ledger != to_acc.ledger {
        bail!("seal requires source and recipient on the same currency");
    }
    let pool_acc = ensure_pool(state, from_acc.ledger)?;

    let mut rho = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut rho);
    let blinding = Blinding::random(&mut rand_core::OsRng);
    // The note's owner is the recipient's spend key, which must open
    // it: the CLI reuses each account's key as its spend key, so the
    // owner is the recipient account's owner.
    let note = cipher_clerk::notes::Note {
        asset_tag: from_acc.ledger,
        value: amount,
        owner: AuthKey(to_acc.owner),
        blinding,
        rho,
    };
    // The pool, an asset, shrinks by the credit: its owner agrees.
    let authority = Authority::of([from_acc.owner, pool_acc.owner]);
    let stx = cipher_clerk::notes::seal(
        &mut state.ledger,
        &mut state.note_pool,
        journal,
        &from_acc,
        &pool_acc,
        authority,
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
        bail!(
            "ambiguous prefix `{commit_prefix}`: matches {} notes",
            hits.len()
        );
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

    // The owner's key is its spend key, for the nullifier.
    let owner_secret = state
        .secrets
        .values()
        .find(|secret| secret.public_key() == note.owner)
        .cloned()
        .ok_or_else(|| anyhow!("no local account's key owns the note"))?;
    let spend = SpendKey::from_bytes(owner_secret.to_bytes())
        .ok_or_else(|| anyhow!("non-canonical owner secret"))?;

    let pool_acc = ensure_pool(state, dest_acc.ledger)?;
    let authority = Authority::of([pool_acc.owner, dest_acc.owner]);

    let _stx = cipher_clerk::notes::open(
        &mut state.ledger,
        &mut state.note_pool,
        journal,
        &note,
        &spend,
        &pool_acc,
        &dest_acc,
        authority,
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
        println!(
            "{:<14} {:>10} {:<10} {:<14}",
            "COMMIT", "VALUE", "CURRENCY", "OWNER"
        );
        for (commit, note) in &state.notes {
            let owner_name = state
                .ledger
                .accounts
                .iter()
                .find(|(_, a)| a.owner == note.owner.0)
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

/// Reserved name prefix for FX revenue accounts (clerk's earnings on
/// exchanges).
const FX_REVENUE_PREFIX: &str = "fx_revenue-";

fn fx_revenue_name(currency: u32) -> String {
    format!("{FX_REVENUE_PREFIX}{}", currency_display(currency))
}

/// Look up (or create) the standing FX-revenue liability account for a
/// currency. Liability/equity-style: clerk's accumulated earnings in
/// that currency.
fn ensure_fx_revenue(state: &mut State, currency: u32) -> Result<Account<Value>> {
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
    let kp = Keypair::generate();
    let acct = Account::open(
        AccountKind::Equity,
        journal,
        Holder::Operator(kp.public.0),
        currency,
        BankCode::Equity,
    )
    .map_err(|e| anyhow!("{e:?}"))?;
    create_account(state, &acct).context(format!("fx-revenue account `{name}`"))?;
    state.names.insert(name.clone(), acct.id);
    state.secrets.insert(acct.id.0, kp.secret);
    println!(
        "created standing FX-revenue account `{name}` ({})",
        hex::encode(acct.id.0)
    );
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
    let from_vault = ensure_vault(state, from_acc.ledger)?;
    let to_vault = ensure_vault(state, to_acc.ledger)?;

    // Four entries, or five with a fee taken in the `from` currency:
    // each currency's debits equal its credits.
    let total_from = from_amount
        .checked_add(fee)
        .ok_or_else(|| anyhow!("from + fee overflow"))?;
    let mut t = Transfer::builder(journal)
        .debit(&from_acc, Layer::Settled, Value(total_from))
        .credit(&from_vault, Layer::Settled, Value(from_amount));
    if fee > 0 {
        let fx_revenue = ensure_fx_revenue(state, from_acc.ledger)?;
        t = t.credit(&fx_revenue, Layer::Settled, Value(fee));
    }
    let t = t
        .debit(&to_vault, Layer::Settled, Value(to_amount))
        .credit(&to_acc, Layer::Settled, Value(to_amount))
        .build();
    let transfer_id = t.id;
    let r = apply(state, t);
    if r.status != EventStatus::Created {
        bail!("kernel rejected exchange: {:?}", r.status);
    }
    let from_label = currency_display(from_acc.ledger);
    let to_label = currency_display(to_acc.ledger);
    let fee_note = if fee > 0 {
        format!(" (+{fee} {from_label} fee → fx_revenue)")
    } else {
        String::new()
    };
    println!(
        "exchanged {from_amount} {from_label} from `{from}` for {to_amount} {to_label} into `{to}`{fee_note} (transfer {}, ts {})",
        hex::encode(transfer_id.0),
        r.timestamp,
    );
    Ok(())
}

fn pending(state: &mut State, from: &str, to: &str, amount: u64, timeout_ms: u64) -> Result<()> {
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let from_acc = state.account_by_name(from)?.clone();
    let to_acc = state.account_by_name(to)?.clone();

    let t = Transfer::builder(journal)
        .flags(TransferFlags::PENDING)
        .timeout(timeout_ms)
        .debit(&from_acc, Layer::Pending, Value(amount))
        .credit(&to_acc, Layer::Pending, Value(amount))
        .build();
    let pending_id = t.id;

    let r = apply(state, t);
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
    let journal = state
        .journal_id
        .ok_or_else(|| anyhow!("ledger not initialized"))?;
    let pending = find_transfer_by_prefix(&state.ledger, pending_id_prefix)?;

    let flags = if is_post {
        TransferFlags::POST_PENDING_TRANSFER
    } else {
        TransferFlags::VOID_PENDING_TRANSFER
    };
    // The payee captures or releases the reservation.
    let t = Transfer::builder(journal)
        .finalizing(pending.id)
        .flags(flags)
        .build();
    let transfer_id = t.id;

    let r = apply(state, t);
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
        hex::encode(transfer_id.0),
        r.timestamp,
    );
    Ok(())
}

fn find_transfer_by_prefix(ledger: &MemLedger, prefix: &str) -> Result<Transfer<Value>> {
    let bytes = hex::decode(prefix.trim()).map_err(|_| anyhow!("invalid hex prefix"))?;
    let mut hits: Vec<&Transfer<Value>> = ledger
        .transfers
        .values()
        .filter(|t| t.id.0.starts_with(&bytes))
        .collect();
    if hits.is_empty() {
        bail!("no transfer found matching `{prefix}`");
    }
    if hits.len() > 1 {
        bail!(
            "ambiguous prefix `{prefix}`: matches {} transfers",
            hits.len()
        );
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
    println!(
        "{:<12} {:<14} {:<10} {:<10} {:>10}",
        "TRANSFER", "TIMESTAMP", "FROM", "TO", "VALUE"
    );
    for transfer in &page.transfers {
        let mut from = "?".to_string();
        let mut to = "?".to_string();
        let mut value: u64 = 0;
        for entry in &transfer.entries {
            let n = state
                .name_by_id(&entry.account_id)
                .unwrap_or("?")
                .to_string();
            match entry.direction {
                Direction::Debit => from = n,
                Direction::Credit => to = n,
            }
            value = entry.amount.0;
        }
        let id_short = &hex::encode(transfer.id.0)[..12];
        println!(
            "{:<12} {:<14} {:<10} {:<10} {:>10}",
            id_short, transfer.timestamp, from, to, value
        );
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
    println!(
        "{:<16} {:<14} {:<10} {:<10} {:>10}",
        "NAME", "ID", "KIND", "CURRENCY", "BALANCE"
    );
    for (name, id) in &state.names {
        let account = state
            .ledger
            .accounts
            .get(&id.0)
            .expect("name index → ledger");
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

/// Creates `account` under the journal's registrar, whose key the CLI
/// holds.
fn create_account(state: &mut State, account: &Account<Value>) -> Result<()> {
    let registrar = state
        .registrar_secret
        .as_ref()
        .ok_or_else(|| anyhow!("registrar secret missing — re-init"))?
        .public_key();
    let event = Authorized::new(account.clone(), Authority::of([registrar.0]));
    let results =
        cipher_clerk::apply_account_creations(&mut state.ledger, &[event], timestamp_seed());
    match results[0].status {
        EventStatus::Created => Ok(()),
        status => bail!("kernel rejected account creation: {status:?}"),
    }
}

/// Applies `t` under the authority of the owners the kernel's rule
/// asks of it. The CLI holds every account's key, so it acts for them.
fn apply(state: &mut State, t: Transfer<Value>) -> EventResult {
    let owners = owners_needed(&state.ledger, &t);
    let event = Authorized::new(t, Authority::of(owners));
    cipher_clerk::apply_batch(&mut state.ledger, &[event], timestamp_seed())[0]
}

/// Each entry's owner but a push payment's; for a post or void, the
/// pending's creditors.
fn owners_needed(ledger: &MemLedger, t: &Transfer<Value>) -> Vec<Owner> {
    let account = |e: &Entry<Value>| ledger.accounts.get(&e.account_id.0);
    let finalizing = t.flags.contains(TransferFlags::POST_PENDING_TRANSFER)
        || t.flags.contains(TransferFlags::VOID_PENDING_TRANSFER);
    if finalizing {
        let pending = t.pending_id.and_then(|id| ledger.transfers.get(&id.0));
        return pending
            .into_iter()
            .flat_map(|p| &p.entries)
            .filter(|e| e.direction == Direction::Credit)
            .filter_map(|e| Some(account(e)?.owner))
            .collect();
    }
    let closing_credit = t.flags.contains(TransferFlags::CLOSING_CREDIT);
    t.entries
        .iter()
        .filter_map(|e| {
            let a = account(e)?;
            needs_owner(e.direction, a.normal_balance, closing_credit).then_some(a.owner)
        })
        .collect()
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
