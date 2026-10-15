//! The cipherclerk CLI: a showcase of the transparent ledger and of
//! payments and settlement between spaces.
//!
//! Each ledger directory is one space, and the CLI is its host. It
//! holds every owner's key and signs each event with the keys of the
//! owners who act: by default those the kernel's rule asks for, or the
//! accounts `--by` names. The `signatures` helper turns the signatures
//! into the event's authority, as a standalone host does. Between
//! spaces the CLI stands in for the transport, which carries a payment
//! message and names its sender, and for the anchors a VOS host
//! commits.
//!
//! ```text
//!   cipherclerk -p a init
//!   cipherclerk -p a account open alice
//!   cipherclerk -p a deposit alice 1000
//!   cipherclerk -p a pending alice bob 50 --timeout-ms 60000
//!   cipherclerk -p a check alice at-least 900
//!   cipherclerk -p a pay alice --to <space b> --recipient <account> 100 -o pay.hex
//!   cipherclerk -p b receive pay.hex --from <space a>
//!   cipherclerk -p a anchor 2
//!   cipherclerk -p a window <space b> 1 2 -o a.hex
//!   cipherclerk reconcile a.hex b.hex
//! ```

mod currency;
mod ops;
mod spaces;
mod state;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};

use cipher_clerk::prelude::*;

use currency::parse_currency;
use ops::{Opening, Predicate};
use state::State;

/// The five account kinds, for clap.
#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Asset,
    Liability,
    Equity,
    Revenue,
    Expense,
}

impl From<Kind> for AccountKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Asset => AccountKind::Asset,
            Kind::Liability => AccountKind::Liability,
            Kind::Equity => AccountKind::Equity,
            Kind::Revenue => AccountKind::Revenue,
            Kind::Expense => AccountKind::Expense,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "cipherclerk",
    version,
    about = "A double-entry ledger per space, with payments and settlement between spaces"
)]
struct Cli {
    /// The ledger directory: one space.
    #[arg(short, long, default_value = "./ledger")]
    path: PathBuf,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start a space: its id, a journal, a registrar and an operator.
    Init {
        /// Application-defined journal code.
        #[arg(long, default_value_t = 1)]
        code: u16,
        /// The space's id (64 hex); random when absent.
        #[arg(long)]
        space: Option<String>,
    },
    /// Print the space's ids and counts.
    Info,
    /// Print the space's id.
    Space,
    /// Open an account, or print one's id.
    #[command(subcommand)]
    Account(AccountCmd),
    /// List the accounts with their balances.
    Accounts,

    /// Issue funds into an account from its currency's vault.
    Deposit { account: String, amount: u64 },
    /// Move funds between two accounts of one currency.
    Transfer {
        from: String,
        to: String,
        amount: u64,
        /// Act as these accounts' owners (`operator` for the operator)
        /// instead of those the rule asks for.
        #[arg(long, value_delimiter = ',')]
        by: Vec<String>,
    },
    /// Reserve funds for a payee, held until posted, voided or expired.
    Pending {
        from: String,
        to: String,
        amount: u64,
        /// The reservation's life, in milliseconds. Once it expires it
        /// can no longer be posted, and either side may void it.
        #[arg(long, default_value_t = 86_400_000)]
        timeout_ms: u64,
        #[arg(long, value_delimiter = ',')]
        by: Vec<String>,
    },
    /// Capture a reservation (any unique prefix of its id). The payee
    /// posts.
    Post {
        id: String,
        #[arg(long, value_delimiter = ',')]
        by: Vec<String>,
    },
    /// Release a reservation. The payee voids; once it has expired, the
    /// payer may too.
    Void {
        id: String,
        #[arg(long, value_delimiter = ',')]
        by: Vec<String>,
    },
    /// Void a settled transfer with its mirror, under the authority the
    /// rule asks of the mirror.
    Reverse {
        id: String,
        #[arg(long, value_delimiter = ',')]
        by: Vec<String>,
    },
    /// Drain an account into another and close it.
    Close {
        account: String,
        to: String,
        amount: u64,
    },
    /// Exchange between currencies through the operator's
    /// `fx_position` accounts, each currency balanced on its own;
    /// `--fee` takes a fee in the source currency.
    Exchange {
        from: String,
        to: String,
        from_amount: u64,
        to_amount: u64,
        #[arg(long, default_value_t = 0)]
        fee: u64,
    },
    /// An account's available, settled and held balances.
    Balance { name: String },
    /// An account's transfers, newest first.
    History {
        name: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Answer a predicate over an account's available balance.
    Check {
        name: String,
        #[command(subcommand)]
        predicate: PredicateCmd,
    },

    /// Pay a recipient in another space: the payer's half, and the
    /// message for the peer.
    Pay {
        payer: String,
        /// The peer space's id.
        #[arg(long)]
        to: String,
        /// The recipient's account id in the peer space.
        #[arg(long)]
        recipient: String,
        amount: u64,
        /// Where to write the message; printed when absent.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Credit a payment message from another space.
    Receive {
        /// The message file `pay` wrote.
        message: PathBuf,
        /// The sender's space id, as the transport authenticated it.
        #[arg(long)]
        from: String,
    },
    /// Record an anchor closing `window`, on the schedule the spaces
    /// share.
    Anchor { window: u64 },
    /// State what this space owes a peer over the window between two
    /// anchors.
    Window {
        /// The peer space's id.
        peer: String,
        from: u64,
        to: u64,
        #[arg(long, default_value = "USD", value_parser = parse_currency)]
        currency: u32,
        /// Where to write the statement; printed when absent.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Check two spaces' window statements against each other, as the
    /// JAM agent does.
    Reconcile { a: PathBuf, b: PathBuf },

    /// An interactive shell over one space, saving on `:save` and
    /// `:quit`.
    Repl,
}

#[derive(Subcommand)]
enum AccountCmd {
    /// Open an account through `Account::open`: a user may hold only a
    /// credit-normal account.
    Open {
        name: String,
        #[arg(long, value_enum, default_value_t = Kind::Liability)]
        kind: Kind,
        /// Held by the operator, who may hold any kind.
        #[arg(long, conflicts_with = "owner_of")]
        operator: bool,
        /// Held by the owner of this account rather than a new user.
        #[arg(long)]
        owner_of: Option<String>,
        /// ISO 4217 name, a built-in crypto symbol or a raw ledger id.
        #[arg(long, default_value = "USD", value_parser = parse_currency)]
        currency: u32,
        /// Application-defined account code.
        #[arg(long, default_value_t = 100)]
        code: u16,
        /// Allow a negative balance; by default the balance may not go
        /// below zero.
        #[arg(long)]
        allow_negative: bool,
        /// Refuse credits the owner did not authorize.
        #[arg(long)]
        refuse_pushes: bool,
    },
    /// Print an account's id.
    Id { name: String },
}

#[derive(Subcommand)]
enum PredicateCmd {
    AtLeast { threshold: u64 },
    AtMost { threshold: u64 },
    Within { low: u64, high: u64 },
}

fn main() -> Result<()> {
    let args = Cli::parse();
    // The JAM agent's check reads two statements and no space.
    if let Cmd::Reconcile { a, b } = &args.cmd {
        return spaces::reconcile(a, b);
    }
    let mut state = State::load(&args.path).context("load state")?;
    if matches!(args.cmd, Cmd::Repl) {
        return repl(&mut state, &args.path);
    }
    let mutates = mutates(&args.cmd);
    dispatch(args.cmd, &mut state, &args.path)?;
    if mutates {
        state.save(&args.path).context("save state")?;
    }
    Ok(())
}

/// Whether `cmd` changes the space, so it is saved after.
fn mutates(cmd: &Cmd) -> bool {
    !matches!(
        cmd,
        Cmd::Info
            | Cmd::Space
            | Cmd::Account(AccountCmd::Id { .. })
            | Cmd::Accounts
            | Cmd::Balance { .. }
            | Cmd::History { .. }
            | Cmd::Check { .. }
            | Cmd::Window { .. }
            | Cmd::Reconcile { .. }
            | Cmd::Repl
    )
}

/// Runs `cmd` on `state`. A payment saves the space at `path` before
/// its message leaves, in the shell too, so a crash cannot send a
/// message whose debit was lost.
fn dispatch(cmd: Cmd, state: &mut State, path: &Path) -> Result<()> {
    match cmd {
        Cmd::Init { code, space } => {
            let space = space.as_deref().map(spaces::space_id).transpose()?;
            ops::init(state, code, space)
        }
        Cmd::Info => ops::info(state),
        Cmd::Space => {
            println!("{}", hex::encode(state.space()?.id));
            Ok(())
        }
        Cmd::Account(AccountCmd::Open {
            name,
            kind,
            operator,
            owner_of,
            currency,
            code,
            allow_negative,
            refuse_pushes,
        }) => {
            let mut flags = AccountFlags::NONE;
            if !allow_negative {
                flags = flags.union(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE);
            }
            if refuse_pushes {
                flags = flags.union(AccountFlags::CREDITS_NEED_OWNER);
            }
            let how = Opening {
                kind: kind.into(),
                operator,
                owner_of,
                currency,
                code,
                flags,
            };
            ops::open(state, &name, how)
        }
        Cmd::Account(AccountCmd::Id { name }) => {
            println!("{}", hex::encode(state.account(&name)?.id.0));
            Ok(())
        }
        Cmd::Accounts => ops::accounts(state),
        Cmd::Deposit { account, amount } => ops::deposit(state, &account, amount),
        Cmd::Transfer {
            from,
            to,
            amount,
            by,
        } => ops::transfer(state, &from, &to, amount, &by),
        Cmd::Pending {
            from,
            to,
            amount,
            timeout_ms,
            by,
        } => ops::pending(state, &from, &to, amount, timeout_ms, &by),
        Cmd::Post { id, by } => ops::finalize(state, &id, true, &by),
        Cmd::Void { id, by } => ops::finalize(state, &id, false, &by),
        Cmd::Reverse { id, by } => ops::reverse(state, &id, &by),
        Cmd::Close {
            account,
            to,
            amount,
        } => ops::close(state, &account, &to, amount),
        Cmd::Exchange {
            from,
            to,
            from_amount,
            to_amount,
            fee,
        } => ops::exchange(state, &from, &to, (from_amount, to_amount), fee),
        Cmd::Balance { name } => ops::balance(state, &name),
        Cmd::History { name, limit } => ops::history(state, &name, limit),
        Cmd::Check { name, predicate } => {
            let predicate = match predicate {
                PredicateCmd::AtLeast { threshold } => Predicate::AtLeast(threshold),
                PredicateCmd::AtMost { threshold } => Predicate::AtMost(threshold),
                PredicateCmd::Within { low, high } => Predicate::Within(low, high),
            };
            ops::check(state, &name, predicate)
        }
        Cmd::Pay {
            payer,
            to,
            recipient,
            amount,
            out,
        } => {
            let (peer, recipient) = (spaces::space_id(&to)?, spaces::account_id(&recipient)?);
            let message = spaces::pay(state, &payer, peer, recipient, amount)?;
            state.save(path).context("save state")?;
            match out {
                Some(out) => {
                    std::fs::write(&out, &message)
                        .with_context(|| format!("write {}", out.display()))?;
                    println!("  message → {}", out.display());
                }
                None => println!("  message {message}"),
            }
            Ok(())
        }
        Cmd::Receive { message, from } => {
            spaces::receive(state, &message, spaces::space_id(&from)?)
        }
        Cmd::Anchor { window } => spaces::anchor(state, window),
        Cmd::Window {
            peer,
            from,
            to,
            currency,
            out,
        } => spaces::window(
            state,
            spaces::space_id(&peer)?,
            (from, to),
            currency,
            out.as_deref(),
        ),
        Cmd::Reconcile { a, b } => spaces::reconcile(&a, &b),
        Cmd::Repl => bail!("already in the shell"),
    }
}

/// Reads commands from stdin against one in-memory state, which reaches
/// the disk on `:save`, `:quit` or end of input. A line is split on
/// whitespace and parsed as the arguments after `cipherclerk`.
fn repl(state: &mut State, path: &Path) -> Result<()> {
    use std::io::{BufRead, Write};

    println!(
        "cipherclerk shell on {}: :help for built-ins, :quit to save and leave",
        path.display()
    );
    let mut dirty = false;
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    loop {
        print!("{}❯ ", if dirty { "(unsaved) " } else { "" });
        std::io::stdout().flush().ok();
        let Some(line) = lines.next().transpose().context("read stdin")? else {
            if dirty {
                state.save(path).context("save state")?;
                println!("(saved at end of input)");
            }
            return Ok(());
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(builtin) = line.strip_prefix(':') {
            match builtin.trim() {
                "save" => {
                    state.save(path).context("save state")?;
                    dirty = false;
                    println!("saved");
                }
                "quit" | "q" => {
                    if dirty {
                        state.save(path).context("save state")?;
                    }
                    return Ok(());
                }
                "exit" => return Ok(()),
                "help" | "?" => println!(
                    ":save  write the state\n:quit  save and leave\n:exit  leave without saving\n\
                     anything else is a cipherclerk command without the program name"
                ),
                other => println!("unknown built-in `:{other}`; try :help"),
            }
            continue;
        }
        let argv = std::iter::once("cipherclerk").chain(line.split_whitespace());
        match Cli::try_parse_from(argv) {
            Ok(parsed) if matches!(parsed.cmd, Cmd::Repl) => println!("already in the shell"),
            Ok(parsed) => {
                let changes = mutates(&parsed.cmd);
                match dispatch(parsed.cmd, state, path) {
                    Ok(()) => dirty |= changes,
                    Err(e) => println!("error: {e:#}"),
                }
            }
            Err(e) => println!("{e}"),
        }
    }
}
