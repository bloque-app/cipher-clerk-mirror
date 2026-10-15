//! Settlement between spaces: the window statement and the bilateral
//! check.
//!
//! A space's payments to a peer accumulate in its pseudo-accounts with
//! that peer (`conventions::PseudoAccount`), a pair in each journal
//! that pays or is paid across spaces. Over a window of its root chain,
//! from one anchor to a later one, what it owes the peer net is how much
//! more its `outgoing_to(peer)` rows grew than its `incoming_from(peer)`
//! rows.
//!
//! - [`window`] computes that statement from the rows as read at each
//!   anchor. Everything in its output but the space and the
//!   anchors, which the host binds, is derived from the rows: an
//!   attestable method runs it over witnessed reads, and its public
//!   output is the [`NetFlow`]. A pseudo-account created inside the
//!   window is read as absent at its first anchor, which the host
//!   proves against that anchor's root, and counts from zero.
//! - [`reconcile`] is the JAM agent's bilateral check of two spaces'
//!   statements: the spaces pair, the currencies and windows agree, and
//!   the nets cancel. The agent then moves the net between the spaces'
//!   aggregates, and refuses one that would take an aggregate below
//!   zero.
//!
//! **The nets cancel only at a consistent cut:** B must have credited
//! before its anchor every payment A debited before its own, and none
//! after. A payment in flight at a boundary leaves A's window above B's
//! by its amount; the window from the same start to a later anchor,
//! once B has credited it, reconciles. Which cuts the spaces settle at
//! is the protocol's.

use alloc::vec::Vec;

use crate::codec::{self, Codec, Record, Tagged};
use crate::conventions::{Flow, PseudoAccount};
use crate::ids::SpaceId;
use crate::kernel::Value;
use crate::types::{Account, Layer};

/// A point of a space's root chain: the window it closes, and the
/// space-level root at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub window: u64,
    pub root: [u8; 32],
}

/// The window number, then the root.
impl Codec for Anchor {
    fn encode(&self, out: &mut Vec<u8>) {
        self.window.encode(out);
        self.root.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Anchor {
            window: Codec::decode(input)?,
            root: Codec::decode(input)?,
        })
    }
}

/// The public output of a window statement: what `from_space` owes
/// `to_space` in `currency` for the payments between `anchor_i` and
/// `anchor_j`, net.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetFlow {
    pub from_space: SpaceId,
    pub to_space: SpaceId,
    pub currency: u32,
    pub anchor_i: Anchor,
    pub anchor_j: Anchor,
    /// Positive when `from_space` owes `to_space`, negative when it is
    /// owed.
    pub net: i128,
}

/// A statement that leaves a space.
impl Record for NetFlow {
    const VERSION: u8 = 1;
}

/// Hashed into the proof that carries it.
impl Tagged for NetFlow {
    const DOMAIN: &'static [u8] = b"cipher-clerk/net-flow";
}

/// The version, then the fields in declaration order, the net as 16
/// bytes of two's complement.
impl Codec for NetFlow {
    fn encode(&self, out: &mut Vec<u8>) {
        codec::put_version::<Self>(out);
        self.from_space.encode(out);
        self.to_space.encode(out);
        self.currency.encode(out);
        self.anchor_i.encode(out);
        self.anchor_j.encode(out);
        self.net.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        codec::version::<Self>(input)?;
        Some(NetFlow {
            from_space: Codec::decode(input)?,
            to_space: Codec::decode(input)?,
            currency: Codec::decode(input)?,
            anchor_i: Codec::decode(input)?,
            anchor_j: Codec::decode(input)?,
            net: Codec::decode(input)?,
        })
    }
}

/// One pseudo-account as the host read it at a window's two anchors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reads {
    /// Its row at `anchor_i`, or `None` where the host proved it absent
    /// against that anchor's root: an account created inside the window,
    /// whose balances there were zero.
    pub at_i: Option<Account<Value>>,
    /// Its row at `anchor_j`. Accounts are never deleted, so an account
    /// read at `anchor_i` is read at `anchor_j` too.
    pub at_j: Account<Value>,
}

/// Why rows yield no window statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowError {
    /// `anchor_j` does not close a later window than `anchor_i`.
    AnchorsOutOfOrder,
    /// No rows: the space holds no pseudo-account to state over.
    NoRows,
    /// A row is not a pseudo-account, or is a decoy of one.
    NotAPseudoAccount,
    /// One pseudo-account's reads are given twice.
    RowRepeated,
    /// Rows name different peers or currencies, a read at `anchor_i` is
    /// of another account than its read at `anchor_j`, or an account's
    /// owner changed between the anchors.
    RowsDisagree,
    /// An account's row at `anchor_j` is older than at `anchor_i`.
    RowsOutOfOrder,
    /// The rows' peer is the space itself.
    SameSpace,
}

/// The window statement: what `space` owes the peer its pseudo-account
/// rows name, in their currency, for the payments between two anchors.
///
/// `space`, `anchor_i` and `anchor_j` are what the host binds: the
/// space whose state it read, and the anchors whose roots it read the
/// rows against. `reads` holds, in any order, every pseudo-account with
/// the peer in the currency that exists at `anchor_j`, in every journal
/// of the space, each with its row at both anchors; the net sums them.
/// The peer and the currency come from the rows, and rows that disagree
/// are refused.
///
/// - **An account absent at `anchor_i` counts from zero:** created
///   inside the window, all its balance grew in it. The host proves the
///   absence against `anchor_i`'s root; the library cannot tell a proven
///   absence from a claimed one, and a row claimed absent that exists
///   counts its whole balance.
/// - **A lone half counts:** a journal may hold an `outgoing_to` without
///   its `incoming_from`, or the reverse. The twin, absent at both
///   anchors, moved nothing in the window, and is left out.
/// - **Which accounts exist is the host's to witness:** it reads both
///   pseudo-accounts the peer and the currency derive in every journal,
///   and leaves out only those absent at `anchor_j`. One left out that
///   exists skews the net, and `reconcile` refuses the pair unless the
///   peer's statement is skewed by the same amount.
pub fn window(
    space: SpaceId,
    anchor_i: Anchor,
    anchor_j: Anchor,
    reads: &[Reads],
) -> Result<NetFlow, WindowError> {
    if anchor_j.window <= anchor_i.window {
        return Err(WindowError::AnchorsOutOfOrder);
    }
    let first = reads.first().ok_or(WindowError::NoRows)?;
    let first = PseudoAccount::of(&first.at_j).ok_or(WindowError::NotAPseudoAccount)?;
    if first.peer == space {
        return Err(WindowError::SameSpace);
    }
    let mut net = 0i128;
    for (k, read) in reads.iter().enumerate() {
        let at_j = &read.at_j;
        let pseudo = PseudoAccount::of(at_j).ok_or(WindowError::NotAPseudoAccount)?;
        if pseudo.peer != first.peer || pseudo.currency != first.currency {
            return Err(WindowError::RowsDisagree);
        }
        // An id is a flow in a journal, so a repeat is that account again.
        if reads[..k].iter().any(|seen| seen.at_j.id == at_j.id) {
            return Err(WindowError::RowRepeated);
        }
        let start = match &read.at_i {
            None => 0,
            Some(at_i) => {
                // The same pseudo-account at both anchors: its id fixes
                // its flow, journal, peer and currency.
                if PseudoAccount::of(at_i).ok_or(WindowError::NotAPseudoAccount)? != pseudo
                    || at_i.owner != at_j.owner
                {
                    return Err(WindowError::RowsDisagree);
                }
                if at_j.timestamp < at_i.timestamp {
                    return Err(WindowError::RowsOutOfOrder);
                }
                at_i.net(Layer::Settled)
            }
        };
        // Each net is within ±2^64, so no realistic number of journals
        // takes the sum near the range of `i128`.
        let grew = at_j.net(Layer::Settled) - start;
        net += match pseudo.flow {
            Flow::Outgoing => grew,
            Flow::Incoming => -grew,
        };
    }
    Ok(NetFlow {
        from_space: space,
        to_space: first.peer,
        currency: first.currency,
        anchor_i,
        anchor_j,
        net,
    })
}

/// Why two statements do not settle each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileError {
    /// Each statement's destination is not the other's source, or a
    /// statement names one space twice.
    SpacesDoNotPair,
    CurrencyMismatch,
    /// The statements cover different windows, or a statement's
    /// anchors are out of order.
    WindowsDisagree,
    /// The nets do not sum to zero.
    NetsDoNotCancel,
}

/// The JAM agent's bilateral check of two spaces' window statements:
/// the spaces pair, the currency agrees, both cover the same windows,
/// and the nets cancel. Each statement's anchors are in its own space's
/// root chain, which the agent checks against its record of anchors.
pub fn reconcile(a: &NetFlow, b: &NetFlow) -> Result<(), ReconcileError> {
    if a.from_space == a.to_space || a.from_space != b.to_space || a.to_space != b.from_space {
        return Err(ReconcileError::SpacesDoNotPair);
    }
    if a.currency != b.currency {
        return Err(ReconcileError::CurrencyMismatch);
    }
    if a.anchor_i.window != b.anchor_i.window
        || a.anchor_j.window != b.anchor_j.window
        || a.anchor_j.window <= a.anchor_i.window
    {
        return Err(ReconcileError::WindowsDisagree);
    }
    if a.net.checked_add(b.net) != Some(0) {
        return Err(ReconcileError::NetsDoNotCancel);
    }
    Ok(())
}
