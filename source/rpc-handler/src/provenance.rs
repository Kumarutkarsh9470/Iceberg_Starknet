//! Where one request's answer came from, and what it reveals (RPC spec
//! finding 5; Faults.md 5).
//!
//! Every wallet RPC request (and every item of a batch) runs with its own
//! [`Record`], held in a task-local slot, so concurrent requests can never
//! see each other's. Code that obtains data notes what it did:
//!
//! - **source**: which kinds of source contributed (local state, SNAP peers,
//!   a proof endpoint, local REVM, peer block data, a provider response);
//!   more than one is reported as `mixed`;
//! - **anchor**: what the block the answer is pinned to is anchored to:
//!   `authenticated` (Helios), `provisional` (a provider-selected tip above
//!   the verified head) or `unavailable`;
//! - **verification**: `verified`, `partially_verified` or
//!   `provider_trusted`;
//! - **coverage**: `complete` for the resolved request, `provider_reported`
//!   or `incomplete`;
//! - the block it is pinned to, the reason for any fallback, and whether
//!   wallet-specific keys, the full request or full calldata left this
//!   computer.
//!
//! Combining is always toward the weakest value: one provider-trusted part
//! makes the whole answer provider-trusted, one provisional pin makes it
//! provisional. A proof checked against a provisional root is verified
//! *against that root* but its anchor stays provisional, and inclusion of a
//! log never establishes coverage of a range.
//!
//! The record holds no addresses, calldata, proofs or values: only the
//! categories above, a block hash/number and a static reason code. It is
//! returned to a local caller that opts in (see [`Book`]) and is otherwise
//! dropped with the request.
use alloy_primitives::B256;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// A kind of source that contributed to an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Source {
    /// The verified local state (layers and disk), no lookup needed.
    LocalState = 1,
    /// SNAP peers (direct or over Tor), proof-checked against the pinned root.
    Snap = 2,
    /// A configured proof endpoint (`eth_getProof`), checked against the pinned root.
    ProviderProof = 4,
    /// Local execution in REVM over verified state.
    LocalEvm = 8,
    /// Blocks, receipts or logs from peers, checked against authenticated headers.
    PeerBlockData = 16,
    /// An answer from an execution RPC provider (or a local simulation
    /// backend) that was not independently checked here.
    Provider = 32,
}

const SOURCES: [(Source, &str); 6] = [
    (Source::LocalState, "local_state"),
    (Source::Snap, "snap"),
    (Source::ProviderProof, "provider_proof"),
    (Source::LocalEvm, "local_revm"),
    (Source::PeerBlockData, "peer_block_data"),
    (Source::Provider, "provider_response"),
];

/// What the pinned block is anchored to; weaker values sort first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Anchor {
    Unavailable,
    Provisional,
    Authenticated,
}

/// Whether the answer was checked here; weaker values sort first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verification {
    ProviderTrusted,
    PartiallyVerified,
    Verified,
}

/// Whether the answer covers everything the request asked; weaker first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Coverage {
    Incomplete,
    ProviderReported,
    Complete,
}

/// What a request caused to leave this computer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Disclosure {
    /// An account, slot or code request naming a specific key went to a
    /// proof endpoint or provider (not to SNAP peers).
    pub wallet_keys: bool,
    /// The whole JSON-RPC request went to a provider.
    pub full_request: bool,
    /// Call data of `eth_call` / `eth_estimateGas` / `eth_createAccessList`
    /// went to a provider.
    pub full_calldata: bool,
}

/// The provenance of one request's answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    sources: u8,
    anchor: Option<Anchor>,
    verification: Option<Verification>,
    coverage: Option<Coverage>,
    block: Option<(u64, B256)>,
    /// Set once the request named two different blocks (it should not).
    conflicting_blocks: bool,
    fallback_reason: Option<&'static str>,
    disclosed: Disclosure,
}

impl Record {
    pub fn add_source(&mut self, source: Source) {
        self.sources |= source as u8;
    }

    pub fn anchor(&mut self, anchor: Anchor) {
        self.anchor = Some(self.anchor.map_or(anchor, |old| old.min(anchor)));
    }

    pub fn verification(&mut self, verification: Verification) {
        self.verification = Some(self.verification.map_or(verification, |old| old.min(verification)));
    }

    pub fn coverage(&mut self, coverage: Coverage) {
        self.coverage = Some(self.coverage.map_or(coverage, |old| old.min(coverage)));
    }

    pub fn block(&mut self, number: u64, hash: B256) {
        match self.block {
            Some(existing) if existing != (number, hash) => self.conflicting_blocks = true,
            _ => self.block = Some((number, hash)),
        }
    }

    /// Keeps the first reason: it is the one that made the request leave.
    pub fn fallback(&mut self, reason: &'static str) {
        self.fallback_reason.get_or_insert(reason);
    }

    pub fn disclose(&mut self, disclosure: Disclosure) {
        self.disclosed.wallet_keys |= disclosure.wallet_keys;
        self.disclosed.full_request |= disclosure.full_request;
        self.disclosed.full_calldata |= disclosure.full_calldata;
    }

    /// A verified answer pinned to `block` (local state, SNAP, local REVM or
    /// peer data): verified against that block, anchored as the block is.
    pub fn verified_at(&mut self, source: Source, number: u64, hash: B256, authenticated: bool) {
        self.add_source(source);
        self.block(number, hash);
        self.anchor(if authenticated { Anchor::Authenticated } else { Anchor::Provisional });
        self.verification(Verification::Verified);
        self.coverage(Coverage::Complete);
    }

    /// A provider answer that was used as it came.
    pub fn provider_answer(&mut self) {
        self.add_source(Source::Provider);
        self.anchor(Anchor::Unavailable);
        self.verification(Verification::ProviderTrusted);
        self.coverage(Coverage::ProviderReported);
    }

    pub fn source_names(&self) -> Vec<&'static str> {
        SOURCES.iter().filter(|(source, _)| self.sources & *source as u8 != 0).map(|(_, name)| *name).collect()
    }

    pub fn disclosed(&self) -> Disclosure {
        self.disclosed
    }

    pub fn is_provider_trusted(&self) -> bool {
        self.verification == Some(Verification::ProviderTrusted)
    }

    /// The three-valued `x-iceberg-source` label kept for compatibility:
    /// `provider` when any part is provider-trusted (or the request had to
    /// trust a provider), `provisional` when anchored only provisionally,
    /// otherwise `verified` (which includes answers that are not chain data).
    pub fn label(&self) -> &'static str {
        if self.sources & Source::Provider as u8 != 0
            || matches!(self.verification, Some(Verification::ProviderTrusted | Verification::PartiallyVerified))
        {
            "provider"
        } else if self.anchor.is_some_and(|anchor| anchor < Anchor::Authenticated) {
            "provisional"
        } else {
            "verified"
        }
    }

    pub fn to_json(&self) -> Value {
        let names = self.source_names();
        let source = match names.as_slice() {
            [] => "none",
            [one] => one,
            _ => "mixed",
        };
        json!({
            "label": self.label(),
            "source": source,
            "sources": names,
            "anchor": self.anchor.map_or("not_applicable", |anchor| match anchor {
                Anchor::Authenticated => "authenticated",
                Anchor::Provisional => "provisional",
                Anchor::Unavailable => "unavailable",
            }),
            "verification": self.verification.map_or("not_applicable", |verification| match verification {
                Verification::Verified => "verified",
                Verification::PartiallyVerified => "partially_verified",
                Verification::ProviderTrusted => "provider_trusted",
            }),
            "coverage": self.coverage.map_or("not_applicable", |coverage| match coverage {
                Coverage::Complete => "complete",
                Coverage::ProviderReported => "provider_reported",
                Coverage::Incomplete => "incomplete",
            }),
            "block": match (self.block, self.conflicting_blocks) {
                (_, true) => json!("conflicting"),
                (Some((number, hash)), false) => json!({"number": format!("{number:#x}"), "hash": hash}),
                (None, false) => Value::Null,
            },
            "fallbackReason": self.fallback_reason,
            "fallbackClass": self.fallback_reason.map(fallback_class),
            "disclosed": {
                "walletKeys": self.disclosed.wallet_keys,
                "fullRequest": self.disclosed.full_request,
                "fullCalldata": self.disclosed.full_calldata,
            },
        })
    }
}

/// The typed outcome a fallback reason stands for (RPC spec 2):
/// `unsupported` (not answerable here by design: another block, overrides,
/// a malformed selector), `timeout` (the request's local budget ran out),
/// `invalid_evidence` (what was received or stored did not check out), or
/// `unavailable` (not answerable now: lag, no peers or proofs, a reorg).
/// A revert is an answer, never a fallback, so it has no class.
pub fn fallback_class(reason: &str) -> &'static str {
    match reason {
        "unsupported_request" | "other_block" | "invalid_selector" | "invalid_slot" | "simulation_backend" => "unsupported",
        "over_budget" => "timeout",
        "integrity_quarantine" => "invalid_evidence",
        _ => "unavailable",
    }
}

type Slot = Arc<Mutex<Record>>;

tokio::task_local! {
    static RECORD: Slot;
}

/// Changes the current request's record. Outside a request (background
/// work: sync, coverage, audits, receipts) it does nothing.
pub fn note(change: impl FnOnce(&mut Record)) {
    let _ = RECORD.try_with(|slot| change(&mut slot.lock().unwrap()));
}

/// Runs one request with a fresh record and returns its answer and record.
pub async fn traced<F: std::future::Future>(request: F) -> (F::Output, Record) {
    let slot: Slot = Default::default();
    let output = RECORD.scope(slot.clone(), request).await;
    let record = slot.lock().unwrap().clone();
    (output, record)
}

/// Runs `attempt` with its own record and returns it separately, so the
/// caller decides what of it applies to the request (for an attempt whose
/// answer may be discarded). Its disclosures always apply: what was sent
/// was sent.
pub async fn attempt<F: std::future::Future>(attempt: F) -> (F::Output, Record) {
    let (output, record) = traced(attempt).await;
    note(|current| current.disclose(record.disclosed));
    (output, record)
}

/// Merges `other` into the current request's record (weakest values win).
pub fn merge(other: &Record) {
    note(|current| {
        current.sources |= other.sources;
        if let Some(anchor) = other.anchor { current.anchor(anchor); }
        if let Some(verification) = other.verification { current.verification(verification); }
        if let Some(coverage) = other.coverage { current.coverage(coverage); }
        if let Some((number, hash)) = other.block { current.block(number, hash); }
        current.conflicting_blocks |= other.conflicting_blocks;
        if let Some(reason) = other.fallback_reason { current.fallback(reason); }
        current.disclose(other.disclosed);
    });
}

/// Applies what a failed attempt leaves behind: why it fell back (its
/// disclosures were already applied by [`attempt`]).
pub fn merge_failure(other: &Record) {
    if let Some(reason) = other.fallback_reason {
        note(|current| current.fallback(reason));
    }
}

/// What forwarding `method` in full to a provider reveals.
pub fn forwarded(method: &str) -> Disclosure {
    let calldata = matches!(method, "eth_call" | "eth_estimateGas" | "eth_createAccessList" | "eth_simulateV1");
    // Methods that carry no account, slot or call: block and fee data.
    let public = matches!(method, "eth_blockNumber" | "eth_gasPrice" | "eth_maxPriorityFeePerGas" | "eth_feeHistory"
        | "eth_getBlockByNumber" | "eth_getBlockByHash" | "eth_getBlockReceipts" | "eth_syncing" | "eth_chainId");
    Disclosure { wallet_keys: !public, full_request: true, full_calldata: calldata }
}

/// Wraps a `spawn_blocking` closure so lookups it runs (through
/// `Handle::block_on`) still note into the request's record.
pub fn carry<R>(work: impl FnOnce() -> R) -> impl FnOnce() -> R {
    let slot = RECORD.try_with(Arc::clone).ok();
    move || match slot {
        Some(slot) => RECORD.sync_scope(slot, work),
        None => work(),
    }
}

/// Request header a local caller sets to receive correlation tokens.
pub const REQUEST_HEADER: &str = "x-iceberg-provenance";
/// Response header with one token per answer (comma-separated, batch order).
pub const TOKEN_HEADER: &str = "x-iceberg-provenance-token";
const BOOK_CAPACITY: usize = 1024;
const BOOK_TTL: Duration = Duration::from_secs(120);

/// Records kept for callers that opted in, by unguessable one-time token.
/// Bounded in size and age; reading a record removes it, so no other request
/// can read it afterwards.
#[derive(Default)]
pub struct Book {
    entries: Mutex<(HashMap<String, (Instant, Record)>, VecDeque<String>)>,
}

impl Book {
    pub fn keep(&self, record: Record) -> String {
        let token = format!("{:032x}", rand::random::<u128>());
        let mut guard = self.entries.lock().unwrap();
        let (entries, order) = &mut *guard;
        let now = Instant::now();
        while let Some(oldest) = order.front() {
            let expired = entries.get(oldest).is_none_or(|(at, _)| now.duration_since(*at) > BOOK_TTL);
            if expired || entries.len() >= BOOK_CAPACITY {
                let oldest = order.pop_front().expect("front exists");
                entries.remove(&oldest);
            } else {
                break;
            }
        }
        entries.insert(token.clone(), (now, record));
        order.push_back(token.clone());
        token
    }

    /// The record for `token`, once.
    pub fn take(&self, token: &str) -> Option<Record> {
        let mut guard = self.entries.lock().unwrap();
        let (entries, _) = &mut *guard;
        let (at, record) = entries.remove(token)?;
        (at.elapsed() <= BOOK_TTL).then_some(record)
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().0.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn each_request_has_its_own_record_and_weakest_values_win() {
        let hash = B256::repeat_byte(1);
        let (_, verified) = traced(async { note(|r| r.verified_at(Source::LocalState, 5, hash, true)) }).await;
        assert_eq!(verified.label(), "verified");
        assert_eq!(verified.to_json()["anchor"], "authenticated");
        let (_, provisional) = traced(async {
            note(|r| r.verified_at(Source::Snap, 5, hash, true));
            note(|r| r.verified_at(Source::LocalEvm, 5, hash, false));
        }).await;
        assert_eq!(provisional.label(), "provisional");
        assert_eq!(provisional.to_json()["source"], "mixed");
        assert_eq!(provisional.to_json()["verification"], "verified");
        let (_, mixed) = traced(async {
            note(|r| r.verified_at(Source::PeerBlockData, 5, hash, true));
            note(Record::provider_answer);
        }).await;
        assert_eq!(mixed.label(), "provider");
        assert_eq!(mixed.to_json()["verification"], "provider_trusted");
        assert_eq!(mixed.to_json()["coverage"], "provider_reported");
        // Concurrent requests never see each other's notes.
        let (a, b) = futures_util::future::join(
            traced(async { note(Record::provider_answer) }),
            traced(async { tokio::task::yield_now().await }),
        ).await;
        assert_eq!((a.1.label(), b.1.label()), ("provider", "verified"));
        assert_eq!(b.1.to_json()["source"], "none");
        note(Record::provider_answer); // outside a request: no panic
    }

    #[tokio::test]
    async fn an_attempt_keeps_its_disclosures_even_when_its_answer_is_discarded() {
        let (_, record) = traced(async {
            let (_, tried) = attempt(async {
                note(|r| r.disclose(Disclosure { full_request: true, ..Default::default() }));
                note(Record::provider_answer);
            }).await;
            assert!(tried.is_provider_trusted());
            // The provider answer was not used: peers answered instead.
            note(|r| r.verified_at(Source::PeerBlockData, 9, B256::ZERO, true));
        }).await;
        assert_eq!(record.label(), "verified");
        assert!(record.disclosed().full_request);
    }

    #[tokio::test]
    async fn blocking_work_notes_into_the_request_that_started_it() {
        let (_, record) = traced(async {
            let work = carry(|| note(|r| r.disclose(Disclosure { wallet_keys: true, ..Default::default() })));
            tokio::task::spawn_blocking(work).await.unwrap();
        }).await;
        assert!(record.disclosed().wallet_keys);
    }

    #[test]
    fn fallback_reasons_have_a_typed_outcome() {
        assert_eq!(fallback_class("unsupported_request"), "unsupported");
        assert_eq!(fallback_class("invalid_selector"), "unsupported");
        assert_eq!(fallback_class("over_budget"), "timeout");
        assert_eq!(fallback_class("integrity_quarantine"), "invalid_evidence");
        for reason in ["lag", "proof_failed", "pinned_block_reorged", "peer_data_unavailable"] {
            assert_eq!(fallback_class(reason), "unavailable", "{reason}");
        }
        let mut record = Record::default();
        assert_eq!(record.to_json()["fallbackClass"], Value::Null);
        record.fallback("over_budget");
        assert_eq!(record.to_json()["fallbackClass"], "timeout");
    }

    #[test]
    fn two_different_blocks_are_reported_as_a_conflict() {
        let mut record = Record::default();
        record.block(1, B256::repeat_byte(1));
        record.block(1, B256::repeat_byte(1));
        assert_eq!(record.to_json()["block"]["number"], "0x1");
        record.block(2, B256::repeat_byte(2));
        assert_eq!(record.to_json()["block"], "conflicting");
    }

    #[test]
    fn the_book_is_one_time_bounded_and_tokens_are_unguessable() {
        let book = Book::default();
        let token = book.keep(Record::default());
        assert_eq!(token.len(), 32);
        assert!(book.take("0".repeat(32).as_str()).is_none());
        assert!(book.take(&token).is_some());
        assert!(book.take(&token).is_none(), "a record is read once");
        for _ in 0..BOOK_CAPACITY + 10 {
            book.keep(Record::default());
        }
        assert!(book.len() <= BOOK_CAPACITY);
    }
}
