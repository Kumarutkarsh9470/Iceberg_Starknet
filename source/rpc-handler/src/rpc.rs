//! Wallet-facing RPC: signed submissions go directly to the crawler's peers.
use crate::{api::AppState, network::PeerSessionInfo};
use crate::evm::{operations::Registry, strict_transfer::{self, PreparedTransfer, TransferError}};
use alloy_consensus::{SignableTransaction, Transaction, TxEip1559};
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{Address, B256};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use dashmap::DashMap;
use futures_util::StreamExt as _;
use reth_network::NetworkHandle;
use reth_network_api::PeerId;
use reth_primitives::TransactionSigned;
use reth_primitives_traits::SignerRecoverable;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::{Arc, Mutex}, time::Duration};
use tokio::sync::mpsc::UnboundedSender;

pub struct RpcState {
    would_forward: std::sync::atomic::AtomicU64,
    /// State requests sent to the configured execution provider (compatibility build only).
    provider_forwards: std::sync::atomic::AtomicU64,
    /// Block, receipt, log and fee requests answered from peers, and those
    /// peers could not answer that went to the provider.
    peer_answers: std::sync::atomic::AtomicU64,
    peer_fallbacks: std::sync::atomic::AtomicU64,
    /// The last request peers could not answer, and why.
    last_peer_failure: std::sync::Mutex<Option<(String, String)>>,
    submissions: crate::submissions::Submissions,
    submission_lock: tokio::sync::Mutex<()>,
    strict_reviews: Option<ReviewBook>,
    strict_registry: Option<Registry>,
    availability: crate::availability::Availability,
    watch: Mutex<Vec<(Address, TxEip1559)>>,
    watch_state: Mutex<Vec<Value>>,
    review_preparation: tokio::sync::Semaphore,
    metrics: crate::rpc_metrics::RpcMetrics,
    relay: Arc<crate::relay::Relay>,
    bal: Arc<crate::bal::BalSync>,
    evm: Option<Arc<crate::evm::LocalEvm>>,
    telemetry: Arc<crate::telemetry::PeerTelemetry>,
    chain_id: u64,
    network_id: u64,
    network: NetworkHandle,
    peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
    decoded: UnboundedSender<Arc<TransactionSigned>>,
    state_url: Option<String>,
    simulation: Option<SimulationBackend>,
    client: crate::net::Outbound,
    egress: Arc<crate::net::Egress>,
    /// Tor sessions for local transactions; `None`: they go through the main node.
    broadcaster: Option<Arc<crate::tor_broadcast::Broadcaster>>,
    broadcast_pull_timeout: Duration,
    /// Local transactions sent through the main node although Tor broadcast is on.
    direct_broadcasts: std::sync::atomic::AtomicU64,
    /// When the provider last answered with this chain ID. Forwarded reads
    /// re-check it only after CHAIN_CHECK_FOR (or after a failed check).
    chain_checked: std::sync::Mutex<Option<std::time::Instant>>,
    /// Receipt lookups not sent to the provider because the transaction
    /// could not be mined yet (see `own_transaction`).
    receipts_withheld: std::sync::atomic::AtomicU64,
    /// Provenance records of requests whose caller opted in, by one-time token.
    provenance: crate::provenance::Book,
    /// Snapshots a caller holds while it prepares one operation (RPC spec 3.1).
    leases: Arc<Leases>,
    /// Random per process: a client that sees it change knows this handler
    /// restarted (and re-registers its warm-up, RPC spec 3.3).
    instance: String,
}

/// Time allowed for each attempt of a provider or simulation request.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(15);
const SIMULATION_TIMEOUT: Duration = Duration::from_secs(20);
/// All attempts of a provider request together, and the whole of a forwarded
/// request (chain check included) counted from its arrival. Below the 30 s the
/// app's RPC client waits, so it receives the outcome.
const PROVIDER_LIMIT: Duration = Duration::from_secs(25);
/// The local part of a request without local execution: the default of
/// `local_execution_budget_ms`.
const LOCAL_BUDGET_WITHOUT_EVM: Duration = Duration::from_secs(12);
/// A forwarded "latest" state request is pinned to the served block (see
/// `pin_request`). A provider that has not seen that block yet is asked again
/// after this wait, once; then the request is sent unpinned.
const PIN_RETRY_WAIT: Duration = Duration::from_secs(1);
/// Snapshot leases: at most this many at once, each for at most MAX_LEASE
/// (DEFAULT_LEASE when the caller names no time). A lease stops the layers
/// from its block onwards from being flattened, so it is kept short.
const MAX_LEASES: usize = 8;
const DEFAULT_LEASE: Duration = Duration::from_secs(30);
const MAX_LEASE: Duration = Duration::from_secs(120);
/// How long a provider's confirmed chain ID is trusted before reads check it again.
const CHAIN_CHECK_FOR: Duration = Duration::from_secs(60);
const WALLET_STABLE_PEER_AGE: Duration = Duration::from_secs(30);
/// Why a request was refused instead of answered from verified local state:
/// the reasons that clear by themselves within seconds (peers still
/// connecting, a proof not acquired in time, the head not yet verified or
/// current), so a client may ask again. Every other reason (another block,
/// bad input, quarantine, an unsupported request) will not change.
const TRANSIENT_REFUSALS: &[&str] = &[
    "proof_failed", "healing_unknown", "state_lookup_failed", "over_budget", "peer_data_unavailable",
    "lag", "age", "not_ready", "beacon_unknown",
];
/// A log query is answered within this, so clients that wait 10 s get an
/// answer; peers retry one the provider refused only with MIN_LOG_RETRY left.
const LOG_ANSWER_LIMIT: Duration = Duration::from_millis(9_500);
const MIN_LOG_RETRY: Duration = Duration::from_secs(2);
/// Time spent looking for a transaction that was not sent through this
/// crawler in recent blocks from peers, before the provider is asked.
const FOREIGN_TRANSACTION_SEARCH: Duration = Duration::from_secs(4);
const MAX_STRICT_REVIEWS: usize = 64;
type ReviewBook = Mutex<HashMap<(Address, B256), Arc<PreparedTransfer>>>;

impl RpcState {
    fn validate_transfer_review(&self, params: &Value) -> Result<Value, (i64, String)> {
        let reviews = self.strict_reviews.as_ref().ok_or((-32601, "Strict transfer review is disabled".into()))?;
        let (sender, signing_hash, block_hash): (Address, B256, B256) = serde_json::from_value(params.clone())
            .map_err(|_| (-32602, "Expected sender, signing hash and reviewed block hash".into()))?;
        let review = reviews.lock().unwrap().get(&(sender, signing_hash)).cloned()
            .filter(|review| review.block_hash() == block_hash)
            .ok_or((-32000, "No matching strict transfer review at this block".into()))?;
        review.validate().map_err(review_error)?;
        Ok(json!(true))
    }

    fn parse_draft(params: &Value) -> Result<(Address, TxEip1559), (i64, String)> {
        let args = params.as_array().filter(|args| args.len() == 2)
            .ok_or((-32602, "Expected sender and EIP-1559 draft".into()))?;
        let sender = args[0].as_str().and_then(|value| value.parse::<Address>().ok())
            .ok_or((-32602, "Expected a sender address".into()))?;
        let fields = ["chainId", "nonce", "gas", "maxFeePerGas", "maxPriorityFeePerGas", "to", "value", "accessList", "input"];
        if !args[1].as_object().is_some_and(|draft| {
            draft.len() == fields.len() && fields.iter().all(|field| draft.get(*field).is_some_and(|value| !value.is_null()))
        }) {
            return Err((-32602, "Expected finalized EIP-1559 fields for the transfer".into()));
        }
        let draft: TxEip1559 = serde_json::from_value(args[1].clone())
            .map_err(|_| (-32602, "Invalid EIP-1559 draft".into()))?;
        Ok((sender, draft))
    }

    /// Whether this exact draft could be reviewed now, without issuing a review.
    /// `ready`, `unsupported`, `stale`, `missing_coverage` or `would_fail`, each with its reason.
    async fn operation_readiness(&self, params: &Value) -> Result<Value, (i64, String)> {
        if self.strict_reviews.is_none() {
            return Err((-32601, "Strict operation review is disabled".into()));
        }
        let (sender, draft) = Self::parse_draft(params)?;
        let _permit = self.review_preparation.try_acquire()
            .map_err(|_| (-32000, "Transfer preparation is busy".into()))?;
        let (Some(evm), Some(registry)) = (&self.evm, &self.strict_registry) else {
            return Err((-32000, "Local execution is unavailable".into()));
        };
        let prepared = match strict_transfer::prepare_operation(evm, registry, sender, draft).await {
            Ok(prepared) => prepared,
            Err(error) => return Ok(readiness_report(error, registry.version())),
        };
        Ok(match strict_transfer::execute_transfer(evm, &prepared) {
            Ok(result) => json!({"state": "ready", "operation": result.operation,
                "registryVersion": prepared.registry_version(), "blockHash": result.block_hash,
                "gasUsed": format!("{:#x}", result.gas_used), "gasEstimate": format!("{:#x}", result.estimate),
                "dependencies": prepared.dependencies().report()}),
            Err(error) => readiness_report(error, registry.version()),
        })
    }

    async fn prepare_transfer(&self, params: &Value) -> Result<Value, (i64, String)> {
        let reviews = self.strict_reviews.as_ref().ok_or((-32601, "Strict transfer review is disabled".into()))?;
        let (sender, draft) = Self::parse_draft(params)?;
        let _permit = self.review_preparation.try_acquire()
            .map_err(|_| (-32000, "Transfer preparation is busy".into()))?;
        let Some(evm) = &self.evm else {
            return Err((-32000, "Local execution is unavailable".into()));
        };
        let registry = self.strict_registry.as_ref().ok_or((-32601, "Strict operation review is disabled".into()))?;
        let prepared = Arc::new(strict_transfer::prepare_operation(evm, registry, sender, draft.clone()).await.map_err(review_error)?);
        let result = strict_transfer::execute_transfer(evm, &prepared).map_err(review_error)?;
        let mut reviews = reviews.lock().unwrap();
        reviews.retain(|_, review| review.validate().is_ok());
        let key = prepared.key();
        if reviews.len() >= MAX_STRICT_REVIEWS && !reviews.contains_key(&key) {
            return Err((-32000, "Transfer review capacity is full".into()));
        }
        prepared.validate().map_err(review_error)?;
        let registry_version = prepared.registry_version();
        let dependencies = prepared.dependencies().report();
        reviews.insert(key, prepared);
        Ok(json!({
            "version": 1, "operation": result.operation, "registryVersion": registry_version, "sender": sender, "draft": draft, "type": "0x2",
            "signingHash": key.1, "blockHash": result.block_hash,
            "gasUsed": format!("{:#x}", result.gas_used), "gasEstimate": format!("{:#x}", result.estimate),
            "dependencies": dependencies,
        }))
    }

    async fn submit_reviewed(
        &self,
        tx: Arc<TransactionSigned>,
        source: &str,
        reviews: &ReviewBook,
        admission: tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<Value, (i64, String)> {
        let signed = tx.as_eip1559().ok_or((-32000, "Strict review supports only type 2 transfers".into()))?;
        let sender = tx.recover_signer().map_err(|_| (-32602, "Invalid transaction signature".into()))?;
        let hash = *tx.hash();
        let response = json!(format!("{hash:#x}"));
        let conflict = |existing: B256| (-32000, format!(
            "nonce_occupied: a different strict transaction already owns this sender nonce ({existing:#x}); recover it manually"));
        let mut resuming = false;
        if let Some((existing, state)) = self.submissions.strict_operation(self.chain_id, sender, tx.nonce()).await.map_err(journal_error)? {
            if existing != hash {
                return Err(conflict(existing));
            }
            if state != "delivery_unknown" {
                return Ok(response);
            }
            // Journaled by an earlier process that did not record handing it to a peer.
            // Release it only after a fresh review of the same transaction.
            resuming = true;
        }
        let review = reviews.lock().unwrap().get(&(sender, signed.tx().signature_hash())).cloned()
            .filter(|review| review.matches(sender, signed.tx()))
            .ok_or_else(|| (-32000, if resuming {
                "delivery_unknown: an earlier process may not have relayed this transaction; prepare a new review of the same transaction and retry".to_owned()
            } else {
                "No matching strict transfer review".to_owned()
            }))?;
        review.validate().map_err(review_error)?;
        if self.broadcaster.is_none() && self.peers.is_empty() {
            return Err((-32000, "No connected peers for strict relay".into()));
        }
        let Some(broadcaster) = self.broadcaster.clone() else {
            // No Tor broadcaster: the relay holds the bytes and re-checks the review at every release.
            self.relay.stage_reviewed(tx.clone(), review.clone()).map_err(|error| (-32000, error))?;
            if let Some(answer) = self.journal_strict(&tx, sender, source, resuming, &response, &conflict).await {
                self.relay.cancel_staged(hash);
                return answer;
            }
            if !self.relay.activate_reviewed(hash) {
                self.relay.cancel_staged(hash);
                let _ = self.submissions.strict_unreleased(hash).await;
                return Err((-32000, "Strict review became invalid before relay activation".into()));
            }
            self.relay.watch(hash);
            self.watch_submitted(sender, tx).await;
            return Ok(response);
        };
        if let Some(answer) = self.journal_strict(&tx, sender, source, resuming, &response, &conflict).await {
            return answer;
        }
        // Journaled. Released Tor-first like every other local transaction; each Tor
        // session re-checks the review just before it hands the body to a peer.
        use crate::tor_broadcast::Outcome;
        self.relay.keep_quiet(hash);
        let guard_review = review.clone();
        let guard: crate::tor_broadcast::ReleaseGuard = Arc::new(move || guard_review.validate().is_ok());
        match broadcaster.announce_guarded(tx.clone(), self.broadcast_pull_timeout, Some(guard)).await {
            Ok(Some(mut broadcast)) => {
                if let Err(error) = self.submissions.route(self.chain_id, hash, "tor").await {
                    tracing::warn!(%error, "Could not record the strict transaction's route");
                }
                drop(admission);
                let first = broadcast.first().await;
                if first != Outcome::Failed {
                    self.strict_delivered(hash, first == Outcome::Pulled).await;
                    tracing::info!(%hash, ?first, sessions = broadcast.sessions, "Strict transaction delivered over Tor");
                    let submissions = self.submissions.clone();
                    let chain = self.chain_id;
                    crate::net::spawn(async move {
                        for outcome in broadcast.rest().await {
                            if outcome != Outcome::Failed {
                                let _ = submissions.served(chain, hash, outcome == Outcome::Pulled).await;
                            }
                        }
                    });
                    self.watch_submitted(sender, tx).await;
                    return Ok(response);
                }
                tracing::warn!(%hash, "Tor sessions did not deliver the strict transaction: it goes out DIRECTLY and peers see this IP address");
            }
            Ok(None) => tracing::warn!(%hash, "No Tor broadcast session ready (or the review expired): the strict transaction goes out DIRECTLY and peers see this IP address"),
            Err(error) => {
                self.relay.unquiet(hash);
                let _ = self.submissions.strict_unreleased(hash).await;
                return Err((-32602, error.to_string()));
            }
        }
        if crate::net::strict_privacy() {
            self.relay.unquiet(hash);
            let _ = self.submissions.strict_unreleased(hash).await;
            return Err((-32000, format!("delivery_refused: {}; retry when Tor sessions are ready", crate::net::STRICT_PRIVACY_REFUSED)));
        }
        // Fallback through the main node's relay, which re-checks the review at every release.
        self.relay.unquiet(hash);
        self.direct_broadcasts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = self.submissions.route(self.chain_id, hash, "direct").await;
        let released = !self.peers.is_empty()
            && self.relay.stage_reviewed(tx.clone(), review).is_ok()
            && (self.relay.activate_reviewed(hash) || { self.relay.cancel_staged(hash); false });
        if !released {
            if let Err(error) = self.submissions.strict_unreleased(hash).await {
                tracing::warn!(%error, "Could not mark the unreleased strict transaction");
            }
            return Err((-32000, "delivery_unknown: neither Tor nor the relay released this transaction; prepare a new review of the same transaction and retry".into()));
        }
        self.relay.watch(hash);
        self.watch_submitted(sender, tx).await;
        Ok(response)
    }

    /// Writes the strict operation to the journal. `None` means this call owns it now;
    /// `Some` is the answer for a duplicate, a nonce conflict or a journal error.
    async fn journal_strict(&self, tx: &Arc<TransactionSigned>, sender: Address, source: &str, resuming: bool,
        response: &Value, conflict: &(dyn Fn(B256) -> (i64, String) + Sync)) -> Option<Result<Value, (i64, String)>> {
        let hash = *tx.hash();
        let durable = if resuming {
            self.submissions.strict_resume(hash).await
        } else {
            self.submissions.accept_strict(self.chain_id, sender, tx, source).await
        };
        match durable {
            Ok(true) => None,
            Err(error) => Some(Err(journal_error(error))),
            Ok(false) => Some(match self.submissions.strict_hash(self.chain_id, sender, tx.nonce()).await {
                Err(error) => Err(journal_error(error)),
                Ok(Some(existing)) if existing == hash => Ok(response.clone()),
                Ok(Some(existing)) => Err(conflict(existing)),
                Ok(None) => Err((-32000, "Strict operation vanished from the journal".into())),
            }),
        }
    }

    /// A Tor session gave a strict transaction to a peer.
    async fn strict_delivered(&self, hash: B256, pulled: bool) {
        if let Err(error) = self.submissions.strict_handed_off(hash).await {
            // The handoff recorder retries it.
            tracing::warn!(%error, "Could not record the strict handoff");
            self.relay.note_handoff_unrecorded(hash);
        }
        let _ = self.submissions.served(self.chain_id, hash, pulled).await;
    }

    async fn watch_submitted(&self, sender: Address, tx: Arc<TransactionSigned>) {
        if let Err(error) = self.bal.watch(sender, "submission").await {
            tracing::warn!(%error, "Could not watch submitting address");
        }
        let _ = self.decoded.send(tx);
    }

    /// Declares the operations to keep prepared (replaces any earlier list).
    pub fn set_watch(&self, operations: Vec<(Address, TxEip1559)>) {
        *self.watch.lock().unwrap() = operations;
    }

    /// Prepares every declared operation once and records `ready`, `stale`, `unsupported` or
    /// `missing_coverage` with its reason. Acquisition happens here, ahead of a wallet request.
    pub async fn run_watch_cycle(&self) {
        let operations = self.watch.lock().unwrap().clone();
        let (Some(evm), Some(registry)) = (&self.evm, &self.strict_registry) else { return };
        let mut report = Vec::new();
        for (sender, draft) in operations {
            let to = draft.to.to().copied();
            // As the default wallet's work (the same key as a request without a wallet header): its reads may lease
            // Tor SNAP sessions. Without a wallet they had none and went to direct peers, even in strict privacy.
            let prepared = crate::net::with_wallet(crate::net::wallet_key(None),
                strict_transfer::prepare_operation(evm, registry, sender, draft)).await;
            let mut entry = match prepared {
                Ok(prepared) => json!({"state": "ready", "operation": prepared.operation(),
                    "registryVersion": prepared.registry_version(), "blockHash": prepared.block_hash()}),
                Err(error) => readiness_report(error, registry.version()),
            };
            entry["sender"] = json!(sender);
            entry["to"] = json!(to);
            entry["checked_at"] = json!(chrono::Utc::now().to_rfc3339());
            report.push(entry);
        }
        *self.watch_state.lock().unwrap() = report;
    }

    /// One second of availability accounting; called by a background sampler.
    pub fn sample_availability(&self, dt: Duration) {
        let snap: std::collections::HashSet<_> = self.bal.snap_peer_ids().into_iter().collect();
        let shared = self.peers.iter().filter(|peer| snap.contains(peer.key())).count();
        self.availability.sample(
            &crate::availability::Inputs {
                eth_peers: self.peers.len(),
                snap_peers: snap.len(),
                freshness: self.bal.serving_state(),
                consensus_head_fresh: self.bal.consensus_head_fresh(),
                shared_peers: shared,
            },
            dt,
        );
    }

    pub fn connection_info(&self) -> Value {
        let ready_reviews = self.strict_reviews.as_ref().map(|reviews|
            reviews.lock().unwrap().values().filter(|review| review.validate().is_ok()).count());
        json!({"service":"eth-p2p-crawler","rpc_path":"/rpc","request_method":"POST",
            "chain_id":self.chain_id,"broadcast_peers":self.peers.len(),
            "broadcast_ready":!self.peers.is_empty(),"state_configured":self.state_url.is_some(),
            "strict_review_enabled":self.strict_reviews.is_some(),
            "ready_transfer_reviews":ready_reviews,
            "read_source":self.read_source(),
            "message":"MetaMask signs locally. State reads require a configured state_rpc_url; signed transactions are broadcast through peers."})
    }

    fn read_source(&self) -> Option<String> {
        self.state_url
            .as_ref()
            .and_then(|url| reqwest::Url::parse(url).ok())
            .and_then(|url| url.host_str().map(str::to_owned))
    }
    pub async fn new(
        network: NetworkHandle,
        peers: Arc<DashMap<PeerId, PeerSessionInfo>>,
        decoded: UnboundedSender<Arc<TransactionSigned>>,
        state_url: Option<String>,
        simulation: Option<SimulationBackend>,
        chain_id: u64,
        network_id: u64,
        telemetry: Arc<crate::telemetry::PeerTelemetry>,
        relay: Arc<crate::relay::Relay>,
        bal: Arc<crate::bal::BalSync>,
        evm: Option<Arc<crate::evm::LocalEvm>>,
        strict_registry: Option<Registry>,
        journal_path: &std::path::Path,
        egress: Arc<crate::net::Egress>,
        broadcaster: Option<(Arc<crate::tor_broadcast::Broadcaster>, Duration)>,
    ) -> anyhow::Result<Self> {
        if let Some(url) = &state_url {
            let parsed = reqwest::Url::parse(url)?;
            anyhow::ensure!(
                matches!(parsed.scheme(), "http" | "https"),
                "state_rpc_url must use HTTP(S)"
            );
        }
        let strict_review_enabled = strict_registry.is_some();
        if strict_review_enabled {
            relay.require_review();
        }
        if strict_review_enabled {
            anyhow::ensure!(
                chain_id == strict_transfer::SEPOLIA && evm.is_some() && relay.enabled()
                    && state_url.is_none() && simulation.is_none(),
                "Strict reviews require Sepolia, local execution, enabled relay and disabled execution RPC"
            );
        }
        Ok(Self {
            would_forward: Default::default(),
            provider_forwards: Default::default(),
            peer_answers: Default::default(),
            peer_fallbacks: Default::default(),
            last_peer_failure: Default::default(),
            submissions: crate::submissions::Submissions::open(journal_path).await?,
            submission_lock: Default::default(),
            strict_reviews: strict_review_enabled.then(Default::default),
            strict_registry,
            availability: Default::default(),
            watch: Default::default(),
            watch_state: Default::default(),
            review_preparation: tokio::sync::Semaphore::new(4),
            metrics: Default::default(),
            relay,
            bal,
            evm,
            telemetry,
            chain_id,
            network_id,
            network,
            peers,
            decoded,
            state_url,
            simulation,
            client: provider_client(&egress),
            egress,
            broadcast_pull_timeout: broadcaster.as_ref().map_or(Duration::ZERO, |(_, timeout)| *timeout),
            broadcaster: broadcaster.map(|(broadcaster, _)| broadcaster),
            direct_broadcasts: Default::default(),
            chain_checked: Default::default(),
            receipts_withheld: Default::default(),
            provenance: Default::default(),
            leases: Default::default(),
            instance: format!("{:016x}", rand::random::<u64>()),
        })
    }

    /// The receipt (or the transaction) of one of this crawler's own
    /// submissions, without telling a provider which one is awaited.
    ///
    /// The inclusion block comes from the sender's nonce change in the
    /// verified access lists and the receipt from that block's verified
    /// receipts, both from peers. `Ok(null)`: it cannot be mined yet (the
    /// sender's nonce at the served block has not passed it), so nobody else
    /// needs to be asked. `Err`: peers could not answer and the transaction
    /// may be mined, so the provider may be asked.
    async fn own_transaction(&self, hash: alloy_primitives::B256, sender: alloy_primitives::Address, nonce: u64, receipt: bool) -> anyhow::Result<Value> {
        let found = self.bal.transaction_lookup(hash, Some((sender, nonce)), receipt).await;
        if matches!(&found, Ok(value) if !value.is_null()) {
            return found;
        }
        if not_yet_mined(self.bal.known_nonce(sender).await, nonce) {
            self.receipts_withheld.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(Value::Null);
        }
        match found {
            // No provider to ask: absence from the retained blocks is all there is.
            Ok(_) if self.state_url.is_none() => Ok(Value::Null),
            Ok(_) => anyhow::bail!("the transaction is not in the retained blocks"),
            Err(error) => Err(error),
        }
    }

    /// Blocks, receipts, logs and fee data from peers, each checked against
    /// an authenticated header before it is returned. An error means peers
    /// could not answer; with a provider configured the request then goes
    /// there.
    async fn peer_data(&self, method: &str, params: &Value) -> anyhow::Result<Value> {
        let hybrid = self.state_url.is_some();
        match method {
            "eth_blockNumber" => {
                let header = self.bal.authenticated_header(&json!("latest")).await?;
                Ok(json!(format!("{:#x}", header.head.number)))
            }
            // While nothing is served locally the provider answers; it is not syncing.
            "eth_syncing" if hybrid => {
                self.bal.authenticated_header(&json!("latest")).await?;
                Ok(json!(false))
            }
            "eth_getTransactionReceipt" | "eth_getTransactionByHash" => {
                let hash: alloy_primitives::B256 = params.get(0).and_then(Value::as_str)
                    .and_then(|raw| raw.parse().ok()).ok_or_else(|| anyhow::anyhow!("missing transaction hash"))?;
                let receipt = method == "eth_getTransactionReceipt";
                if let Some((sender, nonce)) = self.submission_hint(params).await {
                    return self.own_transaction(hash, sender, nonce, receipt).await;
                }
                if !hybrid {
                    return self.bal.eth_data_rpc(method, params, None).await;
                }
                // Not sent through here: the recent blocks are searched for a
                // short while, then the provider is asked.
                let found = tokio::time::timeout(FOREIGN_TRANSACTION_SEARCH, self.bal.eth_data_rpc(method, params, None)).await??;
                anyhow::ensure!(!found.is_null(), "the transaction is not in the recent blocks");
                Ok(found)
            }
            _ => self.bal.eth_data_rpc(method, params, None).await,
        }
    }

    /// Records a chain ID check of the provider; a failed one is not cached.
    fn note_chain(&self, matches: bool) {
        *self.chain_checked.lock().unwrap() = matches.then(std::time::Instant::now);
    }

    /// Refuses a provider on another chain rather than mixing state between
    /// networks. A confirmed chain ID is reused for CHAIN_CHECK_FOR, so a
    /// forwarded read is one round trip, not two.
    async fn check_chain(&self, url: &str) -> Result<(), (i64, String)> {
        let fresh = self.chain_checked.lock().unwrap().is_some_and(|at| at.elapsed() < CHAIN_CHECK_FOR);
        if fresh {
            return Ok(());
        }
        let chain = self.query(url, "eth_chainId", &json!([])).await?;
        let matches = chain_quantity(&chain) == Some(self.chain_id);
        self.note_chain(matches);
        if matches {
            Ok(())
        } else {
            Err((-32000, format!("state_rpc_url must use chain ID {}", self.chain_id)))
        }
    }

    fn local_execution_status(&self) -> Value {
        self.evm
            .as_ref()
            .map(|evm| evm.status())
            .unwrap_or_else(|| json!({"enabled": false}))
    }

    fn simulation_backend(&self) -> Result<&SimulationBackend, Failure> {
        self.simulation.as_ref().ok_or_else(|| {
            Failure::from((-32601, "Configure simulation_rpc_url with a local execution node for eth_simulateV1".into()))
        })
    }

    async fn simulation_parent(&self, params: &Value) -> Result<Value, Failure> {
        let backend = self.simulation_backend()?;
        if !params.as_array().is_some_and(|args| args.len() == 1 && chain_quantity(&args[0]).is_some()) {
            return Err((-32602, "Expected a pinned parent block number".into()).into());
        }
        let block = backend.call("eth_getBlockByNumber", &json!([params[0], false])).await?;
        Ok(block["hash"].clone())
    }

    async fn simulate(&self, params: &Value) -> Result<Value, Failure> {
        let backend = self.simulation_backend()?;
        if !params.as_array().is_some_and(|args| args.len() == 2
            && args[0].is_object() && args[1].is_string()) {
            return Err((-32602, "Expected a simulation object and parent block tag".into()).into());
        }
        let chain = backend.call("eth_chainId", &json!([])).await?;
        if chain_quantity(&chain) != Some(self.chain_id) {
            return Err((-32000, "Local simulation RPC is on a different chain".into()).into());
        }
        backend.call("eth_simulateV1", params).await
    }

    /// Runs eth_call / eth_estimateGas / eth_createAccessList locally when the
    /// verified state allows it; otherwise the reason it did not, and the
    /// request takes the usual route.
    async fn execute_locally(&self, method: &str, params: &Value) -> Result<Result<Value, Failure>, &'static str> {
        let evm = self.evm.as_ref().ok_or("no_local_execution")?;
        Ok(match evm.execute_explained(method, params).await? {
            crate::evm::Outcome::Ok(value) => Ok(value),
            crate::evm::Outcome::Revert { message, data } => Err(Failure {
                code: 3,
                message,
                data: Some(json!(data.to_string())),
            }),
            crate::evm::Outcome::Error { code, message } => Err(Failure { code, message, data: None }),
        })
    }

    fn address_param(params: &Value) -> Result<alloy_primitives::Address, (i64, String)> {
        params
            .as_array()
            .and_then(|args| args.first())
            .and_then(Value::as_str)
            .and_then(|raw| raw.parse().ok())
            .ok_or_else(|| (-32602, "Expected an address".into()))
    }

    /// The request's answer; a refusal to answer from local state carries
    /// `data` = {"reason": "unavailable_locally", "detail", "retryable"}, so
    /// clients decide on the structure, not the message text.
    async fn execute(
        self: &Arc<Self>,
        method: &str,
        params: &Value,
        source: &str,
        declined_locally: Option<&'static str>,
    ) -> Result<Value, Failure> {
        let refusal = Mutex::new(None);
        self.execute_inner(method, params, source, declined_locally, &refusal).await.map_err(|error| {
            let mut failure = Failure::from(error);
            failure.data = refusal.lock().unwrap().take();
            failure
        })
    }

    /// Records why a request is refused for lack of local data.
    fn refuse_locally(&self, refusal: &Mutex<Option<Value>>, detail: &'static str) {
        self.would_forward.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *refusal.lock().unwrap() = Some(json!({"reason": "unavailable_locally", "detail": detail,
            "retryable": TRANSIENT_REFUSALS.contains(&detail)}));
    }

    async fn execute_inner(
        self: &Arc<Self>,
        method: &str,
        params: &Value,
        source: &str,
        declined_locally: Option<&'static str>,
        refusal: &Mutex<Option<Value>>,
    ) -> Result<Value, (i64, String)> {
        // Counted from the request's arrival, local attempts included.
        let started = crate::budget::current().map_or_else(std::time::Instant::now, |budget| budget.arrival);
        // Peers first: asking them reveals nothing about this wallet. A
        // provider, when configured, is asked only if they cannot answer.
        if matches!(method, "eth_blockNumber" | "eth_getBlockByNumber" | "eth_getBlockByHash"
            | "eth_getBlockReceipts" | "eth_gasPrice" | "eth_maxPriorityFeePerGas" | "eth_getTransactionReceipt"
            | "eth_getTransactionByHash" | "eth_getLogs" | "eth_feeHistory" | "eth_syncing") {
            let (answer, tried) = crate::provenance::attempt(self.peer_data(method, params)).await;
            match answer {
                Ok(value) => {
                    crate::provenance::merge(&tried);
                    note_peer_answer(&self.bal, &value);
                    self.peer_answers.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return Ok(value);
                }
                Err(error) => {
                    crate::provenance::merge_failure(&tried);
                    crate::provenance::note(|record| record.fallback("peer_data_unavailable"));
                    *self.last_peer_failure.lock().unwrap() = Some((method.to_owned(), format!("{error:#}")));
                    if self.state_url.is_none() {
                        self.refuse_locally(refusal, "peer_data_unavailable");
                        return Err(request_error(error));
                    }
                    self.peer_fallbacks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tracing::debug!(method, %error, "Peers could not answer; asking the provider");
                }
            }
        }
        match method {
            "crawler_snapStatus" => Ok(self.bal.snap_status()),
            "crawler_footprint" => crate::footprint::sample().ok_or((-32000, "Footprint is not measured".into())),
            "crawler_availability" => {
                let mut report = self.availability.status();
                report["head"] = self.bal.head_report();
                report["dial_backoff"] = self.bal.snap_status()["sessions"]["dial_backoff"].clone();
                Ok(report)
            }
            "crawler_watchedOperations" => Ok(json!(self.watch_state.lock().unwrap().clone())),
            "crawler_operationReadiness" => self.operation_readiness(params).await,
            "crawler_prepareTransfer" | "crawler_prepareOperation" => self.prepare_transfer(params).await,
            "crawler_validateTransferReview" => self.validate_transfer_review(params),
            "crawler_preloadStorage" => {
                self.bal.preload_storage(Self::address_param(params)?).await.map_err(request_error)
            }
            // [addresses, {"storage": bool}]: warms accounts and code at the
            // served head (wallet registration, dApp connection).
            "crawler_prefetch" => {
                let args = params.as_array().cloned().unwrap_or_default();
                let addresses = args.first().and_then(Value::as_array)
                    .ok_or_else(|| (-32602, "Expected an array of addresses".to_owned()))?
                    .iter().map(|raw| raw.as_str().and_then(|s| s.parse().ok()))
                    .collect::<Option<Vec<alloy_primitives::Address>>>()
                    .ok_or_else(|| (-32602, "Expected an array of addresses".to_owned()))?;
                let storage = args.get(1).and_then(|options| options["storage"].as_bool()).unwrap_or(false);
                self.bal.prefetch(addresses, storage).await.map_err(request_error)
            }
            // [[[address, [slots]], ...]]: exact storage slots acquired at the
            // served block through the verified read path (RPC spec 3.3).
            "crawler_prefetchSlots" => {
                let targets = prefetch_slot_targets(params)?;
                let bal = &self.bal;
                let answered: Vec<bool> = futures_util::stream::iter(targets)
                    .map(|(address, slot)| async move {
                        bal.read("eth_getStorageAt", &json!([address.to_string(), format!("{slot:#x}"), "latest"])).await.is_some()
                    })
                    .buffer_unordered(8)
                    .collect()
                    .await;
                let local = answered.iter().filter(|answered| **answered).count();
                Ok(json!({"slots": answered.len(), "answered": local, "unavailable": answered.len() - local}))
            }
            // [[addresses], slot]: which roots each SNAP peer serves, by depth.
            "crawler_snapPeerProbe" => {
                let args = params.as_array().cloned().unwrap_or_default();
                let addresses: Vec<alloy_primitives::Address> = match args.first() {
                    Some(Value::Array(list)) => list.iter().map(|raw| raw.as_str().and_then(|s| s.parse().ok())).collect::<Option<_>>(),
                    Some(Value::String(raw)) => raw.parse().ok().map(|address| vec![address]),
                    _ => None,
                }.ok_or_else(|| (-32602, "Expected an address or an array of addresses".to_owned()))?;
                let slot = match args.get(1) {
                    None | Some(Value::Null) => Default::default(),
                    Some(value) => value.as_str().and_then(|s| s.parse().ok())
                        .ok_or_else(|| (-32602, "invalid storage slot".to_owned()))?,
                };
                let targets = addresses.into_iter().map(|address| (address, slot)).collect();
                self.bal.snap_peer_probe(targets).await.map_err(request_error)
            }
            // [addresses, slots?, depths?]: the B-4a state-acquisition probe (classes A to E).
            "crawler_evidenceProbe" => {
                let args = params.as_array().cloned().unwrap_or_default();
                let addresses: Vec<alloy_primitives::Address> = match args.first() {
                    Some(Value::Array(list)) => list.iter().map(|raw| raw.as_str().and_then(|s| s.parse().ok())).collect::<Option<_>>(),
                    Some(Value::String(raw)) => raw.parse().ok().map(|address| vec![address]),
                    _ => None,
                }.ok_or_else(|| (-32602, "Expected an address or an array of addresses".to_owned()))?;
                let slots: Vec<alloy_primitives::U256> = match args.get(1) {
                    None | Some(Value::Null) => vec![alloy_primitives::U256::ZERO],
                    Some(Value::Array(list)) => list.iter().map(|raw| raw.as_str().and_then(|s| s.parse().ok())).collect::<Option<_>>()
                        .ok_or_else(|| (-32602, "invalid storage slot".to_owned()))?,
                    Some(_) => return Err((-32602, "Expected an array of storage slots".to_owned())),
                };
                let depths: Vec<u64> = match args.get(2) {
                    None | Some(Value::Null) => vec![0, 1, 2, 8, 32, 64, 100, 127],
                    Some(Value::Array(list)) => list.iter().map(Value::as_u64).collect::<Option<_>>()
                        .ok_or_else(|| (-32602, "invalid depth".to_owned()))?,
                    Some(_) => return Err((-32602, "Expected an array of depths".to_owned())),
                };
                let targets = addresses.into_iter().map(|address| (address, slots.clone())).collect();
                self.bal.evidence_probe(targets, depths).await.map_err(request_error)
            }
            // Plan A8: the configured Iceberg participants and their sessions.
            "crawler_participants" => Ok(self.bal.participants_status()),
            // Plan E-2: [EvidenceRequest] asked of the participants, verified here.
            "crawler_fetchEvidence" => {
                let request = params.get(0).cloned().ok_or_else(|| (-32602, "Expected an evidence request".to_owned()))?;
                let request = serde_json::from_value(request).map_err(|e| (-32602, format!("invalid evidence request: {e}")))?;
                self.bal.fetch_evidence(request).await.map_err(request_error)
            }
            // Plan E-7: [address, "whole" | "point", [slots]?] the request to carry to another participant by file.
            "crawler_evidenceRequest" => {
                let address: alloy_primitives::Address = params.get(0).and_then(Value::as_str).and_then(|s| s.parse().ok())
                    .ok_or_else(|| (-32602, "Expected an address".to_owned()))?;
                let whole = params.get(1).and_then(Value::as_str) == Some("whole");
                let slots: Vec<alloy_primitives::U256> = params.get(2).and_then(Value::as_array).map(|slots| slots.iter()
                    .filter_map(|slot| slot.as_str().and_then(|s| s.parse().ok())).collect()).unwrap_or_default();
                self.bal.view().evidence_request(address, whole, &slots).map(|request| json!(request))
                    .ok_or_else(|| (-32000, "No held block to bound the request yet".to_owned()))
            }
            // Plan E-7: [{version: 1, entries: [{request, group}]}] verified and recorded like a participant's answer.
            "crawler_importEvidence" => {
                let bundle = params.get(0).cloned().ok_or_else(|| (-32602, "Expected an evidence bundle".to_owned()))?;
                Ok(self.bal.view().import_bundle(&bundle).await)
            }
            // Plan C-6: re-runs the startup integrity check now.
            "crawler_integrityCheck" => self.bal.integrity_check().await.map_err(request_error),
            // Plan D-8: nonce reservations of strict operations and their states.
            "crawler_strictOperations" => self.submissions.strict_list(self.chain_id, 200).await.map_err(request_error),
            // Plan C-5, C-11, E-3: unfinalized data against its limits, and where updates came from.
            "crawler_storageStatus" => Ok(json!({"retention": self.bal.retention_status().await, "updates": self.bal.updates_status().await})),
            // Plan 5.8: [address, fromBlock?, toBlock?] activity history of a watched address.
            "crawler_history" => {
                let address = params.get(0).and_then(Value::as_str).and_then(|s| s.parse().ok())
                    .ok_or_else(|| (-32602, "Expected an address".to_owned()))?;
                let from = params.get(1).and_then(Value::as_u64).unwrap_or(0);
                let to = params.get(2).and_then(Value::as_u64).unwrap_or(i64::MAX as u64);
                self.bal.activity(address, from, to).await.map_err(request_error)
            }
            // Plan 5.7: [sender, nonce, candidate hash?] what consumed a nonce.
            "crawler_nonceConsumption" => {
                let sender = params.get(0).and_then(Value::as_str).and_then(|s| s.parse().ok())
                    .ok_or_else(|| (-32602, "Expected a sender address".to_owned()))?;
                let nonce = params.get(1).and_then(Value::as_u64).ok_or_else(|| (-32602, "Expected a nonce".to_owned()))?;
                let candidate = match params.get(2) {
                    None | Some(Value::Null) => None,
                    Some(value) => Some(value.as_str().and_then(|s| s.parse().ok()).ok_or_else(|| (-32602, "invalid candidate hash".to_owned()))?),
                };
                self.bal.nonce_consumption(sender, nonce, candidate).await.map_err(request_error)
            }
            // Plan C-4a/C-1: acquire and store evidence at the finalized block now.
            "crawler_renewEvidence" => self.bal.renew_evidence().await.map_err(request_error),
            // Plan C-7: [EvidenceRequest] answered from local holdings only.
            "crawler_exportEvidence" => {
                let request = params.get(0).cloned().ok_or_else(|| (-32602, "Expected an evidence request".to_owned()))?;
                let request = serde_json::from_value(request).map_err(|e| (-32602, format!("invalid evidence request: {e}")))?;
                self.bal.export_evidence(request).await.map_err(request_error)
            }
            // Plan C-3: [EvidenceGroup] verified against this participant's own headers.
            "crawler_verifyEvidence" => {
                let group = params.get(0).cloned().ok_or_else(|| (-32602, "Expected an evidence group".to_owned()))?;
                let group = serde_json::from_value(group).map_err(|e| (-32602, format!("invalid evidence group: {e}")))?;
                Ok(self.bal.verify_evidence(group).await)
            }
            "crawler_clearQuarantine" => self.bal.clear_quarantine().map_err(request_error),
            // [blocks back, headers]: what peers send for one old header request.
            "crawler_historyProbe" => {
                let number = |index: usize, default: u64| params.get(index).and_then(Value::as_u64).unwrap_or(default);
                self.bal.history_probe(number(0, 1_000), number(1, 192)).await.map_err(request_error)
            }
            // Proofs are built from SNAP range proofs; never forwarded.
            "eth_getProof" => self.bal.get_proof(params).await.map_err(|error| {
                self.would_forward.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                request_error(error)
            }),
            "crawler_snapProbe" => {
                let address = Self::address_param(params)?;
                let slot = match params.get(1) {
                    None => Default::default(),
                    Some(value) => value.as_str().and_then(|s| s.parse().ok())
                        .ok_or_else(|| (-32602, "invalid storage slot".to_owned()))?,
                };
                let depth = match params.get(2) {
                    None => 0,
                    Some(value) => value.as_u64().ok_or_else(|| (-32602, "invalid root depth".to_owned()))?,
                };
                self.bal.snap_probe(address, slot, depth).await.map_err(request_error)
            }
            "crawler_externalTransactions" => {
                let args=params.as_array().cloned().unwrap_or_default();
                self.submissions.list(self.chain_id,args.first().and_then(Value::as_i64).unwrap_or(0),args.get(1).and_then(Value::as_i64).unwrap_or(50)).await.map_err(journal_error)
            }
            "crawler_balStatus" => {
                let mut status = self.bal.status().await.map_err(bal_error)?;
                status["local_execution"] = self.local_execution_status();
                status["snap"] = self.bal.snap_status();
                status["execution_rpc_enabled"] = json!(self.state_url.is_some());
                let would_forward = self.would_forward.load(std::sync::atomic::Ordering::Relaxed);
                status["would_be_rpc_fallbacks"] = json!(would_forward);
                status["provider_free"] = self.provider_free(&status, would_forward);
                status["provider"] = self.provider_status();
                status["peer_data"] = json!({
                    "answered": self.peer_answers.load(std::sync::atomic::Ordering::Relaxed),
                    "sent_to_provider": self.peer_fallbacks.load(std::sync::atomic::Ordering::Relaxed),
                    "receipt_lookups_withheld": self.receipts_withheld.load(std::sync::atomic::Ordering::Relaxed),
                    "last_unanswered": self.last_peer_failure.lock().unwrap().as_ref()
                        .map(|(method, reason)| json!({"method": method, "reason": reason}))});
                Ok(status)
            }
            "crawler_watchAddress" | "crawler_unwatchAddress" => {
                let address = Self::address_param(params)?;
                let changed = if method == "crawler_watchAddress" {
                    self.bal.watch(address, "rpc").await
                } else {
                    self.bal.unwatch(address).await
                }
                .map_err(bal_error)?;
                Ok(json!({"address":address.to_string(),"changed":changed,
                    "watched":method == "crawler_watchAddress"}))
            }
            "crawler_nextNonce" => {
                let sender=params.as_array().and_then(|args|args.first()).and_then(Value::as_str)
                    .and_then(|raw|raw.parse::<alloy_primitives::Address>().ok()).ok_or_else(||(-32602,"Expected sender address".into()))?;
                Ok(self.submissions.next_nonce(self.chain_id,&sender.to_string()).await.map_err(journal_error)?.map(|n|json!(format!("0x{n:x}"))).unwrap_or(Value::Null))
            }
            // Explicit recovery of an expired anchor (owner decision, 4 December).
            // Nothing changes until the operator authorizes a candidate.
            "crawler_checkpointStatus" => match self.bal.beacon() {
                Some(oracle) => Ok(oracle.anchor_report().await),
                None => Err((-32000, "No beacon light client in this profile".into())),
            },
            "crawler_checkpointFromEndpoints" => {
                let oracle = self.bal.beacon().ok_or((-32000, "No beacon light client in this profile".to_owned()))?;
                oracle.candidate_from_endpoints().await.map_err(request_error)
            }
            "crawler_checkpointFromRoot" => {
                let oracle = self.bal.beacon().ok_or((-32000, "No beacon light client in this profile".to_owned()))?;
                let root = params.get(0).and_then(Value::as_str).and_then(|raw| raw.parse::<B256>().ok())
                    .ok_or((-32602, "Expected a block root".to_owned()))?;
                let provenance = params.get(1).and_then(Value::as_str).ok_or((-32602, "Expected the root's provenance".to_owned()))?;
                oracle.candidate_from_root(root, provenance).await.map_err(request_error)
            }
            "crawler_authorizeCheckpoint" => {
                let oracle = self.bal.beacon().ok_or((-32000, "No beacon light client in this profile".to_owned()))?;
                let token = params.get(0).and_then(Value::as_str).ok_or((-32602, "Expected the candidate's token".to_owned()))?;
                oracle.authorize_candidate(token).await.map_err(request_error)
            }
            "crawler_walletStatus" => {
                let bal = self.bal.status().await.map_err(bal_error)?;
                let anchor = match self.bal.beacon() {
                    Some(oracle) => {
                        let report = oracle.anchor_report().await;
                        json!({"state": report["state"], "age_s": report["age_s"], "limit_s": report["limit_s"],
                            "recovery_available": report["recovery"]["available"]})
                    }
                    None => Value::Null,
                };
                let stable = self.peers.iter()
                    .filter(|peer| peer.connected_at.elapsed() >= WALLET_STABLE_PEER_AGE)
                    .count();
                Ok(json!({
                    "chain_id": self.chain_id,
                    "instance": self.instance,
                    // The third party that sees whatever local state cannot answer.
                    "fallback_provider": self.read_source(),
                    // The third parties a first read of an account can reach when
                    // peers do not serve it (eth_getProof, the account's address).
                    // Their answers are proof-checked, so labelled "verified".
                    "proof_endpoints": self.bal.proof_endpoint_hosts(),
                    "serving_local": bal["serving_local"],
                    // SNAP peers that can prove state not seen yet (null when proof endpoints
                    // back lookups). Informational: nothing waits for a number of them.
                    "proof_peers": self.bal.proof_peers(),
                    // The consensus anchor: "current", or "expired"/"none" until the operator authorizes a new one.
                    "anchor": anchor,
                    "served_head": bal["served_head"],
                    "lag_blocks": bal["serving_lag_blocks"],
                    "stable_peers": stable,
                    "peers": self.peers.len(),
                    "simulation_configured": self.simulation.is_some(),
                    // Whether provider requests use Tor or expose this IP.
                    "egress": self.egress.status(),
                    "broadcast": self.broadcast_status(),
                }))
            }
            "crawler_rpcStatus" => {
                let probe = params.as_array().and_then(|args|args.first()).and_then(Value::as_bool).unwrap_or(false);
                let state = if let Some(url) = &self.state_url {
                    if !probe { json!({"configured":true,"ready":null,"status":"not_checked"}) }
                    else {
                    match self.query(url,"eth_chainId",&json!([])).await {
                        Ok(chain) if chain_quantity(&chain) == Some(self.chain_id) => { self.note_chain(true); json!({"configured":true,"ready":true,"status":"ready"}) }
                        Ok(_) => { self.note_chain(false); json!({"configured":true,"ready":false,"status":"wrong_chain","message":"State node chain ID does not match the crawler"}) }
                        Err(_) => { self.note_chain(false); json!({"configured":true,"ready":false,"status":"unavailable","message":"Cannot reach the configured state node"}) }
                    }
                    }
                } else { json!({"configured":false,"ready":false,"status":"missing","message":"Configure state_rpc_url to a synced state provider for balance, nonce, gas and receipts"}) };
                let bal = self.bal.status().await.map_err(bal_error)?;
                let local = json!({"head_source": bal["head_source"], "verified_head": bal["verified_head"],
                    "bal_tip": bal["tip"], "serving_local": bal["serving_local"],
                    "watched_reads": {"local": bal["local_reads"], "forwarded": bal["fallback_reads"]},
                    "receipt_lookups_withheld": self.receipts_withheld.load(std::sync::atomic::Ordering::Relaxed),
                    "layered_state": bal["layered_state"], "proof_rpc": bal["proof_rpc"],
                    "execution": self.local_execution_status(), "snapshot_leases": self.leases.len()});
                Ok(json!({"chain_id":self.chain_id,"network_id":self.network_id,"state":state,"read_source":self.read_source(),
                    "local":local,"egress":self.egress.status(),"broadcast":self.broadcast_status(),"provider":self.provider_status(),
                    "traffic":self.metrics.snapshot(),"signing":"MetaMask signs locally; this server accepts signed transactions only"}))
            }
            "eth_accounts" => Ok(json!([])),
            "eth_sendTransaction" | "eth_sign" | "personal_sign" => Err((-32601,
                "Sign in MetaMask. This server has no unlocked accounts; use eth_sendRawTransaction for signed transactions".into())),
            "crawler_stats" => Ok(self.telemetry.stats("")),
            "crawler_relayTransactions" => Ok(self.relay.transactions()),
            "crawler_transactionStatus" | "crawler_retireTransaction" => {
                let hash = params
                    .as_array()
                    .and_then(|args| args.first())
                    .and_then(Value::as_str)
                    .and_then(|raw| raw.parse::<alloy_primitives::B256>().ok())
                    .ok_or_else(|| (-32602, "Expected a 32-byte transaction hash".into()))?;
                if method == "crawler_retireTransaction" {
                    self.relay.retire(hash);
                    Ok(json!(true))
                } else {
                    // A Tor broadcast is only listened for, never asked about.
                    Ok(self.relay.quiet_status(hash).unwrap_or_else(|| self.relay.watch(hash)))
                }
            }
            "crawler_relayStatus" => Ok(json!({"relay": self.relay.status(), "broadcast": self.broadcast_status()})),
            "crawler_setRelay" => {
                let args = params
                    .as_array()
                    .filter(|args| args.len() == 1)
                    .ok_or_else(|| (-32602, "Expected one boolean".into()))?;
                let enabled = args[0]
                    .as_bool()
                    .ok_or_else(|| (-32602, "Expected one boolean".into()))?;
                if !enabled && self.strict_reviews.is_some() {
                    return Err((-32000, "Strict reviews require guarded relay".into()));
                }
                self.relay.set_enabled(enabled);
                Ok(self.relay.status())
            }
            "eth_chainId" => Ok(json!(format!("0x{:x}", self.chain_id))),
            "net_version" => Ok(json!(self.network_id.to_string())),
            "web3_clientVersion" => Ok(json!(concat!(
                "eth-p2p-crawler/",
                env!("CARGO_PKG_VERSION")
            ))),
            "net_listening" => Ok(json!(true)),
            "net_peerCount" => Ok(json!(format!("0x{:x}", self.peers.len()))),
            "crawler_peerMessages" => {
                let args = params.as_array().cloned().unwrap_or_default();
                Ok(self.telemetry.snapshot(
                    args.first().and_then(Value::as_str).unwrap_or(""),
                    args.get(1).and_then(Value::as_u64).unwrap_or(0),
                    args.get(2).and_then(Value::as_u64).unwrap_or(200) as usize,
                ))
            }
            "crawler_peerStatus" => {
                let minimum = params
                    .as_array()
                    .and_then(|args| args.first())
                    .and_then(Value::as_u64)
                    .unwrap_or(30);
                let peers: Vec<_> = self.peers.iter().map(|peer| {
                    let age = peer.connected_at.elapsed().as_secs();
                    let (messages, transactions) = self.telemetry.counts(&peer.key().to_string());
                    json!({"id": peer.key().to_string(), "client": peer.session_info.client_version.as_ref(),
                        "connectedSeconds": age, "ready": age >= minimum,
                        "address":peer.session_info.remote_addr.to_string(),
                        "ip":peer.session_info.remote_addr.ip().to_string(),
                        "protocol":format!("{:?}",peer.session_info.version),
                        "capabilities":peer.session_info.capabilities.capabilities().iter().map(|c|
                            format!("{}/{}",c.name,c.version)).collect::<Vec<_>>(),
                        "messages":messages,"transactions":transactions,
                        "traffic":self.telemetry.stats(&peer.key().to_string())})
                }).collect();
                Ok(
                    json!({"connected":peers.len(), "ready":peers.iter().filter(|peer| peer["ready"] == true).count(),
                    "minimumAgeSeconds":minimum,"peers":peers}),
                )
            }
            "eth_sendRawTransaction" => {
                let args = params
                    .as_array()
                    .filter(|p| p.len() == 1)
                    .ok_or_else(|| (-32602, "Expected one signed transaction".into()))?;
                let raw = args[0]
                    .as_str()
                    .ok_or_else(|| (-32602, "Expected a hex string".into()))?;
                let tx = Arc::new(decode_transaction(raw, self.chain_id).map_err(|e| (-32602, e))?);
                if self.strict_reviews.is_some() {
                    // Once dispatched, finish the durable admission even if the HTTP client disconnects.
                    let state = self.clone();
                    let source = source.to_owned();
                    return crate::net::spawn(async move {
                        let admission = state.submission_lock.lock().await;
                        let reviews = state.strict_reviews.as_ref().expect("strict mode at dispatch");
                        state.submit_reviewed(tx, &source, reviews, admission).await
                    }).await.map_err(|_| (-32000, "Strict submission was interrupted; retry the same signed bytes".into()))?;
                }
                let _admission=self.submission_lock.lock().await;
                self.submissions.received(self.chain_id,&tx,source).await.map_err(journal_error)?;
                if self.submissions.terminal(self.chain_id,*tx.hash()).await.map_err(journal_error)?.is_some() {
                    return Ok(json!(tx.hash().to_string()));
                }
                if let Some(broadcaster) = &self.broadcaster {
                    // Quiet first: the main node must not pick it up from its peers.
                    self.relay.keep_quiet(*tx.hash());
                    match broadcaster.announce(tx.clone(), self.broadcast_pull_timeout).await {
                        Ok(Some(broadcast)) => {
                            let outcome = self.sent_over_tor(&tx, broadcast, _admission).await;
                            return outcome.map(|()| json!(format!("{:#x}", tx.hash())));
                        }
                        Ok(None) if crate::net::strict_privacy() => {
                            self.relay.unquiet(*tx.hash());
                            let reason = format!("{}; no Tor broadcast session is ready", crate::net::STRICT_PRIVACY_REFUSED);
                            self.submissions.rejected(self.chain_id,*tx.hash(),&reason).await.map_err(journal_error)?;
                            return Err((-32000, reason));
                        }
                        Ok(None) => {
                            // No Tor session: sent through the main node, as configured.
                            self.relay.unquiet(*tx.hash());
                            self.direct_broadcasts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            tracing::warn!(hash = %tx.hash(), "No Tor broadcast session ready: the transaction goes out DIRECTLY and peers see this IP address");
                        }
                        Err(error) => {
                            self.relay.unquiet(*tx.hash());
                            self.submissions.rejected(self.chain_id,*tx.hash(),&error.to_string()).await.map_err(journal_error)?;
                            return Err((-32602, error.to_string()));
                        }
                    }
                }
                let peers: Vec<_> = self.peers.iter().map(|entry| *entry.key()).collect();
                if peers.is_empty() {
                    self.submissions.rejected(self.chain_id,*tx.hash(),"No connected peers").await.map_err(journal_error)?;
                    return Err((-32000, "No connected peers; transaction was not broadcast. Retry after peers connect.".into()));
                }
                if let Err(error)=self.relay.stage(tx.clone()) {
                    self.submissions.rejected(self.chain_id,*tx.hash(),&error).await.map_err(journal_error)?;
                    return Err((-32000,error));
                }
                if let Err(error)=self.submissions.accepted(self.chain_id,&tx).await {
                    self.relay.cancel_staged(*tx.hash());
                    return Err(journal_error(error));
                }
                if self.broadcaster.is_some() {
                    let _ = self.submissions.route(self.chain_id, *tx.hash(), "direct").await;
                }
                self.relay.activate(*tx.hash());
                self.relay.watch(*tx.hash());
                if !self.relay.enabled() {
                    // Explicit direct mode retains the original immediate broadcast.
                    for peer in &peers {
                        use alloy_eips::eip2718::Encodable2718;
                        self.telemetry.sent(*peer,"direct_transactions","Direct transaction queued".into(),
                            json!({"hashes":[tx.hash().to_string()],"body_bytes":tx.encode_2718_len()}),1);
                        self.network.send_transactions(*peer, vec![tx.clone()]);
                    }
                }
                // Keep the sender's balance and nonce local from now on.
                if let Ok(sender) = tx.recover_signer() {
                    if let Err(error) = self.bal.watch(sender, "submission").await {
                        tracing::warn!(%error, "Could not watch submitting address");
                    }
                }
                let _ = self.decoded.send(tx.clone());
                tracing::info!(hash = %tx.hash(), peers = peers.len(), "Local transaction queued for P2P broadcast");
                Ok(json!(format!("{:#x}", tx.hash())))
            }
            // Only allowlisted reads may reach the configured state provider.
            "eth_blockNumber"
            | "eth_getBalance"
            | "eth_getTransactionCount"
            | "eth_estimateGas"
            | "eth_gasPrice"
            | "eth_maxPriorityFeePerGas"
            | "eth_feeHistory"
            | "eth_getBlockByNumber"
            | "eth_getBlockByHash"
            | "eth_getBlockReceipts"
            | "eth_getTransactionByHash"
            | "eth_getTransactionReceipt"
            | "eth_call"
            | "eth_getCode"
            | "eth_getStorageAt"
            | "eth_getLogs"
            | "eth_syncing"
            | "eth_createAccessList" => {
                // Watched addresses are answered from verified block access lists;
                // everything else, and any read the local store cannot answer
                // right now, goes to the provider.
                let (local, tried) = crate::provenance::attempt(self.bal.read_explained(method, params)).await;
                let result = match local {
                    Ok(local) => {
                        crate::provenance::merge(&tried);
                        local
                    }
                    Err(read_reason) => {
                        crate::provenance::merge_failure(&tried);
                        crate::provenance::note(|record| record.fallback("not_answered_locally"));
                        let url = self.state_url.as_ref().ok_or_else(|| {
                            // A call or estimate says why local execution declined; a read, why it was not local.
                            let detail = match read_reason {
                                "not_a_state_read" => declined_locally.unwrap_or("unsupported_request"),
                                reason => reason,
                            };
                            self.refuse_locally(refusal, detail);
                            (-32000, "Requested data is unavailable locally; execution RPC is disabled and the request was not forwarded".into())
                        })?;
                        // Compatibility build only (a provider is configured): counted and
                        // shown in crawler_rpcStatus "provider" and in the answer's provenance.
                        self.provider_forwards.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        // One deadline for the chain check and the request.
                        let forwarded = crate::net::with_deadline(crate::budget::request_end(started, PROVIDER_LIMIT), async {
                            self.check_chain(url).await?;
                            self.forward_pinned(url, method, params).await
                        });
                        // What is sent is sent, whatever the provider answers.
                        crate::provenance::note(|record| record.disclose(crate::provenance::forwarded(method)));
                        match forwarded.await {
                            // Providers prune old logs ("pruned history unavailable"):
                            // peers keep them, so they get the query after all.
                            Err(error) if method == "eth_getLogs" && started.elapsed() + MIN_LOG_RETRY < LOG_ANSWER_LIMIT => {
                                let within = LOG_ANSWER_LIMIT - started.elapsed();
                                match crate::provenance::attempt(self.bal.logs_from_peers(params, within)).await {
                                    (Ok(logs), tried) => {
                                        crate::provenance::merge(&tried);
                                        crate::provenance::note(|record| record.coverage(crate::provenance::Coverage::Complete));
                                        self.peer_answers.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        logs
                                    }
                                    (Err(_), _) => return Err(error),
                                }
                            }
                            answer => {
                                let answer = answer?;
                                crate::provenance::note(crate::provenance::Record::provider_answer);
                                answer
                            }
                        }
                    }
                };
                // Plan NR1, NR3: the Iceberg build answers a pending nonce with the
                // authenticated nonce itself, never one raised by counting pending
                // transactions; a second operation on a live reservation is refused
                // at submission (`nonce_occupied`). The legacy build keeps the raise.
                if crate::net::PROVIDER_ENABLED && method=="eth_getTransactionCount" && params.get(1).and_then(Value::as_str)==Some("pending") {
                    if let (Some(sender),Some(chain_nonce))=(params.get(0).and_then(Value::as_str),chain_quantity(&result)) {
                        // Raised to this crawler's own submissions, then past
                        // pending transactions of the sender seen in gossip (D2).
                        let mut nonce=chain_nonce;
                        if let Some(local)=self.submissions.next_nonce(self.chain_id,sender).await.map_err(journal_error)? { nonce=nonce.max(local); }
                        if let Ok(address)=sender.parse::<alloy_primitives::Address>() { nonce=self.relay.pending_next_nonce(address,nonce); }
                        if nonce!=chain_nonce { return Ok(json!(format!("0x{:x}",nonce))); }
                    }
                }
                Ok(result)
            }
            _ => Err((-32601, format!("Method not supported: {method}"))),
        }
    }

    /// The sender and nonce of a transaction this crawler submitted, which
    /// locate its inclusion block in the verified access lists.
    async fn submission_hint(&self, params: &Value) -> Option<(alloy_primitives::Address, u64)> {
        let hash = params.get(0)?.as_str()?.parse().ok()?;
        let (sender, nonce) = self.submissions.sender_nonce(self.chain_id, hash).await.ok()??;
        Some((sender.parse().ok()?, u64::try_from(nonce).ok()?))
    }

    /// Requests answered without any execution provider, and those that
    /// would have needed one.
    fn provider_free(&self, status: &Value, would_forward: u64) -> Value {
        let n = |value: &Value| value.as_u64().unwrap_or(0);
        let execution = &status["local_execution"];
        let local = n(&status["local_reads"]) + n(&execution["calls"]) + n(&execution["estimates"]) + n(&execution["access_lists"]);
        let total = local + would_forward;
        json!({"answered_locally": local, "would_need_provider": would_forward,
            "rate": (total > 0).then(|| local as f64 / total as f64),
            "read_reasons": status["fallback_reasons"], "execution_reasons": execution["fallback_reasons"]})
    }

    /// Which build this is and what, if anything, its execution provider was asked (roadmap 3.1):
    /// the strict build has none; the compatibility build names the provider's host and counts the
    /// state requests and peer-data fallbacks it was sent, so its help is never silent.
    fn provider_status(&self) -> Value {
        let n = |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Relaxed);
        json!({"build": if crate::net::PROVIDER_ENABLED { "compatibility" } else { "strict" },
            "configured": self.read_source(), "proof_endpoints": self.bal.proof_endpoint_hosts(),
            "state_requests_forwarded": n(&self.provider_forwards),
            "peer_data_sent_to_provider": n(&self.peer_fallbacks),
            "strict_privacy": crate::net::strict_privacy()})
    }

    fn broadcast_status(&self) -> Value {
        match &self.broadcaster {
            Some(broadcaster) => {
                let mut status = broadcaster.status();
                status["direct_broadcasts"] = json!(self.direct_broadcasts.load(std::sync::atomic::Ordering::Relaxed));
                status
            }
            None => json!({"enabled": false}),
        }
    }

    /// Records a transaction announced over Tor, frees the submission lock,
    /// and returns once one session has delivered the body; the other session
    /// is followed in the background. If no session delivered it, it goes out
    /// through the main node instead.
    async fn sent_over_tor(&self, tx: &Arc<TransactionSigned>, mut broadcast: crate::tor_broadcast::Broadcast,
        admission: tokio::sync::MutexGuard<'_, ()>) -> Result<(), (i64, String)> {
        use crate::tor_broadcast::Outcome;
        let hash = *tx.tx_hash();
        self.submissions.accepted(self.chain_id, tx).await.map_err(journal_error)?;
        self.submissions.route(self.chain_id, hash, "tor").await.map_err(journal_error)?;
        drop(admission);
        let first = broadcast.first().await;
        match first {
            Outcome::Pulled | Outcome::Pushed => {
                self.submissions.served(self.chain_id, hash, first == Outcome::Pulled).await.map_err(journal_error)?;
                tracing::info!(%hash, ?first, sessions = broadcast.sessions, "Transaction delivered over Tor");
                let submissions = self.submissions.clone();
                let chain = self.chain_id;
                crate::net::spawn(async move {
                    for outcome in broadcast.rest().await {
                        if outcome != Outcome::Failed {
                            let _ = submissions.served(chain, hash, outcome == Outcome::Pulled).await;
                        }
                    }
                });
                Ok(())
            }
            Outcome::Failed if crate::net::strict_privacy() => {
                // Announced over Tor (peers may still pull it), never sent directly.
                self.relay.unquiet(hash);
                self.submissions.route(self.chain_id, hash, "tor").await.map_err(journal_error)?;
                Err((-32000, format!("delivery_unknown: {}; the Tor sessions announced it but none confirmed delivery", crate::net::STRICT_PRIVACY_REFUSED)))
            }
            Outcome::Failed => {
                // Announced, but no session delivered it: the main node sends it.
                self.relay.unquiet(hash);
                self.direct_broadcasts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(%hash, "Tor sessions failed: the transaction goes out DIRECTLY and peers see this IP address");
                self.submissions.route(self.chain_id, hash, "direct").await.map_err(journal_error)?;
                if self.peers.is_empty() {
                    return Err((-32000, "Tor broadcast failed and no peers are connected; transaction was not broadcast. Retry after peers connect.".into()));
                }
                self.relay.stage(tx.clone()).map_err(|error| (-32000, error))?;
                self.relay.activate(hash);
                self.relay.watch(hash);
                Ok(())
            }
        }
    }

    /// Records, durably, strict transactions the relay has given to a peer.
    pub async fn persist_handoffs(&self) -> anyhow::Result<()> {
        let mut failure = None;
        for hash in self.relay.take_handed_off() {
            if let Err(error) = self.submissions.strict_handed_off(hash).await {
                // Keep it for the next pass: an unrecorded handoff only makes a retry stricter.
                self.relay.note_handoff_unrecorded(hash);
                failure = Some(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Reconciles nonce reservations with the authenticated chain (plan D-8, C-9): consumption at
    /// the served head, finality, and reorganizations. A reservation is closed only when its nonce
    /// is consumed at the finalized block. One removed by a reorganization stays reserved and needs
    /// a fresh review before the same bytes are released again. While the sender's account is not
    /// held, nothing is concluded.
    pub async fn reconcile_reservations(&self) -> anyhow::Result<()> {
        use crate::submissions::Consumption;
        for operation in self.submissions.strict_open(self.chain_id).await? {
            let Some((at_head, at_finalized)) = self.bal.nonce_consumed(operation.sender, operation.nonce).await else { continue };
            let detail = if at_head {
                self.bal.nonce_consumption(operation.sender, operation.nonce, Some(operation.hash)).await.ok()
                    .filter(|report| report["consumed"] == true)
            } else {
                None
            };
            let seen = if at_head {
                Consumption::Consumed {
                    block: detail.as_ref().and_then(|report| report["block"].as_u64()),
                    cause: detail.as_ref().and_then(|report| report["cause"].as_str()),
                    finalized: at_finalized,
                }
            } else {
                Consumption::NotConsumed
            };
            match self.submissions.strict_reconcile(self.chain_id, operation.hash, seen).await? {
                // Final: these bytes can never be included (again), so they are no longer offered.
                Some("final") => self.relay.retire(operation.hash),
                Some("reorganized") => tracing::warn!(hash = %operation.hash, sender = %operation.sender, nonce = operation.nonce,
                    "A reorganization removed a strict transaction's block: its nonce stays reserved, and a fresh review is needed to relay it again"),
                _ => {}
            }
        }
        Ok(())
    }

    pub async fn refresh_submissions(&self) -> anyhow::Result<()> {
        if let Some(reviews) = &self.strict_reviews {
            reviews.lock().unwrap().retain(|_, review| review.validate().is_ok());
        }
        let rows = self.submissions.pending(self.chain_id).await?;
        if rows.is_empty() {
            return Ok(());
        }
        let state_ready = match &self.state_url {
            Some(url) => self.check_chain(url).await.is_ok(),
            None => false,
        };
        for row in rows {
            // Each receipt is looked up as the submitting wallet's own work.
            let sender = row.sender.parse::<alloy_primitives::Address>().unwrap_or_default();
            let key = crate::net::background_key(row.wallet.as_deref(), sender);
            crate::net::with_wallet(key, self.refresh_submission(row, state_ready)).await?;
        }
        Ok(())
    }

    async fn refresh_submission(&self, row: crate::submissions::Pending, state_ready: bool) -> anyhow::Result<()> {
        if row.route.as_deref() == Some("tor") {
            // Listened for, never asked: asking would point at this node.
            if let Some(status) = self.relay.quiet_status(row.hash) {
                if status["seen_by_main_node"] == true {
                    let peers = status["main_node_peers"].as_u64().unwrap_or(0);
                    self.submissions.main_seen(self.chain_id, row.hash, peers).await?;
                }
            }
        } else if matches!(row.status.as_str(), "submitted" | "observed") {
            let observation = self.relay.watch(row.hash);
            if observation["peer_seen"] == true {
                self.submissions
                    .observed(
                        self.chain_id,
                        row.hash,
                        observation["observing_peers"].as_u64().unwrap_or(0),
                    )
                    .await?;
            }
        }
        let (Ok(sender), Ok(nonce)) = (row.sender.parse::<alloy_primitives::Address>(), u64::try_from(row.nonce)) else { return Ok(()) };
        let receipt = match self.own_transaction(row.hash, sender, nonce, true).await {
            Ok(receipt) => receipt,
            // Peers could not answer and it may be mined: the provider.
            Err(_) if state_ready => self
                .query(self.state_url.as_ref().unwrap(), "eth_getTransactionReceipt", &json!([row.hash.to_string()]))
                .await
                .unwrap_or(Value::Null),
            Err(_) => Value::Null,
        };
        if receipt["blockNumber"].is_string()
            && receipt["transactionHash"]
                .as_str()
                .and_then(|v| v.parse::<alloy_primitives::B256>().ok())
                == Some(row.hash)
            && matches!(receipt["status"].as_str(), Some("0x0" | "0x1"))
        {
            self.submissions.receipt(self.chain_id, &row, receipt).await?;
            self.relay.retire(row.hash);
        }
        Ok(())
    }

    async fn query(&self, url: &str, method: &str, params: &Value) -> Result<Value, (i64, String)> {
        provider_call(&self.client, url, method, params).await
    }

    /// `crawler_provenance([token])`: the provenance record of an earlier
    /// request whose caller opted in, once; `null` when unknown or expired.
    fn provenance_lookup(&self, params: &Value) -> Result<Value, Failure> {
        let token = params.as_array().filter(|args| args.len() == 1).and_then(|args| args[0].as_str())
            .filter(|token| token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| Failure::from((-32602, "Expected one provenance token".to_owned())))?;
        Ok(self.provenance.take(token).map_or(Value::Null, |record| record.to_json()))
    }

    /// How long the local part of one request may take: the local EVM's
    /// budget (`local_execution_budget_ms`), or its default without one.
    fn local_budget(&self) -> Duration {
        self.evm.as_ref().map_or(LOCAL_BUDGET_WITHOUT_EVM, |evm| evm.budget())
    }

    /// Keeps `record` for a caller that opted in; returns its token.
    pub fn keep_provenance(&self, record: crate::provenance::Record) -> String {
        self.provenance.keep(record)
    }

    /// Sends a state request to the provider pinned to the block it names on
    /// the served chain (Faults.md 3.1; RPC spec 3.1): "latest" is resolved
    /// once to the served block, an explicit retained number to its hash
    /// here. So the answer reflects at least every block this crawler has
    /// reported, and a load-balanced provider on another fork cannot answer
    /// for a different block. A provider that has not seen the block yet is
    /// asked again once, then the request goes as it came (noted as
    /// `pin_unavailable`). If the pinned block left the served chain while
    /// the provider answered, the answer is not used: the request is pinned
    /// again once, and refused if that block leaves the chain too.
    async fn forward_pinned(&self, url: &str, method: &str, params: &Value) -> Result<Value, (i64, String)> {
        for _ in 0..2 {
            let Some(pin) = pin_request(method, params, |number| self.bal.pin_block(number)) else {
                return self.query(url, method, params).await;
            };
            let mut answer = None;
            for attempt in 0..2 {
                match self.query(url, method, &pin.params).await {
                    Err((_, message)) if unknown_block(&message) => {
                        if attempt == 0 { tokio::time::sleep(PIN_RETRY_WAIT).await; }
                    }
                    other => { answer = Some(other); break; }
                }
            }
            let Some(answer) = answer else {
                crate::provenance::note(|record| record.fallback("pin_unavailable"));
                return self.query(url, method, params).await;
            };
            if self.bal.is_canonical(pin.hash) == Some(false) {
                crate::provenance::note(|record| record.fallback("pinned_block_reorged"));
                continue;
            }
            let answer = answer?;
            crate::provenance::note(|record| record.block(pin.number, pin.hash));
            return Ok(answer);
        }
        Err((-32000, "pinned_block_reorged: the block this request was pinned to left the served chain twice; retry".into()))
    }

    /// `crawler_leaseSnapshot([seconds?])`: holds the served block's snapshot
    /// for one operation's reads (RPC spec 3.1). Requests that then name the
    /// returned block hash (EIP-1898, `requireCanonical: true`) all see that
    /// one block, while it stays on the served chain. Bounded: MAX_LEASES at
    /// once, each for at most MAX_LEASE; released by `crawler_releaseSnapshot`
    /// or when its time is up.
    fn lease_snapshot(&self, params: &Value) -> Result<Value, (i64, String)> {
        let args = params.as_array().filter(|args| args.len() <= 1)
            .ok_or_else(|| (-32602, "Expected an optional lease time in seconds".to_owned()))?;
        let ttl = match args.first() {
            None | Some(Value::Null) => DEFAULT_LEASE,
            Some(value) => value.as_u64().filter(|seconds| (1..=MAX_LEASE.as_secs()).contains(seconds))
                .map(Duration::from_secs)
                .ok_or_else(|| (-32602, format!("Lease time must be 1 to {} seconds", MAX_LEASE.as_secs())))?,
        };
        let published = self.bal.lease_head()
            .ok_or_else(|| (-32000, "no_served_block: no fresh served block to lease".to_owned()))?;
        let head = published.exec.head;
        let verified = published.verified;
        let id = self.leases.hold(published, ttl).ok_or_else(|| (-32005, "too_many_leases: release a snapshot lease first".to_owned()))?;
        let leases = self.leases.clone();
        let expiring = id.clone();
        crate::net::spawn(async move {
            tokio::time::sleep(ttl).await;
            leases.release(&expiring);
        });
        Ok(json!({"lease": id, "blockNumber": format!("{:#x}", head.number), "blockHash": format!("{:#x}", head.hash),
            "verified": verified, "expiresIn": ttl.as_secs()}))
    }

    /// `crawler_releaseSnapshot([lease])`: whether the lease was still held.
    fn release_snapshot(&self, params: &Value) -> Result<Value, (i64, String)> {
        let id = params.as_array().filter(|args| args.len() == 1).and_then(|args| args[0].as_str())
            .ok_or_else(|| (-32602, "Expected one lease id".to_owned()))?;
        Ok(json!(self.leases.release(id)))
    }
}

/// Snapshot leases by unguessable id (see `RpcState::lease_snapshot`).
#[derive(Default)]
pub struct Leases {
    held: Mutex<HashMap<String, (std::time::Instant, Arc<crate::bal::Published>)>>,
}

impl Leases {
    /// Holds `published` for `ttl`; `None` when MAX_LEASES are held.
    fn hold(&self, published: Arc<crate::bal::Published>, ttl: Duration) -> Option<String> {
        let mut held = self.held.lock().unwrap();
        let now = std::time::Instant::now();
        held.retain(|_, (until, _)| *until > now);
        if held.len() >= MAX_LEASES {
            return None;
        }
        let id = format!("{:032x}", rand::random::<u128>());
        held.insert(id.clone(), (now + ttl, published));
        Some(id)
    }

    fn release(&self, id: &str) -> bool {
        self.held.lock().unwrap().remove(id).is_some()
    }

    fn len(&self) -> usize {
        self.held.lock().unwrap().len()
    }
}

/// Notes a peer answer as complete for the request, and anchors a receipt or
/// transaction to its block (authenticated or provisional).
fn note_peer_answer(bal: &crate::bal::BalSync, value: &Value) {
    let block = value.get("blockNumber").and_then(Value::as_str).and_then(|raw| raw.strip_prefix("0x"))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok());
    let anchored = block.map(|number| bal.is_verified_number(number));
    crate::provenance::note(|record| {
        record.add_source(crate::provenance::Source::PeerBlockData);
        record.verification(crate::provenance::Verification::Verified);
        record.coverage(crate::provenance::Coverage::Complete);
        if let Some(authenticated) = anchored {
            record.anchor(if authenticated { crate::provenance::Anchor::Authenticated } else { crate::provenance::Anchor::Provisional });
        }
    });
}

/// A forwarded state request pinned to one block of the served chain.
#[derive(Clone, Debug, PartialEq)]
pub struct Pin {
    pub params: Value,
    pub number: u64,
    pub hash: B256,
}

/// `params` pinned to the served-chain block they name, for the state
/// methods that take a block: "latest" (or no tag) is the served block and
/// a quantity the retained block of that number, both as `block(named)`
/// gives them. The EIP-1898 methods get `{"blockHash", "requireCanonical":
/// true}`; `eth_estimateGas` / `eth_createAccessList`, which providers do not
/// all accept a hash for, get the number. `None` when there is nothing to
/// pin: "pending", other tags, a hash the caller chose, extra arguments
/// (state overrides), other methods, or a block not retained here.
pub fn pin_request(method: &str, params: &Value, block: impl Fn(Option<u64>) -> Option<(u64, B256)>) -> Option<Pin> {
    if method == "eth_getLogs" {
        return pin_log_filter(params, block);
    }
    let (index, by_hash) = match method {
        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" | "eth_call" => (1, true),
        "eth_estimateGas" | "eth_createAccessList" => (1, false),
        "eth_getStorageAt" => (2, true),
        _ => return None,
    };
    let args = params.as_array()?;
    if args.len() < index || args.len() > index + 1 {
        return None;
    }
    let named = match crate::bal::parse_selector(args.get(index)).ok()? {
        crate::bal::Selector::Latest => None,
        crate::bal::Selector::Number(number) => Some(number),
        _ => return None,
    };
    let (number, hash) = block(named)?;
    let mut pinned = args[..index].to_vec();
    pinned.push(if by_hash {
        json!({"blockHash": format!("{hash:#x}"), "requireCanonical": true})
    } else {
        json!(format!("{number:#x}"))
    });
    Some(Pin { params: Value::Array(pinned), number, hash })
}

/// An `eth_getLogs` filter whose "latest" (or missing) bounds are replaced by
/// the served block's number, as the local answer resolves them (RPC spec 5):
/// a provider then cannot answer for blocks this crawler has not served.
/// `None` for a `blockHash` filter, or bounds that are all explicit or other tags.
fn pin_log_filter(params: &Value, block: impl Fn(Option<u64>) -> Option<(u64, B256)>) -> Option<Pin> {
    let args = params.as_array().filter(|args| args.len() == 1)?;
    let filter = args[0].as_object().filter(|filter| !filter.contains_key("blockHash"))?;
    let latest = |key: &str| match filter.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::String(tag)) => tag == "latest",
        _ => false,
    };
    let bounds: Vec<&str> = ["fromBlock", "toBlock"].into_iter().filter(|key| latest(key)).collect();
    if bounds.is_empty() {
        return None;
    }
    let (number, hash) = block(None)?;
    let mut pinned = filter.clone();
    for key in bounds {
        pinned.insert(key.to_owned(), json!(format!("{number:#x}")));
    }
    Some(Pin { params: json!([pinned]), number, hash })
}

/// Most addresses and slots one `crawler_prefetchSlots` may name.
const MAX_PREFETCH_ADDRESSES: usize = 16;
const MAX_PREFETCH_SLOTS: usize = 256;

/// The (address, slot) pairs of `crawler_prefetchSlots [[[address, [slots]], ...]]`,
/// each once, within the bounds.
fn prefetch_slot_targets(params: &Value) -> Result<Vec<(Address, alloy_primitives::U256)>, (i64, String)> {
    let invalid = || (-32602, "Expected [[[address, [slots]], ...]]".to_owned());
    let groups = params.as_array().filter(|args| args.len() == 1).and_then(|args| args[0].as_array()).ok_or_else(invalid)?;
    if groups.len() > MAX_PREFETCH_ADDRESSES {
        return Err((-32602, format!("at most {MAX_PREFETCH_ADDRESSES} addresses per request")));
    }
    let mut targets = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for group in groups {
        let pair = group.as_array().filter(|pair| pair.len() == 2).ok_or_else(invalid)?;
        let address: Address = pair[0].as_str().and_then(|raw| raw.parse().ok()).ok_or_else(invalid)?;
        for slot in pair[1].as_array().ok_or_else(invalid)? {
            let slot: alloy_primitives::U256 = slot.as_str().and_then(|raw| raw.parse().ok()).ok_or_else(invalid)?;
            if seen.insert((address, slot)) {
                targets.push((address, slot));
            }
        }
    }
    if targets.len() > MAX_PREFETCH_SLOTS {
        return Err((-32602, format!("at most {MAX_PREFETCH_SLOTS} slots per request")));
    }
    Ok(targets)
}

/// Where a state method's block selector is (`None`: it takes none).
pub fn selector_index(method: &str) -> Option<usize> {
    match method {
        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" | "eth_call" | "eth_estimateGas"
        | "eth_createAccessList" => Some(1),
        "eth_getStorageAt" | "eth_getProof" => Some(2),
        _ => None,
    }
}

/// A provider error saying it does not have the requested block (yet).
fn unknown_block(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    ["header not found", "header for hash not found", "unknown block", "block not found", "not found: block",
        "no historical rpc", "could not be found", "not currently canonical"]
        .iter()
        .any(|text| message.contains(text))
}

pub fn provider_client(egress: &Arc<crate::net::Egress>) -> crate::net::Outbound {
    egress.client(crate::net::Purpose::Provider, PROVIDER_TIMEOUT).within(PROVIDER_LIMIT)
}

pub struct SimulationBackend {
    url: reqwest::Url,
    client: crate::net::Outbound,
}

impl SimulationBackend {
    pub fn new(endpoint: &str, listener_port: u16) -> anyhow::Result<Self> {
        let url = reqwest::Url::parse(endpoint)?;
        let loopback = url.host_str()
            .and_then(|host| host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
            .is_some_and(|host| host.is_loopback());
        anyhow::ensure!(
            url.scheme() == "http" && loopback && url.username().is_empty()
                && url.password().is_none() && url.fragment().is_none(),
            "simulation_rpc_url must be an HTTP endpoint on a numeric loopback address"
        );
        anyhow::ensure!(
            url.port_or_known_default() != Some(listener_port),
            "simulation_rpc_url must use a different port from the crawler"
        );
        // Loopback only (checked above), so it never leaves this machine.
        let client = crate::net::Egress::direct().client(crate::net::Purpose::Provider, SIMULATION_TIMEOUT);
        Ok(Self { url, client })
    }

    async fn call(&self, method: &str, params: &Value) -> Result<Value, Failure> {
        provider_call_with_failure(&self.client, self.url.as_str(), method, params).await
    }
}

/// One JSON-RPC call to the configured state provider.
pub async fn provider_call(
    client: &crate::net::Outbound,
    url: &str,
    method: &str,
    params: &Value,
) -> Result<Value, (i64, String)> {
    provider_call_with_failure(client, url, method, params)
        .await
        .map_err(|failure| (failure.code, failure.message))
}

async fn provider_call_with_failure(
    client: &crate::net::Outbound,
    url: &str,
    method: &str,
    params: &Value,
) -> Result<Value, Failure> {
    let result = async {
        let request = json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params});
        let answer = client.fetch(url, |http| http.post(url).json(&request)).await?;
        anyhow::Ok(serde_json::from_slice::<Value>(&answer)?)
    }
    .await
    .map_err(|_| {
        (
            -32000,
            "State RPC unavailable or returned an invalid response".into(),
        )
    })?;
    if let Some(error) = result.get("error") {
        return Err(Failure {
            code: error["code"].as_i64().unwrap_or(-32000),
            message: error["message"].as_str().unwrap_or("State RPC error").to_owned(),
            data: error.get("data").cloned(),
        });
    }
    result
        .get("result")
        .cloned()
        .ok_or_else(|| (-32000, "Invalid state RPC response".into()).into())
}

/// Whether a transaction with `nonce` is still unmined, given its sender's
/// nonce at the served block (`None`: not known locally, so not decided here).
fn not_yet_mined(sender_nonce: Option<u64>, nonce: u64) -> bool {
    sender_nonce.is_some_and(|next| next <= nonce)
}

fn bal_error(error: anyhow::Error) -> (i64, String) {
    tracing::error!(%error, "Block access list state store failed");
    (-32000, "Local state store is unavailable".into())
}

/// A local request that could not be answered: its reason is shown, as it
/// only concerns verified local data (no secrets, no provider responses).
fn request_error(error: anyhow::Error) -> (i64, String) {
    tracing::debug!(%error, "Local request failed");
    (-32000, format!("{error:#}"))
}

fn chain_quantity(value: &Value) -> Option<u64> {
    value
        .as_str()
        .and_then(|text| text.strip_prefix("0x"))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
}

fn decode_transaction(raw: &str, chain_id: u64) -> Result<TransactionSigned, String> {
    let hex = raw
        .strip_prefix("0x")
        .ok_or("Transaction must start with 0x")?;
    if hex.is_empty() || hex.len() > 256 * 1024 || hex.len() % 2 != 0 {
        return Err("Invalid transaction size (maximum 128 KiB)".into());
    }
    let bytes = hex::decode(hex).map_err(|_| "Invalid transaction hex")?;
    let mut input = bytes.as_slice();
    let tx = TransactionSigned::decode_2718(&mut input)
        .map_err(|_| "Invalid signed transaction encoding")?;
    if !input.is_empty() {
        return Err("Trailing transaction bytes".into());
    }
    if tx.chain_id() != Some(chain_id) {
        return Err(format!(
            "Transaction must be replay-protected for chain ID {chain_id}"
        ));
    }
    // Blob transactions require sidecars and must use pooled-transaction gossip instead.
    if bytes[0] == 3 {
        return Err("Blob transactions are not supported by this submission endpoint".into());
    }
    tx.recover_signer()
        .map_err(|_| "Invalid transaction signature")?;
    Ok(tx)
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0", "id":id, "error":{"code":code,"message":message}})
}

/// A JSON-RPC error, optionally with `data` (revert output).
pub struct Failure {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl From<(i64, String)> for Failure {
    fn from((code, message): (i64, String)) -> Self {
        Self { code, message, data: None }
    }
}

fn journal_error(error: anyhow::Error) -> (i64, String) {
    tracing::error!(%error,"Transaction journal failed");
    (
        -32000,
        "Could not persist transaction history; submission was not accepted".into(),
    )
}

fn readiness_report(error: TransferError, registry_version: u32) -> Value {
    let (state, reason) = match &error {
        TransferError::Unsupported => ("unsupported", "unsupported_scope"),
        TransferError::Pin(reason) => match *reason {
            "orphaned_pin" => ("stale", "review_orphaned"),
            "expired_review" | "expired_pin" | "pin_age" => ("stale", "review_expired"),
            "finality_stall" => ("read_only", "finality_stall"),
            _ => ("stale", "no_fresh_verified_state"),
        },
        TransferError::MissingCoverage => ("missing_coverage", "missing_coverage"),
        TransferError::Budget(_) => ("missing_coverage", "dependency_budget"),
        TransferError::PeerData(..) => ("missing_coverage", "peer_data_unavailable"),
        TransferError::Execution(crate::evm::Outcome::Revert { .. }) => ("would_fail", "execution_reverted"),
        TransferError::Execution(_) => ("would_fail", "execution_failed"),
    };
    json!({"state": state, "reason": reason, "registryVersion": registry_version, "message": review_error(error).1})
}

/// Messages start with a stable reason code that callers can match on.
fn review_error(error: TransferError) -> (i64, String) {
    let message = match error {
        TransferError::Unsupported => "unsupported_scope: unsupported strict operation scope".into(),
        TransferError::Pin(reason) => {
            let code = match reason {
                "expired_review" | "expired_pin" | "pin_age" => "review_expired",
                "orphaned_pin" => "review_orphaned",
                "finality_stall" => "finality_stall",
                _ => "no_fresh_verified_state",
            };
            format!("{code}: invalid strict operation pin: {reason}")
        }
        TransferError::MissingCoverage => "missing_coverage: strict operation state coverage is missing".into(),
        TransferError::Budget(bound) => format!("dependency_budget: the operation's {bound} bound was exceeded while proving its state"),
        TransferError::PeerData(address, _) => format!("peer_data_unavailable: verified peer data unavailable for {address}"),
        TransferError::Execution(crate::evm::Outcome::Revert { message, .. }) => format!("execution_reverted: {message}"),
        TransferError::Execution(crate::evm::Outcome::Error { message, .. }) => format!("execution_failed: {message}"),
        TransferError::Execution(_) => "execution_failed: strict operation execution failed".into(),
    };
    (-32000, message)
}

pub(crate) async fn request(state: &Arc<RpcState>, value: &Value, source: &str) -> Option<Value> {
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let valid_id = id.is_null() || id.is_string() || id.is_number();
    let Some(method) = value
        .get("method")
        .and_then(Value::as_str)
        .filter(|method| value["jsonrpc"] == "2.0" && valid_id && method.len() <= 128)
    else {
        return Some(error(Value::Null, -32600, "Invalid Request"));
    };
    let params = value.get("params").cloned().unwrap_or(json!([]));
    let started = std::time::Instant::now();
    // One deadline for the whole request, counted from now (RPC spec 2).
    let budget = crate::budget::Budget::new(started, state.local_budget(), PROVIDER_LIMIT);
    let result: Result<Value, Failure> = crate::budget::scope(budget, async { if !params.is_array() {
        Err((-32602, "Expected positional params array".to_owned()).into())
    } else if method == "eth_simulateV1" || method == "crawler_simulationParent" {
        let answer = if method == "eth_simulateV1" { state.simulate(&params).await } else { state.simulation_parent(&params).await };
        if answer.is_ok() {
            // The configured local execution node's answer, not checked here
            // (loopback only, so nothing left this computer).
            crate::provenance::note(|record| {
                record.provider_answer();
                record.fallback("simulation_backend");
            });
        }
        answer
    } else if method == "crawler_provenance" {
        state.provenance_lookup(&params)
    } else if let Some(reason) = selector_index(method)
        .and_then(|index| crate::bal::parse_selector(params.get(index)).err())
    {
        // Refused here: a malformed block is not a local miss to forward.
        Err((-32602, format!("Invalid block selector: {reason}")).into())
    } else if method == "crawler_leaseSnapshot" {
        state.lease_snapshot(&params).map_err(Failure::from)
    } else if method == "crawler_releaseSnapshot" {
        state.release_snapshot(&params).map_err(Failure::from)
    } else {
        let (local, tried) = crate::provenance::attempt(state.execute_locally(method, &params)).await;
        match local {
            Ok(local) => {
                crate::provenance::merge(&tried);
                local
            }
            Err(declined) => {
                crate::provenance::merge_failure(&tried);
                state.execute(method, &params, source, Some(declined)).await
            }
        }
    } }).await;
    state.metrics.record(
        method,
        result.as_ref().err().map(|failure| failure.code),
        started.elapsed().as_millis(),
    );
    if value.get("id").is_none() {
        return None;
    }
    Some(match result {
        Ok(result) => json!({"jsonrpc":"2.0", "id":id, "result":result}),
        Err(failure) => {
            let mut response = error(id, failure.code, &failure.message);
            if let Some(data) = failure.data {
                response["error"]["data"] = data;
            }
            response
        }
    })
}

pub async fn handler(
    State(app): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let source = if headers
        .get("x-crawler-source")
        .and_then(|v| v.to_str().ok())
        == Some("queue")
    {
        "queue"
    } else {
        "rpc"
    };
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return Json(error(Value::Null, -32700, "Parse error")).into_response(),
    };
    use crate::provenance::traced;
    // A local caller that opts in receives one token per answer, to read the
    // full provenance record once (crawler_provenance).
    let keep = headers.get(crate::provenance::REQUEST_HEADER).and_then(|v| v.to_str().ok()) == Some("1");
    let rpc = app.rpc.clone();
    let finish = move |record: crate::provenance::Record| -> (&'static str, Option<String>) {
        let label = record.label();
        (label, keep.then(|| rpc.keep_provenance(record)))
    };
    // Everything this request sends outside is the named wallet's work.
    let wallet = crate::net::wallet_key(
        headers.get(crate::net::WALLET_HEADER).and_then(|value| value.to_str().ok()),
    );
    let answer = async {
    if let Some(batch) = value.as_array() {
        if batch.is_empty() || batch.len() > 100 {
            Some((error(
                Value::Null,
                -32600,
                "Batch must contain 1 to 100 requests",
            ), vec![finish(crate::provenance::Record::default())]))
        } else {
            // Independent requests run at once; signed submissions keep
            // their order (nonces), so a batch with one runs in sequence.
            let submits = batch.iter().any(|item| item["method"] == "eth_sendRawTransaction");
            let traced: Vec<(Option<Value>, crate::provenance::Record)> = if submits {
                let mut results = Vec::new();
                for item in batch {
                    results.push(traced(request(&app.rpc, item, source)).await);
                }
                results
            } else {
                futures_util::future::join_all(batch.iter().map(|item| traced(request(&app.rpc, item, source)))).await
            };
            // Notifications (no id) have no answer, so no label or token.
            let (results, marks): (Vec<Value>, Vec<_>) = traced.into_iter()
                .filter_map(|(answer, record)| Some((answer?, finish(record))))
                .unzip();
            if results.is_empty() {
                None
            } else {
                Some((Value::Array(results), marks))
            }
        }
    } else {
        let (answer, record) = traced(request(&app.rpc, &value, source)).await;
        answer.map(|answer| (answer, vec![finish(record)]))
    }
    };
    match crate::net::with_wallet(wallet, answer).await {
        Some((result, marks)) => {
            let mut response = Json(result).into_response();
            let labels: Vec<&str> = marks.iter().map(|(label, _)| *label).collect();
            if let Ok(value) = axum::http::HeaderValue::from_str(&labels.join(",")) {
                response.headers_mut().insert(crate::rpc_metrics::source::HEADER, value);
            }
            if keep {
                let tokens: Vec<&str> = marks.iter().filter_map(|(_, token)| token.as_deref()).collect();
                if let Ok(value) = axum::http::HeaderValue::from_str(&tokens.join(",")) {
                    response.headers_mut().insert(crate::provenance::TOKEN_HEADER, value);
                }
            }
            response
        }
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

pub async fn info(State(app): State<Arc<AppState>>) -> Json<Value> {
    Json(app.rpc.connection_info())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_state_requests_are_pinned_to_the_served_chain() {
        let wallet = "0x00000000000000000000000000000000000000c1";
        let call = json!({"to": wallet, "data": "0x8da5cb5b"});
        let served = B256::repeat_byte(0x16);
        let older = B256::repeat_byte(0x05);
        // The served block is 16; block 5 is retained; others are not.
        let chain = |number: Option<u64>| match number {
            None => Some((16, served)),
            Some(5) => Some((5, older)),
            Some(_) => None,
        };
        let by_hash = |hash: B256| json!({"blockHash": format!("{hash:#x}"), "requireCanonical": true});
        let pinned = |method: &str, params: Value| pin_request(method, &params, chain).map(|pin| (pin.params, pin.number, pin.hash));
        assert_eq!(pinned("eth_call", json!([call.clone()])), Some((json!([call.clone(), by_hash(served)]), 16, served)));
        assert_eq!(pinned("eth_call", json!([call.clone(), "latest"])), Some((json!([call.clone(), by_hash(served)]), 16, served)));
        assert_eq!(pinned("eth_getCode", json!([wallet, "latest"])), Some((json!([wallet, by_hash(served)]), 16, served)));
        assert_eq!(pinned("eth_getStorageAt", json!([wallet, "0x0", null])), Some((json!([wallet, "0x0", by_hash(served)]), 16, served)));
        // An explicit retained number is pinned to its hash on the served chain.
        assert_eq!(pinned("eth_getBalance", json!([wallet, "0x5"])), Some((json!([wallet, by_hash(older)]), 5, older)));
        assert_eq!(pinned("eth_getBalance", json!([wallet, {"blockNumber": "0x5"}])), Some((json!([wallet, by_hash(older)]), 5, older)));
        // Providers do not all take a hash here: pinned by number.
        assert_eq!(pinned("eth_estimateGas", json!([call.clone()])), Some((json!([call.clone(), "0x10"]), 16, served)));
        assert_eq!(pinned("eth_createAccessList", json!([call.clone(), "0x5"])), Some((json!([call.clone(), "0x5"]), 5, older)));
        // Left as they are: pending (nonces), other tags, a caller's hash, a
        // block not retained, overrides, other methods.
        assert_eq!(pinned("eth_getTransactionCount", json!([wallet, "pending"])), None);
        assert_eq!(pinned("eth_getBalance", json!([wallet, "finalized"])), None);
        assert_eq!(pinned("eth_getBalance", json!([wallet, by_hash(older)])), None);
        assert_eq!(pinned("eth_getBalance", json!([wallet, "0x9"])), None);
        assert_eq!(pinned("eth_call", json!([call, "latest", {}])), None);
        // Log filters: "latest" or missing bounds become the served number.
        let logs = |filter: Value| pin_request("eth_getLogs", &json!([filter]), chain).map(|pin| pin.params);
        assert_eq!(logs(json!({})), Some(json!([{"fromBlock": "0x10", "toBlock": "0x10"}])));
        assert_eq!(logs(json!({"fromBlock": "0x5", "toBlock": "latest", "address": wallet})),
            Some(json!([{"fromBlock": "0x5", "toBlock": "0x10", "address": wallet}])));
        assert_eq!(logs(json!({"fromBlock": "0x5", "toBlock": "0x9"})), None);
        assert_eq!(logs(json!({"fromBlock": "finalized", "toBlock": "safe"})), None);
        assert_eq!(logs(json!({"blockHash": format!("{served:#x}")})), None);
        assert!(unknown_block("header not found") && unknown_block("Unknown block"));
        assert!(unknown_block("header for hash not found") && unknown_block("hash 0x01 is not currently canonical"));
        assert!(!unknown_block("execution reverted"));
    }

    #[test]
    fn prefetched_slots_are_bounded_and_deduplicated() {
        let a = "0x00000000000000000000000000000000000000c1";
        let targets = prefetch_slot_targets(&json!([[[a, ["0x1", "0x01", "0x2"]]]])).unwrap();
        assert_eq!(targets.len(), 2, "0x1 and 0x01 are one slot");
        for bad in [json!([]), json!([[a]]), json!([[[a, "0x1"]]]), json!([[["nope", ["0x1"]]]]), json!([[[a, ["zz"]]]])] {
            assert_eq!(prefetch_slot_targets(&bad).unwrap_err().0, -32602, "{bad}");
        }
        let many: Vec<Value> = (0..17).map(|i| json!([format!("0x{:040x}", i + 1), ["0x1"]])).collect();
        assert!(prefetch_slot_targets(&json!([many])).is_err(), "17 addresses");
        let slots: Vec<String> = (0..257).map(|i| format!("{i:#x}")).collect();
        assert!(prefetch_slot_targets(&json!([[[a, slots]]])).is_err(), "257 slots");
    }

    #[test]
    fn snapshot_leases_are_bounded() {
        assert_eq!(selector_index("eth_getProof"), Some(2));
        assert_eq!(selector_index("eth_getLogs"), None);
        let leases = Leases::default();
        assert!(!leases.release("unknown"));
        assert_eq!(leases.len(), 0);
    }

    // Historical mainnet transaction, also used by Reth's decoding tests.
    const MAINNET_TX: &str = "0x02f872018307910d808507204d2cb1827d0094388c818ca8b9251b393131c08a736a67ccb19297880320d04823e2701c80c001a0cf024f4815304df2867a1a74e9d2707b6abda0337d2d54a4438d453f4160f190a07ac0e6b3bc9395b5b9c8b9e6d77204a236577a5b18467b9175c01de4faa208d9";

    #[test]
    fn simulation_backends_are_loopback_only_and_cannot_target_the_listener() {
        for endpoint in [
            "http://localhost:9545",
            "http://192.0.2.1:9545",
            "https://127.0.0.1:9545",
            "http://127.0.0.1:8000/rpc",
            "http://user@127.0.0.1:9545",
        ] {
            assert!(SimulationBackend::new(endpoint, 8000).is_err(), "{endpoint}");
        }
        assert!(SimulationBackend::new("http://127.0.0.1:9545", 8000).is_ok());
        assert!(SimulationBackend::new("http://[::1]:9545", 8000).is_ok());
    }

    #[test]
    fn receipts_are_looked_up_only_once_the_sender_nonce_has_passed() {
        // The sender's nonce at the served block is the next one it will use.
        assert!(not_yet_mined(Some(4), 4));
        assert!(not_yet_mined(Some(4), 9));
        assert!(!not_yet_mined(Some(5), 4));
        // Unknown locally (not synced, sender not known): the provider decides.
        assert!(!not_yet_mined(None, 4));
    }

    #[test]
    fn accepts_signed_mainnet_transaction() {
        let tx = decode_transaction(MAINNET_TX, 1).unwrap();
        assert_eq!(
            format!("{:#x}", tx.hash()),
            "0x86718885c4b4218c6af87d3d0b0d83e3cc465df2a05c048aa4db9f1a6f9de91f"
        );
    }

    #[test]
    fn accepts_sepolia_encoding_and_rejects_cross_network_submission() {
        // Re-encode the chain field for Sepolia. Recovery yields another sender;
        // this fixture tests decoding and chain isolation, not a funded account.
        let sepolia = MAINNET_TX.replacen("02f87201", "02f87583aa36a7", 1);
        let tx = decode_transaction(&sepolia, 11155111).unwrap();
        assert_eq!(tx.chain_id(), Some(11155111));
        assert!(decode_transaction(&sepolia, 1).is_err());
        assert!(decode_transaction(MAINNET_TX, 11155111).is_err());
    }

    #[test]
    fn rejects_wrong_chain_and_trailing_bytes() {
        assert!(
            decode_transaction(MAINNET_TX, 11155111)
                .unwrap_err()
                .contains("11155111")
        );
        assert!(
            decode_transaction(&format!("{MAINNET_TX}00"), 1)
                .unwrap_err()
                .contains("Trailing")
        );
    }

    #[test]
    fn rejects_malformed_transactions() {
        for raw in ["", "deadbeef", "0x", "0x0", "0xzz", "0x01", "0xc0"] {
            assert!(decode_transaction(raw, 1).is_err(), "accepted {raw}");
        }
    }

    #[tokio::test]
    async fn the_journal_keeps_which_wallet_submitted_a_transaction() {
        let path = std::env::temp_dir().join(format!("submissions-{}.sqlite3", rand::random::<u64>()));
        let journal = crate::submissions::Submissions::open(&path).await.unwrap();
        let tx = decode_transaction(MAINNET_TX, 1).unwrap();
        journal.received(1, &tx, "rpc").await.unwrap();
        // A later request that names a wallet claims it; another cannot take it over.
        for name in ["w1", "w2"] {
            let wallet = crate::net::wallet_key(Some(name));
            crate::net::with_wallet(wallet, journal.received(1, &tx, "rpc")).await.unwrap();
        }
        assert_eq!(journal.pending(1).await.unwrap()[0].wallet.as_deref(), Some("w1"));
        // Opening again keeps the column and its value.
        let reopened = crate::submissions::Submissions::open(&path).await.unwrap();
        assert_eq!(reopened.sender_nonce(1, *tx.hash()).await.unwrap().is_some(), true);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn rejects_oversized_input() {
        assert!(decode_transaction(&format!("0x{}", "aa".repeat(128 * 1024 + 1)), 1).is_err());
    }
}
