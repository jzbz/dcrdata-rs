//! Live Decred P2P event stream: mempool announcements, new-block tip wakeups,
//! and raw transaction broadcasting across a rotating peer pool.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use dcrdata_db::{ChainStore, DcrNetwork};
use dcroxide_chainhash::Hash;
use dcroxide_wire::{InvType, InvVect, Message, MsgGetData, MsgInv, MsgNotFound, MsgPing, MsgTx};
use serde::Serialize;
use tokio::sync::{broadcast, watch};
use tracing::{debug, info, warn};

use crate::mempool::{Mempool, MempoolSummary};
use crate::peer_pool::{ConnectedPeerInfo, connect_peer, discover_candidates};
use crate::wire_io::PeerConnection;

/// Real-time events pushed to WebSocket subscribers (`/ws`) and internal coordinators.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    /// A new block was indexed onto the main chain.
    NewBlock {
        /// Block height.
        height: u32,
        /// Block hash hex.
        hash: String,
        /// Total transactions (regular + stake).
        tx_count: u32,
        /// Number of stakeholder votes included in the block.
        voters: u16,
        /// Number of new tickets purchased in the block.
        tickets: u8,
        /// Block Unix timestamp in seconds.
        time: u32,
    },
    /// A new unconfirmed transaction entered the mempool.
    MempoolTx(MempoolSummary),
    /// Exchange rates were refreshed by the background price oracle.
    Price {
        /// Aggregated `DCR/USD` exchange rate.
        dcr_usd: Option<f64>,
        /// Aggregated `DCR/BTC` exchange rate.
        dcr_btc: Option<f64>,
        /// Reference `BTC/USD` exchange rate.
        btc_usd: Option<f64>,
        /// Unix timestamp (seconds) of the last successful update.
        updated_at: u64,
        /// `true` if any active pair is serving a cached stale quote.
        stale: bool,
    },
}

const MAX_PENDING_BROADCASTS: usize = 256;
/// Time-to-live for queued raw broadcasts before automatic expiration.
const BROADCAST_TTL: Duration = Duration::from_mins(30);
/// Maximum raw `inv` entries scanned per frame before dropping excess items.
const MAX_RAW_INV_SCAN_PER_MSG: usize = 4_096;
/// Maximum unique `InvType::TX` hashes checked against `ChainStore` per `inv` frame.
const MAX_INV_TX_CHECKS_PER_MSG: usize = 512;
/// Maximum `InvType::BLOCK` hashes checked per `inv` frame before notifying sync.
const MAX_INV_BLOCK_CHECKS_PER_MSG: usize = 64;
/// Maximum unique broadcast transactions served in response to a single `getdata` frame.
const MAX_GETDATA_TX_REPLIES_PER_MSG: usize = 64;

/// Per-connection token bucket limiting unsolicited P2P `inv` and `tx` work offloaded
/// to the blocking thread pool.
struct PeerWorkBudget {
    inv_tokens: f64,
    tx_in_tokens: f64,
    last_refill: Instant,
}

impl PeerWorkBudget {
    const INV_CAP: f64 = 2_048.0;
    const INV_REFILL_PER_SEC: f64 = 256.0;
    const TX_IN_CAP: f64 = 512.0;
    const TX_IN_REFILL_PER_SEC: f64 = 128.0;

    fn new() -> Self {
        Self {
            inv_tokens: Self::INV_CAP,
            tx_in_tokens: Self::TX_IN_CAP,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.inv_tokens =
                (self.inv_tokens + elapsed * Self::INV_REFILL_PER_SEC).min(Self::INV_CAP);
            self.tx_in_tokens =
                (self.tx_in_tokens + elapsed * Self::TX_IN_REFILL_PER_SEC).min(Self::TX_IN_CAP);
            self.last_refill = now;
        }
    }

    fn take_inv(&mut self, count: usize) -> bool {
        let cost = f64::from(u32::try_from(count.max(1)).unwrap_or(u32::MAX));
        self.refill(Instant::now());
        if self.inv_tokens >= cost {
            self.inv_tokens -= cost;
            true
        } else {
            false
        }
    }

    fn take_tx_inputs(&mut self, input_count: usize) -> bool {
        let cost = f64::from(u32::try_from(input_count.max(1)).unwrap_or(u32::MAX));
        self.refill(Instant::now());
        if self.tx_in_tokens >= cost {
            self.tx_in_tokens -= cost;
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
struct PendingBroadcasts {
    txs: HashMap<Hash, (MsgTx, Instant)>,
    order: VecDeque<Hash>,
}

impl PendingBroadcasts {
    fn prune_expired(&mut self, now: Instant) {
        while let Some(front) = self.order.front().copied() {
            let expired = self.txs.get(&front).is_none_or(|(_, queued_at)| {
                now.saturating_duration_since(*queued_at) >= BROADCAST_TTL
            });
            if expired {
                self.order.pop_front();
                self.txs.remove(&front);
            } else {
                break;
            }
        }
    }
}

/// Coordinates user-submitted raw transaction broadcasts across connected live P2P peers.
pub struct TxBroadcaster {
    pending: RwLock<PendingBroadcasts>,
    announce_tx: broadcast::Sender<Hash>,
}

impl Default for TxBroadcaster {
    fn default() -> Self {
        Self::new()
    }
}

impl TxBroadcaster {
    /// Creates a new [`TxBroadcaster`].
    pub fn new() -> Self {
        let (announce_tx, _) = broadcast::channel(128);
        Self {
            pending: RwLock::new(PendingBroadcasts::default()),
            announce_tx,
        }
    }

    /// Queues `tx` for P2P announcement (`inv`) to all connected live peers and returns its txid.
    pub fn queue_broadcast(&self, tx: MsgTx) -> Hash {
        let txid = tx.tx_hash();
        let now = Instant::now();
        let mut is_new = true;
        if let Ok(mut guard) = self.pending.write() {
            guard.prune_expired(now);
            is_new = !guard.txs.contains_key(&txid);
            if is_new {
                while guard.order.len() >= MAX_PENDING_BROADCASTS {
                    if let Some(oldest) = guard.order.pop_front() {
                        guard.txs.remove(&oldest);
                    }
                }
                guard.order.push_back(txid);
            }
            guard.txs.insert(txid, (tx, now));
        }
        if is_new {
            let _ = self.announce_tx.send(txid);
        }
        txid
    }

    /// Looks up a queued broadcast transaction when a peer responds with `getdata`.
    pub fn get_queued(&self, txid: &Hash) -> Option<MsgTx> {
        let now = Instant::now();
        self.pending.read().ok().and_then(|g| {
            g.txs.get(txid).and_then(|(tx, queued_at)| {
                (now.saturating_duration_since(*queued_at) < BROADCAST_TTL).then(|| tx.clone())
            })
        })
    }

    /// Removes a queued broadcast transaction, returning `true` if `txid` was queued.
    pub fn remove(&self, txid: &Hash) -> bool {
        if let Ok(mut guard) = self.pending.write()
            && guard.txs.remove(txid).is_some()
        {
            guard.order.retain(|h| h != txid);
            return true;
        }
        false
    }

    /// Evicts confirmed broadcast transactions after a block batch commits.
    pub fn evict_confirmed(&self, txids: &[Hash]) -> usize {
        if txids.is_empty() {
            return 0;
        }
        let Ok(mut guard) = self.pending.write() else {
            return 0;
        };
        let mut removed = 0usize;
        for id in txids {
            if guard.txs.remove(id).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            let PendingBroadcasts { txs, order } = &mut *guard;
            order.retain(|h| txs.contains_key(h));
        }
        removed
    }

    /// Removes queued broadcast entries older than `BROADCAST_TTL`.
    pub fn prune_expired(&self) {
        if let Ok(mut guard) = self.pending.write() {
            guard.prune_expired(Instant::now());
        }
    }

    /// Subscribes a live peer task to broadcast announcements.
    pub fn subscribe(&self) -> broadcast::Receiver<Hash> {
        self.announce_tx.subscribe()
    }
}

/// Configuration for the resilient rotating live P2P listener pool.
#[derive(Debug, Clone)]
pub struct LivePeerPoolConfig {
    /// Number of concurrent live P2P listeners to maintain.
    pub peer_count: usize,
    /// Optional explicit peer addresses prioritized ahead of seed discovery.
    pub explicit_peers: Vec<SocketAddr>,
    /// Whether to query HTTPS seeders and DNS seeds to refresh candidates.
    pub discover_seeds: bool,
    /// Handshake/connect timeout per candidate attempt.
    pub connect_timeout: Duration,
}

impl Default for LivePeerPoolConfig {
    fn default() -> Self {
        Self {
            peer_count: 3,
            explicit_peers: Vec::new(),
            discover_seeds: true,
            connect_timeout: Duration::from_secs(10),
        }
    }
}

struct ActivePeerGuard {
    addr: SocketAddr,
    active: Arc<StdMutex<HashSet<SocketAddr>>>,
}

impl ActivePeerGuard {
    fn try_acquire(addr: SocketAddr, active: &Arc<StdMutex<HashSet<SocketAddr>>>) -> Option<Self> {
        let mut guard = active.lock().ok()?;
        if guard.insert(addr) {
            Some(Self {
                addr,
                active: Arc::clone(active),
            })
        } else {
            None
        }
    }
}

impl Drop for ActivePeerGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.lock() {
            guard.remove(&self.addr);
        }
    }
}

async fn resolve_live_candidates(network: DcrNetwork, cfg: &LivePeerPoolConfig) -> Vec<SocketAddr> {
    if cfg.discover_seeds {
        discover_candidates(network, &cfg.explicit_peers, 32).await
    } else {
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(cfg.explicit_peers.len());
        for &addr in &cfg.explicit_peers {
            if seen.insert(addr) {
                out.push(addr);
            }
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
async fn select_and_connect_peer(
    candidates: &[SocketAddr],
    cursor: &mut usize,
    connect_timeout: Duration,
    network: DcrNetwork,
    tip_h: u32,
    active_peers: &Arc<StdMutex<HashSet<SocketAddr>>>,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<(ActivePeerGuard, PeerConnection, ConnectedPeerInfo)> {
    if candidates.is_empty() {
        return None;
    }

    let len = candidates.len();
    let start = *cursor % len;

    for offset in 0..len {
        if *shutdown.borrow() {
            return None;
        }
        let idx = (start + offset) % len;
        let addr = candidates[idx];
        let Some(guard) = ActivePeerGuard::try_acquire(addr, active_peers) else {
            continue;
        };

        let conn_res = tokio::select! {
            biased;
            () = crate::wait_for_shutdown(shutdown) => return None,
            res = connect_peer(addr, network, tip_h, connect_timeout) => res,
        };
        match conn_res {
            Ok((peer, info)) => {
                *cursor = (idx + 1) % len;
                return Some((guard, peer, info));
            }
            Err(e) => {
                debug!("live peer {addr} connect failed: {e}");
            }
        }
    }

    None
}

/// Default interval between outbound `Ping` frames on live P2P listener sockets.
const DEFAULT_LIVE_PING_INTERVAL: Duration = Duration::from_secs(60);

/// Runs a pool of long-lived Decred P2P listeners that rotate across candidate peers on failure,
/// avoid duplicate connections, ingest live mempool transactions, wake sync on new blocks,
/// and relay user-submitted raw transactions.
#[allow(clippy::too_many_arguments)]
pub async fn run_live_peer_pool(
    cfg: LivePeerPoolConfig,
    store: Arc<ChainStore>,
    mempool: Arc<Mempool>,
    broadcaster: Arc<TxBroadcaster>,
    events_tx: broadcast::Sender<LiveEvent>,
    tip_notify: watch::Sender<u64>,
    shutdown: watch::Receiver<bool>,
) {
    run_live_peer_pool_with_ping_interval(
        cfg,
        DEFAULT_LIVE_PING_INTERVAL,
        store,
        mempool,
        broadcaster,
        events_tx,
        tip_notify,
        shutdown,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_live_peer_pool_with_ping_interval(
    cfg: LivePeerPoolConfig,
    ping_period: Duration,
    store: Arc<ChainStore>,
    mempool: Arc<Mempool>,
    broadcaster: Arc<TxBroadcaster>,
    events_tx: broadcast::Sender<LiveEvent>,
    tip_notify: watch::Sender<u64>,
    mut shutdown: watch::Receiver<bool>,
) {
    let initial_candidates = tokio::select! {
        biased;
        () = crate::wait_for_shutdown(&mut shutdown) => return,
        cands = resolve_live_candidates(store.network(), &cfg) => cands,
    };
    let active_peers = Arc::new(StdMutex::new(HashSet::new()));
    let worker_count = cfg.peer_count.max(1);
    let mut handles = Vec::with_capacity(worker_count);

    for worker_id in 0..worker_count {
        let mut worker_candidates = initial_candidates.clone();
        if !worker_candidates.is_empty() {
            let shift = worker_id % worker_candidates.len();
            worker_candidates.rotate_left(shift);
        }
        handles.push(tokio::spawn(run_live_peer_worker(
            worker_id,
            worker_candidates,
            cfg.clone(),
            ping_period,
            Arc::clone(&active_peers),
            Arc::clone(&store),
            Arc::clone(&mempool),
            Arc::clone(&broadcaster),
            events_tx.clone(),
            tip_notify.clone(),
            shutdown.clone(),
        )));
    }

    for h in handles {
        let _ = h.await;
    }
}

/// Runs a single long-lived P2P listener on `addr` until `shutdown` triggers.
pub async fn run_live_peer(
    addr: SocketAddr,
    store: Arc<ChainStore>,
    mempool: Arc<Mempool>,
    broadcaster: Arc<TxBroadcaster>,
    events_tx: broadcast::Sender<LiveEvent>,
    tip_notify: watch::Sender<u64>,
    shutdown: watch::Receiver<bool>,
) {
    let cfg = LivePeerPoolConfig {
        peer_count: 1,
        explicit_peers: vec![addr],
        discover_seeds: false,
        connect_timeout: Duration::from_secs(15),
    };
    let active_peers = Arc::new(StdMutex::new(HashSet::new()));
    run_live_peer_worker(
        0,
        vec![addr],
        cfg,
        DEFAULT_LIVE_PING_INTERVAL,
        active_peers,
        store,
        mempool,
        broadcaster,
        events_tx,
        tip_notify,
        shutdown,
    )
    .await;
}

fn record_mempool_tx(
    mempool: &Mempool,
    store: &ChainStore,
    events_tx: &broadcast::Sender<LiveEvent>,
    tx: MsgTx,
) {
    for entry in mempool.insert_with_orphans(tx, store) {
        let _ = events_tx.send(LiveEvent::MempoolTx(entry.summary()));
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_live_peer_worker(
    worker_id: usize,
    mut candidates: Vec<SocketAddr>,
    cfg: LivePeerPoolConfig,
    ping_period: Duration,
    active_peers: Arc<StdMutex<HashSet<SocketAddr>>>,
    store: Arc<ChainStore>,
    mempool: Arc<Mempool>,
    broadcaster: Arc<TxBroadcaster>,
    events_tx: broadcast::Sender<LiveEvent>,
    tip_notify: watch::Sender<u64>,
    mut shutdown: watch::Receiver<bool>,
) {
    let network = store.network();
    let mut bcast_rx = broadcaster.subscribe();
    let mut backoff = Duration::from_secs(2);
    let mut cursor = 0usize;

    while !*shutdown.borrow() {
        if candidates.is_empty() && cfg.discover_seeds {
            candidates = tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut shutdown) => break,
                cands = resolve_live_candidates(network, &cfg) => cands,
            };
            if !candidates.is_empty() {
                let shift = worker_id % candidates.len();
                candidates.rotate_left(shift);
                cursor = 0;
            }
        }

        let tip_h = store
            .chain_summary()
            .ok()
            .and_then(|s| s.indexed_height)
            .unwrap_or(0);

        let Some((_peer_guard, mut peer, info)) = select_and_connect_peer(
            &candidates,
            &mut cursor,
            cfg.connect_timeout,
            network,
            tip_h,
            &active_peers,
            &mut shutdown,
        )
        .await
        else {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut shutdown) => break,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
            if cfg.discover_seeds {
                let refreshed = tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut shutdown) => break,
                    cands = resolve_live_candidates(network, &cfg) => cands,
                };
                if !refreshed.is_empty() {
                    candidates = refreshed;
                    let shift = worker_id % candidates.len();
                    candidates.rotate_left(shift);
                    cursor = 0;
                }
            }
            continue;
        };

        let addr = info.addr;
        let connected_at = Instant::now();
        info!(
            "live stream [{worker_id}] connected to {addr} ({}, pver={})",
            crate::sanitize_peer_str(&info.user_agent, 128),
            info.protocol_version
        );

        // Request initial mempool inventory once per connection.
        if let Err(e) = peer.send(&Message::MemPool).await {
            debug!("live peer {addr} mempool request failed: {e}");
        }

        peer.set_timeout(Duration::from_secs(10));
        let mut work_budget = PeerWorkBudget::new();
        let mut ping_nonce: u64 = 1;
        let ping_period = ping_period.max(Duration::from_millis(10));
        let liveness_deadline = ping_period.saturating_mul(2);
        let mut last_rx = tokio::time::Instant::now();
        let mut ping_interval =
            tokio::time::interval_at(tokio::time::Instant::now() + ping_period, ping_period);
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        while !*shutdown.borrow() {
            tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut shutdown) => break,
                bcast = bcast_rx.recv() => {
                    match bcast {
                        Ok(first_txid) => {
                            let mut inv_list = vec![InvVect {
                                inv_type: InvType::TX,
                                hash: first_txid,
                            }];
                            while let Ok(more_txid) = bcast_rx.try_recv() {
                                inv_list.push(InvVect {
                                    inv_type: InvType::TX,
                                    hash: more_txid,
                                });
                            }
                            let inv = Message::Inv(MsgInv { inv_list });
                            if let Err(e) = peer.send(&inv).await {
                                warn!("live peer {addr} failed announcing broadcast tx {first_txid}: {e}");
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            debug!("live peer {addr} broadcast receiver lagged by {skipped} txs");
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = ping_interval.tick() => {
                    if last_rx.elapsed() >= liveness_deadline {
                        debug!("live peer {addr} ping timed out without inbound frames; rotating");
                        break;
                    }
                    ping_nonce = ping_nonce.wrapping_add(1);
                    if peer
                        .send(&Message::Ping(MsgPing { nonce: ping_nonce }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                msg_res = peer.recv_raw() => {
                    match msg_res {
                        Ok(msg) => {
                            last_rx = tokio::time::Instant::now();
                            ping_interval.reset();
                            match msg {
                                Message::Inv(inv) => {
                                    let mut seen_txs = HashSet::new();
                                    let mut tx_candidates = Vec::new();
                                    let mut tx_hashes = Vec::new();
                                    let mut seen_blocks = HashSet::new();
                                    let mut block_hashes = Vec::new();
                                    for item in inv.inv_list.into_iter().take(MAX_RAW_INV_SCAN_PER_MSG)
                                    {
                                        match item.inv_type {
                                            InvType::TX => {
                                                if tx_hashes.len() < MAX_INV_TX_CHECKS_PER_MSG
                                                    && seen_txs.insert(item.hash)
                                                    && !mempool.contains(&item.hash)
                                                {
                                                    tx_hashes.push(item.hash);
                                                    tx_candidates.push(item);
                                                }
                                            }
                                            InvType::BLOCK
                                                if block_hashes.len()
                                                    < MAX_INV_BLOCK_CHECKS_PER_MSG
                                                    && seen_blocks.insert(item.hash) =>
                                            {
                                                block_hashes.push(item.hash);
                                            }
                                            _ => {}
                                        }
                                    }
                                    let check_cost = block_hashes.len() + tx_hashes.len();
                                    if check_cost > 0 && work_budget.take_inv(check_cost) {
                                        let store_bg = Arc::clone(&store);
                                        let lookup = tokio::task::spawn_blocking(move || {
                                            let has_unknown_block = block_hashes.iter().any(|bh| {
                                                matches!(
                                                    store_bg.get_header_height_by_hash(bh),
                                                    Ok(None)
                                                )
                                            });
                                            let indexed_flags = if tx_hashes.is_empty() {
                                                None
                                            } else {
                                                store_bg.has_txs(&tx_hashes).ok()
                                            };
                                            (has_unknown_block, indexed_flags)
                                        })
                                        .await;
                                        if let Ok((has_unknown_block, indexed_flags)) = lookup {
                                            if has_unknown_block {
                                                tip_notify.send_modify(|v| *v = v.wrapping_add(1));
                                            }
                                            if !tx_candidates.is_empty() {
                                                let to_fetch: Vec<InvVect> = tx_candidates
                                                    .into_iter()
                                                    .enumerate()
                                                    .filter_map(|(i, item)| {
                                                        let already_indexed = indexed_flags
                                                            .as_ref()
                                                            .and_then(|flags| flags.get(i).copied())
                                                            .unwrap_or(false);
                                                        (!already_indexed).then_some(item)
                                                    })
                                                    .collect();
                                                if !to_fetch.is_empty()
                                                    && peer
                                                        .send(&Message::GetData(MsgGetData {
                                                            inv_list: to_fetch,
                                                        }))
                                                        .await
                                                        .is_err()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                Message::Headers(h) if !h.headers.is_empty() => {
                                    if work_budget.take_inv(1)
                                        && let Some(last) = h.headers.last()
                                    {
                                        let tip_hash = last.block_hash();
                                        let store_bg = Arc::clone(&store);
                                        let is_unknown = tokio::task::spawn_blocking(move || {
                                            matches!(
                                                store_bg.get_header_height_by_hash(&tip_hash),
                                                Ok(None)
                                            )
                                        })
                                        .await
                                        .unwrap_or(false);
                                        if is_unknown {
                                            tip_notify.send_modify(|v| *v = v.wrapping_add(1));
                                        }
                                    }
                                }
                                Message::MiningState(_) => {
                                    // Ignored: peers emit `miningstate` periodically even without
                                    // a new chain tip; actual tips wake sync via `Inv(BLOCK)` or `Headers`.
                                }
                                Message::Tx(tx) => {
                                    if work_budget.take_tx_inputs(tx.tx_in.len()) {
                                        let mempool_bg = Arc::clone(&mempool);
                                        let store_bg = Arc::clone(&store);
                                        let events_bg = events_tx.clone();
                                        let _ = tokio::task::spawn_blocking(move || {
                                            record_mempool_tx(
                                                &mempool_bg,
                                                &store_bg,
                                                &events_bg,
                                                tx,
                                            );
                                        })
                                        .await;
                                    }
                                }
                                Message::GetData(gd) => {
                                    let mut send_err = false;
                                    let mut missing = Vec::new();
                                    let mut served_txs = HashSet::new();
                                    for item in gd.inv_list {
                                        if item.inv_type == InvType::TX
                                            && let Some(tx) = broadcaster.get_queued(&item.hash)
                                        {
                                            if !served_txs.insert(item.hash) {
                                                continue;
                                            }
                                            if served_txs.len() > MAX_GETDATA_TX_REPLIES_PER_MSG {
                                                break;
                                            }
                                            // Record before sending if not already present so local
                                            // API callers immediately see the relayed tx even in
                                            // single-peer deployments where the peer won't echo inv.
                                            if !mempool.contains(&item.hash) {
                                                let mempool_bg = Arc::clone(&mempool);
                                                let store_bg = Arc::clone(&store);
                                                let events_bg = events_tx.clone();
                                                let tx_clone = tx.clone();
                                                let _ = tokio::task::spawn_blocking(move || {
                                                    record_mempool_tx(
                                                        &mempool_bg,
                                                        &store_bg,
                                                        &events_bg,
                                                        tx_clone,
                                                    );
                                                })
                                                .await;
                                            }
                                            if peer.send(&Message::Tx(tx)).await.is_err() {
                                                send_err = true;
                                                break;
                                            }
                                        } else if missing.len() < MAX_INV_TX_CHECKS_PER_MSG {
                                            missing.push(item);
                                        }
                                    }
                                    if send_err
                                        || (!missing.is_empty()
                                            && peer
                                                .send(&Message::NotFound(MsgNotFound {
                                                    inv_list: missing,
                                                }))
                                                .await
                                                .is_err())
                                    {
                                        break;
                                    }
                                }
                                Message::Reject(r) => {
                                    // Never evict local mempool or queued broadcast entries on
                                    // unauthenticated remote `reject` frames; broadcasts expire
                                    // naturally via `BROADCAST_TTL` or block-commit eviction.
                                    debug!(
                                        "live peer {addr} sent reject for {} (0x{:02x}): {}",
                                        crate::sanitize_peer_str(&r.cmd, 32),
                                        r.code,
                                        crate::sanitize_peer_str(&r.reason, 128)
                                    );
                                }
                                other => {
                                    if peer.answer_peer_query(&other).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            debug!("live peer {addr} disconnected: {e}");
                            break;
                        }
                    }
                }
            }
        }

        if *shutdown.borrow() {
            break;
        }
        if connected_at.elapsed() >= Duration::from_secs(10) {
            backoff = Duration::from_secs(2);
        } else if candidates.len() <= 1 {
            tokio::select! {
                () = tokio::time::sleep(backoff) => {}
                _ = shutdown.changed() => break,
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
        } else if connected_at.elapsed() < Duration::from_secs(2) {
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(250)) => {}
                _ = shutdown.changed() => break,
            }
        }
    }
}
