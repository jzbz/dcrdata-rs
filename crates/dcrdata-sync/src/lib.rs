//! Pure-Rust Decred P2P sync engine (BLAKE-256 / DCP-0011 BLAKE3 headers, parallel blocks,
//! DCP-0005 merkle verification, reorg rollback, and live mempool streaming).

pub mod blocks;
pub mod checkpoints;
pub mod error;
pub mod headers;
pub mod live;
pub mod mempool;
pub mod peer_pool;
pub mod wire_io;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use dcrdata_db::{ChainStore, DcrNetwork};
use serde::Serialize;
use tokio::sync::{broadcast, watch};
use tracing::{info, warn};

pub use blocks::{
    BlockSyncConfig, ensure_genesis_block, reconcile_reorg, sync_blocks_to_height,
    verify_block_integrity,
};
pub use checkpoints::{
    add_u256_be, block_work_from_bits, checkpoints_for, highest_checkpoint_at_or_below,
    verify_checkpoint,
};
pub use error::{Result, SyncError};
pub use headers::{
    HeaderSyncReport, ensure_genesis_header, header_meta_from_wire, sync_headers_from_peer,
    verify_header_pow,
};
pub use live::{LiveEvent, LivePeerPoolConfig, TxBroadcaster, run_live_peer, run_live_peer_pool};
pub use mempool::{
    MAX_MEMPOOL_BYTES, Mempool, MempoolEntry, MempoolSnapshot, MempoolSummary,
    validate_broadcast_tx, validate_relay_tx,
};
pub use peer_pool::{
    ConnectedPeerInfo, bulk_sync_peer_config, canonical_ip_subnet, connect_best_full_node,
    connect_best_full_node_with_config, connect_peer, connect_peer_with_config,
    discover_candidates, is_routable_clearnet, parse_seeder_response, query_https_seeders,
    sanitize_peer_str, sync_peer_config,
};
pub use wire_io::{
    AsyncStream, BoxedStream, PeerConfig, PeerConnection, net_addr_to_socket, socket_to_net_addr,
};

/// Live status snapshot exposed lock-free to the web/API layer and CLI.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncStatus {
    /// Target network name (`main`, `test`, `sim`, `reg`).
    pub network: String,
    /// Highest synced header height.
    pub header_height: u32,
    /// Highest fully indexed block height.
    pub indexed_height: u32,
    /// Whether IBD / catch-up syncing is still in progress.
    pub syncing: bool,
    /// Number of candidate peers discovered.
    pub candidate_peers: usize,
    /// Active primary sync peer address (if connected).
    pub primary_peer: Option<String>,
    /// Current ticket price (`sbits`) in atoms at tip.
    pub current_sbits: u64,
    /// Current live ticket pool size at tip.
    pub current_pool_size: u32,
}

/// Top-level configuration for [`SyncEngine`].
#[derive(Debug, Clone)]
pub struct SyncConfig {
    /// Target Decred network.
    pub network: DcrNetwork,
    /// Optional explicit peer addresses prioritized ahead of seeders/DNS seeds.
    pub connect_peers: Vec<SocketAddr>,
    /// Block download / batching configuration.
    pub blocks: BlockSyncConfig,
    /// Optional ceiling on blocks to index (`None` = sync all the way to tip).
    pub max_height: Option<u32>,
    /// If `true`, sync headers only (useful for fast smoke checks).
    pub headers_only: bool,
    /// Interval between tip-follow polls once caught up.
    pub poll_interval: Duration,
}

impl SyncConfig {
    /// Creates a sensible default configuration for `network`.
    pub fn for_network(network: DcrNetwork) -> Self {
        Self {
            network,
            connect_peers: Vec::new(),
            blocks: BlockSyncConfig::default(),
            max_height: None,
            headers_only: false,
            poll_interval: Duration::from_secs(15),
        }
    }
}

/// Orchestrates header sync, parallel block indexing, reorg reconciliation, and tip following.
pub struct SyncEngine {
    store: Arc<ChainStore>,
    indexer: blocks::BlockIndexer,
    cfg: SyncConfig,
    status: Arc<ArcSwap<SyncStatus>>,
    mempool: Option<Arc<Mempool>>,
    broadcaster: Option<Arc<TxBroadcaster>>,
    events_tx: Option<broadcast::Sender<LiveEvent>>,
    tip_notify: Option<watch::Receiver<u64>>,
}

impl SyncEngine {
    /// Creates a new [`SyncEngine`] sharing `store` and returning a lock-free [`SyncStatus`] handle.
    pub fn new(store: Arc<ChainStore>, cfg: SyncConfig) -> (Self, Arc<ArcSwap<SyncStatus>>) {
        let initial = store.chain_summary().unwrap_or_default();
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus {
            network: cfg.network.id().to_string(),
            header_height: initial.header_height.unwrap_or(0),
            indexed_height: initial.indexed_height.unwrap_or(0),
            syncing: true,
            candidate_peers: 0,
            primary_peer: None,
            current_sbits: initial.current_sbits,
            current_pool_size: initial.current_pool_size,
        }));
        let indexer = blocks::BlockIndexer::new(Arc::clone(&store));
        let engine = Self {
            store,
            indexer,
            cfg,
            status: Arc::clone(&status),
            mempool: None,
            broadcaster: None,
            events_tx: None,
            tip_notify: None,
        };
        (engine, status)
    }

    /// Attaches a live [`Mempool`] so confirmed transactions are evicted as blocks are indexed
    /// and stale entries are pruned on each sync cycle.
    pub fn with_mempool(mut self, mempool: Arc<Mempool>) -> Self {
        self.mempool = Some(mempool);
        self
    }

    /// Attaches a [`TxBroadcaster`] so confirmed broadcasts are evicted on block commit
    /// and expired broadcasts are pruned on each sync cycle.
    pub fn with_broadcaster(mut self, broadcaster: Arc<TxBroadcaster>) -> Self {
        self.broadcaster = Some(broadcaster);
        self
    }

    /// Attaches a [`LiveEvent`] broadcast channel so newly indexed blocks emit [`LiveEvent::NewBlock`].
    pub fn with_events(mut self, events_tx: broadcast::Sender<LiveEvent>) -> Self {
        self.events_tx = Some(events_tx);
        self
    }

    /// Attaches a tip-notification watcher so `run_forever` wakes immediately when live peers
    /// observe a new block or header announcement.
    pub fn with_tip_notify(mut self, tip_notify: watch::Receiver<u64>) -> Self {
        self.tip_notify = Some(tip_notify);
        self
    }

    /// Executes a single sync cycle (discover peers -> sync headers -> sync blocks -> prune mempool).
    pub async fn sync_once(&self, shutdown: &watch::Receiver<bool>) -> Result<SyncStatus> {
        let mut stop_rx = shutdown.clone();
        let mut candidates = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut stop_rx) => return Err(SyncError::Shutdown),
            cands = discover_candidates(self.cfg.network, &self.cfg.connect_peers, 64) => cands,
        };
        if candidates.is_empty() {
            return Err(SyncError::NoPeers);
        }

        let start_h = self.store.chain_summary()?.header_height.unwrap_or(0);
        let peer_cfg =
            bulk_sync_peer_config(self.cfg.network, start_h, self.cfg.blocks.peer_timeout);
        let (mut primary, peer_info) = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut stop_rx) => return Err(SyncError::Shutdown),
            res = connect_best_full_node_with_config(&candidates, &peer_cfg) => res?,
        };

        self.update_status(|s| {
            s.candidate_peers = candidates.len();
            s.primary_peer = Some(peer_info.addr.to_string());
        });

        let max_new_headers = self.cfg.max_height.map(|cap| cap.saturating_sub(start_h));
        let hdr_report =
            sync_headers_from_peer(&self.store, &mut primary, max_new_headers, shutdown).await?;

        for addr in hdr_report.discovered_peers {
            if !candidates.contains(&addr) && candidates.len() < 128 {
                candidates.push(addr);
            }
        }

        self.update_status(|s| {
            s.header_height = hdr_report.tip_height;
            s.candidate_peers = candidates.len();
        });

        if !self.cfg.headers_only && !*shutdown.borrow() {
            let target = self
                .cfg
                .max_height
                .map_or(hdr_report.tip_height, |cap| cap.min(hdr_report.tip_height));

            blocks::sync_blocks_to_height_with_hooks(
                Arc::clone(&self.store),
                &self.indexer,
                candidates,
                target,
                &self.cfg.blocks,
                Arc::clone(&self.status),
                shutdown.clone(),
                self.mempool.clone(),
                self.broadcaster.clone(),
                self.events_tx.clone(),
            )
            .await?;
        }

        if let Some(mp) = &self.mempool {
            mp.prune_older_than(6 * 3600);
        }
        if let Some(bc) = &self.broadcaster {
            bc.prune_expired();
        }

        let summary = self.store.chain_summary()?;
        self.update_status(|s| {
            s.header_height = summary.header_height.unwrap_or(0);
            s.indexed_height = summary.indexed_height.unwrap_or(0);
            s.syncing = s.indexed_height < s.header_height && !self.cfg.headers_only;
            s.current_sbits = summary.current_sbits;
            s.current_pool_size = summary.current_pool_size;
        });

        Ok((**self.status.load()).clone())
    }

    /// Runs continuously until `shutdown` transitions to `true`.
    pub async fn run_forever(&self, mut shutdown: watch::Receiver<bool>) {
        /// Minimum cooldown between tip-notify-triggered sync cycles so an unauthenticated peer
        /// spamming bogus `Inv(BLOCK)` or `Headers` cannot bypass `poll_interval` continuously.
        const MIN_TIP_NOTIFY_INTERVAL: Duration = Duration::from_secs(3);

        let mut tip_notify = self.tip_notify.clone();
        loop {
            if *shutdown.borrow() {
                break;
            }
            let cycle_started = std::time::Instant::now();
            match self.sync_once(&shutdown).await {
                Ok(snap) => {
                    info!(
                        "sync cycle complete: headers={} indexed={} pool_size={}",
                        snap.header_height, snap.indexed_height, snap.current_pool_size
                    );
                }
                Err(SyncError::Shutdown) => break,
                Err(e) => {
                    warn!("sync cycle error: {e}; retrying after backoff");
                }
            }

            let tip_cooldown = MIN_TIP_NOTIFY_INTERVAL.min(self.cfg.poll_interval);
            tokio::select! {
                () = tokio::time::sleep(self.cfg.poll_interval) => {}
                () = wait_for_shutdown(&mut shutdown) => break,
                () = async {
                    if let Some(rx) = tip_notify.as_mut() {
                        let _ = rx.changed().await;
                        let remaining = tip_cooldown.saturating_sub(cycle_started.elapsed());
                        if !remaining.is_zero() {
                            tokio::time::sleep(remaining).await;
                        }
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
    }

    fn update_status(&self, f: impl FnOnce(&mut SyncStatus)) {
        let mut next = (**self.status.load()).clone();
        f(&mut next);
        self.status.store(Arc::new(next));
    }
}

pub(crate) async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use dcrdata_db::DcrNetwork;
    use dcroxide_chainhash::Hash;
    use dcroxide_wire::{
        BlockHeader, CurrencyNet, MESSAGE_HEADER_SIZE, Message, MsgBlock, MsgHeaders, MsgTx,
        MsgVersion, NetAddress, OutPoint, PROTOCOL_VERSION, ServiceFlag, TxIn, TxOut, read_message,
        read_message_header, write_message,
    };
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn parse_seeder_response_handles_concatenated_json_and_filters_private() {
        let body = br#"{"host":"1.2.3.4:9108","services":1}{"host":"[2001:4860:4860::8888]:9108","services":1}{"host":"127.0.0.1:9108","services":1}{"host":"192.168.1.5:9108","services":1}{"host":"8.8.8.8:0","services":1}"#;
        let addrs = parse_seeder_response(body);
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].to_string(), "1.2.3.4:9108");
        assert_eq!(addrs[1].to_string(), "[2001:4860:4860::8888]:9108");
    }

    /// Connects genesis + a height-1 coinbase paying `output_values` to `OP_TRUE` (`0x51`)
    /// so tests can construct consensus-valid transactions spending real confirmed UTXOs.
    fn seed_confirmed_utxos(store: &ChainStore, output_values: &[i64]) -> (Hash, MsgBlock) {
        let network = store.network();
        let genesis = &network.params().genesis_block;
        let total_val: i64 = output_values.iter().copied().sum();
        let cb = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: total_val,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![0x01, 0x01, 0x02, 0x03],
            }],
            tx_out: output_values
                .iter()
                .map(|&val| TxOut {
                    value: val,
                    version: 0,
                    pk_script: vec![0x51],
                })
                .collect(),
            lock_time: 0,
            expiry: 0,
        };
        let cb_txid = cb.tx_hash();
        let blk1 = mine_simnet_block(
            genesis.block_hash(),
            1,
            genesis.header.timestamp + 60,
            vec![cb],
            Vec::new(),
        );
        ensure_genesis_header(store).unwrap();
        let genesis_work = block_work_from_bits(genesis.header.bits);
        let work1 = add_u256_be(genesis_work, block_work_from_bits(blk1.header.bits));
        store
            .put_headers_batch(&[(1, header_meta_from_wire(&blk1.header, network, work1))])
            .unwrap();
        store
            .connect_blocks_batch(&[(0, genesis), (1, &blk1)])
            .unwrap();
        (cb_txid, blk1)
    }

    #[test]
    fn mempool_insert_snapshot_and_eviction() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let (cb_txid, _) = seed_confirmed_utxos(&store, &[500_000_000]);
        let mp = Mempool::new();

        let tx = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb_txid,
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 500_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 499_990_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let txid = tx.tx_hash();
        let entry = mp.insert(tx.clone(), &store).unwrap();
        assert_eq!(entry.fee_atoms, 10_000);
        assert!(mp.insert(tx, &store).is_none(), "duplicate insert ignored");

        let snap = mp.snapshot();
        assert_eq!(snap.tx_count, 1);
        assert_eq!(snap.total_fees_atoms, 10_000);

        assert_eq!(mp.evict_confirmed(&[txid]), 1);
        assert!(!mp.contains(&txid));
    }

    #[test]
    fn mempool_rejects_unknown_inputs_and_resolves_out_of_order_orphans() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let (cb_txid, _) = seed_confirmed_utxos(&store, &[500_000_000]);
        let mp = Mempool::new();

        // Bogus tx spending an unknown nonexistent UTXO is NOT admitted into mempool.
        let bogus = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x99; 32]),
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 99_990_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let bogus_id = bogus.tx_hash();
        assert!(mp.insert(bogus, &store).is_none());
        assert!(!mp.contains(&bogus_id));

        // 0-conf parent -> child pair arriving child-first resolves when parent arrives.
        let parent = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb_txid,
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 500_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 499_990_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let parent_id = parent.tx_hash();
        let child = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: parent_id,
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 499_990_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 499_980_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let child_id = child.tx_hash();

        // Child arrives first -> buffered as orphan, not yet in active mempool.
        assert!(mp.insert_with_orphans(child, &store).is_empty());
        assert!(!mp.contains(&child_id));

        // Parent arrives -> both parent and orphan child are admitted together.
        let admitted = mp.insert_with_orphans(parent, &store);
        assert_eq!(admitted.len(), 2);
        assert_eq!(admitted[0].txid, parent_id);
        assert_eq!(admitted[1].txid, child_id);
        assert!(mp.contains(&parent_id));
        assert!(mp.contains(&child_id));
    }

    #[test]
    fn mempool_rejects_coinbase_and_insane_txs() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap();
        let mp = Mempool::new();

        // 1. Standalone coinbase must be rejected.
        let coinbase = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![1, 2, 3, 4],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        assert!(
            mp.insert(coinbase, &store).is_none(),
            "mempool must reject standalone coinbase transactions"
        );

        // 2. Empty-output transaction must be rejected.
        let empty_out = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x22; 32]),
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![0x51],
            }],
            tx_out: Vec::new(),
            lock_time: 0,
            expiry: 0,
        };
        assert!(
            mp.insert(empty_out, &store).is_none(),
            "mempool must reject zero-output transactions"
        );

        // 3. Negative-value output transaction must be rejected.
        let neg_out = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x33; 32]),
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: -1,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        assert!(
            mp.insert(neg_out, &store).is_none(),
            "mempool must reject negative output values"
        );

        // 4. Byte-budget cap evicts older entries so total_bytes never exceeds max_bytes.
        let dir_sim = tempdir().unwrap();
        let sim_store =
            ChainStore::open(dir_sim.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let (cb_txid, _) = seed_confirmed_utxos(&sim_store, &[100_000, 100_000, 100_000]);
        let mk_tx = |vout: u32| MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb_txid,
                    index: vout,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 90_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: vout,
            expiry: 0,
        };
        let sample_size = mk_tx(0).serialize_size();
        let capped = Mempool::with_limits(5_000, sample_size * 2 + 10);
        assert!(capped.insert(mk_tx(0), &sim_store).is_some());
        assert!(capped.insert(mk_tx(1), &sim_store).is_some());
        assert!(capped.insert(mk_tx(2), &sim_store).is_some());
        let snap = capped.snapshot();
        assert_eq!(snap.tx_count, 2);
        assert!(snap.total_bytes <= sample_size * 2 + 10);
    }

    async fn read_wire_msg(stream: &mut TcpStream, net: CurrencyNet) -> Option<Message> {
        let mut hdr_buf = [0u8; MESSAGE_HEADER_SIZE];
        stream.read_exact(&mut hdr_buf).await.ok()?;
        let hdr = read_message_header(&hdr_buf, PROTOCOL_VERSION, net).ok()?;
        let mut frame = vec![0u8; MESSAGE_HEADER_SIZE + hdr.payload_len as usize];
        frame[..MESSAGE_HEADER_SIZE].copy_from_slice(&hdr_buf);
        if hdr.payload_len > 0 {
            stream
                .read_exact(&mut frame[MESSAGE_HEADER_SIZE..])
                .await
                .ok()?;
        }
        let (msg, _) = read_message(&frame, PROTOCOL_VERSION, net).ok()?;
        Some(msg)
    }

    async fn write_wire_msg(stream: &mut TcpStream, msg: &Message, net: CurrencyNet) {
        let bytes = write_message(msg, PROTOCOL_VERSION, net).unwrap();
        let _ = stream.write_all(&bytes).await;
        let _ = stream.flush().await;
    }

    fn mine_simnet_block(
        prev_hash: Hash,
        height: u32,
        timestamp: u32,
        txs: Vec<MsgTx>,
        stxs: Vec<MsgTx>,
    ) -> MsgBlock {
        let params = DcrNetwork::Simnet.params();
        let merkle_root = dcroxide_standalone::calc_combined_tx_tree_merkle_root(&txs, &stxs);
        let stake_root = Hash::ZERO;
        let mut blk = MsgBlock {
            header: BlockHeader {
                version: 1,
                prev_block: prev_hash,
                merkle_root,
                stake_root,
                vote_bits: 0x0001,
                final_state: [0u8; 6],
                voters: 0,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 0,
                bits: params.pow_limit_bits,
                sbits: params.minimum_stake_diff,
                height,
                size: 0,
                timestamp,
                nonce: 0,
                extra_data: [0u8; 32],
                stake_version: 0,
            },
            transactions: txs,
            stransactions: stxs,
        };
        blk.header.size = blk.serialize_size() as u32;
        let pow_limit = dcroxide_standalone::compact_to_big(params.pow_limit_bits);
        for nonce in 0..1_000_000u32 {
            blk.header.nonce = nonce;
            let pow = blk.header.pow_hash_v2();
            if dcroxide_standalone::check_proof_of_work(&pow, blk.header.bits, &pow_limit).is_ok() {
                return blk;
            }
        }
        panic!("failed to mine simnet block");
    }

    #[tokio::test]
    async fn sync_engine_syncs_block_and_evicts_mempool_over_loopback_p2p() {
        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());
        let (cb1_txid, blk1) = seed_confirmed_utxos(&store, &[100_000_000]);

        let coinbase2 = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![0x01, 0x02, 0x02, 0x03],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let extra_tx = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_txid,
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 99_990_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let extra_txid = extra_tx.tx_hash();
        let blk2 = mine_simnet_block(
            blk1.block_hash(),
            2,
            blk1.header.timestamp + 60,
            vec![coinbase2, extra_tx.clone()],
            Vec::new(),
        );

        let mempool = Arc::new(Mempool::new());
        mempool.insert(extra_tx, &store).unwrap();
        assert!(mempool.contains(&extra_txid));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let blk2_clone = blk2.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let b2 = blk2_clone.clone();
                tokio::spawn(async move {
                    let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                        return;
                    };
                    let reply_ver = Message::Version(MsgVersion {
                        protocol_version: PROTOCOL_VERSION as i32,
                        services: ServiceFlag::NODE_NETWORK,
                        timestamp: v.timestamp,
                        addr_you: NetAddress::default(),
                        addr_me: NetAddress::default(),
                        nonce: v.nonce.wrapping_add(1),
                        user_agent: "/mock-dcrd:2.0.0/".into(),
                        last_block: 2,
                        disable_relay_tx: false,
                    });
                    write_wire_msg(&mut sock, &reply_ver, net).await;
                    write_wire_msg(&mut sock, &Message::VerAck, net).await;

                    let mut sent_headers = false;
                    while let Some(msg) = read_wire_msg(&mut sock, net).await {
                        match msg {
                            Message::GetHeaders(_) => {
                                let headers = if sent_headers {
                                    Vec::new()
                                } else {
                                    sent_headers = true;
                                    vec![b2.header]
                                };
                                write_wire_msg(
                                    &mut sock,
                                    &Message::Headers(MsgHeaders { headers }),
                                    net,
                                )
                                .await;
                            }
                            Message::GetData(gd) => {
                                for item in gd.inv_list {
                                    if item.hash == b2.block_hash() {
                                        write_wire_msg(&mut sock, &Message::Block(b2.clone()), net)
                                            .await;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let mut cfg = SyncConfig::for_network(network);
        cfg.connect_peers = vec![peer_addr];
        cfg.blocks.workers = 1;
        cfg.blocks.peer_timeout = Duration::from_secs(3);

        let (engine, _status) = SyncEngine::new(Arc::clone(&store), cfg);
        let engine = engine.with_mempool(Arc::clone(&mempool));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let snap = engine.sync_once(&stop_rx).await.unwrap();

        assert_eq!(snap.header_height, 2);
        assert_eq!(snap.indexed_height, 2);
        assert!(
            !mempool.contains(&extra_txid),
            "confirmed tx must be evicted from mempool"
        );
    }

    #[tokio::test]
    async fn sync_headers_filters_non_routable_addr_and_addrv2_gossip() {
        use std::net::Ipv6Addr;

        use dcroxide_wire::{MsgAddr, MsgAddrV2, NetAddressType, NetAddressV2};

        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let default_port = network.default_p2p_port();
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());

        // 1. Protocol v11 peer sending legacy `MsgAddr`.
        let listener_v11 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr_v11 = listener_v11.local_addr().unwrap();
        tokio::spawn(async move {
            let pver = 11u32;
            let Ok((mut sock, _)) = listener_v11.accept().await else {
                return;
            };
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            let reply_ver = Message::Version(MsgVersion {
                protocol_version: pver as i32,
                services: ServiceFlag::NODE_NETWORK,
                timestamp: v.timestamp,
                addr_you: NetAddress::default(),
                addr_me: NetAddress::default(),
                nonce: v.nonce.wrapping_add(1),
                user_agent: "/mock-dcrd:1.8.0/".into(),
                last_block: 0,
                disable_relay_tx: false,
            });
            let _ = sock
                .write_all(&write_message(&reply_ver, pver, net).unwrap())
                .await;
            let _ = sock
                .write_all(&write_message(&Message::VerAck, pver, net).unwrap())
                .await;
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::GetHeaders(_)) {
                    let legacy_addrs = [
                        ("127.0.0.1", default_port),
                        ("10.0.0.5", default_port),
                        ("192.0.0.1", default_port),
                        ("198.18.0.1", default_port),
                        ("240.0.0.1", default_port),
                        // Public IP on a non-default port must be rejected.
                        ("95.179.153.189", 80),
                        ("95.179.153.189", 9108),
                        ("95.179.153.189", default_port),
                    ]
                    .into_iter()
                    .map(|(ip, port)| {
                        crate::socket_to_net_addr(SocketAddr::new(ip.parse().unwrap(), port))
                    })
                    .collect();
                    let _ = sock
                        .write_all(
                            &write_message(
                                &Message::Addr(MsgAddr {
                                    addr_list: legacy_addrs,
                                }),
                                pver,
                                net,
                            )
                            .unwrap(),
                        )
                        .await;
                    let _ = sock
                        .write_all(
                            &write_message(
                                &Message::Headers(MsgHeaders {
                                    headers: Vec::new(),
                                }),
                                pver,
                                net,
                            )
                            .unwrap(),
                        )
                        .await;
                    break;
                }
            }
        });

        // 2. Protocol v12 peer sending `MsgAddrV2`.
        let listener_v12 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr_v12 = listener_v12.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener_v12.accept().await else {
                return;
            };
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            let reply_ver = Message::Version(MsgVersion {
                protocol_version: PROTOCOL_VERSION as i32,
                services: ServiceFlag::NODE_NETWORK,
                timestamp: v.timestamp,
                addr_you: NetAddress::default(),
                addr_me: NetAddress::default(),
                nonce: v.nonce.wrapping_add(1),
                user_agent: "/mock-dcrd:2.0.0/".into(),
                last_block: 0,
                disable_relay_tx: false,
            });
            write_wire_msg(&mut sock, &reply_ver, net).await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;

            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::GetHeaders(_)) {
                    let v2_addrs = [
                        ("::1", default_port),
                        ("fe80::1", default_port),
                        ("fc00::1", default_port),
                        ("2001:db8::1", default_port),
                        ("64:ff9b::1", default_port),
                        ("2002:0102:0304::1", default_port),
                        // Public IPv6 on a non-default port must be rejected.
                        ("2606:4700:4700::1111", 443),
                        ("2606:4700:4700::1111", default_port),
                    ]
                    .into_iter()
                    .map(|(s, port)| {
                        let v6: Ipv6Addr = s.parse().unwrap();
                        NetAddressV2 {
                            timestamp: 1_700_000_000,
                            services: ServiceFlag::NODE_NETWORK,
                            addr_type: NetAddressType::IPV6,
                            encoded_addr: v6.octets().to_vec(),
                            port,
                        }
                    })
                    .collect();
                    write_wire_msg(
                        &mut sock,
                        &Message::AddrV2(MsgAddrV2 {
                            addr_list: v2_addrs,
                        }),
                        net,
                    )
                    .await;
                    write_wire_msg(
                        &mut sock,
                        &Message::Headers(MsgHeaders {
                            headers: Vec::new(),
                        }),
                        net,
                    )
                    .await;
                    break;
                }
            }
        });

        let (_stop_tx, stop_rx) = watch::channel(false);

        let (mut peer11, _) =
            crate::connect_peer(peer_addr_v11, network, 0, Duration::from_secs(3))
                .await
                .unwrap();
        let report11 = crate::sync_headers_from_peer(&store, &mut peer11, None, &stop_rx)
            .await
            .unwrap();
        assert_eq!(
            report11.discovered_peers,
            vec![SocketAddr::new(
                "95.179.153.189".parse().unwrap(),
                default_port
            )]
        );

        let (mut peer12, _) =
            crate::connect_peer(peer_addr_v12, network, 0, Duration::from_secs(3))
                .await
                .unwrap();
        let report12 = crate::sync_headers_from_peer(&store, &mut peer12, None, &stop_rx)
            .await
            .unwrap();
        assert_eq!(
            report12.discovered_peers,
            vec![SocketAddr::new(
                "2606:4700:4700::1111".parse().unwrap(),
                default_port
            )]
        );

        let seeder_body = br#"{"host":"198.18.0.1:9108","services":1}{"host":"[2001:db8::1]:9108","services":1}{"host":"95.179.153.189:9108","services":1}"#;
        assert_eq!(
            crate::parse_seeder_response(seeder_body),
            vec!["95.179.153.189:9108".parse::<SocketAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn sync_blocks_returns_err_when_workers_fail_before_target_height() {
        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());
        let genesis = &network.params().genesis_block;

        let coinbase = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![1, 2, 3, 4],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk1 = mine_simnet_block(
            genesis.block_hash(),
            1,
            genesis.header.timestamp + 60,
            vec![coinbase],
            Vec::new(),
        );
        let blk1_hdr = blk1.header;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                        return;
                    };
                    let reply_ver = Message::Version(MsgVersion {
                        protocol_version: PROTOCOL_VERSION as i32,
                        services: ServiceFlag::NODE_NETWORK,
                        timestamp: v.timestamp,
                        addr_you: NetAddress::default(),
                        addr_me: NetAddress::default(),
                        nonce: v.nonce.wrapping_add(1),
                        user_agent: "/mock-dcrd:2.0.0/".into(),
                        last_block: 1,
                        disable_relay_tx: false,
                    });
                    write_wire_msg(&mut sock, &reply_ver, net).await;
                    write_wire_msg(&mut sock, &Message::VerAck, net).await;

                    let mut sent_hdr = false;
                    while let Some(msg) = read_wire_msg(&mut sock, net).await {
                        match msg {
                            Message::GetHeaders(_) => {
                                let headers = if sent_hdr {
                                    Vec::new()
                                } else {
                                    sent_hdr = true;
                                    vec![blk1_hdr]
                                };
                                write_wire_msg(
                                    &mut sock,
                                    &Message::Headers(MsgHeaders { headers }),
                                    net,
                                )
                                .await;
                            }
                            Message::GetData(_) => {
                                // Drop TCP connection instead of serving block 1.
                                break;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let mut cfg = SyncConfig::for_network(network);
        cfg.connect_peers = vec![peer_addr];
        cfg.blocks.workers = 1;
        cfg.blocks.peer_timeout = Duration::from_secs(2);

        let (engine, _status) = SyncEngine::new(Arc::clone(&store), cfg);
        let (_stop_tx, stop_rx) = watch::channel(false);
        let res = engine.sync_once(&stop_rx).await;
        assert!(
            res.is_err(),
            "sync_once must return Err when block workers fail before target_height, got {res:?}"
        );
    }

    #[test]
    fn tx_broadcaster_evicts_oldest_fifo_instead_of_clearing_in_flight_queue() {
        let broadcaster = TxBroadcaster::new();
        let mut txids = Vec::with_capacity(258);
        for i in 0..258u32 {
            let tx = MsgTx {
                ser_type: dcroxide_wire::TxSerializeType::Full,
                version: 1,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash([0x77; 32]),
                        index: i,
                        tree: 0,
                    },
                    sequence: u32::MAX,
                    value_in: 100_000,
                    block_height: 0,
                    block_index: u32::MAX,
                    signature_script: vec![0x51],
                }],
                tx_out: vec![TxOut {
                    value: 90_000,
                    version: 0,
                    pk_script: vec![0x51],
                }],
                lock_time: i,
                expiry: 0,
            };
            txids.push(broadcaster.queue_broadcast(tx));
        }

        assert!(
            broadcaster.get_queued(&txids[256]).is_some(),
            "257th transaction must remain queued for in-flight peer GetData requests"
        );
        assert!(broadcaster.get_queued(&txids[257]).is_some());
        assert!(broadcaster.get_queued(&txids[2]).is_some());
        assert!(broadcaster.get_queued(&txids[0]).is_none());
        assert!(broadcaster.get_queued(&txids[1]).is_none());
    }

    #[tokio::test]
    async fn sync_headers_rejects_fork_deeper_than_max_undo_depth_without_mutating_headers() {
        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let store = Arc::new(ChainStore::open(dir.path(), network, 16 * 1024 * 1024).unwrap());
        crate::ensure_genesis_header(&store).unwrap();
        crate::ensure_genesis_block(&store).unwrap();

        let genesis = &network.params().genesis_block;
        let depth = dcrdata_db::MAX_UNDO_DEPTH + 5; // 205 blocks (> 200 MAX_UNDO_DEPTH)

        // Build and connect canonical branch A (heights 1..=205).
        let mut branch_a = Vec::with_capacity(depth as usize);
        let mut prev_hash = genesis.block_hash();
        let mut work = store.get_header(0).unwrap().unwrap().chain_work;
        let mut hdr_batch = Vec::with_capacity(depth as usize);
        for h in 1..=depth {
            let blk = mine_simnet_block(
                prev_hash,
                h,
                genesis.header.timestamp + h * 60,
                Vec::new(),
                Vec::new(),
            );
            prev_hash = blk.block_hash();
            work = crate::add_u256_be(work, crate::block_work_from_bits(blk.header.bits));
            hdr_batch.push((h, crate::header_meta_from_wire(&blk.header, network, work)));
            branch_a.push(blk);
        }
        store.put_headers_batch(&hdr_batch).unwrap();
        let blk_refs: Vec<(u32, &MsgBlock)> = (1..=depth).zip(branch_a.iter()).collect();
        store.connect_blocks_batch(&blk_refs).unwrap();
        let orig_hdr_1 = store.get_header(1).unwrap().unwrap().hash;

        // Build higher-work fork branch B (heights 1..=206) branching from genesis (height 0).
        let fork_len = depth + 1;
        let mut fork_headers = Vec::with_capacity(fork_len as usize);
        let mut fork_prev = genesis.block_hash();
        for h in 1..=fork_len {
            let blk = mine_simnet_block(
                fork_prev,
                h,
                genesis.header.timestamp + 10_000 + h * 60,
                Vec::new(),
                Vec::new(),
            );
            fork_prev = blk.block_hash();
            fork_headers.push(blk.header);
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            let reply_ver = Message::Version(MsgVersion {
                protocol_version: PROTOCOL_VERSION as i32,
                services: ServiceFlag::NODE_NETWORK,
                timestamp: v.timestamp,
                addr_you: NetAddress::default(),
                addr_me: NetAddress::default(),
                nonce: v.nonce.wrapping_add(1),
                user_agent: "/mock-dcrd:2.0.0/".into(),
                last_block: fork_len as i32,
                disable_relay_tx: false,
            });
            write_wire_msg(&mut sock, &reply_ver, net).await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;

            let mut sent = false;
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::GetHeaders(_)) {
                    let headers = if sent {
                        Vec::new()
                    } else {
                        sent = true;
                        fork_headers.clone()
                    };
                    write_wire_msg(&mut sock, &Message::Headers(MsgHeaders { headers }), net).await;
                    if sent {
                        break;
                    }
                }
            }
        });

        let (mut peer, _) = crate::connect_peer(peer_addr, network, depth, Duration::from_secs(3))
            .await
            .unwrap();
        let (_stop_tx, stop_rx) = watch::channel(false);
        let res = crate::sync_headers_from_peer(&store, &mut peer, None, &stop_rx).await;
        assert!(
            res.is_err(),
            "header fork deeper than MAX_UNDO_DEPTH must be rejected before truncating headers"
        );
        assert_eq!(store.get_header(1).unwrap().unwrap().hash, orig_hdr_1);
        assert!(crate::reconcile_reorg(&store).unwrap().is_none());
    }

    #[tokio::test]
    async fn live_peer_pool_batches_inv_reads_and_relays_broadcast_immediately_mid_frame() {
        use std::time::Instant;

        use dcroxide_wire::{
            InvType, InvVect, MsgGetHeaders, MsgGetInitState, MsgInv, MsgPing, write_message,
        };
        use tokio::sync::broadcast;

        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let store = Arc::new(ChainStore::open(dir.path(), network, 16 * 1024 * 1024).unwrap());
        let (cb_txid, _) = seed_confirmed_utxos(&store, &[100_000, 200_000]);

        let genesis = &network.params().genesis_block;
        let indexed_txid = genesis.transactions[0].tx_hash();

        let mempool = Arc::new(Mempool::new());
        let mp_tx = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb_txid,
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 90_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 1,
            expiry: 0,
        };
        let mempool_txid = mp_tx.tx_hash();
        assert!(mempool.insert(mp_tx, &store).is_some());

        let unknown_txid = Hash([0x44; 32]);
        let user_tx = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb_txid,
                    index: 1,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 200_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 190_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 2,
            expiry: 0,
        };
        let expected_user_txid = user_tx.tx_hash();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let broadcaster = Arc::new(TxBroadcaster::new());
        let bcast_for_peer = Arc::clone(&broadcaster);
        let mempool_for_peer = Arc::clone(&mempool);
        let (done_tx, done_rx) =
            tokio::sync::oneshot::channel::<(Vec<Hash>, Duration, u64, bool, bool)>();

        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            let reply_ver = Message::Version(MsgVersion {
                protocol_version: PROTOCOL_VERSION as i32,
                services: ServiceFlag::NODE_NETWORK,
                timestamp: v.timestamp,
                addr_you: NetAddress::default(),
                addr_me: NetAddress::default(),
                nonce: v.nonce.wrapping_add(1),
                user_agent: "/mock-dcrd:2.0.0/".into(),
                last_block: 0,
                disable_relay_tx: false,
            });
            write_wire_msg(&mut sock, &reply_ver, net).await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;

            // Wait until the live worker completes handshake and sends `Message::MemPool`.
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::MemPool) {
                    break;
                }
            }

            // Verify the live worker answers dcrd stall-deadline queries (`getheaders`, `getinitstate`).
            write_wire_msg(
                &mut sock,
                &Message::GetHeaders(MsgGetHeaders::default()),
                net,
            )
            .await;
            let Some(Message::Headers(empty_hdrs)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            assert_eq!(empty_hdrs.headers.len(), 0);

            write_wire_msg(
                &mut sock,
                &Message::GetInitState(MsgGetInitState::default()),
                net,
            )
            .await;
            let Some(Message::InitState(empty_init)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            assert_eq!(empty_init.block_hashes.len(), 0);

            // Send an `Inv` mixing an indexed tx, an in-mempool tx, and a genuinely unknown tx.
            let inv = Message::Inv(MsgInv {
                inv_list: vec![
                    InvVect {
                        inv_type: InvType::TX,
                        hash: indexed_txid,
                    },
                    InvVect {
                        inv_type: InvType::TX,
                        hash: unknown_txid,
                    },
                    InvVect {
                        inv_type: InvType::TX,
                        hash: mempool_txid,
                    },
                ],
            });
            write_wire_msg(&mut sock, &inv, net).await;

            let Some(Message::GetData(gd)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            let requested: Vec<Hash> = gd.inv_list.into_iter().map(|i| i.hash).collect();

            // Write ONLY the first 10 bytes of a 32-byte `Ping` frame so `peer.recv_raw()` is
            // suspended mid-header when `queue_broadcast` fires!
            let ping_bytes = write_message(
                &Message::Ping(MsgPing {
                    nonce: 0xdead_beef_cafe_1234,
                }),
                PROTOCOL_VERSION,
                net,
            )
            .unwrap();
            sock.write_all(&ping_bytes[..10]).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;

            let t0 = Instant::now();
            bcast_for_peer.queue_broadcast(user_tx);
            let Some(Message::Inv(bcast_inv)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            let relay_latency = t0.elapsed();
            assert_eq!(bcast_inv.inv_list.len(), 1);
            assert_eq!(bcast_inv.inv_list[0].hash, expected_user_txid);

            // Finish sending the remaining 22 bytes of `Ping` and confirm `recv_raw()` did not lose
            // the earlier 10 header bytes when cancelled by `bcast_rx.recv()`.
            sock.write_all(&ping_bytes[10..]).await.unwrap();
            sock.flush().await.unwrap();
            let Some(Message::Pong(pong)) = read_wire_msg(&mut sock, net).await else {
                return;
            };

            // Pull the queued broadcast tx via `GetData` and verify it is tracked in local mempool.
            write_wire_msg(
                &mut sock,
                &Message::GetData(dcroxide_wire::MsgGetData {
                    inv_list: vec![InvVect {
                        inv_type: InvType::TX,
                        hash: expected_user_txid,
                    }],
                }),
                net,
            )
            .await;
            let Some(Message::Tx(relayed_tx)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            assert_eq!(relayed_tx.tx_hash(), expected_user_txid);
            let in_mempool_after_getdata = mempool_for_peer.contains(&expected_user_txid);

            bcast_for_peer.remove(&expected_user_txid);
            mempool_for_peer.evict_confirmed(&[expected_user_txid]);
            let evicted_after_remove = !mempool_for_peer.contains(&expected_user_txid)
                && bcast_for_peer.get_queued(&expected_user_txid).is_none();

            let _ = done_tx.send((
                requested,
                relay_latency,
                pong.nonce,
                in_mempool_after_getdata,
                evicted_after_remove,
            ));
        });

        let (events_tx, _) = broadcast::channel(32);
        let (tip_tx, _) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);
        let pool_cfg = crate::LivePeerPoolConfig {
            peer_count: 1,
            explicit_peers: vec![peer_addr],
            discover_seeds: false,
            connect_timeout: Duration::from_secs(3),
        };
        let pool_task = tokio::spawn(crate::run_live_peer_pool(
            pool_cfg,
            Arc::clone(&store),
            Arc::clone(&mempool),
            Arc::clone(&broadcaster),
            events_tx,
            tip_tx,
            stop_rx,
        ));

        let (requested, relay_latency, pong_nonce, in_mempool_after_getdata, evicted_after_remove) =
            tokio::time::timeout(Duration::from_secs(5), done_rx)
                .await
                .expect("mock peer interaction timed out")
                .unwrap();

        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), pool_task).await;

        assert_eq!(requested, vec![unknown_txid]);
        assert!(
            relay_latency < Duration::from_millis(500),
            "broadcast announcement should relay immediately without waiting 3s, took {relay_latency:?}"
        );
        assert_eq!(pong_nonce, 0xdead_beef_cafe_1234);
        assert!(
            in_mempool_after_getdata,
            "locally broadcast tx served on GetData should be tracked in mempool"
        );
        assert!(
            evicted_after_remove,
            "local broadcaster.remove + mempool.evict_confirmed should evict tx from both"
        );
    }

    #[tokio::test]
    async fn sync_blocks_does_not_livelock_when_mid_batch_chunk_retries_at_buffer_cap() {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicBool, Ordering};

        use arc_swap::ArcSwap;
        use dcroxide_wire::{MsgGetHeaders, MsgGetInitState};

        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let store = Arc::new(ChainStore::open(dir.path(), network, 16 * 1024 * 1024).unwrap());
        crate::ensure_genesis_header(&store).unwrap();
        crate::ensure_genesis_block(&store).unwrap();

        let genesis = &network.params().genesis_block;
        let mut prev_hash = genesis.block_hash();
        let mut work = store.get_header(0).unwrap().unwrap().chain_work;
        let mut hdr_batch = Vec::with_capacity(12);
        let mut blocks_by_hash: HashMap<Hash, MsgBlock> = HashMap::with_capacity(12);
        let mut blk3_hash = Hash::ZERO;

        for h in 1..=12u32 {
            let cb = MsgTx {
                ser_type: dcroxide_wire::TxSerializeType::Full,
                version: dcroxide_stake::TX_VERSION_TREASURY,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: 0,
                    },
                    sequence: u32::MAX,
                    value_in: 3_000_000_000,
                    block_height: 0,
                    block_index: u32::MAX,
                    signature_script: vec![0x01, h as u8, 0x02, 0x03],
                }],
                tx_out: vec![TxOut {
                    value: 3_000_000_000,
                    version: 0,
                    pk_script: vec![0x51],
                }],
                lock_time: 0,
                expiry: 0,
            };
            let blk = mine_simnet_block(
                prev_hash,
                h,
                genesis.header.timestamp + h * 60,
                vec![cb],
                Vec::new(),
            );
            let bhash = blk.block_hash();
            if h == 3 {
                blk3_hash = bhash;
            }
            prev_hash = bhash;
            work = crate::add_u256_be(work, crate::block_work_from_bits(blk.header.bits));
            hdr_batch.push((h, crate::header_meta_from_wire(&blk.header, network, work)));
            blocks_by_hash.insert(bhash, blk);
        }
        store.put_headers_batch(&hdr_batch).unwrap();

        let blocks_by_hash = Arc::new(blocks_by_hash);
        let dropped_chunk_3 = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();

        let server = tokio::spawn({
            let blocks_by_hash = Arc::clone(&blocks_by_hash);
            let dropped_chunk_3 = Arc::clone(&dropped_chunk_3);
            async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let blocks_by_hash = Arc::clone(&blocks_by_hash);
                    let dropped_chunk_3 = Arc::clone(&dropped_chunk_3);
                    tokio::spawn(async move {
                        let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                            return;
                        };
                        let reply_ver = Message::Version(MsgVersion {
                            protocol_version: PROTOCOL_VERSION as i32,
                            services: ServiceFlag::NODE_NETWORK,
                            timestamp: v.timestamp,
                            addr_you: NetAddress::default(),
                            addr_me: NetAddress::default(),
                            nonce: v.nonce.wrapping_add(1),
                            user_agent: "/mock-dcrd:2.1.7/".into(),
                            last_block: 12,
                            disable_relay_tx: false,
                        });
                        write_wire_msg(&mut sock, &reply_ver, net).await;
                        write_wire_msg(&mut sock, &Message::VerAck, net).await;
                        // Simulate dcrd's post-handshake queries carrying a 30s stall deadline.
                        write_wire_msg(
                            &mut sock,
                            &Message::GetHeaders(MsgGetHeaders::default()),
                            net,
                        )
                        .await;
                        write_wire_msg(
                            &mut sock,
                            &Message::GetInitState(MsgGetInitState::default()),
                            net,
                        )
                        .await;

                        while let Some(msg) = read_wire_msg(&mut sock, net).await {
                            if let Message::GetData(gd) = msg {
                                if gd.inv_list.iter().any(|iv| iv.hash == blk3_hash)
                                    && !dropped_chunk_3.swap(true, Ordering::SeqCst)
                                {
                                    // Drop connection on first request for chunk [3, 4] so [1, 2]
                                    // and [5, 6] fill `pending` to `max_buffered_blocks == 4`.
                                    break;
                                }
                                for iv in gd.inv_list {
                                    if let Some(blk) = blocks_by_hash.get(&iv.hash) {
                                        write_wire_msg(
                                            &mut sock,
                                            &Message::Block(blk.clone()),
                                            net,
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        });

        let cfg = crate::BlockSyncConfig {
            workers: 2,
            chunk_size: 2,
            ibd_batch_size: 4,
            max_buffered_blocks: 4,
            peer_timeout: Duration::from_secs(2),
        };
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus {
            network: network.to_string(),
            ..SyncStatus::default()
        }));
        let (_stop_tx, stop_rx) = watch::channel(false);

        let synced = tokio::time::timeout(
            Duration::from_secs(5),
            crate::sync_blocks_to_height(
                Arc::clone(&store),
                vec![peer_addr, peer_addr],
                12,
                &cfg,
                status,
                stop_rx,
            ),
        )
        .await
        .expect("block sync livelocked when mid-batch chunk retried at max_buffered_blocks")
        .unwrap();

        server.abort();
        assert!(dropped_chunk_3.load(Ordering::SeqCst));
        assert_eq!(synced, 12);
        assert_eq!(store.chain_summary().unwrap().indexed_height, Some(12));
    }

    #[tokio::test]
    async fn sync_blocks_cancels_promptly_on_shutdown_with_stalled_peer() {
        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());
        ensure_genesis_header(&store).unwrap();
        let genesis = &network.params().genesis_block;

        let coinbase = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 3_000_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![0x01, 0x01, 0x02, 0x03],
            }],
            tx_out: vec![TxOut {
                value: 3_000_000_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk1 = mine_simnet_block(
            genesis.block_hash(),
            1,
            genesis.header.timestamp + 60,
            vec![coinbase],
            Vec::new(),
        );
        let genesis_work = block_work_from_bits(genesis.header.bits);
        let work1 = add_u256_be(genesis_work, block_work_from_bits(blk1.header.bits));
        let meta1 = header_meta_from_wire(&blk1.header, network, work1);
        store.put_headers_batch(&[(1, meta1)]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            write_wire_msg(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: PROTOCOL_VERSION as i32,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: v.timestamp,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: v.nonce.wrapping_add(1),
                    user_agent: "/dcrd:2.0.0/".into(),
                    last_block: 1,
                    disable_relay_tx: false,
                }),
                net,
            )
            .await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::GetData(_)) {
                    // Stall silently without sending the requested block.
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    break;
                }
            }
        });

        let cfg = crate::BlockSyncConfig {
            workers: 1,
            chunk_size: 1,
            ibd_batch_size: 1,
            max_buffered_blocks: 4,
            peer_timeout: Duration::from_secs(30),
        };
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus {
            network: network.to_string(),
            ..SyncStatus::default()
        }));
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = stop_tx.send(true);
        });

        let started = std::time::Instant::now();
        let res = crate::sync_blocks_to_height(
            Arc::clone(&store),
            vec![peer_addr],
            1,
            &cfg,
            status,
            stop_rx,
        )
        .await;
        server.abort();

        assert_eq!(res.unwrap(), 0);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "sync_blocks_to_height took {:?} instead of cancelling promptly on shutdown",
            started.elapsed()
        );
    }

    #[test]
    fn accept_broadcast_and_replace_reject_double_spend_and_verify_block_integrity_checks_body() {
        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());
        let (cb1_txid, mut prev_blk) = seed_confirmed_utxos(&store, &[100_000_000]);

        // Advance past Simnet coinbase maturity (16 blocks) so `accept_broadcast_tx` accepts spends.
        let mut h = 2u32;
        let mut batch = Vec::new();
        while h <= 17 {
            let cb = MsgTx {
                ser_type: dcroxide_wire::TxSerializeType::Full,
                version: dcroxide_stake::TX_VERSION_TREASURY,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: 0,
                    },
                    sequence: u32::MAX,
                    value_in: 3_000_000_000,
                    block_height: 0,
                    block_index: u32::MAX,
                    signature_script: vec![0x01, h as u8, 0x02, 0x03],
                }],
                tx_out: vec![TxOut {
                    value: 3_000_000_000,
                    version: 0,
                    pk_script: vec![0x51],
                }],
                lock_time: 0,
                expiry: 0,
            };
            let blk = mine_simnet_block(
                prev_blk.block_hash(),
                h,
                prev_blk.header.timestamp + 60,
                vec![cb],
                Vec::new(),
            );
            prev_blk = blk.clone();
            batch.push((h, blk));
            h += 1;
        }
        let refs: Vec<(u32, &MsgBlock)> = batch.iter().map(|(ht, b)| (*ht, b)).collect();
        store.connect_blocks_batch(&refs).unwrap();

        let tx_a = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_txid,
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 99_990_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let tx_b = MsgTx {
            tx_out: vec![TxOut {
                value: 99_980_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            ..tx_a.clone()
        };
        assert_ne!(tx_a.tx_hash(), tx_b.tx_hash());

        let mp = Mempool::new();
        let entry_a = mp.accept_broadcast_tx(tx_a.clone(), &store).unwrap();
        assert_eq!(entry_a.txid, tx_a.tx_hash());

        // Conflicting double-spend must be rejected by both `accept_broadcast_tx` and `insert_or_replace`.
        let err = mp.accept_broadcast_tx(tx_b.clone(), &store).unwrap_err();
        assert!(err.contains("already spent in mempool"), "got: {err}");
        assert!(mp.insert_or_replace(tx_b.clone(), &store).is_none());
        assert!(mp.contains(&tx_a.tx_hash()));
        assert!(!mp.contains(&tx_b.tx_hash()));
        assert!(mp.is_outpoint_spent_by_other(&cb1_txid, 0, &tx_b.tx_hash()));

        // `verify_block_integrity` must reject blocks with empty regular tree or stake count mismatch.
        let empty_blk = mine_simnet_block(
            prev_blk.block_hash(),
            18,
            prev_blk.header.timestamp + 60,
            Vec::new(),
            Vec::new(),
        );
        let err =
            verify_block_integrity(&empty_blk, 18, empty_blk.block_hash(), network).unwrap_err();
        assert!(err.to_string().contains("no regular transactions"));

        let mut bad_voters = prev_blk.clone();
        bad_voters.header.voters = 3;
        let err =
            verify_block_integrity(&bad_voters, 17, bad_voters.block_hash(), network).unwrap_err();
        assert!(err.to_string().contains("stake counts mismatch"));
    }

    #[tokio::test]
    async fn unauthenticated_peer_reject_preserves_broadcast_and_fetch_chunk_caps_unexpected_blocks()
     {
        use dcroxide_wire::{MsgReject, MsgVersion, NetAddress, PROTOCOL_VERSION, ServiceFlag};
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());
        let (cb1_txid, blk1) = seed_confirmed_utxos(&store, &[100_000_000]);

        let user_tx = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_txid,
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 99_990_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let user_txid = user_tx.tx_hash();
        let mempool = Arc::new(Mempool::new());
        assert!(mempool.insert(user_tx.clone(), &store).is_some());
        let broadcaster = Arc::new(TxBroadcaster::new());
        broadcaster.queue_broadcast(user_tx);

        // Mock live peer sends an unauthenticated `Reject` for `user_txid` followed by a `Ping`.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            write_wire_msg(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: 7,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: v.timestamp,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: v.nonce.wrapping_add(1),
                    user_agent: "/mock-dcrd:1.7.0/".into(),
                    last_block: 1,
                    disable_relay_tx: false,
                }),
                net,
            )
            .await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::MemPool) {
                    break;
                }
            }

            let reject_bytes = write_message(
                &Message::Reject(MsgReject {
                    cmd: "tx".into(),
                    code: 0x10,
                    reason: "spoofed reject".into(),
                    hash: user_txid,
                }),
                7,
                net,
            )
            .unwrap();
            let _ = sock.write_all(&reject_bytes).await;
            let _ = sock.flush().await;
            // Wait for the client to process the frame: `dcroxide-wire` treats `reject` as
            // write-only on the read path (`ErrUnknownCmd`, matching `dcrd`), so the client
            // closes the socket cleanly (EOF); if a future version decodes `reject`, it must
            // ignore it and answer our follow-up `Ping` with `Pong(0x4242)`.
            write_wire_msg(
                &mut sock,
                &Message::Ping(dcroxide_wire::MsgPing { nonce: 0x4242 }),
                net,
            )
            .await;
            let mut hdr_buf = [0u8; MESSAGE_HEADER_SIZE];
            let peer_handled_reject: std::result::Result<(), String> =
                match sock.read_exact(&mut hdr_buf).await {
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        Ok(())
                    }
                    Ok(_) => match read_message_header(&hdr_buf, 7, net) {
                        Ok(hdr) => {
                            let mut frame =
                                vec![0u8; MESSAGE_HEADER_SIZE + hdr.payload_len as usize];
                            frame[..MESSAGE_HEADER_SIZE].copy_from_slice(&hdr_buf);
                            let body_res = if hdr.payload_len == 0 {
                                Ok(())
                            } else {
                                sock.read_exact(&mut frame[MESSAGE_HEADER_SIZE..])
                                    .await
                                    .map(|_| ())
                            };
                            match body_res {
                                Ok(()) => match read_message(&frame, 7, net) {
                                    Ok((Message::Pong(p), _)) if p.nonce == 0x4242 => Ok(()),
                                    Ok((other, _)) => {
                                        Err(format!("expected Pong(0x4242), got {other:?}"))
                                    }
                                    Err(e) => Err(format!("failed decoding follow-up frame: {e}")),
                                },
                                Err(e) => Err(format!("failed reading follow-up body: {e}")),
                            }
                        }
                        Err(e) => Err(format!("failed decoding follow-up header: {e}")),
                    },
                    Err(e) => Err(format!("unexpected socket error: {e}")),
                };
            let _ = done_tx.send(peer_handled_reject);
        });

        let (events_tx, _) = broadcast::channel(16);
        let (tip_tx, _) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);
        let pool_task = tokio::spawn(crate::run_live_peer_pool(
            crate::LivePeerPoolConfig {
                peer_count: 1,
                explicit_peers: vec![peer_addr],
                discover_seeds: false,
                connect_timeout: Duration::from_secs(3),
            },
            Arc::clone(&store),
            Arc::clone(&mempool),
            Arc::clone(&broadcaster),
            events_tx,
            tip_tx,
            stop_rx,
        ));

        let peer_handled_reject = tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            peer_handled_reject.is_ok(),
            "client must disconnect cleanly on write-only reject or answer follow-up Ping(0x4242): {peer_handled_reject:?}"
        );
        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), pool_task).await;

        assert!(
            broadcaster.get_queued(&user_txid).is_some(),
            "unauthenticated peer Reject must not evict queued broadcast"
        );
        assert!(
            mempool.contains(&user_txid),
            "unauthenticated peer Reject must not evict mempool entry"
        );
        assert_eq!(broadcaster.evict_confirmed(&[user_txid]), 1);
        assert!(broadcaster.get_queued(&user_txid).is_none());

        // Verify `sync_blocks_to_height` drops a peer that floods unexpected `Message::Block` frames.
        let hdr2 = mine_simnet_block(
            blk1.block_hash(),
            2,
            blk1.header.timestamp + 60,
            vec![blk1.transactions[0].clone()],
            Vec::new(),
        );
        let work1 = store.get_header(1).unwrap().unwrap().chain_work;
        let work2 = crate::add_u256_be(work1, crate::block_work_from_bits(hdr2.header.bits));
        store
            .put_headers_batch(&[(
                2,
                crate::header_meta_from_wire(&hdr2.header, network, work2),
            )])
            .unwrap();

        let flood_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flood_addr = flood_listener.local_addr().unwrap();
        let unexpected_blk = blk1.clone();
        let flood_srv = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = flood_listener.accept().await else {
                    break;
                };
                let blk_send = unexpected_blk.clone();
                tokio::spawn(async move {
                    let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                        return;
                    };
                    write_wire_msg(
                        &mut sock,
                        &Message::Version(MsgVersion {
                            protocol_version: PROTOCOL_VERSION as i32,
                            services: ServiceFlag::NODE_NETWORK,
                            timestamp: v.timestamp,
                            addr_you: NetAddress::default(),
                            addr_me: NetAddress::default(),
                            nonce: v.nonce.wrapping_add(1),
                            user_agent: "/flooder:1.0/".into(),
                            last_block: 2,
                            disable_relay_tx: false,
                        }),
                        net,
                    )
                    .await;
                    write_wire_msg(&mut sock, &Message::VerAck, net).await;
                    while let Some(msg) = read_wire_msg(&mut sock, net).await {
                        if matches!(msg, Message::GetData(_)) {
                            for _ in 0..5 {
                                write_wire_msg(&mut sock, &Message::Block(blk_send.clone()), net)
                                    .await;
                            }
                            break;
                        }
                    }
                });
            }
        });

        let status = Arc::new(ArcSwap::from_pointee(SyncStatus {
            network: network.to_string(),
            ..SyncStatus::default()
        }));
        let (_stop2_tx, stop2_rx) = watch::channel(false);
        let cfg = crate::BlockSyncConfig {
            workers: 1,
            chunk_size: 1,
            ibd_batch_size: 1,
            max_buffered_blocks: 4,
            peer_timeout: Duration::from_secs(5),
        };
        let err = crate::sync_blocks_to_height(
            Arc::clone(&store),
            vec![flood_addr],
            2,
            &cfg,
            status,
            stop2_rx,
        )
        .await
        .unwrap_err();
        flood_srv.abort();
        assert!(
            matches!(err, SyncError::Protocol(_))
                && err.to_string().contains("before reaching target height"),
            "expected worker exit protocol failure after unexpected block flood, got: {err}"
        );
    }

    #[test]
    fn mempool_enforces_ticket_spend_rules_vote_output_bounds_and_full_serialization() {
        use dcroxide_txscript::sign::{SignatureType, signature_script};
        use dcroxide_txscript::stdaddr::hash160;
        use dcroxide_txscript::{
            OP_CHECKSIG, OP_DATA_20, OP_DUP, OP_EQUALVERIFY, OP_HASH160, OP_RETURN, OP_SSGEN,
            OP_SSRTX, OP_SSTX, OP_SSTXCHANGE, SIG_HASH_ALL, ScriptBuilder,
        };
        use dcroxide_wire::{TX_TREE_REGULAR, TX_TREE_STAKE, TxSerializeType};

        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());
        let (cb1_txid, blk1) = seed_confirmed_utxos(&store, &[50_0000_0000]);

        let priv_bytes = [0x55u8; 32];
        let pub_compressed = dcroxide_dcrec::secp256k1::PrivateKey::from_bytes(&priv_bytes)
            .unwrap()
            .public_key()
            .serialize_compressed();
        let owner_hash = hash160(&pub_compressed);
        let p2pkh = {
            let mut s = vec![OP_DUP, OP_HASH160, OP_DATA_20];
            s.extend_from_slice(&owner_hash);
            s.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
            s
        };
        let stake_p2pkh = |tag: u8| {
            let mut s = Vec::with_capacity(26);
            s.push(tag);
            s.extend_from_slice(&p2pkh);
            s
        };

        let ticket_price = 10_0000_0000i64;
        let change_val = 5_0000_0000i64;
        let sstx_pk = stake_p2pkh(OP_SSTX);
        let sstxchange_pk = stake_p2pkh(OP_SSTXCHANGE);

        // Block 2: connect a confirmed Ticket (`SStx`) in the stake tree at height 2.
        let mut commit_data = Vec::with_capacity(30);
        commit_data.extend_from_slice(&owner_hash);
        commit_data.extend_from_slice(&(ticket_price as u64).to_le_bytes());
        commit_data.extend_from_slice(&0u16.to_le_bytes());
        let commit_script = ScriptBuilder::new()
            .add_op(OP_RETURN)
            .add_data(&commit_data)
            .script()
            .unwrap();

        let cb2 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 30_0000_0000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![0x01, 0x02, 0x03, 0x04],
            }],
            tx_out: vec![TxOut {
                value: 30_0000_0000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let ticket_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_txid,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 50_0000_0000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: ticket_price,
                    version: 0,
                    pk_script: sstx_pk.clone(),
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: commit_script,
                },
                TxOut {
                    value: change_val,
                    version: 0,
                    pk_script: sstxchange_pk.clone(),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let ticket_txid = ticket_tx.tx_hash();
        let mut blk2 = mine_simnet_block(
            blk1.block_hash(),
            2,
            blk1.header.timestamp + 60,
            vec![cb2],
            vec![ticket_tx],
        );
        blk2.header.fresh_stake = 1;
        store.connect_blocks_batch(&[(2, &blk2)]).unwrap();

        // 1. Regular transaction spending `OP_SSTX` (`TicketSubmission` vout 0) must be rejected
        //    by both `accept_broadcast_tx` and P2P `Mempool::insert`.
        let mut reg_spending_ticket = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: ticket_txid,
                    index: 0,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: ticket_price,
                block_height: 2,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: ticket_price - 10_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        reg_spending_ticket.tx_in[0].signature_script = signature_script(
            &reg_spending_ticket,
            0,
            &sstx_pk,
            SIG_HASH_ALL,
            &priv_bytes,
            SignatureType::EcdsaSecp256k1,
            true,
        )
        .unwrap();

        let mp = Mempool::new();
        assert!(
            mp.accept_broadcast_tx(reg_spending_ticket.clone(), &store)
                .is_err(),
            "Regular tx spending OP_SSTX ticket output must be rejected by accept_broadcast_tx"
        );
        assert!(
            mp.insert(reg_spending_ticket, &store).is_none(),
            "Regular tx spending OP_SSTX ticket output must be rejected by P2P mempool insert"
        );

        // 2. Vote (`SSGen`) spending non-`TicketSubmission` (`OP_SSTXCHANGE` vout 2) must be rejected,
        //    and immature Vote spending `OP_SSTX` before `ticket_maturity + 1` blocks must be rejected.
        let build_ssgen = |prev_hash: Hash,
                           prev_vout: u32,
                           prev_tree: i8,
                           prev_script: &[u8],
                           prev_val: i64,
                           stakebase_val: i64,
                           out_val: i64,
                           voted_hash: Hash,
                           voted_height: u32| {
            let block_ref =
                dcroxide_txscript::generate_ssgen_block_ref(voted_hash, voted_height).unwrap();
            let mut vb_data = Vec::with_capacity(6);
            vb_data.extend_from_slice(&1u16.to_le_bytes());
            vb_data.extend_from_slice(&0u32.to_le_bytes());
            let vote_script = ScriptBuilder::new()
                .add_op(OP_RETURN)
                .add_data(&vb_data)
                .script()
                .unwrap();
            let mut vtx = MsgTx {
                ser_type: TxSerializeType::Full,
                version: 1,
                tx_in: vec![
                    TxIn {
                        previous_out_point: OutPoint {
                            hash: Hash::ZERO,
                            index: u32::MAX,
                            tree: TX_TREE_REGULAR,
                        },
                        sequence: u32::MAX,
                        value_in: stakebase_val,
                        block_height: 0,
                        block_index: u32::MAX,
                        signature_script: network.params().stake_base_sig_script.clone(),
                    },
                    TxIn {
                        previous_out_point: OutPoint {
                            hash: prev_hash,
                            index: prev_vout,
                            tree: prev_tree,
                        },
                        sequence: u32::MAX,
                        value_in: prev_val,
                        block_height: 2,
                        block_index: 0,
                        signature_script: Vec::new(),
                    },
                ],
                tx_out: vec![
                    TxOut {
                        value: 0,
                        version: 0,
                        pk_script: block_ref,
                    },
                    TxOut {
                        value: 0,
                        version: 0,
                        pk_script: vote_script,
                    },
                    TxOut {
                        value: out_val,
                        version: 0,
                        pk_script: stake_p2pkh(OP_SSGEN),
                    },
                ],
                lock_time: 0,
                expiry: 0,
            };
            vtx.tx_in[1].signature_script = signature_script(
                &vtx,
                1,
                prev_script,
                SIG_HASH_ALL,
                &priv_bytes,
                SignatureType::EcdsaSecp256k1,
                true,
            )
            .unwrap();
            vtx
        };

        let bogus_vote_non_ticket = build_ssgen(
            ticket_txid,
            2,
            TX_TREE_STAKE,
            &sstxchange_pk,
            change_val,
            1_0000_0000,
            change_val + 1_0000_0000,
            blk2.block_hash(),
            2,
        );
        assert!(
            mp.accept_broadcast_tx(bogus_vote_non_ticket.clone(), &store)
                .is_err(),
            "Vote spending non-TicketSubmission output must be rejected"
        );
        assert!(mp.insert(bogus_vote_non_ticket, &store).is_none());

        let immature_vote = build_ssgen(
            ticket_txid,
            0,
            TX_TREE_STAKE,
            &sstx_pk,
            ticket_price,
            1_0000_0000,
            ticket_price + 1_0000_0000,
            blk2.block_hash(),
            2,
        );
        assert!(
            mp.accept_broadcast_tx(immature_vote, &store).is_err(),
            "Immature Vote before ticket_maturity + 1 must be rejected on HTTP broadcast"
        );

        // Advance chain to height 18 (`2 + Simnet ticket_maturity(16)`), so next spend height is 19 (`19 - 2 = 17 >= 16 + 1`).
        let mut prev_blk = blk2;
        let mut batch = Vec::new();
        for h in 3u32..=18u32 {
            let cb = MsgTx {
                ser_type: TxSerializeType::Full,
                version: dcroxide_stake::TX_VERSION_TREASURY,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 30_0000_0000,
                    block_height: 0,
                    block_index: u32::MAX,
                    signature_script: vec![0x02, h as u8, 0x05, 0x06],
                }],
                tx_out: vec![TxOut {
                    value: 30_0000_0000,
                    version: 0,
                    pk_script: vec![0x51],
                }],
                lock_time: 0,
                expiry: 0,
            };
            let blk = mine_simnet_block(
                prev_blk.block_hash(),
                h,
                prev_blk.header.timestamp + 60,
                vec![cb],
                Vec::new(),
            );
            prev_blk = blk.clone();
            batch.push((h, blk));
        }
        let refs: Vec<(u32, &MsgBlock)> = batch.iter().map(|(h, b)| (*h, b)).collect();
        store.connect_blocks_batch(&refs).unwrap();

        // 3. Inflated-output Vote (`21,000,000 DCR > ticket_price + base_subsidy`) must be rejected.
        let inflated_out = 21_000_000i64 * 100_000_000;
        let inflated_vote = build_ssgen(
            ticket_txid,
            0,
            TX_TREE_STAKE,
            &sstx_pk,
            ticket_price,
            inflated_out - ticket_price,
            inflated_out,
            prev_blk.block_hash(),
            18,
        );
        assert!(
            mp.accept_broadcast_tx(inflated_vote.clone(), &store)
                .is_err(),
            "Inflated Vote exceeding ticket_input + base_subsidy must be rejected"
        );
        assert!(
            mp.insert(inflated_vote, &store).is_none(),
            "Inflated Vote exceeding ticket_input + base_subsidy must be rejected on P2P relay"
        );

        // Valid matured Vote and valid matured Revocation spending `OP_SSTX` must succeed.
        let valid_vote = build_ssgen(
            ticket_txid,
            0,
            TX_TREE_STAKE,
            &sstx_pk,
            ticket_price,
            1_0000_0000,
            ticket_price + 1_0000_0000,
            prev_blk.block_hash(),
            18,
        );
        let mp_vote = Mempool::new();
        assert!(mp_vote.accept_broadcast_tx(valid_vote, &store).is_ok());

        let mut valid_rev = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: ticket_txid,
                    index: 0,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: ticket_price,
                block_height: 2,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: ticket_price - 10_000,
                version: 0,
                pk_script: stake_p2pkh(OP_SSRTX),
            }],
            lock_time: 0,
            expiry: 0,
        };
        valid_rev.tx_in[0].signature_script = signature_script(
            &valid_rev,
            0,
            &sstx_pk,
            SIG_HASH_ALL,
            &priv_bytes,
            SignatureType::EcdsaSecp256k1,
            true,
        )
        .unwrap();
        let mp_rev = Mempool::new();
        assert!(mp_rev.accept_broadcast_tx(valid_rev, &store).is_ok());

        // 4. `NoWitness` P2P transaction must be rejected before poisoning `MempoolState.orphans`.
        let parent_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: batch[0].1.transactions[0].tx_hash(),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 30_0000_0000,
                block_height: 3,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 29_9999_0000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let parent_txid = parent_tx.tx_hash();
        let full_child = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: parent_txid,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 29_9999_0000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 29_9998_0000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let mut no_witness_child = full_child.clone();
        no_witness_child.ser_type = TxSerializeType::NoWitness;
        assert_eq!(no_witness_child.tx_hash(), full_child.tx_hash());

        let mp_orph = Mempool::new();
        assert!(
            mp_orph
                .insert_with_orphans(no_witness_child, &store)
                .is_empty()
        );
        assert!(
            mp_orph
                .insert_with_orphans(full_child.clone(), &store)
                .is_empty()
        );
        let admitted = mp_orph.insert_with_orphans(parent_tx, &store);
        assert_eq!(
            admitted.len(),
            2,
            "NoWitness orphan must not poison the orphan slot for the real Full child transaction"
        );
        assert!(mp_orph.contains(&full_child.tx_hash()));
        assert_eq!(
            mp_orph.get(&full_child.tx_hash()).unwrap().tx.ser_type,
            TxSerializeType::Full,
            "stored child transaction must retain Full serialization"
        );
    }

    #[tokio::test]
    async fn live_peer_worker_rotates_away_from_silent_peer_ignoring_pings() {
        use dcroxide_wire::{MsgVersion, NetAddress, PROTOCOL_VERSION, ServiceFlag};
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());
        ensure_genesis_block(&store).unwrap();

        // Peer A: completes handshake and receives initial MemPool, then reads all Ping frames
        // silently without ever sending Pong or any other P2P frame.
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let (a_ready_tx, a_ready_rx) = tokio::sync::oneshot::channel();
        let peer_a_task = tokio::spawn(async move {
            let (mut sock, _) = listener_a.accept().await.unwrap();
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            write_wire_msg(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: PROTOCOL_VERSION as i32,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: v.timestamp,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: v.nonce.wrapping_add(1),
                    user_agent: "/silent:1.0/".into(),
                    last_block: 0,
                    disable_relay_tx: false,
                }),
                net,
            )
            .await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::MemPool) {
                    let _ = a_ready_tx.send(());
                    break;
                }
            }
            let mut sink = [0u8; 256];
            while let Ok(n) = sock.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });

        // Peer B: healthy fallback peer that signals as soon as the worker rotates to it.
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let (b_connected_tx, b_connected_rx) = tokio::sync::oneshot::channel();
        let peer_b_task = tokio::spawn(async move {
            let (mut sock, _) = listener_b.accept().await.unwrap();
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            write_wire_msg(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: PROTOCOL_VERSION as i32,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: v.timestamp,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: v.nonce.wrapping_add(2),
                    user_agent: "/healthy:1.0/".into(),
                    last_block: 0,
                    disable_relay_tx: false,
                }),
                net,
            )
            .await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::MemPool) {
                    let _ = b_connected_tx.send(());
                    break;
                }
            }
        });

        let mempool = Arc::new(Mempool::new());
        let broadcaster = Arc::new(TxBroadcaster::new());
        let (events_tx, _) = broadcast::channel(16);
        let (tip_tx, _tip_rx) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);

        let cfg = LivePeerPoolConfig {
            peer_count: 1,
            explicit_peers: vec![addr_a, addr_b],
            discover_seeds: false,
            connect_timeout: Duration::from_secs(3),
        };
        let pool_handle = tokio::spawn(crate::live::run_live_peer_pool_with_ping_interval(
            cfg,
            Duration::from_millis(50),
            store,
            mempool,
            broadcaster,
            events_tx,
            tip_tx,
            stop_rx,
        ));

        tokio::time::timeout(Duration::from_secs(2), a_ready_rx)
            .await
            .expect("worker failed connecting to initial peer A")
            .unwrap();

        let rotated = tokio::time::timeout(Duration::from_secs(2), b_connected_rx).await;
        let _ = stop_tx.send(true);
        peer_a_task.abort();
        peer_b_task.abort();
        let _ = tokio::time::timeout(Duration::from_secs(1), pool_handle).await;

        assert!(
            rotated.is_ok(),
            "live peer worker remained stuck on silent peer A ignoring Pings instead of rotating to peer B"
        );
    }

    #[tokio::test]
    async fn sync_headers_ignores_unsolicited_disconnected_announcements_and_rejects_large_or_excessive()
     {
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let genesis = &network.params().genesis_block;

        let blk1 = mine_simnet_block(
            genesis.block_hash(),
            1,
            genesis.header.timestamp + 60,
            Vec::new(),
            Vec::new(),
        );
        let blk2 = mine_simnet_block(
            blk1.block_hash(),
            2,
            blk1.header.timestamp + 60,
            Vec::new(),
            Vec::new(),
        );

        let make_disconnected_hdr = |seed: u8, prev: Hash, height: u32| {
            let mut hdr = blk1.header;
            hdr.prev_block = prev;
            hdr.height = height;
            hdr.nonce = u32::from(seed);
            hdr
        };

        // 1. Short unsolicited disconnected `Headers` pushes (e.g. `sendheaders` announcing a new
        //    tip block while IBD is still behind) must be ignored so the actual `getheaders` reply
        //    is processed cleanly.
        let dir_ok = tempdir().unwrap();
        let store_ok = Arc::new(ChainStore::open(dir_ok.path(), network, 8 * 1024 * 1024).unwrap());
        let listener_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_ok = listener_ok.local_addr().unwrap();
        let h1 = blk1.header;
        let h2 = blk2.header;
        let tip_push_1 = make_disconnected_hdr(1, Hash([0xaa; 32]), 999_999);
        let tip_push_2a = make_disconnected_hdr(2, Hash([0xbb; 32]), 1_000_000);
        let tip_push_2b = make_disconnected_hdr(3, tip_push_2a.block_hash(), 1_000_001);
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener_ok.accept().await else {
                return;
            };
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            let reply_ver = Message::Version(MsgVersion {
                protocol_version: PROTOCOL_VERSION as i32,
                services: ServiceFlag::NODE_NETWORK,
                timestamp: v.timestamp,
                addr_you: NetAddress::default(),
                addr_me: NetAddress::default(),
                nonce: v.nonce.wrapping_add(1),
                user_agent: "/mock-dcrd:2.1.7/".into(),
                last_block: 1_000_001,
                disable_relay_tx: false,
            });
            write_wire_msg(&mut sock, &reply_ver, net).await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;

            let mut getheaders_seen = 0usize;
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::GetHeaders(_)) {
                    getheaders_seen += 1;
                    if getheaders_seen == 1 {
                        // Push a 1-header unsolicited tip announcement right before the real reply.
                        write_wire_msg(
                            &mut sock,
                            &Message::Headers(MsgHeaders {
                                headers: vec![tip_push_1],
                            }),
                            net,
                        )
                        .await;
                        write_wire_msg(
                            &mut sock,
                            &Message::Headers(MsgHeaders {
                                headers: vec![h1, h2],
                            }),
                            net,
                        )
                        .await;
                    } else {
                        // Push a 2-header unsolicited reorg announcement before the empty reply.
                        write_wire_msg(
                            &mut sock,
                            &Message::Headers(MsgHeaders {
                                headers: vec![tip_push_2a, tip_push_2b],
                            }),
                            net,
                        )
                        .await;
                        write_wire_msg(
                            &mut sock,
                            &Message::Headers(MsgHeaders {
                                headers: Vec::new(),
                            }),
                            net,
                        )
                        .await;
                        break;
                    }
                }
            }
        });

        let (mut peer_ok, _) = crate::connect_peer(addr_ok, network, 0, Duration::from_secs(3))
            .await
            .unwrap();
        let (_stop_tx, stop_rx) = watch::channel(false);
        let report = crate::sync_headers_from_peer(&store_ok, &mut peer_ok, None, &stop_rx)
            .await
            .expect("short unsolicited tip announcements must be ignored");
        assert_eq!(report.tip_height, 2);
        assert_eq!(report.headers_added, 2);

        // 2. A large (>8 headers) disconnected `Headers` batch must fail immediately rather than
        //    being skipped and waiting for the reply deadline.
        let dir_large = tempdir().unwrap();
        let store_large =
            Arc::new(ChainStore::open(dir_large.path(), network, 8 * 1024 * 1024).unwrap());
        let listener_large = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_large = listener_large.local_addr().unwrap();
        let mut large_batch = Vec::with_capacity(9);
        let mut prev = Hash([0xcc; 32]);
        for i in 0..9u8 {
            let hdr = make_disconnected_hdr(i, prev, 500_000 + u32::from(i));
            prev = hdr.block_hash();
            large_batch.push(hdr);
        }
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener_large.accept().await else {
                return;
            };
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            write_wire_msg(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: PROTOCOL_VERSION as i32,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: v.timestamp,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: v.nonce.wrapping_add(1),
                    user_agent: "/mock-bad:1.0/".into(),
                    last_block: 500_010,
                    disable_relay_tx: false,
                }),
                net,
            )
            .await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::GetHeaders(_)) {
                    write_wire_msg(
                        &mut sock,
                        &Message::Headers(MsgHeaders {
                            headers: large_batch.clone(),
                        }),
                        net,
                    )
                    .await;
                    break;
                }
            }
        });

        let (mut peer_large, _) =
            crate::connect_peer(addr_large, network, 0, Duration::from_secs(3))
                .await
                .unwrap();
        let err_large = tokio::time::timeout(
            Duration::from_secs(2),
            crate::sync_headers_from_peer(&store_large, &mut peer_large, None, &stop_rx),
        )
        .await
        .expect("large disconnected batch must fail promptly")
        .unwrap_err();
        assert!(
            err_large.to_string().contains("disconnected headers"),
            "unexpected error: {err_large}"
        );

        // 3. Spamming more than 8 consecutive 1-header disconnected frames must also fail promptly.
        let dir_spam = tempdir().unwrap();
        let store_spam =
            Arc::new(ChainStore::open(dir_spam.path(), network, 8 * 1024 * 1024).unwrap());
        let listener_spam = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_spam = listener_spam.local_addr().unwrap();
        let spam_hdr = make_disconnected_hdr(99, Hash([0xdd; 32]), 800_000);
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener_spam.accept().await else {
                return;
            };
            let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                return;
            };
            write_wire_msg(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: PROTOCOL_VERSION as i32,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: v.timestamp,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: v.nonce.wrapping_add(1),
                    user_agent: "/mock-spam:1.0/".into(),
                    last_block: 800_000,
                    disable_relay_tx: false,
                }),
                net,
            )
            .await;
            write_wire_msg(&mut sock, &Message::VerAck, net).await;
            while let Some(msg) = read_wire_msg(&mut sock, net).await {
                if matches!(msg, Message::GetHeaders(_)) {
                    for _ in 0..9 {
                        write_wire_msg(
                            &mut sock,
                            &Message::Headers(MsgHeaders {
                                headers: vec![spam_hdr],
                            }),
                            net,
                        )
                        .await;
                    }
                    break;
                }
            }
        });

        let (mut peer_spam, _) = crate::connect_peer(addr_spam, network, 0, Duration::from_secs(3))
            .await
            .unwrap();
        let err_spam = tokio::time::timeout(
            Duration::from_secs(2),
            crate::sync_headers_from_peer(&store_spam, &mut peer_spam, None, &stop_rx),
        )
        .await
        .expect("excessive unsolicited header announcements must fail promptly")
        .unwrap_err();
        assert!(
            err_spam.to_string().contains("disconnected headers"),
            "unexpected error: {err_spam}"
        );
    }

    #[tokio::test]
    async fn sync_once_bulk_peers_disable_tx_relay_and_do_not_send_sendheaders() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir = tempdir().unwrap();
        let network = DcrNetwork::Simnet;
        let net = network.currency_net();
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());
        let genesis = &network.params().genesis_block;
        let coinbase1 = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: vec![0x01, 0x01, 0x02, 0x03],
            }],
            tx_out: vec![TxOut {
                value: 100_000_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk1 = mine_simnet_block(
            genesis.block_hash(),
            1,
            genesis.header.timestamp + 60,
            vec![coinbase1],
            Vec::new(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let saw_sendheaders = Arc::new(AtomicBool::new(false));
        let saw_relay_enabled = Arc::new(AtomicBool::new(false));
        let conn_count = Arc::new(AtomicUsize::new(0));

        let saw_sh_bg = Arc::clone(&saw_sendheaders);
        let saw_relay_bg = Arc::clone(&saw_relay_enabled);
        let conn_count_bg = Arc::clone(&conn_count);
        let blk1_clone = blk1.clone();
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let saw_sh = Arc::clone(&saw_sh_bg);
                let saw_relay = Arc::clone(&saw_relay_bg);
                let count = Arc::clone(&conn_count_bg);
                let b1 = blk1_clone.clone();
                tokio::spawn(async move {
                    let Some(Message::Version(v)) = read_wire_msg(&mut sock, net).await else {
                        return;
                    };
                    count.fetch_add(1, Ordering::SeqCst);
                    if !v.disable_relay_tx {
                        saw_relay.store(true, Ordering::SeqCst);
                    }
                    write_wire_msg(
                        &mut sock,
                        &Message::Version(MsgVersion {
                            protocol_version: PROTOCOL_VERSION as i32,
                            services: ServiceFlag::NODE_NETWORK,
                            timestamp: v.timestamp,
                            addr_you: NetAddress::default(),
                            addr_me: NetAddress::default(),
                            nonce: v.nonce.wrapping_add(1),
                            user_agent: "/mock-dcrd:2.1.7/".into(),
                            last_block: 1,
                            disable_relay_tx: false,
                        }),
                        net,
                    )
                    .await;
                    write_wire_msg(&mut sock, &Message::VerAck, net).await;

                    let mut sent_headers = false;
                    while let Some(msg) = read_wire_msg(&mut sock, net).await {
                        match msg {
                            Message::SendHeaders => {
                                saw_sh.store(true, Ordering::SeqCst);
                            }
                            Message::GetHeaders(_) => {
                                let headers = if sent_headers {
                                    Vec::new()
                                } else {
                                    sent_headers = true;
                                    vec![b1.header]
                                };
                                write_wire_msg(
                                    &mut sock,
                                    &Message::Headers(MsgHeaders { headers }),
                                    net,
                                )
                                .await;
                            }
                            Message::GetData(gd) => {
                                for item in gd.inv_list {
                                    if item.hash == b1.block_hash() {
                                        write_wire_msg(&mut sock, &Message::Block(b1.clone()), net)
                                            .await;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let mut cfg = SyncConfig::for_network(network);
        cfg.connect_peers = vec![peer_addr];
        cfg.blocks.workers = 1;
        cfg.blocks.peer_timeout = Duration::from_secs(3);

        let (engine, _status) = SyncEngine::new(Arc::clone(&store), cfg);
        let (_stop_tx, stop_rx) = watch::channel(false);
        let snap = engine.sync_once(&stop_rx).await.unwrap();
        server.abort();

        assert_eq!(snap.header_height, 1);
        assert_eq!(snap.indexed_height, 1);
        assert!(
            conn_count.load(Ordering::SeqCst) >= 2,
            "expected both primary header-sync and block-worker connections"
        );
        assert!(
            !saw_sendheaders.load(Ordering::SeqCst),
            "bulk header/block sync connections must not request sendheaders"
        );
        assert!(
            !saw_relay_enabled.load(Ordering::SeqCst),
            "bulk header/block sync connections must set disable_relay_tx=true"
        );
    }
}
