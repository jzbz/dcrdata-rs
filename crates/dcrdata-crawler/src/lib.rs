//! Pure-Rust Decred P2P network mapper crawler.
//!
//! Discovers public clearnet (IPv4/IPv6) and Tor v3 `.onion` nodes via HTTPS
//! `dcrseeder` endpoints, DNS seeds, and `getaddr` -> `addr`/`addrv2` gossip,
//! probes them concurrently, geolocates reachable nodes, and publishes an atomic
//! [`NetworkSnapshot`] via `ArcSwap`.

pub mod arti;
pub mod geo;
pub mod ip;
pub mod snapshot;
pub mod socks5;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dcrdata_db::{CrawledNode, CrawlerStore, DcrNetwork};
use dcrdata_sync::{PeerConfig, PeerConnection, net_addr_to_socket, query_https_seeders};
use dcroxide_wire::{Message, MsgPong, NetAddressType, ServiceFlag};
use tokio::net::lookup_host;
use tokio::sync::{Semaphore, watch};
use tracing::{debug, info, warn};

pub use arti::ArtiDialer;
pub use geo::{DEFAULT_GEO_TTL_SECS, GeoLocator};
pub use ip::{
    CrawlSeed, canonical_key, encode_tor_v3_hostname, is_routable_ip, is_valid_tor_v3_hostname,
    parse_crawl_seeds,
};
pub use snapshot::{NetworkNode, NetworkSnapshot, NetworkSummary, RankedCount, build_snapshot};

/// Maximum Tor v3 `.onion` candidates accepted from any single peer's `addrv2` reply.
const MAX_ONION_PER_PEER: usize = 64;
/// Maximum clearnet (`ipv4`/`ipv6`) candidates accepted from any single peer's `addr`/`addrv2` reply.
const MAX_CLEARNET_PER_PEER: usize = 256;
/// Maximum age retained in `crawler.redb` `geo_cache` before pruning (30 days).
const GEO_CACHE_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;
/// Maximum total entries retained in `crawler.redb` `geo_cache`.
const MAX_GEO_CACHE_ENTRIES: usize = 100_000;

/// Maximum non-`addr`/`addrv2` frames tolerated while waiting for peer gossip during one probe.
const MAX_NON_ADDR_FRAMES_PER_PROBE: usize = 32;
/// Maximum distinct ports/endpoints retained per clearnet host (or IPv6 `/64` prefix).
const MAX_ENDPOINTS_PER_SUBNET: usize = 2;
/// Maximum Tor `.onion` endpoints probed per crawl cycle to prevent gossip amplification stalls.
const MAX_ONION_PROBES_PER_CYCLE: usize = 256;
/// Maximum newly discovered gossiped candidates admitted during a single crawl cycle.
const MAX_NEW_CANDIDATES_PER_CYCLE: usize = 8_192;
/// Default ceiling on total probes per crawl cycle when `max_probes_per_cycle` is `None`.
const DEFAULT_MAX_PROBES_PER_CYCLE: usize = 16_384;

/// Configuration for [`NetworkCrawler`].
#[derive(Debug, Clone)]
pub struct CrawlerConfig {
    /// Target Decred network.
    pub network: DcrNetwork,
    /// Maximum simultaneous clearnet TCP probes.
    pub max_concurrent_clearnet: usize,
    /// Maximum simultaneous Tor `.onion` probes via Arti or SOCKS5.
    pub max_concurrent_onion: usize,
    /// Per-probe TCP/handshake timeout for clearnet peers.
    pub probe_timeout: Duration,
    /// Per-probe timeout for `.onion` peers via Tor/Arti.
    pub onion_timeout: Duration,
    /// Wait budget after sending `getaddr` for `addr`/`addrv2` responses.
    pub addr_wait: Duration,
    /// Seconds before a reachable node is considered stale and re-probed.
    pub stale_after_secs: u64,
    /// Seconds before an unreachable/unseen node is pruned from the table.
    pub prune_after_secs: u64,
    /// Hard ceiling on tracked endpoints to prevent memory floods from hostile peers.
    pub max_nodes: usize,
    /// Maximum discovery/probe sweeps per crawl cycle.
    pub max_passes: usize,
    /// Optional cap on probes per cycle (useful for quick smoke tests; `None` = full network).
    pub max_probes_per_cycle: Option<usize>,
    /// Interval between crawl cycles in continuous mode.
    pub crawl_interval: Duration,
    /// Optional local SOCKS5 proxy (e.g. `127.0.0.1:9050`) for dialing `.onion` peers.
    /// When set, takes precedence over `arti_dir`.
    pub socks5_proxy: Option<SocketAddr>,
    /// Optional directory for the embedded pure-Rust Arti Tor client state & cache.
    /// Used for `.onion` probing whenever `socks5_proxy` is `None`.
    pub arti_dir: Option<PathBuf>,
    /// Optional local `.mmdb` City database path (overrides `ip-api.com`).
    pub geo_city_mmdb: Option<PathBuf>,
    /// Optional local `.mmdb` ASN database path (overrides `ip-api.com`).
    pub geo_asn_mmdb: Option<PathBuf>,
    /// Skip geolocation lookups (useful in offline tests).
    pub skip_geo: bool,
    /// Explicit clearnet or Tor v3 `.onion` peer seeds added at the start of each crawl cycle.
    pub seed_peers: Vec<CrawlSeed>,
}

impl CrawlerConfig {
    /// Sensible production defaults for `network`.
    pub fn for_network(network: DcrNetwork) -> Self {
        Self {
            network,
            max_concurrent_clearnet: 256,
            max_concurrent_onion: 8,
            probe_timeout: Duration::from_secs(8),
            onion_timeout: Duration::from_secs(45),
            addr_wait: Duration::from_secs(12),
            stale_after_secs: 15 * 60,
            prune_after_secs: 24 * 60 * 60,
            max_nodes: 100_000,
            max_passes: 3,
            max_probes_per_cycle: None,
            crawl_interval: Duration::from_mins(5),
            socks5_proxy: None,
            arti_dir: None,
            geo_city_mmdb: None,
            geo_asn_mmdb: None,
            skip_geo: false,
            seed_peers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct DiscoveredAddr {
    host: String,
    port: u16,
    net_type: &'static str,
}

struct ProbeOutcome {
    key: String,
    reachable: bool,
    user_agent: String,
    protocol_version: i32,
    services: u64,
    has_node_network: bool,
    start_height: i32,
    latency_ms: u32,
    discovered: Vec<DiscoveredAddr>,
}

#[derive(Clone)]
enum OnionTransport {
    Socks5(SocketAddr),
    Arti(ArtiDialer),
}

/// Decred P2P network crawler and snapshot publisher.
pub struct NetworkCrawler {
    cfg: CrawlerConfig,
    store: Arc<CrawlerStore>,
    geo: GeoLocator,
    onion: Option<OnionTransport>,
    snap: Arc<ArcSwap<NetworkSnapshot>>,
    last_failed: Mutex<HashMap<String, u64>>,
}

impl NetworkCrawler {
    /// Creates a new [`NetworkCrawler`] and returns `(crawler, snapshot_handle)`.
    pub fn new(
        cfg: CrawlerConfig,
        store: Arc<CrawlerStore>,
    ) -> Result<(Self, Arc<ArcSwap<NetworkSnapshot>>), String> {
        let geo = GeoLocator::new(
            cfg.geo_city_mmdb.as_deref(),
            cfg.geo_asn_mmdb.as_deref(),
            DEFAULT_GEO_TTL_SECS,
        )?;
        let onion = if let Some(proxy) = cfg.socks5_proxy {
            Some(OnionTransport::Socks5(proxy))
        } else if let Some(dir) = &cfg.arti_dir {
            Some(OnionTransport::Arti(ArtiDialer::new(dir.clone())?))
        } else {
            None
        };
        if onion.is_none() && cfg.seed_peers.iter().any(|s| s.net_type == "onion") {
            warn!(
                "configured .onion --crawl-seed entries will be skipped while Tor probing is disabled"
            );
        }
        let snap = Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default()));
        let crawler = Self {
            cfg,
            store,
            geo,
            onion,
            snap: Arc::clone(&snap),
            last_failed: Mutex::new(HashMap::new()),
        };
        crawler.hydrate_snapshot_from_store();
        Ok((crawler, snap))
    }

    /// Hydrates the in-memory [`NetworkSnapshot`] from `crawler.redb` on startup so
    /// `/map` renders immediately before the first live crawl cycle completes.
    pub fn hydrate_snapshot_from_store(&self) {
        let Ok(all_nodes) = self.store.load_nodes() else {
            return;
        };
        if all_nodes.is_empty() {
            return;
        }
        let now = unix_now();
        let active_cutoff = now.saturating_sub(self.cfg.stale_after_secs.max(3600));
        let reachable: Vec<CrawledNode> = all_nodes
            .iter()
            .filter(|n| n.last_success >= active_cutoff && n.last_success > 0)
            .cloned()
            .collect();
        let mut geo_map = HashMap::new();
        if !self.cfg.skip_geo {
            if self.geo.uses_mmdb() {
                for n in &reachable {
                    if !geo_map.contains_key(&n.host)
                        && let Ok(ip) = n.host.parse::<IpAddr>()
                        && let Some(g) = self.geo.lookup_mmdb(ip, now)
                    {
                        geo_map.insert(n.host.clone(), g);
                    }
                }
            } else {
                let hosts: Vec<&str> = reachable.iter().map(|n| n.host.as_str()).collect();
                if let Ok(batch) = self.store.get_geo_batch(&hosts) {
                    geo_map = batch;
                }
            }
        }
        let updated_at = reachable.iter().map(|n| n.last_success).max().unwrap_or(0);
        let snap = build_snapshot(all_nodes.len(), &reachable, &geo_map, updated_at);
        self.snap.store(Arc::new(snap));
    }

    /// Executes one full crawl cycle: seed -> probe -> discover -> prune -> geolocate -> publish.
    pub async fn crawl_once(&self, shutdown: &watch::Receiver<bool>) -> NetworkSnapshot {
        if let Some(OnionTransport::Arti(arti)) = &self.onion {
            arti.ensure_bootstrapping();
        }

        let now = unix_now();
        let mut nodes: HashMap<String, CrawledNode> = self
            .store
            .load_nodes()
            .unwrap_or_default()
            .into_iter()
            .map(|n| (n.key.clone(), n))
            .collect();
        let mut subnet_counts: HashMap<EndpointGroup, usize> =
            HashMap::with_capacity(nodes.len() + 1);
        for node in nodes.values() {
            if (node.net_type == "ipv4" || node.net_type == "ipv6")
                && let Some(subnet) = clearnet_subnet_key(&node.host)
            {
                *subnet_counts
                    .entry(EndpointGroup::Clearnet(subnet))
                    .or_insert(0) += 1;
            } else if node.net_type == "onion" {
                *subnet_counts
                    .entry(EndpointGroup::OnionHost(node.host.clone()))
                    .or_insert(0) += 1;
                *subnet_counts.entry(EndpointGroup::TotalOnion).or_insert(0) += 1;
            }
        }
        let mut new_candidates_this_cycle = 0usize;
        let default_port = self.cfg.network.default_p2p_port();

        // 0. Seed from explicitly configured `--crawl-seed` / `DCRDATA_CRAWL_SEEDS` endpoints.
        for seed in &self.cfg.seed_peers {
            insert_candidate(
                &mut nodes,
                &mut subnet_counts,
                &DiscoveredAddr {
                    host: seed.host.clone(),
                    port: seed.port.unwrap_or(default_port),
                    net_type: seed.net_type,
                },
                now,
                self.cfg.max_nodes,
            );
        }

        // 1. Seed from official HTTPS `dcrseeder` endpoints.
        if !*shutdown.borrow() {
            let mut seed_shutdown = shutdown.clone();
            let seeded = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut seed_shutdown) => Vec::new(),
                res = query_https_seeders(self.cfg.network, 128) => res,
            };
            for sock in seeded {
                if is_routable_ip(sock.ip()) {
                    insert_candidate(
                        &mut nodes,
                        &mut subnet_counts,
                        &DiscoveredAddr {
                            host: sock.ip().to_string(),
                            port: sock.port(),
                            net_type: if sock.is_ipv4() { "ipv4" } else { "ipv6" },
                        },
                        now,
                        self.cfg.max_nodes,
                    );
                }
            }
        }

        // 2. Seed from official DNS seeds.
        let mut dns_shutdown = shutdown.clone();
        for seed in &self.cfg.network.params().dns_seeds {
            if *shutdown.borrow() {
                break;
            }
            let target = format!("{}:{default_port}", seed.host);
            let lookup_res = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut dns_shutdown) => break,
                res = tokio::time::timeout(Duration::from_secs(4), lookup_host(&target)) => res,
            };
            if let Ok(Ok(iter)) = lookup_res {
                for sock in iter {
                    if is_routable_ip(sock.ip()) {
                        insert_candidate(
                            &mut nodes,
                            &mut subnet_counts,
                            &DiscoveredAddr {
                                host: sock.ip().to_string(),
                                port: sock.port(),
                                net_type: if sock.is_ipv4() { "ipv4" } else { "ipv6" },
                            },
                            now,
                            self.cfg.max_nodes,
                        );
                    }
                }
            }
        }

        info!(
            "starting Decred crawl cycle with {} seeded/persisted nodes",
            nodes.len()
        );

        // 3. Multi-pass concurrent probing.
        let clearnet_sem = Arc::new(Semaphore::new(self.cfg.max_concurrent_clearnet.max(1)));
        let onion_sem = Arc::new(Semaphore::new(self.cfg.max_concurrent_onion.max(1)));
        let mut probed_this_cycle: HashSet<String> = HashSet::new();
        let mut onion_probed_this_cycle = 0usize;

        let recent_failed: HashSet<String> = {
            let mut guard = self
                .last_failed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|_, ts| now.saturating_sub(*ts) < self.cfg.stale_after_secs);
            guard.keys().cloned().collect()
        };

        for pass in 0..self.cfg.max_passes {
            if *shutdown.borrow() {
                break;
            }
            let mut targets: Vec<CrawledNode> = nodes
                .values()
                .filter(|n| {
                    if probed_this_cycle.contains(&n.key) {
                        return false;
                    }
                    if n.net_type == "onion" && self.onion.is_none() {
                        return false;
                    }
                    if n.last_success == 0 {
                        return !recent_failed.contains(&n.key);
                    }
                    now.saturating_sub(n.last_success) >= self.cfg.stale_after_secs
                })
                .cloned()
                .collect();

            let onion_budget = MAX_ONION_PROBES_PER_CYCLE.saturating_sub(onion_probed_this_cycle);
            let mut clearnet_targets = Vec::with_capacity(targets.len());
            let mut onion_targets = Vec::new();
            for node in targets {
                if node.net_type == "onion" {
                    onion_targets.push(node);
                } else {
                    clearnet_targets.push(node);
                }
            }
            if onion_targets.len() > onion_budget {
                onion_targets.sort_by_key(|n| u8::from(n.last_success == 0));
                onion_targets.truncate(onion_budget);
            }
            targets = clearnet_targets;
            targets.extend(onion_targets);

            if targets.is_empty() {
                break;
            }
            let probe_cap = self
                .cfg
                .max_probes_per_cycle
                .unwrap_or(DEFAULT_MAX_PROBES_PER_CYCLE);
            let remaining_budget = probe_cap.saturating_sub(probed_this_cycle.len());
            if remaining_budget == 0 {
                break;
            }
            if targets.len() > remaining_budget {
                // Prioritize previously reachable nodes (and clearnet ahead of onion)
                // so untried gossiped targets cannot crowd out known live nodes.
                targets.sort_by_key(|n| {
                    (
                        u8::from(n.net_type == "onion"),
                        u8::from(n.last_success == 0),
                    )
                });
                targets.truncate(remaining_budget);
            }

            let v4_t = targets.iter().filter(|n| n.net_type == "ipv4").count();
            let v6_t = targets.iter().filter(|n| n.net_type == "ipv6").count();
            let onion_t = targets.iter().filter(|n| n.net_type == "onion").count();
            info!(
                "crawl pass {}: probing {} endpoints ({} v4, {} v6, {} onion)",
                pass + 1,
                targets.len(),
                v4_t,
                v6_t,
                onion_t,
            );

            let mut pass_reachable = 0usize;
            let mut pass_discovered = 0usize;
            let probe_done_now = unix_now();
            let mut newly_failed = Vec::new();
            let mut newly_succeeded = Vec::new();
            let mut join_set: tokio::task::JoinSet<Option<ProbeOutcome>> =
                tokio::task::JoinSet::new();

            let mut apply_outcome = |outcome: ProbeOutcome| {
                if outcome.reachable {
                    pass_reachable += 1;
                    newly_succeeded.push(outcome.key.clone());
                    if let Some(entry) = nodes.get_mut(&outcome.key) {
                        entry.user_agent = outcome.user_agent;
                        entry.protocol_version = outcome.protocol_version;
                        entry.services = outcome.services;
                        entry.has_node_network = outcome.has_node_network;
                        entry.start_height = outcome.start_height;
                        entry.latency_ms = outcome.latency_ms;
                        entry.last_seen = probe_done_now;
                        entry.last_success = probe_done_now;
                    }
                    for disc in outcome.discovered {
                        if disc.net_type == "onion"
                            && (self.onion.is_none() || disc.port != default_port)
                        {
                            continue;
                        }
                        if new_candidates_this_cycle >= MAX_NEW_CANDIDATES_PER_CYCLE {
                            break;
                        }
                        if insert_candidate(
                            &mut nodes,
                            &mut subnet_counts,
                            &disc,
                            probe_done_now,
                            self.cfg.max_nodes,
                        ) {
                            pass_discovered += 1;
                            new_candidates_this_cycle += 1;
                        }
                    }
                } else if nodes.get(&outcome.key).is_some_and(|n| n.last_success == 0) {
                    newly_failed.push(outcome.key);
                }
            };

            // Acquire each semaphore permit BEFORE spawning into the JoinSet so live
            // task allocations stay strictly bounded by concurrency instead of O(targets).
            let mut dispatch_shutdown = shutdown.clone();
            for node in targets {
                if *dispatch_shutdown.borrow_and_update() {
                    break;
                }
                probed_this_cycle.insert(node.key.clone());
                if node.net_type == "onion" {
                    onion_probed_this_cycle += 1;
                }
                let sem = if node.net_type == "onion" {
                    Arc::clone(&onion_sem)
                } else {
                    Arc::clone(&clearnet_sem)
                };

                let permit = loop {
                    tokio::select! {
                        biased;
                        () = wait_for_shutdown(&mut dispatch_shutdown) => break None,
                        res = Arc::clone(&sem).acquire_owned() => break res.ok(),
                        Some(joined) = join_set.join_next(), if !join_set.is_empty() => {
                            if let Ok(Some(outcome)) = joined {
                                apply_outcome(outcome);
                            }
                        }
                    }
                };
                let Some(permit) = permit else {
                    break;
                };

                let network = self.cfg.network;
                let probe_timeout = if node.net_type == "onion" {
                    self.cfg.onion_timeout
                } else {
                    self.cfg.probe_timeout
                };
                let addr_wait = self.cfg.addr_wait;
                let onion = self.onion.clone();
                let mut task_shutdown = shutdown.clone();

                join_set.spawn(async move {
                    if *task_shutdown.borrow_and_update() {
                        drop(permit);
                        return None;
                    }
                    let outcome = tokio::select! {
                        biased;
                        () = wait_for_shutdown(&mut task_shutdown) => None,
                        res = probe_node(node, network, probe_timeout, addr_wait, onion) => Some(res),
                    };
                    drop(permit);
                    outcome
                });
            }

            while let Some(joined) = join_set.join_next().await {
                if let Ok(Some(outcome)) = joined {
                    apply_outcome(outcome);
                }
            }

            if !newly_failed.is_empty() || !newly_succeeded.is_empty() {
                let mut guard = self
                    .last_failed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for key in newly_succeeded {
                    guard.remove(&key);
                }
                for key in newly_failed {
                    guard.insert(key, probe_done_now);
                }
            }

            info!(
                "crawl pass {} complete: {pass_reachable} reachable, +{pass_discovered} newly discovered (total={})",
                pass + 1,
                nodes.len()
            );

            if pass_discovered == 0 {
                break;
            }
        }

        if *shutdown.borrow() {
            return (**self.snap.load()).clone();
        }

        // 4. Prune dead nodes that have neither answered nor been gossiped recently.
        let finish_now = unix_now();
        let prune_cutoff = finish_now.saturating_sub(self.cfg.prune_after_secs);
        nodes.retain(|_, n| n.last_success >= prune_cutoff || n.last_seen >= prune_cutoff);

        // 5. Persist node table to `crawler.redb` and prune ancient `geo_cache` rows.
        let all_nodes: Vec<CrawledNode> = nodes.values().cloned().collect();
        if let Err(e) = self.store.save_nodes(&all_nodes) {
            warn!("failed saving crawled nodes to crawler.redb: {e}");
        }
        let geo_prune_cutoff = finish_now.saturating_sub(GEO_CACHE_RETENTION_SECS);
        if let Err(e) = self
            .store
            .prune_geo_older_than(geo_prune_cutoff, MAX_GEO_CACHE_ENTRIES)
        {
            warn!("failed pruning geo_cache in crawler.redb: {e}");
        }

        // 6. Select recently reachable nodes and geolocate their unique IPs.
        let active_cutoff = finish_now.saturating_sub(self.cfg.stale_after_secs.max(3600));
        let reachable: Vec<CrawledNode> = all_nodes
            .into_iter()
            .filter(|n| n.last_success >= active_cutoff && n.last_success > 0)
            .collect();

        let geo_map = if self.cfg.skip_geo {
            HashMap::new()
        } else {
            let unique_ips: Vec<String> = reachable
                .iter()
                .filter(|n| n.net_type == "ipv4" || n.net_type == "ipv6")
                .map(|n| n.host.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            self.geo
                .resolve_batch(&unique_ips, &self.store, shutdown)
                .await
        };

        let snapshot = build_snapshot(nodes.len(), &reachable, &geo_map, finish_now);
        self.snap.store(Arc::new(snapshot.clone()));
        info!(
            "published network snapshot: {} reachable ({} full, {} v4, {} v6, {} onion), {} countries, {} ASNs",
            snapshot.summary.total_reachable,
            snapshot.summary.full_node_count,
            snapshot.summary.ipv4_count,
            snapshot.summary.ipv6_count,
            snapshot.summary.onion_count,
            snapshot.summary.countries.len(),
            snapshot.summary.asns.len(),
        );
        snapshot
    }

    /// Runs crawl cycles continuously until `shutdown` transitions to `true`.
    pub async fn run_forever(&self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let _ = self.crawl_once(&shutdown).await;
            tokio::select! {
                () = tokio::time::sleep(self.cfg.crawl_interval) => {}
                _ = shutdown.changed() => {}
            }
        }
    }
}

async fn probe_node(
    node: CrawledNode,
    network: DcrNetwork,
    timeout: Duration,
    addr_wait: Duration,
    onion: Option<OnionTransport>,
) -> ProbeOutcome {
    let mut cfg = PeerConfig::new(network);
    cfg.user_agent = format!("/dcrdata-crawler:{}/", env!("CARGO_PKG_VERSION"));
    cfg.timeout = timeout;
    cfg.relay = false;
    cfg.send_headers = false;

    let started = Instant::now();
    let conn_res = if node.net_type == "onion" {
        match onion {
            Some(OnionTransport::Socks5(proxy)) => {
                match socks5::connect_socks5(proxy, &node.host, node.port, timeout).await {
                    Ok(stream) => PeerConnection::connect_stream(stream, None, &cfg)
                        .await
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
            Some(OnionTransport::Arti(arti)) => {
                match arti.connect(&node.host, node.port, timeout).await {
                    Ok(stream) => PeerConnection::connect_stream(stream, None, &cfg)
                        .await
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
            None => Err("no Tor transport configured".into()),
        }
    } else if let Ok(ip) = node.host.parse::<IpAddr>() {
        PeerConnection::connect(SocketAddr::new(ip, node.port), &cfg)
            .await
            .map_err(|e| e.to_string())
    } else {
        Err("invalid IP address".into())
    };

    let mut conn = match conn_res {
        Ok(c) => c,
        Err(e) => {
            debug!("probe failed for {}: {e}", node.key);
            return ProbeOutcome {
                key: node.key,
                reachable: false,
                user_agent: String::new(),
                protocol_version: 0,
                services: 0,
                has_node_network: false,
                start_height: 0,
                latency_ms: 0,
                discovered: Vec::new(),
            };
        }
    };

    let latency_ms = started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
    let pv = conn.peer_version();
    let user_agent = dcrdata_sync::sanitize_peer_str(&pv.user_agent, 128);
    let protocol_version = pv.protocol_version;
    let services = pv.services.0;
    let has_node_network = pv.services.has(ServiceFlag::NODE_NETWORK);
    let start_height = pv.last_block;

    // Request peer addresses (`addrv2` for pver >= 12, `addr` for older peers).
    let default_port = network.default_p2p_port();
    let mut discovered = Vec::new();
    let mut clearnet_discovered = 0usize;
    let mut onion_discovered = 0usize;
    let mut non_addr_frames = 0usize;
    if conn.send(&Message::GetAddr).await.is_ok() {
        let deadline = Instant::now() + addr_wait;
        while discovered.len() < MAX_CLEARNET_PER_PEER + MAX_ONION_PER_PEER {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            conn.set_timeout(remaining);
            match conn.recv().await {
                Ok(Message::Addr(msg)) => {
                    let count = msg.addr_list.len();
                    for a in msg.addr_list {
                        if clearnet_discovered >= MAX_CLEARNET_PER_PEER {
                            break;
                        }
                        if let Some(sock) = net_addr_to_socket(&a)
                            && sock.port() == default_port
                            && is_routable_ip(sock.ip())
                        {
                            discovered.push(DiscoveredAddr {
                                host: sock.ip().to_string(),
                                port: sock.port(),
                                net_type: if sock.is_ipv4() { "ipv4" } else { "ipv6" },
                            });
                            clearnet_discovered += 1;
                        }
                    }
                    if count > 5 {
                        break;
                    }
                }
                Ok(Message::AddrV2(msg)) => {
                    let count = msg.addr_list.len();
                    for a in msg.addr_list {
                        if a.port == 0 {
                            continue;
                        }
                        match a.addr_type {
                            NetAddressType::IPV4
                                if a.encoded_addr.len() == 4
                                    && a.port == default_port
                                    && clearnet_discovered < MAX_CLEARNET_PER_PEER =>
                            {
                                let ip = Ipv4Addr::new(
                                    a.encoded_addr[0],
                                    a.encoded_addr[1],
                                    a.encoded_addr[2],
                                    a.encoded_addr[3],
                                );
                                if is_routable_ip(IpAddr::V4(ip)) {
                                    discovered.push(DiscoveredAddr {
                                        host: ip.to_string(),
                                        port: a.port,
                                        net_type: "ipv4",
                                    });
                                    clearnet_discovered += 1;
                                }
                            }
                            NetAddressType::IPV6
                                if a.encoded_addr.len() == 16
                                    && a.port == default_port
                                    && clearnet_discovered < MAX_CLEARNET_PER_PEER =>
                            {
                                let mut octets = [0u8; 16];
                                octets.copy_from_slice(&a.encoded_addr);
                                let ip = Ipv6Addr::from(octets);
                                if is_routable_ip(IpAddr::V6(ip)) {
                                    discovered.push(DiscoveredAddr {
                                        host: ip.to_string(),
                                        port: a.port,
                                        net_type: "ipv6",
                                    });
                                    clearnet_discovered += 1;
                                }
                            }
                            NetAddressType::TOR_V3
                                if a.port == default_port
                                    && onion_discovered < MAX_ONION_PER_PEER =>
                            {
                                if let Some(host) = encode_tor_v3_hostname(&a.encoded_addr) {
                                    discovered.push(DiscoveredAddr {
                                        host,
                                        port: a.port,
                                        net_type: "onion",
                                    });
                                    onion_discovered += 1;
                                }
                            }
                            _ => {}
                        }
                    }
                    if count > 5 {
                        break;
                    }
                }
                Ok(Message::Ping(p)) => {
                    non_addr_frames += 1;
                    let _ = conn.send(&Message::Pong(MsgPong { nonce: p.nonce })).await;
                    if non_addr_frames >= MAX_NON_ADDR_FRAMES_PER_PROBE {
                        break;
                    }
                }
                Ok(_) => {
                    non_addr_frames += 1;
                    if non_addr_frames >= MAX_NON_ADDR_FRAMES_PER_PROBE {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    ProbeOutcome {
        key: node.key,
        reachable: true,
        user_agent,
        protocol_version,
        services,
        has_node_network,
        start_height,
        latency_ms,
        discovered,
    }
}

fn clearnet_subnet_key(host: &str) -> Option<IpAddr> {
    host.parse::<IpAddr>()
        .ok()
        .map(dcrdata_sync::canonical_ip_subnet)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum EndpointGroup {
    Clearnet(IpAddr),
    OnionHost(String),
    TotalOnion,
}

fn insert_candidate(
    map: &mut HashMap<String, CrawledNode>,
    subnet_counts: &mut HashMap<EndpointGroup, usize>,
    addr: &DiscoveredAddr,
    now: u64,
    max_nodes: usize,
) -> bool {
    let key = canonical_key(&addr.host, addr.port);
    if let Some(existing) = map.get_mut(&key) {
        existing.last_seen = now;
        return false;
    }
    if map.len() >= max_nodes {
        return false;
    }
    if addr.net_type == "onion" {
        let max_onion = (max_nodes / 5).max(1);
        if subnet_counts
            .get(&EndpointGroup::TotalOnion)
            .copied()
            .unwrap_or(0)
            >= max_onion
        {
            return false;
        }
        let host_group = EndpointGroup::OnionHost(addr.host.clone());
        if subnet_counts.get(&host_group).copied().unwrap_or(0) >= MAX_ENDPOINTS_PER_SUBNET {
            return false;
        }
        *subnet_counts.entry(host_group).or_insert(0) += 1;
        *subnet_counts.entry(EndpointGroup::TotalOnion).or_insert(0) += 1;
    } else if (addr.net_type == "ipv4" || addr.net_type == "ipv6")
        && let Some(subnet) = clearnet_subnet_key(&addr.host)
    {
        let group = EndpointGroup::Clearnet(subnet);
        if subnet_counts.get(&group).copied().unwrap_or(0) >= MAX_ENDPOINTS_PER_SUBNET {
            return false;
        }
        *subnet_counts.entry(group).or_insert(0) += 1;
    }
    map.insert(
        key.clone(),
        CrawledNode {
            key,
            host: addr.host.clone(),
            port: addr.port,
            net_type: addr.net_type.to_string(),
            user_agent: String::new(),
            protocol_version: 0,
            services: 0,
            start_height: 0,
            latency_ms: 0,
            has_node_network: false,
            first_seen: now,
            last_seen: now,
            last_success: 0,
        },
    );
    true
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use dcroxide_wire::{
        CurrencyNet, MESSAGE_HEADER_SIZE, MsgAddrV2, MsgVersion, NetAddress, NetAddressV2,
        PROTOCOL_VERSION, read_message, read_message_header, write_message,
    };
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    async fn read_wire(stream: &mut TcpStream, net: CurrencyNet) -> Option<Message> {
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

    async fn write_wire(stream: &mut TcpStream, msg: &Message, net: CurrencyNet) {
        let bytes = write_message(msg, PROTOCOL_VERSION, net).unwrap();
        let _ = stream.write_all(&bytes).await;
        let _ = stream.flush().await;
    }

    #[tokio::test]
    async fn probe_caps_onion_gossip_and_crawl_exits_on_shutdown() {
        let net = DcrNetwork::Simnet.currency_net();
        let gossip_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gossip_addr = gossip_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = gossip_listener.accept().await.unwrap();
            let Some(Message::Version(v)) = read_wire(&mut sock, net).await else {
                return;
            };
            write_wire(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: PROTOCOL_VERSION as i32,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: v.timestamp,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: v.nonce.wrapping_add(1),
                    user_agent: "/dcrd:2.0.0/".into(),
                    last_block: 1000,
                    disable_relay_tx: false,
                }),
                net,
            )
            .await;
            write_wire(&mut sock, &Message::VerAck, net).await;
            while let Some(msg) = read_wire(&mut sock, net).await {
                if matches!(msg, Message::GetAddr) {
                    let addrs: Vec<NetAddressV2> = (1u8..=150u8)
                        .map(|i| NetAddressV2 {
                            timestamp: 1_700_000_000,
                            services: ServiceFlag::NODE_NETWORK,
                            addr_type: NetAddressType::TOR_V3,
                            encoded_addr: vec![i; 32],
                            port: DcrNetwork::Simnet.default_p2p_port(),
                        })
                        .collect();
                    write_wire(
                        &mut sock,
                        &Message::AddrV2(MsgAddrV2 { addr_list: addrs }),
                        net,
                    )
                    .await;
                    break;
                }
            }
        });

        let outcome = probe_node(
            CrawledNode {
                key: gossip_addr.to_string(),
                host: gossip_addr.ip().to_string(),
                port: gossip_addr.port(),
                net_type: "ipv4".into(),
                user_agent: String::new(),
                protocol_version: 0,
                services: 0,
                start_height: 0,
                latency_ms: 0,
                has_node_network: false,
                first_seen: 0,
                last_seen: 0,
                last_success: 0,
            },
            DcrNetwork::Simnet,
            Duration::from_secs(3),
            Duration::from_secs(2),
            None,
        )
        .await;
        assert!(outcome.reachable);
        assert!(outcome.has_node_network);
        assert_eq!(outcome.user_agent, "/dcrd:2.0.0/");
        assert_eq!(
            outcome.discovered.len(),
            MAX_ONION_PER_PEER,
            "onion gossip per peer must be capped at MAX_ONION_PER_PEER"
        );

        // Shutdown cancellation test with a stalled peer.
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let _stall = tokio::spawn(async move {
            let (_sock, _) = stall_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let dir = tempdir().unwrap();
        let store = Arc::new(CrawlerStore::open(dir.path()).unwrap());
        store
            .save_nodes(&[CrawledNode {
                key: stall_addr.to_string(),
                host: stall_addr.ip().to_string(),
                port: stall_addr.port(),
                net_type: "ipv4".into(),
                user_agent: String::new(),
                protocol_version: 0,
                services: 0,
                start_height: 0,
                latency_ms: 0,
                has_node_network: false,
                first_seen: unix_now(),
                last_seen: unix_now(),
                last_success: 0,
            }])
            .unwrap();

        let mut cfg = CrawlerConfig::for_network(DcrNetwork::Simnet);
        cfg.probe_timeout = Duration::from_secs(30);
        cfg.skip_geo = true;
        let (crawler, _snap) = NetworkCrawler::new(cfg, store).unwrap();

        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = stop_tx.send(true);
        });

        let started = Instant::now();
        let _ = crawler.crawl_once(&stop_rx).await;
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "crawl_once must cancel promptly on shutdown"
        );
    }

    #[test]
    fn hydrate_snapshot_from_store_excludes_stale_offline_nodes() {
        let dir = tempdir().unwrap();
        let store = Arc::new(CrawlerStore::open(dir.path()).unwrap());
        let now = unix_now();

        let fresh = CrawledNode {
            key: "95.179.153.189:9108".into(),
            host: "95.179.153.189".into(),
            port: 9108,
            net_type: "ipv4".into(),
            user_agent: "/dcrd:2.1.7/".into(),
            protocol_version: 12,
            services: 1,
            start_height: 950_000,
            latency_ms: 20,
            has_node_network: true,
            first_seen: now - 300,
            last_seen: now - 60,
            last_success: now - 60,
        };
        let stale = CrawledNode {
            key: "198.51.100.42:9108".into(),
            host: "198.51.100.42".into(),
            port: 9108,
            net_type: "ipv4".into(),
            user_agent: "/dcrd:2.1.7/".into(),
            protocol_version: 12,
            services: 1,
            start_height: 949_000,
            latency_ms: 45,
            has_node_network: true,
            first_seen: now - 10_000,
            last_seen: now - 7_200,
            last_success: now - 7_200, // 2 hours old (> 1-hour active_cutoff)
        };
        store.save_nodes(&[fresh, stale]).unwrap();

        let cfg = CrawlerConfig::for_network(DcrNetwork::Mainnet);
        let (_crawler, snap) = NetworkCrawler::new(cfg, store).unwrap();
        let hydrated = snap.load();
        assert_eq!(hydrated.summary.total_discovered, 2);
        assert_eq!(
            hydrated.summary.total_reachable, 1,
            "hydrate_snapshot_from_store must exclude nodes older than active_cutoff"
        );
        assert_eq!(hydrated.nodes[0].key, "95.179.153.189:9108");
    }

    #[test]
    fn insert_candidate_caps_clearnet_endpoints_per_subnet() {
        let mut nodes = HashMap::new();
        let mut subnet_counts = HashMap::new();
        let now = 1_750_000_000;
        for port in 9108u16..9120u16 {
            insert_candidate(
                &mut nodes,
                &mut subnet_counts,
                &DiscoveredAddr {
                    host: "95.179.153.189".into(),
                    port,
                    net_type: "ipv4",
                },
                now,
                1000,
            );
        }
        assert_eq!(nodes.len(), MAX_ENDPOINTS_PER_SUBNET);

        // IPv6 addresses in the same /64 share the subnet cap.
        let mut v6_nodes = HashMap::new();
        let mut v6_counts = HashMap::new();
        for host_suffix in 1u16..10u16 {
            insert_candidate(
                &mut v6_nodes,
                &mut v6_counts,
                &DiscoveredAddr {
                    host: format!("2606:4700:4700::{host_suffix}"),
                    port: 9108,
                    net_type: "ipv6",
                },
                now,
                1000,
            );
        }
        assert_eq!(v6_nodes.len(), MAX_ENDPOINTS_PER_SUBNET);
    }

    #[tokio::test]
    async fn crawl_once_seeds_explicit_clearnet_and_onion_peers() {
        let net = DcrNetwork::Simnet.currency_net();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let Some(Message::Version(v)) = read_wire(&mut sock, net).await else {
                return;
            };
            write_wire(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: PROTOCOL_VERSION as i32,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: v.timestamp,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: v.nonce.wrapping_add(1),
                    user_agent: "/dcroxide:2.2.0(pre)/".into(),
                    last_block: 4242,
                    disable_relay_tx: false,
                }),
                net,
            )
            .await;
            write_wire(&mut sock, &Message::VerAck, net).await;
            while let Some(msg) = read_wire(&mut sock, net).await {
                if matches!(msg, Message::GetAddr) {
                    write_wire(
                        &mut sock,
                        &Message::AddrV2(MsgAddrV2 {
                            addr_list: Vec::new(),
                        }),
                        net,
                    )
                    .await;
                    break;
                }
            }
        });

        let pk: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_add(1));
        let onion_host = encode_tor_v3_hostname(&pk).unwrap();

        let dir = tempdir().unwrap();
        let store = Arc::new(CrawlerStore::open(dir.path()).unwrap());
        let mut cfg = CrawlerConfig::for_network(DcrNetwork::Simnet);
        cfg.probe_timeout = Duration::from_secs(3);
        cfg.addr_wait = Duration::from_millis(500);
        cfg.skip_geo = true;
        cfg.seed_peers = parse_crawl_seeds(&[peer_addr.to_string(), onion_host.clone()]).unwrap();

        let (crawler, _snap) = NetworkCrawler::new(cfg, Arc::clone(&store)).unwrap();
        let (_stop_tx, stop_rx) = watch::channel(false);
        let snapshot = crawler.crawl_once(&stop_rx).await;

        assert_eq!(snapshot.summary.total_reachable, 1);
        assert_eq!(snapshot.nodes[0].key, peer_addr.to_string());
        assert_eq!(snapshot.nodes[0].user_agent, "/dcroxide:2.2.0(pre)/");
        assert_eq!(snapshot.nodes[0].start_height, 4242);

        let persisted = store.load_nodes().unwrap();
        let expected_onion_key = format!("{onion_host}:{}", DcrNetwork::Simnet.default_p2p_port());
        assert!(
            persisted
                .iter()
                .any(|n| n.key == expected_onion_key && n.net_type == "onion"),
            "explicit .onion crawl seed must be persisted with network default port"
        );
    }

    #[tokio::test]
    async fn onion_gossip_cannot_exhaust_max_nodes_or_bypass_port_and_tor_filters() {
        let mut nodes = HashMap::new();
        let mut counts = HashMap::new();
        let now = 1_750_000_000;

        // 1. Multiple ports on the same `.onion` host must be capped at `MAX_ENDPOINTS_PER_SUBNET`.
        let one_onion = encode_tor_v3_hostname(&[0x42; 32]).unwrap();
        for port in 9108u16..9120u16 {
            insert_candidate(
                &mut nodes,
                &mut counts,
                &DiscoveredAddr {
                    host: one_onion.clone(),
                    port,
                    net_type: "onion",
                },
                now,
                1_000,
            );
        }
        assert_eq!(
            nodes.len(),
            MAX_ENDPOINTS_PER_SUBNET,
            "distinct ports on one .onion host must be capped at MAX_ENDPOINTS_PER_SUBNET"
        );

        // 2. Flood of distinct `.onion` hosts must not exhaust `max_nodes` and block new clearnet IPs.
        let mut flood_nodes = HashMap::new();
        let mut flood_counts = HashMap::new();
        for i in 1u16..=500u16 {
            let mut pk = [0u8; 32];
            pk[0..2].copy_from_slice(&i.to_le_bytes());
            pk[2] = 0x7f;
            let host = encode_tor_v3_hostname(&pk).unwrap();
            insert_candidate(
                &mut flood_nodes,
                &mut flood_counts,
                &DiscoveredAddr {
                    host,
                    port: 9108,
                    net_type: "onion",
                },
                now,
                100,
            );
        }
        assert!(
            flood_nodes.len() <= 20,
            "total .onion entries must be bounded to a fraction of max_nodes, got {}",
            flood_nodes.len()
        );
        assert!(
            insert_candidate(
                &mut flood_nodes,
                &mut flood_counts,
                &DiscoveredAddr {
                    host: "95.179.153.189".into(),
                    port: 9108,
                    net_type: "ipv4",
                },
                now,
                100,
            ),
            "routable clearnet peer must still be admitted after .onion gossip flood"
        );

        // 3. When Tor probing is disabled (`onion = None`), `crawl_once` must not admit gossiped
        //    `.onion` entries or non-default-port `.onion` gossip into `crawler.redb`.
        let net = DcrNetwork::Simnet.currency_net();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let Some(Message::Version(v)) = read_wire(&mut sock, net).await else {
                return;
            };
            write_wire(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: PROTOCOL_VERSION as i32,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: v.timestamp,
                    addr_you: NetAddress::default(),
                    addr_me: NetAddress::default(),
                    nonce: v.nonce.wrapping_add(1),
                    user_agent: "/dcrd:2.1.7/".into(),
                    last_block: 100,
                    disable_relay_tx: false,
                }),
                net,
            )
            .await;
            write_wire(&mut sock, &Message::VerAck, net).await;
            while let Some(msg) = read_wire(&mut sock, net).await {
                if matches!(msg, Message::GetAddr) {
                    write_wire(
                        &mut sock,
                        &Message::AddrV2(MsgAddrV2 {
                            addr_list: vec![
                                NetAddressV2 {
                                    timestamp: 1_750_000_000,
                                    services: ServiceFlag::NODE_NETWORK,
                                    addr_type: NetAddressType::TOR_V3,
                                    encoded_addr: vec![0x33; 32],
                                    port: DcrNetwork::Simnet.default_p2p_port(),
                                },
                                NetAddressV2 {
                                    timestamp: 1_750_000_000,
                                    services: ServiceFlag::NODE_NETWORK,
                                    addr_type: NetAddressType::TOR_V3,
                                    encoded_addr: vec![0x44; 32],
                                    port: 12345,
                                },
                            ],
                        }),
                        net,
                    )
                    .await;
                    break;
                }
            }
        });

        let dir = tempdir().unwrap();
        let store = Arc::new(CrawlerStore::open(dir.path()).unwrap());
        let mut cfg = CrawlerConfig::for_network(DcrNetwork::Simnet);
        cfg.probe_timeout = Duration::from_secs(3);
        cfg.addr_wait = Duration::from_millis(500);
        cfg.skip_geo = true;
        cfg.seed_peers = parse_crawl_seeds(&[peer_addr.to_string()]).unwrap();
        // `arti_dir` and `socks5_proxy` are both `None` (Tor disabled).
        let (crawler, _snap) = NetworkCrawler::new(cfg, Arc::clone(&store)).unwrap();
        let (_stop_tx, stop_rx) = watch::channel(false);
        let _ = crawler.crawl_once(&stop_rx).await;

        let persisted = store.load_nodes().unwrap();
        assert!(
            persisted.iter().all(|n| n.net_type != "onion"),
            "gossiped .onion addresses must not be admitted when Tor probing is disabled"
        );

        // 4. With Tor enabled (SOCKS5 proxy configured), gossiped `.onion` addresses on the
        //    network default port are admitted while non-default ports (e.g. 12345) are dropped.
        let peer2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer2_addr = peer2_listener.local_addr().unwrap();
        let net2 = DcrNetwork::Simnet.currency_net();
        let default_port = DcrNetwork::Simnet.default_p2p_port();
        tokio::spawn(async move {
            let (mut sock, _) = peer2_listener.accept().await.unwrap();
            let _ = read_wire(&mut sock, net2).await;
            write_wire(
                &mut sock,
                &Message::Version(MsgVersion {
                    protocol_version: 13,
                    services: ServiceFlag::NODE_NETWORK,
                    timestamp: 1_750_000_000,
                    addr_you: dcroxide_wire::NetAddress::default(),
                    addr_me: dcroxide_wire::NetAddress::default(),
                    nonce: 2,
                    user_agent: "/dcrd:2.1.0/".into(),
                    last_block: 100,
                    disable_relay_tx: false,
                }),
                net2,
            )
            .await;
            write_wire(&mut sock, &Message::VerAck, net2).await;
            while let Some(msg) = read_wire(&mut sock, net2).await {
                if matches!(msg, Message::GetAddr) {
                    write_wire(
                        &mut sock,
                        &Message::AddrV2(MsgAddrV2 {
                            addr_list: vec![
                                NetAddressV2 {
                                    timestamp: 1_750_000_000,
                                    services: ServiceFlag::NODE_NETWORK,
                                    addr_type: NetAddressType::TOR_V3,
                                    encoded_addr: vec![0x33; 32],
                                    port: default_port,
                                },
                                NetAddressV2 {
                                    timestamp: 1_750_000_000,
                                    services: ServiceFlag::NODE_NETWORK,
                                    addr_type: NetAddressType::TOR_V3,
                                    encoded_addr: vec![0x44; 32],
                                    port: 12345,
                                },
                            ],
                        }),
                        net2,
                    )
                    .await;
                    break;
                }
            }
        });
        let dir2 = tempdir().unwrap();
        let store2 = Arc::new(CrawlerStore::open(dir2.path()).unwrap());
        let mut cfg2 = CrawlerConfig::for_network(DcrNetwork::Simnet);
        cfg2.probe_timeout = Duration::from_secs(2);
        cfg2.onion_timeout = Duration::from_millis(150);
        cfg2.addr_wait = Duration::from_millis(500);
        cfg2.skip_geo = true;
        // Dummy unreachable local SOCKS5 port enables Tor candidate admission without network I/O.
        cfg2.socks5_proxy = Some("127.0.0.1:1".parse().unwrap());
        cfg2.seed_peers = parse_crawl_seeds(&[peer2_addr.to_string()]).unwrap();
        let (crawler2, _snap2) = NetworkCrawler::new(cfg2, Arc::clone(&store2)).unwrap();
        let (_stop2_tx, stop2_rx) = watch::channel(false);
        let _ = crawler2.crawl_once(&stop2_rx).await;

        let persisted2 = store2.load_nodes().unwrap();
        let expected_good = encode_tor_v3_hostname(&[0x33; 32]).unwrap();
        let expected_bad = encode_tor_v3_hostname(&[0x44; 32]).unwrap();
        assert!(
            persisted2
                .iter()
                .any(|n| n.host == expected_good && n.port == default_port),
            "default-port .onion gossip must be admitted when Tor is enabled"
        );
        assert!(
            persisted2.iter().all(|n| n.host != expected_bad),
            "non-default-port .onion gossip must be rejected even when Tor is enabled"
        );
    }

    #[test]
    fn hydrate_snapshot_from_store_uses_mmdb_and_respects_skip_geo() {
        use crate::geo::test_mmdb::{
            build_single_record_mmdb, mmdb_double, mmdb_map, mmdb_str, mmdb_u32,
        };
        use dcrdata_db::GeoRecord;

        let dir = tempdir().unwrap();
        let store = Arc::new(CrawlerStore::open(dir.path()).unwrap());
        let now = unix_now();
        store
            .save_nodes(&[CrawledNode {
                key: "95.179.153.189:9108".into(),
                host: "95.179.153.189".into(),
                port: 9108,
                net_type: "ipv4".into(),
                user_agent: "/dcrd:2.1.7/".into(),
                protocol_version: 12,
                services: 1,
                has_node_network: true,
                start_height: 900_000,
                latency_ms: 42,
                first_seen: now,
                last_seen: now,
                last_success: now,
            }])
            .unwrap();

        // 1. Offline `.mmdb` readers must hydrate `/map` on startup even when `geo_cache` in
        //    `crawler.redb` is empty (such as under `dcrdata serve --no-crawl --geoip-city ...`).
        let city_record = mmdb_map(&[
            (
                "country",
                mmdb_map(&[
                    ("iso_code", mmdb_str("DE")),
                    ("names", mmdb_map(&[("en", mmdb_str("Germany"))])),
                ]),
            ),
            (
                "city",
                mmdb_map(&[("names", mmdb_map(&[("en", mmdb_str("Frankfurt"))]))]),
            ),
            (
                "location",
                mmdb_map(&[
                    ("latitude", mmdb_double(50.1109)),
                    ("longitude", mmdb_double(8.6821)),
                ]),
            ),
        ]);
        let asn_record = mmdb_map(&[
            ("autonomous_system_number", mmdb_u32(20473)),
            ("autonomous_system_organization", mmdb_str("Vultr")),
        ]);
        let city_path = dir.path().join("city.mmdb");
        let asn_path = dir.path().join("asn.mmdb");
        std::fs::write(
            &city_path,
            build_single_record_mmdb("GeoIP2-City", &city_record),
        )
        .unwrap();
        std::fs::write(
            &asn_path,
            build_single_record_mmdb("GeoLite2-ASN", &asn_record),
        )
        .unwrap();

        let mut mmdb_cfg = CrawlerConfig::for_network(DcrNetwork::Mainnet);
        mmdb_cfg.geo_city_mmdb = Some(city_path);
        mmdb_cfg.geo_asn_mmdb = Some(asn_path);
        let (_crawler, snap) = NetworkCrawler::new(mmdb_cfg, Arc::clone(&store)).unwrap();
        let hydrated = snap.load();
        assert_eq!(
            hydrated.nodes[0].country_code, "DE",
            "hydrate_snapshot_from_store must resolve configured .mmdb files on startup"
        );
        assert_eq!(hydrated.nodes[0].country_name, "Germany");
        assert_eq!(hydrated.nodes[0].city, "Frankfurt");
        assert_eq!(hydrated.nodes[0].asn, "AS20473 Vultr");
        assert_eq!(hydrated.summary.countries.len(), 1);
        assert_eq!(hydrated.summary.asns.len(), 1);

        // 2. When `skip_geo = true`, startup hydration must omit cached `geo_cache` entries too.
        store
            .put_geo_batch(&[(
                "95.179.153.189".into(),
                GeoRecord {
                    country_code: "US".into(),
                    country_name: "United States".into(),
                    city: "New York".into(),
                    lat: 40.7,
                    lon: -74.0,
                    asn: "AS64512 Example".into(),
                    fetched_at: now,
                },
            )])
            .unwrap();
        let mut skip_cfg = CrawlerConfig::for_network(DcrNetwork::Mainnet);
        skip_cfg.skip_geo = true;
        let (_crawler2, snap2) = NetworkCrawler::new(skip_cfg, Arc::clone(&store)).unwrap();
        let hydrated2 = snap2.load();
        assert_eq!(
            hydrated2.nodes[0].country_code, "",
            "hydrate_snapshot_from_store must omit geolocation when skip_geo is true"
        );
        assert_eq!(hydrated2.summary.countries.len(), 0);
    }
}
