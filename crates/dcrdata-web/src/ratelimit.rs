//! Lightweight, bounded per-IP token-bucket rate limiter middleware for Axum.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, Response, StatusCode, header};
use axum::middleware::Next;

/// Maximum distinct client buckets tracked in memory.
const MAX_TRACKED_IPS: usize = 32_768;

/// Idle duration after which a bucket is eligible for pruning.
const STALE_BUCKET_SECS: u64 = 120;

/// Minimum interval between full-table stale-bucket pruning sweeps.
const PRUNE_INTERVAL_SECS: u64 = 10;

/// Rate-limit configuration for HTTP, API, and broadcast endpoints.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// Sustained requests/second for standard HTML & static routes.
    pub web_rps: f64,
    /// Burst capacity for standard routes.
    pub web_burst: f64,
    /// Sustained requests/second for `/api/v1/*`.
    pub api_rps: f64,
    /// Burst capacity for API routes.
    pub api_burst: f64,
    /// Sustained requests/second for `/download/*` CSV exports.
    pub download_rps: f64,
    /// Burst capacity for `/download/*` CSV exports.
    pub download_burst: f64,
    /// Maximum concurrent `/download/*` CSV exports across all clients.
    pub max_concurrent_downloads: usize,
    /// Sustained requests/second for `POST /api/v1/tools/broadcast`.
    pub broadcast_rps: f64,
    /// Burst capacity for broadcast requests.
    pub broadcast_burst: f64,
    /// Whether to trust `X-Real-IP` / `X-Forwarded-For` from a reverse proxy (e.g. Caddy).
    pub trust_proxy: bool,
    /// Maximum concurrent active `/ws` WebSocket connections.
    pub max_ws_connections: usize,
    /// Maximum concurrent active `/ws` WebSocket connections per normalized client IP (`/64` for IPv6).
    pub max_ws_per_ip: usize,
    /// Per-frame write timeout for `/ws` WebSocket sends.
    pub ws_send_timeout: Duration,
    /// Interval between server-initiated WebSocket `Ping` keepalive frames on `/ws`.
    pub ws_ping_interval: Duration,
    /// Session idle timeout for `/ws/p2p` clients that send no binary Decred P2P frames.
    pub p2p_ws_idle_timeout: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            web_rps: 25.0,
            web_burst: 80.0,
            api_rps: 50.0,
            api_burst: 250.0,
            download_rps: 0.5,
            download_burst: 2.0,
            max_concurrent_downloads: 4,
            broadcast_rps: 0.5,
            broadcast_burst: 3.0,
            trust_proxy: false,
            max_ws_connections: 1_024,
            max_ws_per_ip: 16,
            ws_send_timeout: Duration::from_secs(10),
            ws_ping_interval: Duration::from_secs(30),
            p2p_ws_idle_timeout: crate::spv::DEFAULT_P2P_WS_IDLE_TIMEOUT,
        }
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
    last_seq: u64,
}

struct BucketTable {
    buckets: HashMap<(IpAddr, u8), Bucket>,
    by_lru: BTreeSet<(u64, (IpAddr, u8))>,
    seq: u64,
    last_prune: Instant,
}

impl BucketTable {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn prune_stale(&mut self, now: Instant) {
        let by_lru = &mut self.by_lru;
        self.buckets.retain(|k, b| {
            let keep = now.duration_since(b.last_refill).as_secs() < STALE_BUCKET_SECS;
            if !keep {
                by_lru.remove(&(b.last_seq, *k));
            }
            keep
        });
        self.last_prune = now;
    }

    fn evict_lru_until_capacity(&mut self) {
        while self.buckets.len() >= MAX_TRACKED_IPS {
            let Some((_, oldest_key)) = self.by_lru.pop_first() else {
                break;
            };
            self.buckets.remove(&oldest_key);
        }
    }
}

/// Shared per-IP token-bucket limiter state.
#[derive(Clone)]
pub struct RateLimiter {
    cfg: RateLimitConfig,
    table: Arc<Mutex<BucketTable>>,
}

impl RateLimiter {
    /// Creates a new [`RateLimiter`].
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            table: Arc::new(Mutex::new(BucketTable {
                buckets: HashMap::new(),
                by_lru: BTreeSet::new(),
                seq: 0,
                last_prune: Instant::now(),
            })),
        }
    }

    fn allow(&self, ip: IpAddr, tier: u8, rps: f64, burst: f64) -> bool {
        if !rps.is_finite() || rps < 0.0 || !burst.is_finite() || burst < 1.0 {
            return false;
        }
        let Ok(mut table) = self.table.lock() else {
            return true;
        };
        let now = Instant::now();
        let key = (normalize_ip(ip), tier);

        if table.buckets.len() >= MAX_TRACKED_IPS
            && now.duration_since(table.last_prune).as_secs() >= PRUNE_INTERVAL_SECS
        {
            table.prune_stale(now);
        }

        if table.buckets.contains_key(&key) {
            let new_seq = table.next_seq();
            let old_seq = {
                let entry = table.buckets.get_mut(&key).expect("checked present");
                let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
                entry.tokens = (entry.tokens + elapsed * rps).min(burst);
                entry.last_refill = now;
                let prev = entry.last_seq;
                entry.last_seq = new_seq;
                prev
            };
            table.by_lru.remove(&(old_seq, key));
            table.by_lru.insert((new_seq, key));
            let entry = table.buckets.get_mut(&key).expect("checked present");
            if entry.tokens >= 1.0 {
                entry.tokens -= 1.0;
                return true;
            }
            return false;
        }

        if table.buckets.len() >= MAX_TRACKED_IPS {
            table.evict_lru_until_capacity();
        }

        let seq = table.next_seq();
        let mut bucket = Bucket {
            tokens: burst,
            last_refill: now,
            last_seq: seq,
        };
        let allowed = if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        };
        table.buckets.insert(key, bucket);
        table.by_lru.insert((seq, key));
        allowed
    }

    fn client_ip(&self, req: &Request<Body>) -> IpAddr {
        client_ip_from_parts(
            req.headers(),
            req.extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0),
            self.cfg.trust_proxy,
        )
    }
}

pub(crate) fn client_ip_from_parts(
    headers: &axum::http::HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_proxy: bool,
) -> IpAddr {
    if trust_proxy {
        if let Some(ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return ip;
        }
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return ip;
        }
    }
    peer_addr.map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |sa| sa.ip())
}

/// Axum middleware enforcing tiered per-IP token-bucket rate limits.
pub async fn rate_limit_middleware(
    axum::extract::State(limiter): axum::extract::State<RateLimiter>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    let path = req.uri().path();
    let ip = limiter.client_ip(&req);

    let (tier, rps, burst) = if path == "/api/v1/tools/broadcast" || path == "/insight/api/tx/send"
    {
        (2u8, limiter.cfg.broadcast_rps, limiter.cfg.broadcast_burst)
    } else if path.starts_with("/download/") {
        (3u8, limiter.cfg.download_rps, limiter.cfg.download_burst)
    } else if path.starts_with("/api/") || path.starts_with("/insight/api/") {
        (1u8, limiter.cfg.api_rps, limiter.cfg.api_burst)
    } else {
        (0u8, limiter.cfg.web_rps, limiter.cfg.web_burst)
    };

    if !limiter.allow(ip, tier, rps, burst) {
        return Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(header::RETRY_AFTER, HeaderValue::from_static("2"))
            .body(Body::from("rate limit exceeded"))
            .expect("valid 429 response");
    }

    next.run(req).await
}

/// Collapses IPv6 clients to their `/64` subnet prefix and unwraps IPv4-mapped IPv6
/// addresses so a single IPv6 allocation cannot create unbounded rate-limit buckets.
pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let prefix = u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
                IpAddr::V6(Ipv6Addr::from(prefix))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn rate_limiter_bounds_tracked_buckets_and_groups_ipv6_slash_64() {
        let limiter = RateLimiter::new(RateLimitConfig::default());
        for i in 0..MAX_TRACKED_IPS {
            let ip = IpAddr::V4(Ipv4Addr::from((i as u32) + 1));
            assert!(limiter.allow(ip, 0, 25.0, 80.0));
        }
        // Touch the first IP so it moves to the MRU end and survives eviction.
        let hot_ip = IpAddr::V4(Ipv4Addr::from(1));
        assert!(limiter.allow(hot_ip, 0, 25.0, 80.0));

        // New distinct client IPs must be admitted via LRU eviction rather than locked out.
        for i in MAX_TRACKED_IPS..(MAX_TRACKED_IPS + 256) {
            let ip = IpAddr::V4(Ipv4Addr::from((i as u32) + 1));
            assert!(limiter.allow(ip, 0, 25.0, 80.0));
        }
        let table = limiter.table.lock().unwrap();
        assert_eq!(table.buckets.len(), MAX_TRACKED_IPS);
        assert_eq!(table.by_lru.len(), MAX_TRACKED_IPS);
        assert!(
            table.buckets.contains_key(&(hot_ip, 0)),
            "recently active IP must survive LRU eviction"
        );
        assert!(
            !table
                .buckets
                .contains_key(&(IpAddr::V4(Ipv4Addr::from(2)), 0)),
            "least-recently-used IP must be evicted first"
        );
        drop(table);

        let v6_limiter = RateLimiter::new(RateLimitConfig {
            web_rps: 0.0,
            web_burst: 1.0,
            ..RateLimitConfig::default()
        });
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, 2));
        assert!(v6_limiter.allow(a, 0, 0.0, 1.0));
        assert!(!v6_limiter.allow(b, 0, 0.0, 1.0));
    }
}
