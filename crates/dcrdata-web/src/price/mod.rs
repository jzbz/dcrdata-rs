//! Background DCR/USD and DCR/BTC exchange-rate oracle with lock-free `ArcSwap`
//! caching, per-source backoff, and UI formatting helpers.

pub mod aggregate;
pub mod sources;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dcrdata_sync::LiveEvent;
use reqwest::Client;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

pub use aggregate::{
    ApiPriceResponse, CompatBaseState, CompatExchangeRates, MarketPair, PairQuote, PriceAggregator,
    PricePairs, PriceSnapshot, PriceSource, parse_price_sources,
};
pub use sources::{DEFAULT_DCRDEX_URL, FetchError, SourceUrls};

/// Minimum allowed background polling interval (`15 seconds`).
pub const MIN_PRICE_POLL_INTERVAL_SECS: u64 = 15;
/// Default background polling interval (`60 seconds`).
pub const DEFAULT_PRICE_POLL_INTERVAL_SECS: u64 = 60;
/// Maximum exponential backoff applied to a failing/rate-limited source (`15 minutes`).
const MAX_SOURCE_BACKOFF_SECS: u64 = 15 * 60;

/// Configuration for [`PriceService`].
#[derive(Debug, Clone)]
pub struct PriceConfig {
    /// Enabled third-party exchange/index sources (strictly controls contacted domains).
    pub sources: Vec<PriceSource>,
    /// Polling interval between background refresh cycles.
    pub poll_interval: Duration,
    /// Age threshold after which a cached quote is marked `stale: true`.
    pub stale_after: Duration,
    /// Per-source endpoint URLs.
    pub urls: SourceUrls,
    /// Require HTTPS for all outbound requests (`true` in production; `false` only in mock tests).
    pub https_only: bool,
}

impl Default for PriceConfig {
    fn default() -> Self {
        let poll_interval = Duration::from_secs(DEFAULT_PRICE_POLL_INTERVAL_SECS);
        Self {
            sources: PriceSource::DEFAULT_SOURCES.to_vec(),
            poll_interval,
            stale_after: Duration::from_secs(300),
            urls: SourceUrls::default(),
            https_only: true,
        }
    }
}

impl PriceConfig {
    /// Validates a user-supplied `--dcrdex-url` override (must be HTTPS with a non-empty host).
    pub fn validate_dcrdex_url(url: &str) -> Result<String, String> {
        let trimmed = url.trim();
        let parsed = reqwest::Url::parse(trimmed)
            .map_err(|e| format!("invalid --dcrdex-url {trimmed:?}: {e}"))?;
        if parsed.scheme() != "https" {
            return Err(format!("--dcrdex-url must use https:// (got {trimmed:?})"));
        }
        if parsed.host_str().is_none() {
            return Err(format!(
                "--dcrdex-url must include a host (got {trimmed:?})"
            ));
        }
        Ok(trimmed.to_string())
    }
}

#[derive(Debug, Default)]
struct BackoffState {
    consecutive_failures: u32,
    next_attempt_at: Option<Instant>,
}

impl BackoffState {
    fn should_skip(&self, now: Instant) -> bool {
        self.next_attempt_at.is_some_and(|t| now < t)
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.next_attempt_at = None;
    }

    fn record_failure(&mut self, err: &FetchError, now: Instant, base_interval: Duration) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = match err {
            FetchError::RateLimited {
                retry_after: Some(d),
            } => (*d).min(Duration::from_secs(MAX_SOURCE_BACKOFF_SECS)),
            FetchError::GeoBlocked => Duration::from_secs(MAX_SOURCE_BACKOFF_SECS),
            _ => {
                // Back off only after 2 consecutive failures so single blips retry next cycle.
                if self.consecutive_failures <= 1 {
                    return;
                }
                let shift = (self.consecutive_failures - 1).min(5);
                let secs = base_interval
                    .as_secs()
                    .max(15)
                    .saturating_mul(1u64 << shift)
                    .min(MAX_SOURCE_BACKOFF_SECS);
                Duration::from_secs(secs)
            }
        };
        self.next_attempt_at = Some(now + delay);
    }
}

/// Background price oracle polling configured exchanges and publishing immutable
/// [`PriceSnapshot`]s via [`ArcSwap`].
pub struct PriceService {
    cfg: PriceConfig,
    client: Client,
    snapshot: Arc<ArcSwap<PriceSnapshot>>,
    aggregator: PriceAggregator,
    backoffs: HashMap<PriceSource, BackoffState>,
    events_tx: Option<broadcast::Sender<LiveEvent>>,
}

impl PriceService {
    /// Creates a new [`PriceService`] and returns `(service, shared_snapshot)`.
    pub fn new(cfg: PriceConfig) -> Result<(Self, Arc<ArcSwap<PriceSnapshot>>), String> {
        let client = sources::build_http_client(cfg.https_only)?;
        let dcr_btc_direct = cfg.sources.iter().any(|s| s.provides_direct_dcr_btc());
        let snapshot = Arc::new(ArcSwap::from_pointee(PriceSnapshot::default()));
        let svc = Self {
            cfg,
            client,
            snapshot: Arc::clone(&snapshot),
            aggregator: PriceAggregator::new(dcr_btc_direct),
            backoffs: HashMap::new(),
            events_tx: None,
        };
        Ok((svc, snapshot))
    }

    /// Attaches the `/ws` live event broadcast channel so price updates emit `price` frames.
    #[must_use]
    pub fn with_events(mut self, events_tx: broadcast::Sender<LiveEvent>) -> Self {
        self.events_tx = Some(events_tx);
        self
    }

    /// Runs a single concurrent refresh cycle across all configured (non-backed-off) sources,
    /// updates the shared [`ArcSwap<PriceSnapshot>`], and returns the resulting snapshot.
    pub async fn fetch_once(&mut self) -> PriceSnapshot {
        let now_instant = Instant::now();
        let now_unix = unix_now();
        let mut set: JoinSet<(PriceSource, Result<sources::SourceFetchOutput, FetchError>)> =
            JoinSet::new();

        for &source in &self.cfg.sources {
            if self
                .backoffs
                .get(&source)
                .is_some_and(|b| b.should_skip(now_instant))
            {
                debug!("skipping backed-off price source {source}");
                continue;
            }
            let client = self.client.clone();
            let urls = self.cfg.urls.clone();
            set.spawn(async move {
                let res = sources::fetch_source(&client, source, &urls, now_unix).await;
                (source, res)
            });
        }

        let mut markets = Vec::new();
        let mut indices = Vec::new();
        let mut ok_count = 0usize;
        let mut err_count = 0usize;

        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((source, Ok(out))) => {
                    ok_count += 1;
                    self.backoffs.entry(source).or_default().record_success();
                    markets.extend(out.markets);
                    indices.extend(out.indices);
                }
                Ok((source, Err(err))) => {
                    err_count += 1;
                    let entry = self.backoffs.entry(source).or_default();
                    entry.record_failure(&err, now_instant, self.cfg.poll_interval);
                    if entry.consecutive_failures <= 2
                        || entry.consecutive_failures.is_multiple_of(10)
                    {
                        warn!("price fetch failed for {source}: {err}");
                    } else {
                        debug!("price fetch failed for {source}: {err}");
                    }
                }
                Err(join_err) => {
                    err_count += 1;
                    warn!("price fetch task panicked: {join_err}");
                }
            }
        }

        let prev = self.snapshot.load();
        let snap =
            self.aggregator
                .update(&markets, &indices, now_unix, self.cfg.stale_after.as_secs());
        self.snapshot.store(Arc::new(snap.clone()));

        if snap.has_data() {
            let changed = prev.dcr_usd_price() != snap.dcr_usd_price()
                || prev.dcr_btc_price() != snap.dcr_btc_price()
                || prev.is_stale() != snap.is_stale();
            if changed {
                debug!(
                    "price updated: dcr_usd={:?} dcr_btc={:?} stale={} (ok={ok_count}, err={err_count})",
                    snap.dcr_usd_price(),
                    snap.dcr_btc_price(),
                    snap.is_stale()
                );
                if let Some(tx) = &self.events_tx {
                    let _ = tx.send(LiveEvent::Price {
                        dcr_usd: snap.dcr_usd_price(),
                        dcr_btc: snap.dcr_btc_price(),
                        btc_usd: snap.btc_usd.as_ref().map(|q| q.price),
                        updated_at: snap.updated_at(),
                        stale: snap.is_stale(),
                    });
                }
            }
        } else if err_count > 0 {
            warn!("no price data available yet after initial fetch (errors={err_count})");
        }

        snap
    }

    /// Runs the background refresh loop until `shutdown` signals `true`.
    pub async fn run_forever(mut self, mut shutdown: watch::Receiver<bool>) {
        let src_list: Vec<&str> = self.cfg.sources.iter().map(|s| s.as_str()).collect();
        info!(
            "starting price feed (interval={}s, sources={})",
            self.cfg.poll_interval.as_secs(),
            src_list.join(",")
        );

        // Immediate initial fetch (cancellable on early shutdown).
        tokio::select! {
            _ = self.fetch_once() => {}
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }

        let mut ticker = tokio::time::interval(self.cfg.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate tick since we already ran the startup fetch above.
        ticker.tick().await;

        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = self.fetch_once() => {}
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ── UI Display Formatting Helpers ────────────────────────────────────────────

/// Formats a USD unit price (e.g. `"$7.73"`, `"$0.0412"`, `"$49,788"`).
#[must_use]
pub fn fmt_usd_price(usd: f64) -> String {
    if !usd.is_finite() || usd < 0.0 {
        return "—".to_string();
    }
    if usd >= 10_000.0 {
        format!("${}", crate::state::fmt_float(usd, 0))
    } else if usd >= 1.0 {
        format!("${}", crate::state::fmt_float(usd, 2))
    } else {
        format!("${usd:.4}")
    }
}

/// Formats a DCR amount (in atoms) converted to USD, using compact `M`/`B` suffixes for
/// large multi-million network totals (Market Cap, Treasury) and exact cents below `$1M`.
#[allow(clippy::cast_precision_loss)]
#[must_use]
pub fn fmt_atoms_usd(atoms: u64, dcr_usd: f64) -> String {
    if !dcr_usd.is_finite() || dcr_usd <= 0.0 {
        return "—".to_string();
    }
    let val = (atoms as f64 / 1e8) * dcr_usd;
    fmt_usd_value(val)
}

/// Formats a USD value (compact `B`/`M` above `$1M`, two decimals below `$1M`).
#[must_use]
pub fn fmt_usd_value(val: f64) -> String {
    if !val.is_finite() || val < 0.0 {
        return "—".to_string();
    }
    if val >= 1_000_000_000.0 {
        format!("${:.2}B", val / 1_000_000_000.0)
    } else if val >= 1_000_000.0 {
        format!("${:.2}M", val / 1_000_000.0)
    } else if val >= 1_000.0 {
        format!("${}", crate::state::fmt_float(val, 2))
    } else if val >= 0.01 || val == 0.0 {
        format!("${val:.2}")
    } else {
        format!("${val:.4}")
    }
}

/// Formats a `DCR/BTC` rate (e.g. `"0.00015470"`).
#[must_use]
pub fn fmt_btc_rate(dcr_btc: f64) -> String {
    if !dcr_btc.is_finite() || dcr_btc <= 0.0 {
        return "—".to_string();
    }
    format!("{dcr_btc:.8}")
}

/// Formats a DCR amount (in atoms) converted to BTC (e.g. `"0.0278 BTC"`).
#[allow(clippy::cast_precision_loss)]
#[must_use]
pub fn fmt_atoms_btc(atoms: u64, dcr_btc: f64) -> String {
    if !dcr_btc.is_finite() || dcr_btc <= 0.0 {
        return "—".to_string();
    }
    let btc = (atoms as f64 / 1e8) * dcr_btc;
    if btc >= 100.0 {
        format!("{} BTC", crate::state::fmt_float(btc, 2))
    } else if btc >= 1.0 {
        format!("{} BTC", crate::state::fmt_float(btc, 4))
    } else {
        format!("{btc:.6} BTC")
    }
}
