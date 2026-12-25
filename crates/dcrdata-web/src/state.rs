//! Shared web server state and formatting/SVG helpers for `dcrdata-rs`.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, RwLock};

use arc_swap::ArcSwap;
use axum::body::Bytes;
use dcrdata_crawler::NetworkSnapshot;
use dcrdata_db::{AddrKey, ChainStore, DcrNetwork, ScriptKind, TxKind};
use dcrdata_sync::{LiveEvent, Mempool, SyncStatus, TxBroadcaster};
use dcroxide_chainhash::Hash;
use dcroxide_wire::{MsgTx, TxSerializeType};
use tokio::sync::{broadcast, watch};

use crate::price::{PriceSnapshot, fmt_btc_rate, fmt_usd_price};

/// Maximum accepted raw transaction size in bytes (4 MiB).
pub const MAX_RAW_TX_BYTES: usize = 4 * 1024 * 1024;

/// Validation error returned when decoding user-supplied raw transaction hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawTxDecodeError {
    /// Hex payload is empty or whitespace-only.
    Empty,
    /// Hex payload exceeds `MAX_RAW_TX_BYTES` (checked before decoding).
    TooLarge,
    /// Input is not valid hexadecimal.
    InvalidHex(String),
    /// Decoded bytes are not a valid Decred transaction.
    InvalidTx(String),
    /// Extra trailing bytes follow the decoded transaction.
    TrailingBytes,
    /// Transaction did not use full serialization (`prefix + witness`).
    NotFullSerialization,
}

impl std::fmt::Display for RawTxDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "empty rawtx hex"),
            Self::TooLarge => write!(f, "raw transaction exceeds 4 MiB limit"),
            Self::InvalidHex(e) => write!(f, "invalid hex: {e}"),
            Self::InvalidTx(e) => write!(f, "invalid Decred transaction: {e}"),
            Self::TrailingBytes => write!(f, "trailing bytes after transaction"),
            Self::NotFullSerialization => {
                write!(
                    f,
                    "transaction must use full serialization (prefix + witness)"
                )
            }
        }
    }
}

/// Validates hex length pre-allocation, decodes a raw Decred transaction, and rejects
/// trailing bytes (and non-`Full` serializations when `require_full` is `true`).
pub fn decode_raw_tx_hex(
    raw_hex: &str,
    require_full: bool,
) -> Result<(MsgTx, Vec<u8>), RawTxDecodeError> {
    let trimmed = raw_hex.trim();
    if trimmed.is_empty() {
        return Err(RawTxDecodeError::Empty);
    }
    if trimmed.len() > MAX_RAW_TX_BYTES * 2 {
        return Err(RawTxDecodeError::TooLarge);
    }
    let bytes = hex::decode(trimmed).map_err(|e| RawTxDecodeError::InvalidHex(e.to_string()))?;
    if bytes.len() > MAX_RAW_TX_BYTES {
        return Err(RawTxDecodeError::TooLarge);
    }
    let (tx, consumed) =
        MsgTx::from_bytes(&bytes).map_err(|e| RawTxDecodeError::InvalidTx(e.to_string()))?;
    if consumed != bytes.len() {
        return Err(RawTxDecodeError::TrailingBytes);
    }
    if require_full && tx.ser_type != TxSerializeType::Full {
        return Err(RawTxDecodeError::NotFullSerialization);
    }
    Ok((tx, bytes))
}

/// Shared state injected into all Axum route handlers.
#[derive(Clone)]
pub struct AppState {
    /// Embedded `chain.redb` + LZ4 block store.
    pub store: Arc<ChainStore>,
    /// Lock-free sync status snapshot.
    pub sync_status: Arc<ArcSwap<SyncStatus>>,
    /// Lock-free live mempool.
    pub mempool: Arc<Mempool>,
    /// Raw transaction P2P broadcaster.
    pub broadcaster: Arc<TxBroadcaster>,
    /// Lock-free network map snapshot.
    pub crawler_snap: Arc<ArcSwap<NetworkSnapshot>>,
    /// Lock-free DCR/USD and DCR/BTC exchange-rate snapshot (`None` when disabled).
    pub price: Option<Arc<ArcSwap<PriceSnapshot>>>,
    /// Broadcast channel pushing real-time events to `/ws` subscribers.
    pub events_tx: broadcast::Sender<LiveEvent>,
    /// Process shutdown signal used to close long-lived `/ws` streams promptly.
    pub shutdown: watch::Receiver<bool>,
    /// Configured Decred network.
    pub network: DcrNetwork,
}

/// Shared layout chrome data embedded into every Askama page template.
#[derive(Debug, Clone)]
pub struct Chrome {
    /// Page `<title>` prefix.
    pub title: String,
    /// Active sidebar navigation key (`dashboard`, `blocks`, `mempool`, `staking`, `privacy`, `treasury`, `governance`, `map`, `nodes`, `charts`, `tools`, `api`).
    pub active_nav: &'static str,
    /// Network label (`Mainnet`, `Testnet3`, `Simnet`, `Regnet`).
    pub net_name: &'static str,
    /// Whether IBD/catch-up syncing is active.
    pub syncing: bool,
    /// Current indexed block height (formatted with commas).
    pub tip_height: String,
    /// Current header tip height (formatted with commas).
    pub header_height: String,
    /// Reachable network peers count.
    pub peer_count: usize,
    /// Versioned CSS URL.
    pub css_url: String,
    /// Versioned early theme-bootstrap JS URL.
    pub theme_js_url: String,
    /// Versioned JS URL.
    pub js_url: String,
    /// Versioned worldmap JS URL.
    pub map_js_url: String,
    /// Versioned Decred SVG mark URL.
    pub logo_url: String,
    /// Absolute versioned Open Graph card PNG URL.
    pub og_image_url: String,
    /// Binary version string.
    pub version: &'static str,
    /// Formatted DCR/USD price for the sidebar status card (when enabled & available).
    pub dcr_usd: Option<String>,
    /// Formatted DCR/BTC rate for the sidebar status card (when enabled & available).
    pub dcr_btc: Option<String>,
    /// Whether the displayed sidebar price is stale.
    pub price_stale: bool,
}

impl AppState {
    /// Loads the latest cached [`PriceSnapshot`] if the price feed is enabled and has data.
    #[must_use]
    pub fn live_price(&self) -> Option<Arc<PriceSnapshot>> {
        let snap = self.price.as_ref()?.load_full();
        snap.has_data().then_some(snap)
    }

    /// Builds [`Chrome`] for the given page title and active nav section.
    pub fn chrome(&self, title: impl Into<String>, active_nav: &'static str) -> Chrome {
        let sync = self.sync_status.load();
        let net = self.crawler_snap.load();
        let price = self.live_price();
        let dcr_usd = price
            .as_deref()
            .and_then(PriceSnapshot::dcr_usd_price)
            .map(fmt_usd_price);
        let dcr_btc = price
            .as_deref()
            .and_then(PriceSnapshot::dcr_btc_price)
            .map(fmt_btc_rate);
        let price_stale = price.as_deref().is_some_and(PriceSnapshot::is_stale);
        let net_name = match self.network {
            DcrNetwork::Mainnet => "Mainnet",
            DcrNetwork::Testnet3 => "Testnet3",
            DcrNetwork::Simnet => "Simnet",
            DcrNetwork::Regnet => "Regnet",
        };
        Chrome {
            title: title.into(),
            active_nav,
            net_name,
            syncing: sync.syncing,
            tip_height: fmt_int(u64::from(sync.indexed_height)),
            header_height: fmt_int(u64::from(sync.header_height)),
            peer_count: net.summary.total_reachable,
            css_url: crate::assets::asset_url("css/main.css"),
            theme_js_url: crate::assets::asset_url("js/theme.js"),
            js_url: crate::assets::asset_url("js/app.js"),
            map_js_url: crate::assets::asset_url("js/worldmap.js"),
            logo_url: crate::assets::asset_url("images/dcr.svg"),
            og_image_url: format!(
                "https://data.dcr.pw{}",
                crate::assets::asset_url("images/og-card.png")
            ),
            version: env!("APP_BUILD_VERSION"),
            dcr_usd,
            dcr_btc,
            price_stale,
        }
    }
}

/// Escapes already-serialized JSON so it is safe to embed inside an HTML
/// `<script type="application/json">` tag without an extra serialization pass.
pub fn escape_json_for_html_script(raw: String) -> String {
    if !raw.bytes().any(|b| matches!(b, b'&' | b'<' | b'>' | 0xe2)) {
        return raw;
    }
    let mut out = String::with_capacity(raw.len() + 64);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("\\u0026"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

struct CachedMapPayloads {
    snapshot: Arc<NetworkSnapshot>,
    nodes_html_json: Arc<str>,
    api_nodes_json: Bytes,
    api_summary_json: Bytes,
}

struct CachedApiDocsExamples {
    indexed_height: Option<u32>,
    indexed_hash: [u8; 32],
    network: DcrNetwork,
    example_height: String,
    example_txid: String,
    example_address: String,
}

/// Cache slot paired with a per-slot miss coalescing mutex so concurrent readers
/// on a generation bump do not stampede into duplicate DB scans or JSON encodes.
struct CoalescedSlot<T> {
    value: RwLock<Option<T>>,
    build_lock: Mutex<()>,
}

impl<T> Default for CoalescedSlot<T> {
    fn default() -> Self {
        Self {
            value: RwLock::new(None),
            build_lock: Mutex::new(()),
        }
    }
}

#[derive(Default)]
struct WebCachesInner {
    map_cache: CoalescedSlot<CachedMapPayloads>,
    mempool_api: CoalescedSlot<(u64, Bytes)>,
    agendas_api: CoalescedSlot<(u64, Bytes)>,
    charts_api: CoalescedSlot<(u64, Bytes)>,
    api_docs_examples: CoalescedSlot<CachedApiDocsExamples>,
}

/// Router-scoped response caches invalidated by [`ChainStore::write_generation`],
/// [`Mempool::generation`], and `Arc::ptr_eq` on immutable [`NetworkSnapshot`] instances.
#[derive(Clone, Default)]
pub struct WebCaches(Arc<WebCachesInner>);

impl WebCaches {
    /// Fast-path lookup for cached map JSON payloads matching `snap` by pointer identity.
    pub fn try_map_payloads_cached(
        &self,
        snap: &Arc<NetworkSnapshot>,
    ) -> Option<(Arc<str>, Bytes, Bytes)> {
        let guard = self.0.map_cache.value.read().ok()?;
        let entry = guard.as_ref()?;
        if Arc::ptr_eq(&entry.snapshot, snap) {
            Some((
                Arc::clone(&entry.nodes_html_json),
                entry.api_nodes_json.clone(),
                entry.api_summary_json.clone(),
            ))
        } else {
            None
        }
    }

    fn map_payloads(&self, snap: &Arc<NetworkSnapshot>) -> (Arc<str>, Bytes, Bytes) {
        if let Some(hit) = self.try_map_payloads_cached(snap) {
            return hit;
        }
        let _build = self
            .0
            .map_cache
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hit) = self.try_map_payloads_cached(snap) {
            return hit;
        }
        let raw_nodes = serde_json::to_string(&snap.nodes).unwrap_or_else(|_| "[]".to_string());
        let api_nodes_json = Bytes::copy_from_slice(raw_nodes.as_bytes());
        let nodes_html_json: Arc<str> = Arc::from(escape_json_for_html_script(raw_nodes));
        let api_summary_json =
            Bytes::from(serde_json::to_vec(&snap.summary).unwrap_or_else(|_| b"{}".to_vec()));
        if let Ok(mut guard) = self.0.map_cache.value.write() {
            *guard = Some(CachedMapPayloads {
                snapshot: Arc::clone(snap),
                nodes_html_json: Arc::clone(&nodes_html_json),
                api_nodes_json: api_nodes_json.clone(),
                api_summary_json: api_summary_json.clone(),
            });
        }
        (nodes_html_json, api_nodes_json, api_summary_json)
    }

    /// Returns cached HTML-escaped nodes JSON for `/map`, keyed by `Arc::ptr_eq(snap)`.
    pub fn map_nodes_html_json(&self, snap: &Arc<NetworkSnapshot>) -> Arc<str> {
        self.map_payloads(snap).0
    }

    /// Returns cached `/api/v1/map/nodes` JSON bytes, keyed by `Arc::ptr_eq(snap)`.
    pub fn map_nodes_api_json(&self, snap: &Arc<NetworkSnapshot>) -> Bytes {
        self.map_payloads(snap).1
    }

    /// Returns cached `/api/v1/map/summary` JSON bytes, keyed by `Arc::ptr_eq(snap)`.
    pub fn map_summary_api_json(&self, snap: &Arc<NetworkSnapshot>) -> Bytes {
        self.map_payloads(snap).2
    }

    /// Fast-path lookup for cached `/api/v1/mempool` JSON bytes for `mempool_gen`.
    pub fn try_mempool_api_json_cached(&self, mempool_gen: u64) -> Option<Bytes> {
        let guard = self.0.mempool_api.value.read().ok()?;
        let (cached_gen, bytes) = (*guard).as_ref()?;
        (*cached_gen == mempool_gen).then(|| bytes.clone())
    }

    /// Returns cached `/api/v1/mempool` JSON bytes for `mempool.generation()`.
    pub fn mempool_api_json(&self, mempool: &Mempool) -> Bytes {
        let gen_before = mempool.generation();
        if let Some(hit) = self.try_mempool_api_json_cached(gen_before) {
            return hit;
        }
        let _build = self
            .0
            .mempool_api
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_before = mempool.generation();
        if let Some(hit) = self.try_mempool_api_json_cached(gen_before) {
            return hit;
        }
        let snap = mempool.snapshot();
        let bytes = Bytes::from(serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec()));
        if mempool.generation() == gen_before
            && let Ok(mut guard) = self.0.mempool_api.value.write()
        {
            *guard = Some((gen_before, bytes.clone()));
        }
        bytes
    }

    /// Returns cached `/api/v1/agendas` JSON bytes for `store.write_generation()`.
    pub fn agendas_api_json(&self, store: &ChainStore) -> Bytes {
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.agendas_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let _build = self
            .0
            .agendas_api
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.agendas_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let list = store.agenda_summaries().unwrap_or_default();
        let bytes = Bytes::from(serde_json::to_vec(&list).unwrap_or_else(|_| b"[]".to_vec()));
        if store.write_generation() == gen_before
            && let Ok(mut guard) = self.0.agendas_api.value.write()
        {
            *guard = Some((gen_before, bytes.clone()));
        }
        bytes
    }

    /// Returns cached `/api/v1/charts` JSON bytes for `store.write_generation()`.
    pub fn charts_api_json(&self, store: &ChainStore) -> Bytes {
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.charts_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let _build = self
            .0
            .charts_api
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.charts_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let daily = store.list_daily_stats_arc().unwrap_or_default();
        let bytes = Bytes::from(serde_json::to_vec(&*daily).unwrap_or_else(|_| b"[]".to_vec()));
        if store.write_generation() == gen_before
            && let Ok(mut guard) = self.0.charts_api.value.write()
        {
            *guard = Some((gen_before, bytes.clone()));
        }
        bytes
    }

    /// Returns cached `(example_height, example_txid, example_address)` for `/api`, keyed by
    /// the current indexed tip `(height, hash)`.
    pub fn api_docs_examples(
        &self,
        store: &ChainStore,
        network: DcrNetwork,
    ) -> (String, String, String) {
        let summary = store.chain_summary().unwrap_or_default();
        if let Ok(guard) = self.0.api_docs_examples.value.read()
            && let Some(ref entry) = *guard
            && entry.indexed_height == summary.indexed_height
            && entry.indexed_hash == summary.indexed_hash
            && entry.network == network
        {
            return (
                entry.example_height.clone(),
                entry.example_txid.clone(),
                entry.example_address.clone(),
            );
        }
        let _build = self
            .0
            .api_docs_examples
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let summary = store.chain_summary().unwrap_or_default();
        if let Ok(guard) = self.0.api_docs_examples.value.read()
            && let Some(ref entry) = *guard
            && entry.indexed_height == summary.indexed_height
            && entry.indexed_hash == summary.indexed_hash
            && entry.network == network
        {
            return (
                entry.example_height.clone(),
                entry.example_txid.clone(),
                entry.example_address.clone(),
            );
        }

        let example_height = summary
            .indexed_height
            .map_or_else(|| "best".to_string(), |h| h.to_string());
        let mut example_txid = String::new();
        let mut example_address = String::new();
        if let Some(h) = summary.indexed_height
            && let Ok(Some(block)) = store.read_block_arc(h)
            && let Some(tx) = block.transactions.first()
        {
            example_txid = tx.tx_hash().to_string();
            for out in &tx.tx_out {
                let (_, addr_key) = AddrKey::from_script(out.version, &out.pk_script, network);
                if let Some(addr_str) = addr_key.and_then(|k| k.to_address_string(network)) {
                    example_address = addr_str;
                    break;
                }
            }
        }
        let after = store.chain_summary().unwrap_or_default();
        if after.indexed_height == summary.indexed_height
            && after.indexed_hash == summary.indexed_hash
            && let Ok(mut guard) = self.0.api_docs_examples.value.write()
        {
            *guard = Some(CachedApiDocsExamples {
                indexed_height: summary.indexed_height,
                indexed_hash: summary.indexed_hash,
                network,
                example_height: example_height.clone(),
                example_txid: example_txid.clone(),
                example_address: example_address.clone(),
            });
        }
        (example_height, example_txid, example_address)
    }
}

/// Strictly parses a 64-character hexadecimal Decred hash (`block_hash` or `txid`).
///
/// Rejects short hex strings so `dcroxide_chainhash::Hash::from_str`'s zero-left-padding
/// behavior can never misinterpret a short numeric height or query as a hash.
pub fn parse_exact_hash(s: &str) -> Option<Hash> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    s.parse::<Hash>().ok()
}

/// Formats atoms as a clean DCR decimal string (e.g. `12,345.67890000`).
pub fn fmt_dcr(atoms: u64) -> String {
    let whole = atoms / 100_000_000;
    let frac = atoms % 100_000_000;
    format!("{}.{frac:08}", fmt_int(whole))
}

/// Formats atoms as a compact 2-decimal DCR string for KPI cards (e.g. `25,001.16`).
pub fn fmt_dcr_short(atoms: u64) -> String {
    let whole = atoms / 100_000_000;
    let cents = (atoms % 100_000_000) / 1_000_000;
    format!("{}.{cents:02}", fmt_int(whole))
}

/// Formats a signed atom delta (`+1.25000000` / `-0.50000000`).
pub fn fmt_dcr_signed(delta: i64) -> String {
    if delta >= 0 {
        format!("+{}", fmt_dcr(delta as u64))
    } else {
        format!("-{}", fmt_dcr(delta.unsigned_abs()))
    }
}

/// Inserts ASCII comma thousands separators into an unsigned decimal digit string.
fn fmt_digits(digits: &str) -> String {
    let bytes = digits.as_bytes();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Formats an unsigned integer with thousands separators.
pub fn fmt_int(n: u64) -> String {
    fmt_digits(&n.to_string())
}

/// Formats a signed integer with thousands separators.
pub fn fmt_signed_int(n: i128) -> String {
    if n < 0 {
        format!("-{}", fmt_digits(&n.unsigned_abs().to_string()))
    } else {
        fmt_digits(&n.to_string())
    }
}

/// Formats a floating-point number with thousands separators and fixed decimals.
pub fn fmt_float(v: f64, decimals: usize) -> String {
    if !v.is_finite() {
        return "—".to_string();
    }
    let formatted = format!("{v:.decimals$}");
    let (sign, rest) = formatted
        .strip_prefix('-')
        .map_or(("", formatted.as_str()), |r| ("-", r));
    match rest.split_once('.') {
        Some((int_part, frac_part)) => format!("{sign}{}.{frac_part}", fmt_digits(int_part)),
        None => format!("{sign}{}", fmt_digits(rest)),
    }
}

/// Shortens a 64-char hex hash for table display (`4a2cf033…adc7bf4c`).
pub fn short_hash(hex_str: &str) -> String {
    if hex_str.len() <= 18 {
        hex_str.to_string()
    } else {
        format!("{}…{}", &hex_str[..10], &hex_str[hex_str.len() - 8..])
    }
}

/// Formats a Unix timestamp (seconds) as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn fmt_utc(ts: u64) -> String {
    if ts == 0 {
        return "—".to_string();
    }
    let days = (ts / 86_400) as i64;
    let secs_of_day = ts % 86_400;
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC")
}

/// Howard Hinnant's civil-from-days algorithm (UTC, no external datetime crate needed).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Computes floating-point mining difficulty from compact `nBits`.
pub fn difficulty_from_bits(bits: u32) -> f64 {
    let shift = (bits >> 24) & 0xff;
    let mant = f64::from(bits & 0x00ff_ffff);
    if mant == 0.0 {
        return 0.0;
    }
    let mut diff = f64::from(0x0000_ffff) / mant;
    let mut s = shift;
    while s < 29 {
        diff *= 256.0;
        s += 1;
    }
    while s > 29 {
        diff /= 256.0;
        s -= 1;
    }
    diff
}

/// CSS badge class for a Decred [`TxKind`].
pub const fn tx_kind_badge_class(kind: TxKind) -> &'static str {
    match kind {
        TxKind::Regular => "badge",
        TxKind::Coinbase => "badge badge-amber",
        TxKind::Ticket => "badge badge-blue",
        TxKind::Vote => "badge badge-teal",
        TxKind::Revocation => "badge badge-rose",
        TxKind::TreasuryBase | TxKind::TreasurySpend => "badge badge-violet",
        TxKind::TreasuryAdd => "badge badge-cyan",
    }
}

/// Human-readable label for a Decred [`ScriptKind`].
pub const fn script_kind_label(kind: ScriptKind) -> &'static str {
    kind.label()
}

/// Builds an inline SVG polyline + area polygon for a series of `f64` values (zero JS needed).
#[allow(clippy::cast_precision_loss)]
pub fn build_svg_series(values: &[f64], width: f64, height: f64) -> (String, String, f64, f64) {
    if values.is_empty() {
        return (String::new(), String::new(), 0.0, 0.0);
    }
    let min_v = values.iter().copied().fold(f64::INFINITY, f64::min);
    let max_v = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = (max_v - min_v).max(1e-9);
    let pad_y = 14.0;
    let usable_h = (height - pad_y * 2.0).max(1.0);
    let n = values.len();

    let mut line_pts = String::with_capacity(n * 14);
    for (i, &v) in values.iter().enumerate() {
        let x = if n == 1 {
            width / 2.0
        } else {
            (i as f64) / ((n - 1) as f64) * width
        };
        let y = height - pad_y - ((v - min_v) / span) * usable_h;
        if i > 0 {
            line_pts.push(' ');
        }
        let _ = write!(line_pts, "{x:.1},{y:.1}");
    }

    let area_pts = format!("0,{height:.1} {line_pts} {width:.1},{height:.1}");
    (line_pts, area_pts, min_v, max_v)
}

#[cfg(test)]
mod tests {
    use super::{fmt_float, fmt_int, fmt_signed_int, parse_exact_hash};

    #[test]
    fn number_formatters_add_thousands_commas() {
        assert_eq!(fmt_int(0), "0");
        assert_eq!(fmt_int(999), "999");
        assert_eq!(fmt_int(1_000), "1,000");
        assert_eq!(fmt_int(1_234_567), "1,234,567");
        assert_eq!(fmt_signed_int(-1_234_567), "-1,234,567");
        assert_eq!(fmt_float(12_345.678_9, 2), "12,345.68");
        assert_eq!(fmt_float(f64::NAN, 2), "—");
    }

    #[test]
    fn parse_exact_hash_rejects_short_hex() {
        assert!(parse_exact_hash("1234").is_none());
        assert!(parse_exact_hash("deadbeef").is_none());
        assert!(parse_exact_hash(&"g".repeat(64)).is_none());
        assert!(parse_exact_hash(&"ab".repeat(32)).is_some());
    }
}
