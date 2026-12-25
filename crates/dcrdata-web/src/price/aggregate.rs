//! Pure, deterministic price validation, aggregation, staleness tracking, and
//! Go `decred/dcrdata` `/api/exchangerate` formatting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::Serialize;

/// Maximum age accepted for a CEX-reported ticker timestamp (`1 hour`).
pub const MAX_CEX_TICK_AGE_SECS: u64 = 3_600;
/// Maximum age accepted for a DCRDEX spot timestamp (`24 hours`, allowing quieter epochs).
pub const MAX_DEX_TICK_AGE_SECS: u64 = 24 * 3_600;
/// Maximum future clock skew tolerated on venue timestamps (`5 minutes`).
pub const MAX_FUTURE_SKEW_SECS: u64 = 300;
/// Maximum bid/ask spread ratio (`(ask - bid) / mid <= 5%`) accepted for liveness.
pub const MAX_BID_ASK_SPREAD_RATIO: f64 = 0.05;
/// Soft 24h DCR volume floor (`50 DCR`): applied whenever at least one valid venue meets it.
pub const MIN_DCR_VOLUME_24H: f64 = 50.0;
/// Cross-source outlier filter band (`±10%` from the unweighted median when `>= 3` sources exist).
pub const OUTLIER_DEVIATION_RATIO: f64 = 0.10;
/// Sanity-check band (`±15%`) for a lone direct `DCR/BTC` venue against `dcr_usd / btc_usd`.
pub const DCR_BTC_SANITY_BAND_RATIO: f64 = 0.15;
/// Grace window (`15 minutes`) during which a recently-lost direct `DCR/BTC` quote is served
/// as `stale: true` before falling back to cross-derived `dcr_usd / btc_usd`.
pub const DCR_BTC_DERIVED_GRACE_SECS: u64 = 15 * 60;
/// Sanity bounds for `USDT/USD` peg normalization.
pub const USDT_USD_MIN: f64 = 0.50;
pub const USDT_USD_MAX: f64 = 1.50;

/// Supported third-party exchange and reference index sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PriceSource {
    /// Kraken (`DCRUSD`, `XXBTZUSD`, `USDTZUSD`) — direct fiat DCR/USD + BTC/USD + USDT/USD.
    Kraken,
    /// Binance public market-data mirror (`data-api.binance.vision`, `DCRUSDT`).
    Binance,
    /// MEXC (`DCRUSDT`).
    Mexc,
    /// Pionex (`DCR_USDT`).
    Pionex,
    /// Gate.io (`DCR_USDT`).
    Gate,
    /// XT.com (`dcr_usdt`) — optional source.
    Xt,
    /// DCRDEX (`https://dex.decred.org/api/spots`, direct `DCR-BTC`).
    Dcrdex,
    /// Coinbase (`BTC` and `USDT` exchange-rates, plus fiat FX map for `/api/exchangerate?code=`).
    Coinbase,
    /// Bitstamp (`btcusd` and `usdtusd` reference indices).
    Bitstamp,
}

impl PriceSource {
    /// Default enabled sources: 5 tight-spread DCR/USD(T) markets (including direct fiat Kraken
    /// DCR/USD), 1 direct DCR/BTC market (DCRDEX), and 3 independent BTC/USD + USDT/USD indices.
    pub const DEFAULT_SOURCES: &'static [Self] = &[
        Self::Kraken,
        Self::Binance,
        Self::Mexc,
        Self::Pionex,
        Self::Gate,
        Self::Dcrdex,
        Self::Coinbase,
        Self::Bitstamp,
    ];

    /// Every recognized source token accepted by `--price-sources`.
    pub const ALL_SOURCES: &'static [Self] = &[
        Self::Kraken,
        Self::Binance,
        Self::Mexc,
        Self::Pionex,
        Self::Gate,
        Self::Xt,
        Self::Dcrdex,
        Self::Coinbase,
        Self::Bitstamp,
    ];

    /// Canonical lowercase identifier used in CLI flags, `/api/v1/price`, and `/api/exchangerate`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kraken => "kraken",
            Self::Binance => "binance",
            Self::Mexc => "mexc",
            Self::Pionex => "pionex",
            Self::Gate => "gate",
            Self::Xt => "xt",
            Self::Dcrdex => "dcrdex",
            Self::Coinbase => "coinbase",
            Self::Bitstamp => "bitstamp",
        }
    }

    /// Whether this source provides a direct `DCR/BTC` market.
    #[must_use]
    pub const fn provides_direct_dcr_btc(self) -> bool {
        matches!(self, Self::Dcrdex)
    }

    /// Comma-separated list of all valid source names for CLI error messages.
    #[must_use]
    pub fn valid_names_list() -> String {
        Self::ALL_SOURCES
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl fmt::Display for PriceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PriceSource {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "kraken" => Ok(Self::Kraken),
            "binance" => Ok(Self::Binance),
            "mexc" => Ok(Self::Mexc),
            "pionex" => Ok(Self::Pionex),
            "gate" | "gateio" | "gate.io" => Ok(Self::Gate),
            "xt" => Ok(Self::Xt),
            "dcrdex" | "dex" => Ok(Self::Dcrdex),
            "coinbase" => Ok(Self::Coinbase),
            "bitstamp" => Ok(Self::Bitstamp),
            other => Err(format!(
                "unknown price source {other:?}; valid sources: {}",
                Self::valid_names_list()
            )),
        }
    }
}

/// Parses a list of `--price-sources` CLI/env values into a deduplicated, ordered list.
pub fn parse_price_sources(raw: &[String]) -> Result<Vec<PriceSource>, String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in raw {
        for part in entry.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let src = PriceSource::from_str(trimmed)?;
            if seen.insert(src) {
                out.push(src);
            }
        }
    }
    if out.is_empty() {
        return Err(format!(
            "at least one price source is required (valid sources: {})",
            PriceSource::valid_names_list()
        ));
    }
    Ok(out)
}

/// Native market pair traded on an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MarketPair {
    /// Direct fiat `DCR-USD`.
    DcrUsd,
    /// Stablecoin `DCR-USDT` (normalized via `USDT/USD`).
    DcrUsdt,
    /// Direct `DCR-BTC`.
    DcrBtc,
}

impl MarketPair {
    /// Go `dcrdata` compatibility market pair key.
    #[must_use]
    pub const fn dcrdata_key(self) -> &'static str {
        match self {
            Self::DcrUsd => "DCR-USD",
            Self::DcrUsdt => "DCR-USDT",
            Self::DcrBtc => "DCR-BTC",
        }
    }
}

/// Single DCR market ticker fetched from one exchange.
#[derive(Debug, Clone)]
pub struct MarketTick {
    /// Exchange identifier.
    pub source: PriceSource,
    /// Traded pair (`DCR-USD`, `DCR-USDT`, or `DCR-BTC`).
    pub pair: MarketPair,
    /// Last / spot price in quote currency.
    pub price: f64,
    /// 24h volume in base asset (`DCR`).
    pub volume_base: Option<f64>,
    /// 24h volume in quote asset (`USD`, `USDT`, or `BTC`).
    pub volume_quote: Option<f64>,
    /// Optional 24h price change matching `dcrdata`'s `BaseState.change`.
    pub change: Option<f64>,
    /// Optional best bid for liveness/spread screening.
    pub bid: Option<f64>,
    /// Optional best ask for liveness/spread screening.
    pub ask: Option<f64>,
    /// Optional venue-reported tick timestamp (Unix seconds).
    pub venue_timestamp: Option<u64>,
    /// Local fetch timestamp (Unix seconds).
    pub fetched_at: u64,
}

/// Reference index rates fetched from a fiat index provider (`Kraken`, `Coinbase`, `Bitstamp`).
#[derive(Debug, Clone)]
pub struct IndexTick {
    /// Index provider identifier.
    pub source: PriceSource,
    /// `BTC/USD` rate.
    pub btc_usd: Option<f64>,
    /// `USDT/USD` rate.
    pub usdt_usd: Option<f64>,
    /// Optional fiat FX map (`currency_code -> BTC price in that currency`, e.g. `"EUR" -> 45000.0`).
    pub btc_fiat_rates: Option<BTreeMap<String, f64>>,
    /// Local fetch timestamp (Unix seconds).
    pub fetched_at: u64,
}

/// Per-pair aggregated quote exposed under `pairs.*` in `GET /api/v1/price`.
#[derive(Debug, Clone, Serialize)]
pub struct PairQuote {
    /// Aggregated exchange rate.
    pub price: f64,
    /// Exchange tokens that contributed to this quote (sorted).
    pub sources: Vec<String>,
    /// Whether this pair was cross-derived (only populated on `dcr_btc`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived: Option<bool>,
    /// Unix timestamp (seconds) of the last successful update for this pair.
    pub updated_at: u64,
    /// `true` when serving a cached quote after all sources for this pair failed or expired.
    pub stale: bool,
}

/// Per-pair breakdown section in `GET /api/v1/price`.
#[derive(Debug, Clone, Serialize)]
pub struct PricePairs {
    /// Aggregated `DCR/USD` quote (if available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dcr_usd: Option<PairQuote>,
    /// Aggregated `DCR/BTC` quote (if available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dcr_btc: Option<PairQuote>,
}

/// Native `GET /api/v1/price` JSON payload.
#[derive(Debug, Clone, Serialize)]
pub struct ApiPriceResponse {
    /// Aggregated `DCR/USD` exchange rate.
    pub dcr_usd: Option<f64>,
    /// Aggregated `DCR/BTC` exchange rate.
    pub dcr_btc: Option<f64>,
    /// Reference `BTC/USD` exchange rate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub btc_usd: Option<f64>,
    /// Sorted list of sources contributing to the returned rates.
    pub sources: Vec<String>,
    /// Per-pair provenance, derivation, and staleness details.
    pub pairs: PricePairs,
    /// Unix timestamp (seconds) of the last successful price update.
    pub updated_at: u64,
    /// `true` if any active pair is serving a cached stale quote.
    pub stale: bool,
}

/// Go `decred/dcrdata` `exchanges.BaseState` JSON shape.
#[derive(Debug, Clone, Serialize)]
pub struct CompatBaseState {
    /// Last / spot price in the market's quote currency.
    pub price: f64,
    /// 24h volume in quote currency (named `base_volume` in Go `dcrdata`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_volume: Option<f64>,
    /// 24h volume in DCR.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume: Option<f64>,
    /// 24h price change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change: Option<f64>,
    /// Unix timestamp (seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u64>,
}

/// Go `decred/dcrdata` `GET /api/exchangerate` JSON response (`exchanges.ExchangeRates`).
#[derive(Debug, Clone, Serialize)]
pub struct CompatExchangeRates {
    /// Currency index code (default `"USD"`).
    pub index: String,
    /// Aggregated DCR price in `index` currency.
    #[serde(rename = "dcrPrice")]
    pub dcr_price: f64,
    /// Aggregated BTC price in `index` currency.
    #[serde(rename = "btcPrice")]
    pub btc_price: f64,
    /// Per-exchange, per-market native quotes (present for default index `"USD"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchanges: Option<BTreeMap<String, BTreeMap<String, CompatBaseState>>>,
}

/// Immutable snapshot stored in `ArcSwap` and read lock-free by HTTP/UI/WS handlers.
#[derive(Debug, Clone, Default)]
pub struct PriceSnapshot {
    /// Aggregated `DCR/USD` quote.
    pub dcr_usd: Option<PairQuote>,
    /// Aggregated `DCR/BTC` quote (direct or cross-derived).
    pub dcr_btc: Option<PairQuote>,
    /// Reference `BTC/USD` quote.
    pub btc_usd: Option<PairQuote>,
    /// Reference `USDT/USD` rate used for normalization.
    pub usdt_usd: Option<f64>,
    /// Latest valid per-exchange market snapshots for `/api/exchangerate`.
    pub exchanges: BTreeMap<String, BTreeMap<String, CompatBaseState>>,
    /// Latest BTC fiat exchange rates (`currency_code -> BTC price in currency`).
    pub btc_fiat_rates: BTreeMap<String, f64>,
}

impl PriceSnapshot {
    /// Returns `true` once at least one DCR price pair has been fetched.
    #[must_use]
    pub const fn has_data(&self) -> bool {
        self.dcr_usd.is_some() || self.dcr_btc.is_some()
    }

    /// Returns `true` if any available DCR pair is stale.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        self.dcr_usd.as_ref().is_some_and(|q| q.stale)
            || self.dcr_btc.as_ref().is_some_and(|q| q.stale)
    }

    /// Returns the latest `updated_at` across available DCR pairs.
    #[must_use]
    pub fn updated_at(&self) -> u64 {
        let u = self.dcr_usd.as_ref().map_or(0, |q| q.updated_at);
        let b = self.dcr_btc.as_ref().map_or(0, |q| q.updated_at);
        u.max(b)
    }

    /// Returns the fresh-or-stale `DCR/USD` price if available.
    #[must_use]
    pub fn dcr_usd_price(&self) -> Option<f64> {
        self.dcr_usd.as_ref().map(|q| q.price)
    }

    /// Returns the fresh-or-stale `DCR/BTC` price if available.
    #[must_use]
    pub fn dcr_btc_price(&self) -> Option<f64> {
        self.dcr_btc.as_ref().map(|q| q.price)
    }

    /// Builds the native `GET /api/v1/price` response body.
    #[must_use]
    pub fn to_api_response(&self) -> Option<ApiPriceResponse> {
        if !self.has_data() {
            return None;
        }
        let mut all_sources = BTreeSet::new();
        if let Some(q) = &self.dcr_usd {
            for s in &q.sources {
                all_sources.insert(s.clone());
            }
        }
        if let Some(q) = &self.dcr_btc {
            for s in &q.sources {
                all_sources.insert(s.clone());
            }
        }
        Some(ApiPriceResponse {
            dcr_usd: self.dcr_usd.as_ref().map(|q| q.price),
            dcr_btc: self.dcr_btc.as_ref().map(|q| q.price),
            btc_usd: self.btc_usd.as_ref().map(|q| q.price),
            sources: all_sources.into_iter().collect(),
            pairs: PricePairs {
                dcr_usd: self.dcr_usd.clone(),
                dcr_btc: self.dcr_btc.clone(),
            },
            updated_at: self.updated_at(),
            stale: self.is_stale(),
        })
    }

    /// Builds Go `decred/dcrdata` `GET /api/exchangerate` response for `code` (default `"USD"`).
    ///
    /// Returns `Ok(None)` if no USD price data is available yet, or `Err(unknown_code)` if a
    /// non-USD currency code is unknown.
    pub fn to_compat_exchange_rates(
        &self,
        code: Option<&str>,
    ) -> Result<Option<CompatExchangeRates>, String> {
        let Some(dcr_usd) = self.dcr_usd.as_ref().map(|q| q.price) else {
            return Ok(None);
        };
        let btc_usd = self
            .btc_usd
            .as_ref()
            .map(|q| q.price)
            .or_else(|| {
                self.dcr_btc
                    .as_ref()
                    .filter(|b| b.price > 0.0)
                    .map(|b| dcr_usd / b.price)
            })
            .filter(|v| v.is_finite() && *v > 0.0);
        let Some(btc_usd) = btc_usd else {
            return Ok(None);
        };

        let norm_code = code
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| "USD".to_string(), str::to_ascii_uppercase);

        if norm_code == "USD" {
            return Ok(Some(CompatExchangeRates {
                index: "USD".to_string(),
                dcr_price: dcr_usd,
                btc_price: btc_usd,
                exchanges: Some(self.exchanges.clone()),
            }));
        }

        let Some(&btc_in_code) = self.btc_fiat_rates.get(&norm_code) else {
            return Err(norm_code);
        };
        if !btc_in_code.is_finite() || btc_in_code <= 0.0 {
            return Err(norm_code);
        }
        let fx = btc_in_code / btc_usd;
        let dcr_in_code = dcr_usd * fx;
        if !dcr_in_code.is_finite() || dcr_in_code <= 0.0 {
            return Err(norm_code);
        }

        Ok(Some(CompatExchangeRates {
            index: norm_code,
            dcr_price: dcr_in_code,
            btc_price: btc_in_code,
            exchanges: None,
        }))
    }

    /// Sorted list of available currency codes for `GET /api/exchanges/codes`.
    #[must_use]
    pub fn currency_codes(&self) -> Vec<String> {
        let mut codes: BTreeSet<String> = self.btc_fiat_rates.keys().cloned().collect();
        if self.has_data() {
            codes.insert("USD".to_string());
        }
        codes.into_iter().collect()
    }
}

/// Stateful aggregator retaining last-good quotes across poll cycles for staleness and
/// direct-vs-derived `DCR/BTC` grace-window handling.
#[derive(Debug, Default)]
pub struct PriceAggregator {
    dcr_btc_direct_configured: bool,
    last_dcr_usd: Option<PairQuote>,
    last_dcr_btc_direct: Option<PairQuote>,
    last_btc_usd: Option<PairQuote>,
    last_usdt_usd: Option<f64>,
    last_exchanges: BTreeMap<String, BTreeMap<String, CompatBaseState>>,
    last_btc_fiat_rates: BTreeMap<String, f64>,
}

impl PriceAggregator {
    /// Creates a new [`PriceAggregator`]. `dcr_btc_direct_configured` controls whether a
    /// brief grace window is observed before falling back to cross-derived `DCR/BTC`.
    #[must_use]
    pub fn new(dcr_btc_direct_configured: bool) -> Self {
        Self {
            dcr_btc_direct_configured,
            ..Self::default()
        }
    }

    /// Validates incoming ticks, computes outlier-filtered medians, applies staleness and
    /// `DCR/BTC` fallback rules, and returns the updated [`PriceSnapshot`].
    pub fn update(
        &mut self,
        markets: &[MarketTick],
        indices: &[IndexTick],
        now: u64,
        stale_after_secs: u64,
    ) -> PriceSnapshot {
        // 1. USDT/USD peg normalization (median across valid index ticks, else last good, else 1.0).
        let usdt_samples: Vec<(PriceSource, f64)> = indices
            .iter()
            .filter_map(|t| {
                let v = t.usdt_usd?;
                (v.is_finite() && (USDT_USD_MIN..=USDT_USD_MAX).contains(&v))
                    .then_some((t.source, v))
            })
            .collect();
        if let Some((usdt_price, _)) = aggregate_median_filtered(&usdt_samples) {
            self.last_usdt_usd = Some(usdt_price);
        }
        let usdt_usd = self.last_usdt_usd.unwrap_or(1.0);

        // 2. BTC/USD reference index (median across valid index ticks).
        let btc_samples: Vec<(PriceSource, f64)> = indices
            .iter()
            .filter_map(|t| {
                let v = t.btc_usd?;
                (v.is_finite() && v > 0.0).then_some((t.source, v))
            })
            .collect();
        let btc_usd_quote = if let Some((price, sources)) = aggregate_median_filtered(&btc_samples)
        {
            let q = PairQuote {
                price,
                sources,
                derived: None,
                updated_at: now,
                stale: false,
            };
            self.last_btc_usd = Some(q.clone());
            Some(q)
        } else {
            self.last_btc_usd.as_ref().map(|prev| {
                let mut q = prev.clone();
                q.stale = true;
                q
            })
        };

        // Update fiat FX table if any index returned one.
        for idx in indices {
            if let Some(rates) = &idx.btc_fiat_rates
                && !rates.is_empty()
            {
                self.last_btc_fiat_rates = rates.clone();
            }
        }
        if let Some(btc) = &btc_usd_quote {
            self.last_btc_fiat_rates
                .insert("USD".to_string(), btc.price);
        }

        // 3. Validate all incoming DCR market ticks.
        let valid_markets: Vec<&MarketTick> = markets
            .iter()
            .filter(|t| is_valid_market_tick(t, now))
            .collect();

        // Record valid fresh market ticks for /api/exchangerate.
        if !valid_markets.is_empty() {
            let mut next_exchanges: BTreeMap<String, BTreeMap<String, CompatBaseState>> =
                BTreeMap::new();
            for tick in &valid_markets {
                let base_state = CompatBaseState {
                    price: tick.price,
                    base_volume: tick.volume_quote.filter(|v| v.is_finite() && *v > 0.0),
                    volume: tick.volume_base.filter(|v| v.is_finite() && *v > 0.0),
                    change: tick.change.filter(|v| v.is_finite()),
                    timestamp: Some(tick.venue_timestamp.unwrap_or(tick.fetched_at)),
                };
                next_exchanges
                    .entry(tick.source.as_str().to_string())
                    .or_default()
                    .insert(tick.pair.dcrdata_key().to_string(), base_state);
            }
            self.last_exchanges = next_exchanges;
        }

        // 4. Aggregate DCR/USD from direct DCR-USD and USDT-normalized DCR-USDT markets.
        let usd_candidates: Vec<&MarketTick> = valid_markets
            .iter()
            .copied()
            .filter(|t| matches!(t.pair, MarketPair::DcrUsd | MarketPair::DcrUsdt))
            .collect();
        let usd_filtered = apply_soft_volume_floor(&usd_candidates);
        let usd_samples: Vec<(PriceSource, f64)> = usd_filtered
            .into_iter()
            .filter_map(|t| {
                let norm = match t.pair {
                    MarketPair::DcrUsd => t.price,
                    MarketPair::DcrUsdt => t.price * usdt_usd,
                    MarketPair::DcrBtc => return None,
                };
                (norm.is_finite() && norm > 0.0).then_some((t.source, norm))
            })
            .collect();

        let dcr_usd_quote = if let Some((price, sources)) = aggregate_median_filtered(&usd_samples)
        {
            let q = PairQuote {
                price,
                sources,
                derived: None,
                updated_at: now,
                stale: false,
            };
            self.last_dcr_usd = Some(q.clone());
            Some(q)
        } else {
            self.last_dcr_usd.as_ref().map(|prev| {
                let mut q = prev.clone();
                q.stale = true;
                q
            })
        };

        // 5. Aggregate direct DCR/BTC markets, with lone-source cross-rate sanity check and
        // Option A grace-window cross-rate fallback.
        let btc_candidates: Vec<&MarketTick> = valid_markets
            .iter()
            .copied()
            .filter(|t| t.pair == MarketPair::DcrBtc)
            .collect();
        let btc_filtered = apply_soft_volume_floor(&btc_candidates);
        let dcr_btc_samples: Vec<(PriceSource, f64)> = btc_filtered
            .into_iter()
            .map(|t| (t.source, t.price))
            .collect();

        let cross_rate = match (&dcr_usd_quote, &btc_usd_quote) {
            (Some(d), Some(b)) if !d.stale && !b.stale && b.price > 0.0 => Some(d.price / b.price),
            _ => None,
        };

        let fresh_direct_dcr_btc =
            aggregate_median_filtered(&dcr_btc_samples).and_then(|(price, sources)| {
                // When only one direct DCR/BTC venue responded, reject extreme glitches that
                // diverge >15% from the multi-source cross-rate.
                if sources.len() == 1
                    && let Some(cross) = cross_rate
                    && ((price - cross).abs() / cross) > DCR_BTC_SANITY_BAND_RATIO
                {
                    return None;
                }
                Some((price, sources))
            });

        let dcr_btc_quote = if let Some((price, sources)) = fresh_direct_dcr_btc {
            let q = PairQuote {
                price,
                sources,
                derived: Some(false),
                updated_at: now,
                stale: false,
            };
            self.last_dcr_btc_direct = Some(q.clone());
            Some(q)
        } else {
            let within_grace = self.dcr_btc_direct_configured
                && self.last_dcr_btc_direct.as_ref().is_some_and(|prev| {
                    now.saturating_sub(prev.updated_at) < DCR_BTC_DERIVED_GRACE_SECS
                });

            if within_grace {
                self.last_dcr_btc_direct.as_ref().map(|prev| {
                    let mut q = prev.clone();
                    q.stale = true;
                    q
                })
            } else if let (Some(d), Some(b)) = (&dcr_usd_quote, &btc_usd_quote)
                && b.price > 0.0
            {
                let mut combined = BTreeSet::new();
                for s in &d.sources {
                    combined.insert(s.clone());
                }
                for s in &b.sources {
                    combined.insert(s.clone());
                }
                Some(PairQuote {
                    price: d.price / b.price,
                    sources: combined.into_iter().collect(),
                    derived: Some(true),
                    updated_at: d.updated_at.min(b.updated_at),
                    stale: d.stale || b.stale,
                })
            } else {
                // No USD/BTC cross-rate available; keep serving last direct quote as stale if any.
                self.last_dcr_btc_direct.as_ref().map(|prev| {
                    let mut q = prev.clone();
                    q.stale = true;
                    q
                })
            }
        };

        // Mark any quote whose age exceeds `stale_after_secs` as stale.
        let mark_expired = |opt: Option<PairQuote>| -> Option<PairQuote> {
            opt.map(|mut q| {
                if now.saturating_sub(q.updated_at) > stale_after_secs {
                    q.stale = true;
                }
                q
            })
        };

        PriceSnapshot {
            dcr_usd: mark_expired(dcr_usd_quote),
            dcr_btc: mark_expired(dcr_btc_quote),
            btc_usd: mark_expired(btc_usd_quote),
            usdt_usd: self.last_usdt_usd,
            exchanges: self.last_exchanges.clone(),
            btc_fiat_rates: self.last_btc_fiat_rates.clone(),
        }
    }
}

/// Validates a single market tick before it may enter aggregation or `/api/exchangerate`.
#[must_use]
pub fn is_valid_market_tick(tick: &MarketTick, now: u64) -> bool {
    if !tick.price.is_finite() || tick.price <= 0.0 {
        return false;
    }
    if let Some(v) = tick.volume_base
        && (!v.is_finite() || v < 0.0)
    {
        return false;
    }
    if let Some(v) = tick.volume_quote
        && (!v.is_finite() || v < 0.0)
    {
        return false;
    }
    // Reject halted/frozen tickers or excessively wide illiquid order books.
    if let (Some(bid), Some(ask)) = (tick.bid, tick.ask) {
        if !bid.is_finite() || !ask.is_finite() || bid <= 0.0 || ask <= 0.0 || ask < bid {
            return false;
        }
        let mid = f64::midpoint(bid, ask);
        if mid <= 0.0 || ((ask - bid) / mid) > MAX_BID_ASK_SPREAD_RATIO {
            return false;
        }
    }
    // Reject stale venue-reported timestamps (catches delisted/frozen markets).
    if let Some(ts) = tick.venue_timestamp {
        if ts == 0 {
            return false;
        }
        let max_age = if tick.source == PriceSource::Dcrdex {
            MAX_DEX_TICK_AGE_SECS
        } else {
            MAX_CEX_TICK_AGE_SECS
        };
        if now.saturating_sub(ts) > max_age {
            return false;
        }
        if ts.saturating_sub(now) > MAX_FUTURE_SKEW_SECS {
            return false;
        }
    }
    true
}

/// Keeps only venues with `volume_base >= MIN_DCR_VOLUME_24H` when at least one valid venue
/// meets that threshold; otherwise preserves all valid venues so quiet markets stay live.
fn apply_soft_volume_floor<'a>(ticks: &[&'a MarketTick]) -> Vec<&'a MarketTick> {
    let liquid: Vec<&'a MarketTick> = ticks
        .iter()
        .copied()
        .filter(|t| t.volume_base.is_none_or(|v| v >= MIN_DCR_VOLUME_24H))
        .collect();
    if liquid.is_empty() {
        ticks.to_vec()
    } else {
        liquid
    }
}

/// Computes the outlier-filtered median over `(source, price)` samples.
///
/// When `>= 3` samples exist, drops any sample deviating more than `OUTLIER_DEVIATION_RATIO`
/// (`10%`) from the raw median before computing the final median.
#[must_use]
pub fn aggregate_median_filtered(samples: &[(PriceSource, f64)]) -> Option<(f64, Vec<String>)> {
    let mut clean: Vec<(PriceSource, f64)> = samples
        .iter()
        .copied()
        .filter(|(_, p)| p.is_finite() && *p > 0.0)
        .collect();
    if clean.is_empty() {
        return None;
    }

    clean.sort_by(|a, b| a.1.total_cmp(&b.1));
    let raw_med = median_sorted(&clean);

    let kept: Vec<(PriceSource, f64)> = if clean.len() >= 3 {
        let filtered: Vec<(PriceSource, f64)> = clean
            .iter()
            .copied()
            .filter(|(_, p)| ((p - raw_med).abs() / raw_med) <= OUTLIER_DEVIATION_RATIO)
            .collect();
        if filtered.is_empty() { clean } else { filtered }
    } else {
        clean
    };

    let price = median_sorted(&kept);
    let mut sources: Vec<String> = kept
        .iter()
        .map(|(s, _)| s.as_str().to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    sources.sort();
    Some((price, sources))
}

fn median_sorted(sorted: &[(PriceSource, f64)]) -> f64 {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2].1
    } else {
        f64::midpoint(sorted[n / 2 - 1].1, sorted[n / 2].1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tick(
        source: PriceSource,
        pair: MarketPair,
        price: f64,
        vol: f64,
        now: u64,
    ) -> MarketTick {
        MarketTick {
            source,
            pair,
            price,
            volume_base: Some(vol),
            volume_quote: Some(vol * price),
            change: Some(0.1),
            bid: Some(price * 0.999),
            ask: Some(price * 1.001),
            venue_timestamp: Some(now),
            fetched_at: now,
        }
    }

    #[test]
    fn rejects_halted_wide_spread_and_stale_ticks() {
        let now = 1_800_000_000;
        let mut halted = mk_tick(
            PriceSource::Binance,
            MarketPair::DcrBtc,
            0.000_218_5,
            10_000.0,
            now,
        );
        halted.bid = Some(0.0);
        halted.ask = Some(0.0);
        assert!(!is_valid_market_tick(&halted, now));

        let mut wide = mk_tick(PriceSource::Gate, MarketPair::DcrUsdt, 7.73, 80_000.0, now);
        wide.bid = Some(7.00);
        wide.ask = Some(8.20); // ~15.8% spread
        assert!(!is_valid_market_tick(&wide, now));

        let mut old_cex = mk_tick(PriceSource::Xt, MarketPair::DcrUsdt, 7.78, 5_000.0, now);
        old_cex.venue_timestamp = Some(now - MAX_CEX_TICK_AGE_SECS - 10);
        assert!(!is_valid_market_tick(&old_cex, now));

        // DCRDEX allows up to 24h between quieter epochs.
        let mut quiet_dex = mk_tick(
            PriceSource::Dcrdex,
            MarketPair::DcrBtc,
            0.000_155,
            1_500.0,
            now,
        );
        quiet_dex.venue_timestamp = Some(now - 6 * 3_600);
        assert!(is_valid_market_tick(&quiet_dex, now));

        quiet_dex.venue_timestamp = Some(now - MAX_DEX_TICK_AGE_SECS - 60);
        assert!(!is_valid_market_tick(&quiet_dex, now));
    }

    #[test]
    fn median_drops_rogue_outlier_and_normalizes_usdt_depeg() {
        let now = 1_800_000_000;
        let mut agg = PriceAggregator::new(true);

        // Simulated USDT depeg to $0.95 while Kraken direct DCR/USD is $9.50
        // and DCR/USDT trades at 10.00 USDT (= $9.50 USD).
        let indices = vec![
            IndexTick {
                source: PriceSource::Kraken,
                btc_usd: Some(50_000.0),
                usdt_usd: Some(0.95),
                btc_fiat_rates: None,
                fetched_at: now,
            },
            IndexTick {
                source: PriceSource::Bitstamp,
                btc_usd: Some(50_020.0),
                usdt_usd: Some(0.95),
                btc_fiat_rates: None,
                fetched_at: now,
            },
        ];
        let markets = vec![
            mk_tick(PriceSource::Kraken, MarketPair::DcrUsd, 9.50, 12_000.0, now),
            mk_tick(
                PriceSource::Binance,
                MarketPair::DcrUsdt,
                10.00,
                16_000.0,
                now,
            ),
            mk_tick(PriceSource::Mexc, MarketPair::DcrUsdt, 10.02, 7_000.0, now),
            // Rogue 2x tick should be filtered out (>10% from median).
            mk_tick(PriceSource::Gate, MarketPair::DcrUsdt, 20.00, 5_000.0, now),
            // Tiny $100 wash volume tick should be ignored by soft volume floor.
            mk_tick(PriceSource::Pionex, MarketPair::DcrUsdt, 9.90, 10.0, now),
            // Direct DCRDEX DCR/BTC matching 9.50 / 50_000 = 0.000190.
            mk_tick(
                PriceSource::Dcrdex,
                MarketPair::DcrBtc,
                0.000_190,
                1_700.0,
                now,
            ),
        ];

        let snap = agg.update(&markets, &indices, now, 300);
        let usd = snap.dcr_usd.as_ref().unwrap();
        assert!(!usd.stale);
        assert!((usd.price - 9.50).abs() < 0.02, "got {}", usd.price);
        assert_eq!(usd.sources, vec!["binance", "kraken", "mexc"]);

        let btc = snap.dcr_btc.as_ref().unwrap();
        assert_eq!(btc.derived, Some(false));
        assert!(!btc.stale);
        assert!((btc.price - 0.000_190).abs() < 1e-9);
        assert_eq!(btc.sources, vec!["dcrdex"]);
    }

    #[test]
    fn dcr_btc_grace_window_then_derived_fallback_and_full_outage_stale() {
        let t0 = 1_800_000_000;
        let mut agg = PriceAggregator::new(true);

        let indices_at = |t: u64| {
            vec![IndexTick {
                source: PriceSource::Kraken,
                btc_usd: Some(50_000.0),
                usdt_usd: Some(1.0),
                btc_fiat_rates: Some(BTreeMap::from([
                    ("EUR".to_string(), 45_000.0),
                    ("USD".to_string(), 50_000.0),
                ])),
                fetched_at: t,
            }]
        };
        let usd_markets_at = |t: u64, price: f64| {
            vec![
                mk_tick(PriceSource::Kraken, MarketPair::DcrUsd, price, 10_000.0, t),
                mk_tick(
                    PriceSource::Binance,
                    MarketPair::DcrUsdt,
                    price,
                    10_000.0,
                    t,
                ),
            ]
        };

        // Initial tick: direct DCRDEX succeeds.
        let mut initial = usd_markets_at(t0, 10.0);
        initial.push(mk_tick(
            PriceSource::Dcrdex,
            MarketPair::DcrBtc,
            0.000_205,
            1_500.0,
            t0,
        ));
        let snap0 = agg.update(&initial, &indices_at(t0), t0, 300);
        assert_eq!(snap0.dcr_btc.as_ref().unwrap().derived, Some(false));
        assert!(!snap0.is_stale());

        // 5 minutes later (< 15m grace): DCRDEX down -> keep serving stale direct DCRDEX quote.
        let t1 = t0 + 300;
        let snap1 = agg.update(&usd_markets_at(t1, 10.5), &indices_at(t1), t1, 300);
        let btc1 = snap1.dcr_btc.as_ref().unwrap();
        assert_eq!(btc1.derived, Some(false));
        assert!(btc1.stale);
        assert_eq!(btc1.updated_at, t0);
        assert!((btc1.price - 0.000_205).abs() < 1e-9);
        assert!(!snap1.dcr_usd.as_ref().unwrap().stale);
        assert!(snap1.is_stale());

        // 16 minutes later (>= 15m grace): falls back to fresh cross-derived dcr_usd / btc_usd.
        let t2 = t0 + DCR_BTC_DERIVED_GRACE_SECS + 60;
        let snap2 = agg.update(&usd_markets_at(t2, 10.0), &indices_at(t2), t2, 300);
        let btc2 = snap2.dcr_btc.as_ref().unwrap();
        assert_eq!(btc2.derived, Some(true));
        assert!(!btc2.stale);
        assert!((btc2.price - 0.0002).abs() < 1e-9);
        assert!(!snap2.is_stale());

        // Compatibility FX conversion to EUR works.
        let eur = snap2
            .to_compat_exchange_rates(Some("eur"))
            .unwrap()
            .unwrap();
        assert_eq!(eur.index, "EUR");
        assert!((eur.btc_price - 45_000.0).abs() < 1e-6);
        assert!((eur.dcr_price - 9.0).abs() < 1e-6);
        assert!(eur.exchanges.is_none());
        assert!(snap2.to_compat_exchange_rates(Some("ZZZ")).is_err());

        // Total outage: every source fails -> keeps last values with stale=true.
        let t3 = t2 + 60;
        let snap3 = agg.update(&[], &[], t3, 300);
        assert!(snap3.is_stale());
        assert_eq!(snap3.dcr_usd.as_ref().unwrap().updated_at, t2);
        assert!(snap3.dcr_usd.as_ref().unwrap().stale);
        assert!(snap3.dcr_btc.as_ref().unwrap().stale);
    }

    #[test]
    fn lone_dcr_btc_rogue_tick_is_rejected_by_cross_check() {
        let now = 1_800_000_000;
        let mut agg = PriceAggregator::new(true);
        let indices = vec![IndexTick {
            source: PriceSource::Kraken,
            btc_usd: Some(50_000.0),
            usdt_usd: Some(1.0),
            btc_fiat_rates: None,
            fetched_at: now,
        }];
        let markets = vec![
            mk_tick(PriceSource::Kraken, MarketPair::DcrUsd, 10.0, 10_000.0, now),
            // 10x bogus DCRDEX price (0.002 vs expected 0.0002).
            mk_tick(PriceSource::Dcrdex, MarketPair::DcrBtc, 0.002, 1_500.0, now),
        ];
        let snap = agg.update(&markets, &indices, now, 300);
        // Bogus direct tick rejected; falls back to derived cross-rate since no prior direct quote.
        let btc = snap.dcr_btc.as_ref().unwrap();
        assert_eq!(btc.derived, Some(true));
        assert!((btc.price - 0.0002).abs() < 1e-9);
    }
}
