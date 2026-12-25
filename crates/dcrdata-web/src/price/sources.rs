//! Hardened HTTPS public ticker fetchers and strict JSON parsers for each
//! supported Decred exchange and reference fiat index.

use std::collections::BTreeMap;
use std::time::Duration;

use reqwest::Client;
use serde::Deserialize;

use super::aggregate::{IndexTick, MarketPair, MarketTick, PriceSource};

/// Hard ceiling on HTTP response bytes read from any single exchange endpoint (`256 KiB`).
pub const MAX_PRICE_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum fiat FX entries retained from Coinbase's `/v2/exchange-rates` map.
const MAX_FIAT_CODES: usize = 512;

/// Default DCRDEX public spot market endpoint.
pub const DEFAULT_DCRDEX_URL: &str = "https://dex.decred.org/api/spots";

/// BIP44 coin ID for Decred (`DCR`) on DCRDEX.
const DCRDEX_ASSET_DCR: u32 = 42;
/// BIP44 coin ID for Bitcoin (`BTC`) on DCRDEX.
const DCRDEX_ASSET_BTC: u32 = 0;

/// Endpoint URL table (defaults to live HTTPS APIs; overridable in tests for local mock servers).
#[derive(Debug, Clone)]
pub struct SourceUrls {
    /// Kraken combined ticker (`DCRUSD,XXBTZUSD,USDTZUSD`).
    pub kraken: String,
    /// Binance public market-data mirror (`DCRUSDT`).
    pub binance: String,
    /// MEXC `DCRUSDT` 24h ticker.
    pub mexc: String,
    /// Pionex `DCR_USDT` ticker.
    pub pionex: String,
    /// Gate.io `DCR_USDT` ticker.
    pub gate: String,
    /// XT.com `dcr_usdt` 24h ticker.
    pub xt: String,
    /// DCRDEX `/api/spots`.
    pub dcrdex: String,
    /// Coinbase `BTC` exchange rates.
    pub coinbase_btc: String,
    /// Coinbase `USDT` exchange rates.
    pub coinbase_usdt: String,
    /// Bitstamp `BTC/USD` ticker.
    pub bitstamp_btc: String,
    /// Bitstamp `USDT/USD` ticker.
    pub bitstamp_usdt: String,
}

impl Default for SourceUrls {
    fn default() -> Self {
        Self {
            kraken: "https://api.kraken.com/0/public/Ticker?pair=DCRUSD,XXBTZUSD,USDTZUSD"
                .to_string(),
            binance: "https://data-api.binance.vision/api/v3/ticker/24hr?symbol=DCRUSDT"
                .to_string(),
            mexc: "https://api.mexc.com/api/v3/ticker/24hr?symbol=DCRUSDT".to_string(),
            pionex: "https://api.pionex.com/api/v1/market/tickers?symbol=DCR_USDT".to_string(),
            gate: "https://api.gateio.ws/api/v4/spot/tickers?currency_pair=DCR_USDT".to_string(),
            xt: "https://sapi.xt.com/v4/public/ticker/24h?symbol=dcr_usdt".to_string(),
            dcrdex: DEFAULT_DCRDEX_URL.to_string(),
            coinbase_btc: "https://api.coinbase.com/v2/exchange-rates?currency=BTC".to_string(),
            coinbase_usdt: "https://api.coinbase.com/v2/exchange-rates?currency=USDT".to_string(),
            bitstamp_btc: "https://www.bitstamp.net/api/v2/ticker/btcusd/".to_string(),
            bitstamp_usdt: "https://www.bitstamp.net/api/v2/ticker/usdtusd/".to_string(),
        }
    }
}

/// Output produced by fetching a single [`PriceSource`].
#[derive(Debug, Clone, Default)]
pub struct SourceFetchOutput {
    /// DCR market ticks extracted from this source.
    pub markets: Vec<MarketTick>,
    /// Reference BTC/USD and USDT/USD index ticks extracted from this source.
    pub indices: Vec<IndexTick>,
}

/// Failure category returned by a single source fetch (drives backoff).
#[derive(Debug, Clone)]
pub enum FetchError {
    /// HTTP 429 rate-limit response with optional `Retry-After` duration.
    RateLimited { retry_after: Option<Duration> },
    /// HTTP 451 geo-block response.
    GeoBlocked,
    /// Unexpected non-2xx HTTP status.
    HttpStatus(u16),
    /// Response body exceeded `MAX_PRICE_RESPONSE_BYTES`.
    TooLarge,
    /// Transport / timeout / TLS error.
    Transport(String),
    /// JSON decode or missing expected fields.
    Parse(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RateLimited { retry_after } => match retry_after {
                Some(d) => write!(f, "HTTP 429 rate limited (retry after {}s)", d.as_secs()),
                None => write!(f, "HTTP 429 rate limited"),
            },
            Self::GeoBlocked => write!(f, "HTTP 451 geo-blocked"),
            Self::HttpStatus(code) => write!(f, "unexpected HTTP {code}"),
            Self::TooLarge => write!(f, "response exceeded {MAX_PRICE_RESPONSE_BYTES} B limit"),
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Parse(e) => write!(f, "parse error: {e}"),
        }
    }
}

/// Builds the hardened outbound HTTP client for exchange polling (`https_only`, no redirects,
/// strict connect and total timeouts).
pub fn build_http_client(https_only: bool) -> Result<Client, String> {
    Client::builder()
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .user_agent(format!("dcrdata/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("failed building price HTTP client: {e}"))
}

async fn fetch_bounded_bytes(client: &Client, url: &str) -> Result<Vec<u8>, FetchError> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| FetchError::Transport(e.to_string()))?;

    let status = resp.status().as_u16();
    if status == 429 {
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|secs| Duration::from_secs(secs.clamp(5, 900)));
        return Err(FetchError::RateLimited { retry_after });
    }
    if status == 451 {
        return Err(FetchError::GeoBlocked);
    }
    if !(200..300).contains(&status) {
        return Err(FetchError::HttpStatus(status));
    }

    if let Some(cl) = resp.content_length()
        && cl > MAX_PRICE_RESPONSE_BYTES as u64
    {
        return Err(FetchError::TooLarge);
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| FetchError::Transport(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_PRICE_RESPONSE_BYTES {
            return Err(FetchError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Fetches and parses a single [`PriceSource`].
pub async fn fetch_source(
    client: &Client,
    source: PriceSource,
    urls: &SourceUrls,
    now: u64,
) -> Result<SourceFetchOutput, FetchError> {
    match source {
        PriceSource::Kraken => {
            let body = fetch_bounded_bytes(client, &urls.kraken).await?;
            parse_kraken(&body, now)
        }
        PriceSource::Binance => {
            let body = fetch_bounded_bytes(client, &urls.binance).await?;
            parse_binance_like(&body, PriceSource::Binance, now)
        }
        PriceSource::Mexc => {
            let body = fetch_bounded_bytes(client, &urls.mexc).await?;
            parse_binance_like(&body, PriceSource::Mexc, now)
        }
        PriceSource::Pionex => {
            let body = fetch_bounded_bytes(client, &urls.pionex).await?;
            parse_pionex(&body, now)
        }
        PriceSource::Gate => {
            let body = fetch_bounded_bytes(client, &urls.gate).await?;
            parse_gate(&body, now)
        }
        PriceSource::Xt => {
            let body = fetch_bounded_bytes(client, &urls.xt).await?;
            parse_xt(&body, now)
        }
        PriceSource::Dcrdex => {
            let body = fetch_bounded_bytes(client, &urls.dcrdex).await?;
            parse_dcrdex(&body, now)
        }
        PriceSource::Coinbase => {
            let (btc_res, usdt_res) = tokio::join!(
                fetch_bounded_bytes(client, &urls.coinbase_btc),
                fetch_bounded_bytes(client, &urls.coinbase_usdt),
            );
            let mut btc_usd = None;
            let mut btc_fiat_rates = None;
            let mut usdt_usd = None;
            let mut first_err = None;

            match btc_res {
                Ok(body) => match parse_coinbase_rates(&body) {
                    Ok((usd, map)) => {
                        btc_usd = usd;
                        btc_fiat_rates = Some(map);
                    }
                    Err(e) => first_err = Some(e),
                },
                Err(e) => first_err = Some(e),
            }
            match usdt_res {
                Ok(body) => match parse_coinbase_rates(&body) {
                    Ok((usd, _)) => usdt_usd = usd,
                    Err(e) if first_err.is_none() => first_err = Some(e),
                    Err(_) => {}
                },
                Err(e) if first_err.is_none() => first_err = Some(e),
                Err(_) => {}
            }

            if btc_usd.is_none() && usdt_usd.is_none() {
                return Err(first_err.unwrap_or_else(|| {
                    FetchError::Parse("coinbase returned no USD rates".to_string())
                }));
            }
            Ok(SourceFetchOutput {
                markets: Vec::new(),
                indices: vec![IndexTick {
                    source: PriceSource::Coinbase,
                    btc_usd,
                    usdt_usd,
                    btc_fiat_rates,
                    fetched_at: now,
                }],
            })
        }
        PriceSource::Bitstamp => {
            let (btc_res, usdt_res) = tokio::join!(
                fetch_bounded_bytes(client, &urls.bitstamp_btc),
                fetch_bounded_bytes(client, &urls.bitstamp_usdt),
            );
            let mut btc_usd = None;
            let mut usdt_usd = None;
            let mut first_err = None;

            match btc_res {
                Ok(body) => match parse_bitstamp_last(&body) {
                    Ok(v) => btc_usd = Some(v),
                    Err(e) => first_err = Some(e),
                },
                Err(e) => first_err = Some(e),
            }
            match usdt_res {
                Ok(body) => match parse_bitstamp_last(&body) {
                    Ok(v) => usdt_usd = Some(v),
                    Err(e) if first_err.is_none() => first_err = Some(e),
                    Err(_) => {}
                },
                Err(e) if first_err.is_none() => first_err = Some(e),
                Err(_) => {}
            }

            if btc_usd.is_none() && usdt_usd.is_none() {
                return Err(first_err.unwrap_or_else(|| {
                    FetchError::Parse("bitstamp returned no valid tickers".to_string())
                }));
            }
            Ok(SourceFetchOutput {
                markets: Vec::new(),
                indices: vec![IndexTick {
                    source: PriceSource::Bitstamp,
                    btc_usd,
                    usdt_usd,
                    btc_fiat_rates: None,
                    fetched_at: now,
                }],
            })
        }
    }
}

fn parse_pos_f64(s: &str) -> Option<f64> {
    let v = s.trim().parse::<f64>().ok()?;
    (v.is_finite() && v > 0.0).then_some(v)
}

fn parse_nonneg_f64(s: &str) -> Option<f64> {
    let v = s.trim().parse::<f64>().ok()?;
    (v.is_finite() && v >= 0.0).then_some(v)
}

fn parse_any_f64(s: &str) -> Option<f64> {
    let v = s.trim().parse::<f64>().ok()?;
    v.is_finite().then_some(v)
}

fn ms_to_secs(ms: u64) -> Option<u64> {
    if ms == 0 {
        None
    } else if ms > 10_000_000_000 {
        Some(ms / 1_000)
    } else {
        Some(ms)
    }
}

// ── Kraken ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct KrakenResponse {
    #[serde(default)]
    error: Vec<String>,
    #[serde(default)]
    result: BTreeMap<String, KrakenPairTicker>,
}

#[derive(Deserialize)]
struct KrakenPairTicker {
    #[serde(default)]
    a: Vec<String>,
    #[serde(default)]
    b: Vec<String>,
    #[serde(default)]
    c: Vec<String>,
    #[serde(default)]
    v: Vec<String>,
    #[serde(default)]
    o: Option<String>,
}

/// Parses Kraken `/0/public/Ticker?pair=DCRUSD,XXBTZUSD,USDTZUSD`.
pub fn parse_kraken(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let resp: KrakenResponse =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    if !resp.error.is_empty() {
        return Err(FetchError::Parse(resp.error.join("; ")));
    }

    let mut out = SourceFetchOutput::default();
    if let Some(dcr) = resp.result.get("DCRUSD")
        && let Some(price) = dcr.c.first().and_then(|s| parse_pos_f64(s))
    {
        let volume_base = dcr.v.get(1).and_then(|s| parse_nonneg_f64(s));
        let bid = dcr.b.first().and_then(|s| parse_nonneg_f64(s));
        let ask = dcr.a.first().and_then(|s| parse_nonneg_f64(s));
        let change = dcr
            .o
            .as_deref()
            .and_then(parse_pos_f64)
            .map(|open| price - open);
        out.markets.push(MarketTick {
            source: PriceSource::Kraken,
            pair: MarketPair::DcrUsd,
            price,
            volume_base,
            volume_quote: volume_base.map(|v| v * price),
            change,
            bid,
            ask,
            venue_timestamp: None,
            fetched_at: now,
        });
    }

    let btc_usd = resp
        .result
        .get("XXBTZUSD")
        .or_else(|| resp.result.get("XBTUSD"))
        .and_then(|t| t.c.first())
        .and_then(|s| parse_pos_f64(s));
    let usdt_usd = resp
        .result
        .get("USDTZUSD")
        .or_else(|| resp.result.get("USDTUSD"))
        .and_then(|t| t.c.first())
        .and_then(|s| parse_pos_f64(s));

    if btc_usd.is_some() || usdt_usd.is_some() {
        out.indices.push(IndexTick {
            source: PriceSource::Kraken,
            btc_usd,
            usdt_usd,
            btc_fiat_rates: None,
            fetched_at: now,
        });
    }

    if out.markets.is_empty() && out.indices.is_empty() {
        return Err(FetchError::Parse(
            "kraken response contained no recognized pairs".to_string(),
        ));
    }
    Ok(out)
}

// ── Binance / MEXC ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct BinanceLikeTicker {
    #[serde(rename = "lastPrice")]
    last_price: Option<String>,
    #[serde(rename = "bidPrice")]
    bid_price: Option<String>,
    #[serde(rename = "askPrice")]
    ask_price: Option<String>,
    volume: Option<String>,
    #[serde(rename = "quoteVolume")]
    quote_volume: Option<String>,
    #[serde(rename = "priceChange")]
    price_change: Option<String>,
    #[serde(rename = "closeTime")]
    close_time: Option<u64>,
}

/// Parses Binance (`data-api.binance.vision`) or MEXC `/api/v3/ticker/24hr` `DCRUSDT` JSON.
pub fn parse_binance_like(
    body: &[u8],
    source: PriceSource,
    now: u64,
) -> Result<SourceFetchOutput, FetchError> {
    let t: BinanceLikeTicker =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let price = t
        .last_price
        .as_deref()
        .and_then(parse_pos_f64)
        .ok_or_else(|| FetchError::Parse("missing or invalid lastPrice".to_string()))?;
    let tick = MarketTick {
        source,
        pair: MarketPair::DcrUsdt,
        price,
        volume_base: t.volume.as_deref().and_then(parse_nonneg_f64),
        volume_quote: t.quote_volume.as_deref().and_then(parse_nonneg_f64),
        change: t.price_change.as_deref().and_then(parse_any_f64),
        bid: t.bid_price.as_deref().and_then(parse_nonneg_f64),
        ask: t.ask_price.as_deref().and_then(parse_nonneg_f64),
        venue_timestamp: t.close_time.and_then(ms_to_secs),
        fetched_at: now,
    };
    Ok(SourceFetchOutput {
        markets: vec![tick],
        indices: Vec::new(),
    })
}

// ── Pionex ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct PionexResponse {
    #[serde(default)]
    result: bool,
    data: Option<PionexData>,
}

#[derive(Deserialize)]
struct PionexData {
    #[serde(default)]
    tickers: Vec<PionexTicker>,
}

#[derive(Deserialize)]
struct PionexTicker {
    symbol: Option<String>,
    time: Option<u64>,
    open: Option<String>,
    close: Option<String>,
    volume: Option<String>,
    amount: Option<String>,
}

/// Parses Pionex `/api/v1/market/tickers?symbol=DCR_USDT`.
pub fn parse_pionex(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let resp: PionexResponse =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    if !resp.result {
        return Err(FetchError::Parse("pionex result=false".to_string()));
    }
    let ticker = resp
        .data
        .and_then(|d| {
            d.tickers
                .into_iter()
                .find(|t| t.symbol.as_deref() == Some("DCR_USDT"))
        })
        .ok_or_else(|| FetchError::Parse("pionex DCR_USDT ticker missing".to_string()))?;
    let price = ticker
        .close
        .as_deref()
        .and_then(parse_pos_f64)
        .ok_or_else(|| FetchError::Parse("pionex close price invalid".to_string()))?;
    let change = ticker
        .open
        .as_deref()
        .and_then(parse_pos_f64)
        .map(|open| price - open);
    Ok(SourceFetchOutput {
        markets: vec![MarketTick {
            source: PriceSource::Pionex,
            pair: MarketPair::DcrUsdt,
            price,
            volume_base: ticker.volume.as_deref().and_then(parse_nonneg_f64),
            volume_quote: ticker.amount.as_deref().and_then(parse_nonneg_f64),
            change,
            bid: None,
            ask: None,
            venue_timestamp: ticker.time.and_then(ms_to_secs),
            fetched_at: now,
        }],
        indices: Vec::new(),
    })
}

// ── Gate.io ──────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct GateTicker {
    currency_pair: Option<String>,
    last: Option<String>,
    lowest_ask: Option<String>,
    highest_bid: Option<String>,
    base_volume: Option<String>,
    quote_volume: Option<String>,
    change_percentage: Option<String>,
}

/// Parses Gate.io `/api/v4/spot/tickers?currency_pair=DCR_USDT`.
pub fn parse_gate(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let rows: Vec<GateTicker> =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let ticker = rows
        .into_iter()
        .find(|t| t.currency_pair.as_deref() == Some("DCR_USDT"))
        .ok_or_else(|| FetchError::Parse("gate DCR_USDT ticker missing".to_string()))?;
    let price = ticker
        .last
        .as_deref()
        .and_then(parse_pos_f64)
        .ok_or_else(|| FetchError::Parse("gate last price invalid".to_string()))?;
    Ok(SourceFetchOutput {
        markets: vec![MarketTick {
            source: PriceSource::Gate,
            pair: MarketPair::DcrUsdt,
            price,
            volume_base: ticker.base_volume.as_deref().and_then(parse_nonneg_f64),
            volume_quote: ticker.quote_volume.as_deref().and_then(parse_nonneg_f64),
            change: ticker.change_percentage.as_deref().and_then(parse_any_f64),
            bid: ticker.highest_bid.as_deref().and_then(parse_nonneg_f64),
            ask: ticker.lowest_ask.as_deref().and_then(parse_nonneg_f64),
            venue_timestamp: None,
            fetched_at: now,
        }],
        indices: Vec::new(),
    })
}

// ── XT.com ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct XtResponse {
    rc: Option<i64>,
    #[serde(default)]
    result: Vec<XtTicker>,
}

#[derive(Deserialize)]
struct XtTicker {
    s: Option<String>,
    t: Option<u64>,
    c: Option<String>,
    cv: Option<String>,
    q: Option<String>,
    v: Option<String>,
}

/// Parses XT.com `/v4/public/ticker/24h?symbol=dcr_usdt`.
pub fn parse_xt(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let resp: XtResponse =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    if resp.rc != Some(0) {
        return Err(FetchError::Parse("xt response rc != 0".to_string()));
    }
    let ticker = resp
        .result
        .into_iter()
        .find(|t| t.s.as_deref() == Some("dcr_usdt"))
        .ok_or_else(|| FetchError::Parse("xt dcr_usdt ticker missing".to_string()))?;
    let price = ticker
        .c
        .as_deref()
        .and_then(parse_pos_f64)
        .ok_or_else(|| FetchError::Parse("xt close price invalid".to_string()))?;
    Ok(SourceFetchOutput {
        markets: vec![MarketTick {
            source: PriceSource::Xt,
            pair: MarketPair::DcrUsdt,
            price,
            volume_base: ticker.q.as_deref().and_then(parse_nonneg_f64),
            volume_quote: ticker.v.as_deref().and_then(parse_nonneg_f64),
            change: ticker.cv.as_deref().and_then(parse_any_f64),
            bid: None,
            ask: None,
            venue_timestamp: ticker.t.and_then(ms_to_secs),
            fetched_at: now,
        }],
        indices: Vec::new(),
    })
}

// ── DCRDEX ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct DcrdexSpot {
    stamp: Option<u64>,
    #[serde(rename = "baseID")]
    base_id: u32,
    #[serde(rename = "quoteID")]
    quote_id: u32,
    rate: u64,
    #[serde(default)]
    vol24: u64,
    #[serde(default)]
    change24: Option<f64>,
}

/// Parses DCRDEX `/api/spots` for the direct `DCR-BTC` market (`baseID=42`, `quoteID=0`).
#[allow(clippy::cast_precision_loss)]
pub fn parse_dcrdex(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let spots: Vec<DcrdexSpot> =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let spot = spots
        .into_iter()
        .find(|s| s.base_id == DCRDEX_ASSET_DCR && s.quote_id == DCRDEX_ASSET_BTC)
        .ok_or_else(|| FetchError::Parse("dcrdex DCR-BTC spot missing".to_string()))?;
    if spot.rate == 0 {
        return Err(FetchError::Parse("dcrdex rate is zero".to_string()));
    }
    let price = (spot.rate as f64) / 1e8;
    let volume_base = (spot.vol24 as f64) / 1e8;
    Ok(SourceFetchOutput {
        markets: vec![MarketTick {
            source: PriceSource::Dcrdex,
            pair: MarketPair::DcrBtc,
            price,
            volume_base: Some(volume_base),
            volume_quote: Some(volume_base * price),
            change: spot.change24.filter(|v| v.is_finite()),
            bid: None,
            ask: None,
            venue_timestamp: spot.stamp.and_then(ms_to_secs),
            fetched_at: now,
        }],
        indices: Vec::new(),
    })
}

// ── Coinbase ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct CoinbaseRatesEnvelope {
    data: CoinbaseRatesData,
}

#[derive(Deserialize)]
struct CoinbaseRatesData {
    rates: BTreeMap<String, String>,
}

/// Parses Coinbase `/v2/exchange-rates?currency=BTC|USDT`.
pub fn parse_coinbase_rates(
    body: &[u8],
) -> Result<(Option<f64>, BTreeMap<String, f64>), FetchError> {
    let env: CoinbaseRatesEnvelope =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let mut parsed = BTreeMap::new();
    for (k, v) in env.data.rates {
        if parsed.len() >= MAX_FIAT_CODES && k != "USD" {
            continue;
        }
        if !(2..=6).contains(&k.len())
            || !k
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            continue;
        }
        if let Some(rate) = parse_pos_f64(&v) {
            parsed.insert(k, rate);
        }
    }
    let usd = parsed.get("USD").copied();
    Ok((usd, parsed))
}

// ── Bitstamp ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct BitstampTicker {
    last: Option<String>,
    bid: Option<String>,
    ask: Option<String>,
}

/// Parses Bitstamp `/api/v2/ticker/{pair}/`, validating bid/ask sanity when present.
pub fn parse_bitstamp_last(body: &[u8]) -> Result<f64, FetchError> {
    let t: BitstampTicker =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let last = t
        .last
        .as_deref()
        .and_then(parse_pos_f64)
        .ok_or_else(|| FetchError::Parse("bitstamp last price invalid".to_string()))?;
    if let (Some(bid), Some(ask)) = (
        t.bid.as_deref().and_then(parse_nonneg_f64),
        t.ask.as_deref().and_then(parse_nonneg_f64),
    ) && (bid <= 0.0 || ask < bid || ((ask - bid) / f64::midpoint(bid, ask)) > 0.05)
    {
        return Err(FetchError::Parse(
            "bitstamp spread/liveness failed".to_string(),
        ));
    }
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::price::aggregate::is_valid_market_tick;

    #[test]
    fn parses_real_kraken_fixture() {
        let body = br#"{"result":{"DCRUSD":{"a":["7.6500000","12","12.000"],"b":["7.6390000","5","5.000"],"c":["7.6390000","4.89723"],"v":["5141.44993","12341.37697"],"o":"7.5600000"},"USDTZUSD":{"a":["0.99941","1","1"],"b":["0.99939","1","1"],"c":["0.99940","1"]},"XXBTZUSD":{"a":["49788.1","1","1"],"b":["49788.0","2","2"],"c":["49776.1","0.001"]}},"error":[]}"#;
        let out = parse_kraken(body, 1_798_187_900).unwrap();
        assert_eq!(out.markets.len(), 1);
        assert_eq!(out.markets[0].pair, MarketPair::DcrUsd);
        assert!((out.markets[0].price - 7.639).abs() < 1e-6);
        assert!(is_valid_market_tick(&out.markets[0], 1_798_187_900));
        assert_eq!(out.indices.len(), 1);
        assert!((out.indices[0].btc_usd.unwrap() - 49_776.1).abs() < 1e-3);
        assert!((out.indices[0].usdt_usd.unwrap() - 0.9994).abs() < 1e-6);
    }

    #[test]
    fn parses_real_binance_and_rejects_halted_fixture_at_validation() {
        let live = br#"{"symbol":"DCRUSDT","priceChange":"0.26000000","lastPrice":"7.78000000","bidPrice":"7.78000000","askPrice":"7.81000000","volume":"16948.65000000","quoteVolume":"128431.47373000","closeTime":1798187800000}"#;
        let out = parse_binance_like(live, PriceSource::Binance, 1_798_187_900).unwrap();
        assert!(is_valid_market_tick(&out.markets[0], 1_798_187_900));
        assert!((out.markets[0].price - 7.78).abs() < 1e-6);

        let halted = br#"{"symbol":"DCRBTC","lastPrice":"0.00021850","bidPrice":"0.00000000","askPrice":"0.00000000","volume":"10992.05600000","quoteVolume":"2.25437030","closeTime":1797342950000}"#;
        let out_halted = parse_binance_like(halted, PriceSource::Binance, 1_798_187_900).unwrap();
        assert!(!is_valid_market_tick(&out_halted.markets[0], 1_798_187_900));
    }

    #[test]
    fn parses_mexc_pionex_gate_xt_dcrdex_coinbase_bitstamp_fixtures() {
        let now = 1_798_187_900;
        let mexc = br#"{"symbol":"DCRUSDT","priceChange":"0.146","lastPrice":"7.639","bidPrice":"7.63","askPrice":"7.65","volume":"7700.62","quoteVolume":"57964.715","closeTime":1798187818626}"#;
        let mexc_out = parse_binance_like(mexc, PriceSource::Mexc, now).unwrap();
        assert!(is_valid_market_tick(&mexc_out.markets[0], now));

        let pionex = br#"{"result":true,"data":{"tickers":[{"symbol":"DCR_USDT","time":1798187843975,"open":"7.53","close":"7.79","volume":"13754.7613","amount":"104149.6176"}]}}"#;
        let pionex_out = parse_pionex(pionex, now).unwrap();
        assert!(is_valid_market_tick(&pionex_out.markets[0], now));
        assert!((pionex_out.markets[0].price - 7.79).abs() < 1e-6);

        let gate = br#"[{"currency_pair":"DCR_USDT","last":"7.825","lowest_ask":"7.808","highest_bid":"7.734","change_percentage":"4.33","base_volume":"811.46","quote_volume":"6155.34"}]"#;
        let gate_out = parse_gate(gate, now).unwrap();
        assert!(is_valid_market_tick(&gate_out.markets[0], now));

        let xt = br#"{"rc":0,"result":[{"s":"dcr_usdt","t":1798187690928,"cv":"0.23","c":"7.78","q":"4619.189","v":"35018.85"}]}"#;
        let xt_out = parse_xt(xt, now).unwrap();
        assert!(is_valid_market_tick(&xt_out.markets[0], now));

        let dcrdex = br#"[{"stamp":1798187890015,"baseID":42,"quoteID":0,"rate":15470,"vol24":176000000000,"change24":-0.0177}]"#;
        let dex_out = parse_dcrdex(dcrdex, now).unwrap();
        assert_eq!(dex_out.markets[0].pair, MarketPair::DcrBtc);
        assert!((dex_out.markets[0].price - 0.000_154_7).abs() < 1e-9);
        assert!((dex_out.markets[0].volume_base.unwrap() - 1760.0).abs() < 1e-6);
        assert!(is_valid_market_tick(&dex_out.markets[0], now));

        let cb = br#"{"data":{"currency":"BTC","rates":{"USD":"49788.26","EUR":"45200.10","bad":"1.0"}}}"#;
        let (usd, map) = parse_coinbase_rates(cb).unwrap();
        assert!((usd.unwrap() - 49_788.26).abs() < 1e-3);
        assert!((map["EUR"] - 45_200.10).abs() < 1e-3);
        assert!(!map.contains_key("bad"));

        let bs = br#"{"last":"49785.36","bid":"49797.84","ask":"49797.85"}"#;
        assert!((parse_bitstamp_last(bs).unwrap() - 49_785.36).abs() < 1e-3);
    }

    #[tokio::test]
    #[ignore = "live network smoke test against real exchange HTTPS endpoints"]
    async fn live_sources_smoke_test() {
        let cfg = crate::price::PriceConfig::default();
        let (mut svc, _) = crate::price::PriceService::new(cfg).unwrap();
        let snap = svc.fetch_once().await;
        eprintln!(
            "live price snapshot: dcr_usd={:?} dcr_btc={:?} btc_usd={:?} stale={}",
            snap.dcr_usd,
            snap.dcr_btc,
            snap.btc_usd,
            snap.is_stale()
        );
        assert!(snap.dcr_usd.is_some(), "expected live DCR/USD");
        assert!(snap.dcr_btc.is_some(), "expected live DCR/BTC");
    }
}
