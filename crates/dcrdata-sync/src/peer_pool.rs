//! Multi-peer Decred P2P discovery (explicit peers, HTTPS `dcrseeder`, DNS seeds)
//! and full-node connection helpers.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use dcrdata_db::DcrNetwork;
use dcroxide_wire::ServiceFlag;
use tokio::net::lookup_host;
use tracing::{debug, info, warn};

use crate::error::{Result, SyncError};
use crate::wire_io::{PeerConfig, PeerConnection};

/// Maximum response body read from an HTTPS `dcrseeder` endpoint (`4 KiB`, matching `dcrd`).
const MAX_SEEDER_BODY_BYTES: usize = 4_096;
/// Maximum JSON node entries decoded per HTTPS seeder.
const MAX_SEEDER_ENTRIES: usize = 16;

/// Metadata about a connected sync peer.
#[derive(Debug, Clone)]
pub struct ConnectedPeerInfo {
    /// Socket address of the remote node.
    pub addr: SocketAddr,
    /// Remote user agent string.
    pub user_agent: String,
    /// Negotiated protocol version.
    pub protocol_version: u32,
    /// Remote service flags.
    pub services: ServiceFlag,
    /// Peer's advertised best block height (`last_block`).
    pub start_height: i32,
    /// Whether the peer supports `addrv2` (`pver >= 12`).
    pub supports_addrv2: bool,
}

impl ConnectedPeerInfo {
    /// Returns `true` if this peer advertises `SFNodeNetwork` (capable of serving historical blocks).
    #[inline]
    pub fn is_full_node(&self) -> bool {
        self.services.has(ServiceFlag::NODE_NETWORK)
    }

    /// Returns `true` if this peer advertises `SFNodeBloom`.
    #[inline]
    pub fn supports_bloom(&self) -> bool {
        self.services.has(ServiceFlag::NODE_BLOOM)
    }
}

/// Sanitizes an untrusted peer or external string by replacing control characters (`\n`, `\r`,
/// `\x1b`, etc.) with `'?'` and clamping length to `max_chars` Unicode scalar values.
pub fn sanitize_peer_str(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Parses a `dcrseeder` HTTPS `/api/addrs` response body (stream of concatenated JSON objects
/// `{"host": "<ip>:<port>", "services": <u64>}`) into routable socket addresses.
pub fn parse_seeder_response(body: &[u8]) -> Vec<SocketAddr> {
    let capped = &body[..body.len().min(MAX_SEEDER_BODY_BYTES)];
    let mut out = Vec::new();
    let stream = serde_json::Deserializer::from_slice(capped).into_iter::<serde_json::Value>();
    for item in stream.take(MAX_SEEDER_ENTRIES) {
        let Ok(val) = item else { break };
        let Some(host_str) = val.get("host").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some((ip_str, port_str)) = split_host_port(host_str) else {
            continue;
        };
        let (Ok(ip), Ok(port)) = (ip_str.parse::<IpAddr>(), port_str.parse::<u16>()) else {
            continue;
        };
        if port == 0 || !is_routable_clearnet(ip) {
            continue;
        }
        out.push(SocketAddr::new(ip, port));
    }
    out
}

/// Splits `ip:port` or bracketed `[ipv6]:port`.
fn split_host_port(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after.strip_prefix(':')?;
        if host.is_empty() || port.is_empty() {
            return None;
        }
        return Some((host, port));
    }
    let idx = s.rfind(':')?;
    let host = &s[..idx];
    let port = &s[idx + 1..];
    if host.is_empty() || port.is_empty() || host.contains(':') {
        return None;
    }
    Some((host, port))
}

/// Returns `true` if `ip` is globally routable on the public clearnet Internet (rejecting
/// loopback, RFC1918 private ranges, link-local, CGNAT, documentation, benchmarking, ULA,
/// multicast, and reserved addresses).
pub fn is_routable_clearnet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
            {
                return false;
            }
            if o[0] == 0 || o[0] >= 240 {
                return false;
            }
            if o[0] == 100 && (o[1] & 0xc0) == 64 {
                return false;
            }
            if (o[0] == 192 && o[1] == 0 && o[2] == 0) || (o[0] == 198 && (o[1] & 0xfe) == 18) {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_routable_clearnet(IpAddr::V4(v4));
            }
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg = v6.segments();
            // ULA (fc00::/7) and link-local (fe80::/10)
            if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 {
                return false;
            }
            // Deprecated IPv4-compatible (::/96)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                return false;
            }
            // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && (seg[2] == 0x0001 || (seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0))
            {
                return false;
            }
            // Discard-only (100::/64)
            if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
                return false;
            }
            // Teredo (2001::/32), benchmarking (2001:2::/48), Orchid/Orchidv2 (2001:10::/28, 2001:20::/28),
            // and documentation (2001:db8::/32)
            if seg[0] == 0x2001
                && (seg[1] == 0x0000
                    || (seg[1] == 0x0002 && seg[2] == 0)
                    || (seg[1] & 0xfff0) == 0x0010
                    || (seg[1] & 0xfff0) == 0x0020
                    || seg[1] == 0x0db8)
            {
                return false;
            }
            // 6to4 (2002::/16), RFC 9637 documentation (3fff::/20), and SRv6 (5f00::/16)
            if seg[0] == 0x2002 || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0) || seg[0] == 0x5f00
            {
                return false;
            }
            true
        }
    }
}

/// Normalizes an [`IpAddr`] to its canonical rate-limiting / subnet-admission bucket:
/// IPv4 addresses stay as-is, IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) unwrap to
/// `IpAddr::V4`, and native IPv6 addresses collapse to their `/64` network prefix.
pub fn canonical_ip_subnet(ip: IpAddr) -> IpAddr {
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

/// Queries Decred HTTPS seeders (`params.seeders`) concurrently and returns discovered peers.
pub async fn query_https_seeders(network: DcrNetwork, limit: usize) -> Vec<SocketAddr> {
    let seeders = &network.params().seeders;
    if seeders.is_empty() || limit == 0 {
        return Vec::new();
    }

    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .user_agent(format!("dcrdata/{}", env!("CARGO_PKG_VERSION")))
        .build()
    else {
        return Vec::new();
    };

    let mut handles = Vec::with_capacity(seeders.len());
    for &seeder in seeders {
        let client = client.clone();
        let url = format!("https://{seeder}/api/addrs?services=1");
        handles.push(tokio::spawn(async move {
            match client.get(&url).send().await {
                Ok(mut resp) if resp.status().is_success() => {
                    let mut body = Vec::with_capacity(MAX_SEEDER_BODY_BYTES.min(4096));
                    let mut truncated_err = false;
                    loop {
                        match resp.chunk().await {
                            Ok(Some(chunk)) => {
                                let remaining = MAX_SEEDER_BODY_BYTES.saturating_sub(body.len());
                                if remaining == 0 {
                                    break;
                                }
                                let take = chunk.len().min(remaining);
                                body.extend_from_slice(&chunk[..take]);
                                if body.len() >= MAX_SEEDER_BODY_BYTES {
                                    break;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                debug!("seeder {seeder} body read failed: {e}");
                                truncated_err = true;
                                break;
                            }
                        }
                    }
                    if truncated_err && body.is_empty() {
                        Vec::new()
                    } else {
                        parse_seeder_response(&body)
                    }
                }
                Ok(resp) => {
                    debug!("seeder {seeder} returned HTTP {}", resp.status());
                    Vec::new()
                }
                Err(e) => {
                    debug!("seeder {seeder} request failed: {e}");
                    Vec::new()
                }
            }
        }));
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for h in handles {
        if let Ok(addrs) = h.await {
            for addr in addrs {
                if seen.insert(addr) {
                    out.push(addr);
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// Resolves candidate P2P socket addresses from explicit `--connect` peers, HTTPS `dcrseeder`
/// endpoints, and DNS seeds.
pub async fn discover_candidates(
    network: DcrNetwork,
    explicit_peers: &[SocketAddr],
    limit: usize,
) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for &addr in explicit_peers {
        if seen.insert(addr) {
            out.push(addr);
            if out.len() >= limit {
                return out;
            }
        }
    }

    for addr in query_https_seeders(network, limit.saturating_sub(out.len())).await {
        if seen.insert(addr) {
            out.push(addr);
            if out.len() >= limit {
                break;
            }
        }
    }

    if out.len() < limit {
        let port = network.default_p2p_port();
        for seed in &network.params().dns_seeds {
            if out.len() >= limit {
                break;
            }
            let target = format!("{}:{port}", seed.host);
            match tokio::time::timeout(Duration::from_secs(4), lookup_host(&target)).await {
                Ok(Ok(addrs)) => {
                    for addr in addrs {
                        if addr.port() != 0 && is_routable_clearnet(addr.ip()) && seen.insert(addr)
                        {
                            out.push(addr);
                            if out.len() >= limit {
                                break;
                            }
                        }
                    }
                }
                Ok(Err(e)) => debug!("DNS seed {} lookup failed: {e}", seed.host),
                Err(_) => debug!("DNS seed {} lookup timed out", seed.host),
            }
        }
    }

    info!("discovered {} candidate P2P peers for {network}", out.len());
    out
}

/// Builds a sync-oriented [`PeerConfig`] for `network` with transaction relay and
/// `sendheaders` enabled (suitable for live mempool/tip streaming and P2P relays).
pub fn sync_peer_config(network: DcrNetwork, start_height: u32, timeout: Duration) -> PeerConfig {
    let mut cfg = PeerConfig::new(network);
    cfg.start_height = start_height as i32;
    cfg.relay = true;
    cfg.send_headers = true;
    cfg.timeout = timeout;
    cfg
}

/// Builds a bulk-sync [`PeerConfig`] for header and block downloads (`relay = false`,
/// `send_headers = false`) so peers do not push unsolicited mempool `inv` or
/// `sendheaders` tip announcements mid-IBD.
pub fn bulk_sync_peer_config(
    network: DcrNetwork,
    start_height: u32,
    timeout: Duration,
) -> PeerConfig {
    let mut cfg = PeerConfig::new(network);
    cfg.start_height = start_height as i32;
    cfg.relay = false;
    cfg.send_headers = false;
    cfg.timeout = timeout;
    cfg
}

/// Connects to a single candidate peer using `cfg` and returns
/// `(PeerConnection, ConnectedPeerInfo)`.
pub async fn connect_peer_with_config(
    addr: SocketAddr,
    cfg: &PeerConfig,
) -> Result<(PeerConnection, ConnectedPeerInfo)> {
    let conn = PeerConnection::connect(addr, cfg).await?;
    let v = conn.peer_version();
    let info = ConnectedPeerInfo {
        addr,
        user_agent: sanitize_peer_str(&v.user_agent, 128),
        protocol_version: conn.negotiated_pver(),
        services: v.services,
        start_height: v.last_block,
        supports_addrv2: conn.supports_addrv2(),
    };
    Ok((conn, info))
}

/// Connects to a single candidate peer and returns `(PeerConnection, ConnectedPeerInfo)`.
pub async fn connect_peer(
    addr: SocketAddr,
    network: DcrNetwork,
    start_height: u32,
    timeout: Duration,
) -> Result<(PeerConnection, ConnectedPeerInfo)> {
    let cfg = sync_peer_config(network, start_height, timeout);
    connect_peer_with_config(addr, &cfg).await
}

/// Connects to the first reachable full-node peer from `candidates` using `cfg`
/// (requiring `SFNodeNetwork`).
pub async fn connect_best_full_node_with_config(
    candidates: &[SocketAddr],
    cfg: &PeerConfig,
) -> Result<(PeerConnection, ConnectedPeerInfo)> {
    let mut dial_cfg = cfg.clone();
    dial_cfg.timeout = cfg.timeout.min(Duration::from_secs(5));
    for &addr in candidates {
        match connect_peer_with_config(addr, &dial_cfg).await {
            Ok((conn, info)) if info.is_full_node() => {
                info!(
                    "connected sync peer {addr} ({}, height={}, pver={}, services=0x{:x})",
                    info.user_agent, info.start_height, info.protocol_version, info.services.0
                );
                return Ok((conn, info));
            }
            Ok((_, info)) => {
                debug!(
                    "skipping non-full peer {addr} (services=0x{:x})",
                    info.services.0
                );
            }
            Err(e) => {
                warn!("failed connecting to peer {addr}: {e}");
            }
        }
    }
    Err(SyncError::NoPeers)
}

/// Connects to the first reachable full-node peer from `candidates` (requiring `SFNodeNetwork`).
pub async fn connect_best_full_node(
    candidates: &[SocketAddr],
    network: DcrNetwork,
    start_height: u32,
    timeout: Duration,
) -> Result<(PeerConnection, ConnectedPeerInfo)> {
    let cfg = sync_peer_config(network, start_height, timeout);
    connect_best_full_node_with_config(candidates, &cfg).await
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{canonical_ip_subnet, is_routable_clearnet};

    #[test]
    fn is_routable_clearnet_rejects_special_purpose_and_embedded_ipv6_ranges() {
        for addr in [
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "::169.254.169.254",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002:7f00:0001::1",
            "3fff::1",
            "5f00::1",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(!is_routable_clearnet(ip), "expected {addr} to be rejected");
        }
        assert!(is_routable_clearnet("2606:4700::1".parse().unwrap()));
    }

    #[test]
    fn canonical_ip_subnet_unwraps_v4_mapped_and_masks_v6_slash_64() {
        let v4 = IpAddr::V4(Ipv4Addr::new(95, 179, 153, 189));
        assert_eq!(canonical_ip_subnet(v4), v4);

        let mapped = IpAddr::V6("::ffff:95.179.153.189".parse::<Ipv6Addr>().unwrap());
        assert_eq!(canonical_ip_subnet(mapped), v4);

        let v6_a = IpAddr::V6("2606:4700:4700:1111::1".parse().unwrap());
        let v6_b = IpAddr::V6("2606:4700:4700:1111:abcd:ef01:2345:6789".parse().unwrap());
        let expected_prefix = IpAddr::V6("2606:4700:4700:1111::".parse().unwrap());
        assert_eq!(canonical_ip_subnet(v6_a), expected_prefix);
        assert_eq!(canonical_ip_subnet(v6_b), expected_prefix);
    }
}
