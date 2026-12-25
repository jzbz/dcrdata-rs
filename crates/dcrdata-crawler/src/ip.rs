//! IP routability filtering, canonical node endpoint keys, Tor v3 `.onion` encoding,
//! and explicit `--crawl-seed` endpoint parsing.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use sha3::{Digest, Sha3_256};

/// Explicit peer seed configured via `--crawl-seed` / `DCRDATA_CRAWL_SEEDS`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CrawlSeed {
    /// Canonical host (IPv4/IPv6 string or lowercase 62-character Tor v3 `.onion` hostname).
    pub host: String,
    /// Optional TCP port (`None` falls back to the active network's default P2P port).
    pub port: Option<u16>,
    /// Network class (`"ipv4"`, `"ipv6"`, or `"onion"`).
    pub net_type: &'static str,
}

impl fmt::Display for CrawlSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(port) => f.write_str(&canonical_key(&self.host, port)),
            None => f.write_str(&self.host),
        }
    }
}

impl FromStr for CrawlSeed {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty crawl seed".into());
        }

        // Bracketed IPv6: `[addr]:port` or `[addr]`.
        if let Some(rest) = s.strip_prefix('[') {
            let (host_str, tail) = rest
                .split_once(']')
                .ok_or_else(|| format!("invalid bracketed IPv6 seed '{s}': missing ']'"))?;
            let ip: Ipv6Addr = host_str
                .parse()
                .map_err(|_| format!("invalid IPv6 address in crawl seed '{s}'"))?;
            if ip.is_unspecified() {
                return Err(format!("unspecified IPv6 address in crawl seed '{s}'"));
            }
            let port = if tail.is_empty() {
                None
            } else if let Some(port_str) = tail.strip_prefix(':') {
                Some(parse_nonzero_port(port_str, s)?)
            } else {
                return Err(format!(
                    "invalid crawl seed '{s}': unexpected suffix '{tail}'"
                ));
            };
            return Ok(Self {
                host: ip.to_string(),
                port,
                net_type: "ipv6",
            });
        }

        // Bare unbracketed IPv6 literal (contains multiple colons, no port).
        if let Ok(ip) = s.parse::<Ipv6Addr>() {
            if ip.is_unspecified() {
                return Err(format!("unspecified IPv6 address in crawl seed '{s}'"));
            }
            return Ok(Self {
                host: ip.to_string(),
                port: None,
                net_type: "ipv6",
            });
        }

        // Split optional `:port` (rejecting extra colons).
        let (host_str, port) = match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(parse_nonzero_port(p, s)?)),
            Some(_) => {
                return Err(format!(
                    "invalid crawl seed '{s}': wrap IPv6 addresses in brackets when specifying a port"
                ));
            }
            None => (s, None),
        };

        if let Ok(ip) = host_str.parse::<Ipv4Addr>() {
            if ip.is_unspecified() {
                return Err(format!("unspecified IPv4 address in crawl seed '{s}'"));
            }
            return Ok(Self {
                host: ip.to_string(),
                port,
                net_type: "ipv4",
            });
        }

        let lower = host_str.to_ascii_lowercase();
        if is_valid_tor_v3_hostname(&lower) {
            return Ok(Self {
                host: lower,
                port,
                net_type: "onion",
            });
        }

        Err(format!(
            "invalid crawl seed '{s}': expected IPv4, IPv6, or valid Tor v3 .onion address (with optional :port)"
        ))
    }
}

/// Parses and deduplicates raw `--crawl-seed` / `DCRDATA_CRAWL_SEEDS` entries.
///
/// Ignores empty/whitespace-only entries so an empty `DCRDATA_CRAWL_SEEDS=""` or
/// trailing commas in environment configuration are accepted cleanly.
pub fn parse_crawl_seeds(raw: &[String]) -> Result<Vec<CrawlSeed>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in raw {
        for part in entry.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let seed: CrawlSeed = trimmed.parse()?;
            if seen.insert(seed.clone()) {
                out.push(seed);
            }
        }
    }
    Ok(out)
}

fn parse_nonzero_port(port_str: &str, full: &str) -> Result<u16, String> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port '{port_str}' in crawl seed '{full}'"))?;
    if port == 0 {
        return Err(format!("port 0 is not allowed in crawl seed '{full}'"));
    }
    Ok(port)
}

/// Returns `true` if `host` is a valid canonical 62-character Tor v3 `.onion` hostname
/// (56 RFC 4648 base32 characters + `.onion`, non-zero 32-byte Ed25519 key, version `0x03`,
/// and matching SHA3-256 `".onion checksum"`).
pub fn is_valid_tor_v3_hostname(host: &str) -> bool {
    const VERSION: u8 = 0x03;

    let Some(stem) = host
        .strip_suffix(".onion")
        .or_else(|| host.strip_suffix(".ONION"))
    else {
        return false;
    };
    if stem.len() != 56 {
        return false;
    }

    let mut raw = [0u8; 35];
    let bytes = stem.as_bytes();
    for (chunk_idx, group) in bytes.as_chunks::<8>().0.iter().enumerate() {
        let mut vals = [0u8; 8];
        for (i, &ch) in group.iter().enumerate() {
            let v = match ch {
                b'a'..=b'z' => ch - b'a',
                b'A'..=b'Z' => ch - b'A',
                b'2'..=b'7' => ch - b'2' + 26,
                _ => return false,
            };
            vals[i] = v;
        }
        let base = chunk_idx * 5;
        raw[base] = (vals[0] << 3) | (vals[1] >> 2);
        raw[base + 1] = (vals[1] << 6) | (vals[2] << 1) | (vals[3] >> 4);
        raw[base + 2] = (vals[3] << 4) | (vals[4] >> 1);
        raw[base + 3] = (vals[4] << 7) | (vals[5] << 2) | (vals[6] >> 3);
        raw[base + 4] = (vals[6] << 5) | vals[7];
    }

    if raw[34] != VERSION {
        return false;
    }
    let pubkey = &raw[..32];
    if pubkey.iter().all(|&b| b == 0) {
        return false;
    }

    let mut hasher = Sha3_256::new();
    hasher.update(b".onion checksum");
    hasher.update(pubkey);
    hasher.update([VERSION]);
    let digest = hasher.finalize();
    raw[32] == digest[0] && raw[33] == digest[1]
}

/// Returns `true` if `ip` is globally routable on the public Internet (rejecting loopback,
/// RFC1918 private ranges, link-local, CGNAT, documentation, ULA, and multicast addresses).
#[inline]
pub fn is_routable_ip(ip: IpAddr) -> bool {
    dcrdata_sync::is_routable_clearnet(ip)
}

/// Formats a canonical endpoint key (`1.2.3.4:9108`, `[2001:db8::1]:9108`, or `host.onion:9108`).
pub fn canonical_key(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Encodes a 32-byte Ed25519 public key from `addrv2` (`NetAddressType::TOR_V3`) into
/// a canonical 62-character lowercase Tor v3 hostname (`<56 base32 chars>.onion`).
///
/// Follows Tor `rend-spec-v3` §6:
/// `CHECKSUM = SHA3_256(".onion checksum" || PUBKEY || VERSION)[..2]`
/// `ONION = base32_lower(PUBKEY || CHECKSUM || 0x03) + ".onion"`.
pub fn encode_tor_v3_hostname(pubkey: &[u8]) -> Option<String> {
    const VERSION: u8 = 0x03;
    const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

    if pubkey.len() != 32 || pubkey.iter().all(|&b| b == 0) {
        return None;
    }

    let mut hasher = Sha3_256::new();
    hasher.update(b".onion checksum");
    hasher.update(pubkey);
    hasher.update([VERSION]);
    let digest = hasher.finalize();

    let mut raw = [0u8; 35];
    raw[..32].copy_from_slice(pubkey);
    raw[32] = digest[0];
    raw[33] = digest[1];
    raw[34] = VERSION;

    // 35 bytes = 280 bits = exactly 56 5-bit base32 symbols (no padding).
    let mut out = String::with_capacity(62);
    for chunk in raw.as_chunks::<5>().0 {
        let b0 = chunk[0];
        let b1 = chunk[1];
        let b2 = chunk[2];
        let b3 = chunk[3];
        let b4 = chunk[4];
        let idxs = [
            b0 >> 3,
            ((b0 & 0x07) << 2) | (b1 >> 6),
            (b1 >> 1) & 0x1f,
            ((b1 & 0x01) << 4) | (b2 >> 4),
            ((b2 & 0x0f) << 1) | (b3 >> 7),
            (b3 >> 2) & 0x1f,
            ((b3 & 0x03) << 3) | (b4 >> 5),
            b4 & 0x1f,
        ];
        for idx in idxs {
            out.push(char::from(BASE32_ALPHABET[usize::from(idx)]));
        }
    }
    out.push_str(".onion");
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn routability_filters_private_and_allows_public() {
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1))));
        assert!(is_routable_ip(IpAddr::V4(Ipv4Addr::new(95, 179, 153, 189))));

        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_routable_ip(IpAddr::V6(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped()
        )));
        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        ))));
        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
        ))));
        assert!(is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn tor_v3_hostname_encoding_matches_spec() {
        assert!(encode_tor_v3_hostname(&[0u8; 32]).is_none());
        assert!(encode_tor_v3_hostname(&[1u8; 31]).is_none());
        // BIP-155 / Tor v3 test vector (pubkey = 0x00..0x1f -> 56 base32 chars + ".onion").
        let pk: [u8; 32] = std::array::from_fn(|i| i as u8);
        let host = encode_tor_v3_hostname(&pk).unwrap();
        assert_eq!(
            host,
            "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion"
        );
        assert_eq!(host.len(), 62);
        assert!(host.strip_suffix(".onion").is_some());
        assert!(host.ends_with("d.onion")); // version 0x03 -> low 5 bits = 3 -> 'd'
        assert!(is_valid_tor_v3_hostname(&host));
        assert!(is_valid_tor_v3_hostname(&host.to_ascii_uppercase()));

        // Flip a character -> checksum mismatch must fail validation.
        let mut bad = host.into_bytes();
        bad[0] = if bad[0] == b'a' { b'b' } else { b'a' };
        let bad_host = String::from_utf8(bad).unwrap();
        assert!(!is_valid_tor_v3_hostname(&bad_host));
        assert!(!is_valid_tor_v3_hostname("short.onion"));
        assert!(!is_valid_tor_v3_hostname("example.com"));
    }

    #[test]
    fn crawl_seed_parsing_handles_ipv4_ipv6_and_tor_v3() {
        let pk: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
        let onion = encode_tor_v3_hostname(&pk).unwrap();

        let s_onion_port: CrawlSeed = format!("{}:9108", onion.to_ascii_uppercase())
            .parse()
            .unwrap();
        assert_eq!(s_onion_port.host, onion);
        assert_eq!(s_onion_port.port, Some(9108));
        assert_eq!(s_onion_port.net_type, "onion");
        assert_eq!(s_onion_port.to_string(), format!("{onion}:9108"));

        let s_onion_bare: CrawlSeed = onion.parse().unwrap();
        assert_eq!(s_onion_bare.host, onion);
        assert_eq!(s_onion_bare.port, None);
        assert_eq!(s_onion_bare.net_type, "onion");

        let s_v4: CrawlSeed = "198.51.100.10:9108".parse().unwrap();
        assert_eq!(s_v4.host, "198.51.100.10");
        assert_eq!(s_v4.port, Some(9108));
        assert_eq!(s_v4.net_type, "ipv4");

        let s_v4_bare: CrawlSeed = "198.51.100.10".parse().unwrap();
        assert_eq!(s_v4_bare.port, None);
        assert_eq!(s_v4_bare.net_type, "ipv4");

        let s_v6_port: CrawlSeed = "[2606:4700:4700::1111]:9108".parse().unwrap();
        assert_eq!(s_v6_port.host, "2606:4700:4700::1111");
        assert_eq!(s_v6_port.port, Some(9108));
        assert_eq!(s_v6_port.net_type, "ipv6");

        let s_v6_bare: CrawlSeed = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(s_v6_bare.port, None);
        assert_eq!(s_v6_bare.net_type, "ipv6");

        let s_v6_bracket: CrawlSeed = "[2606:4700:4700::1111]".parse().unwrap();
        assert_eq!(s_v6_bracket.port, None);
        assert_eq!(s_v6_bracket.net_type, "ipv6");

        // Reject invalid inputs.
        assert!("".parse::<CrawlSeed>().is_err());
        assert!("0.0.0.0:9108".parse::<CrawlSeed>().is_err());
        assert!("[::]:9108".parse::<CrawlSeed>().is_err());
        assert!("198.51.100.10:0".parse::<CrawlSeed>().is_err());
        assert!("example.com:9108".parse::<CrawlSeed>().is_err());
        assert!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9108"
                .parse::<CrawlSeed>()
                .is_err()
        );

        // `parse_crawl_seeds` trims whitespace, skips empty segments, and deduplicates.
        let list = parse_crawl_seeds(&[
            String::new(),
            format!(" {onion}:9108 , 198.51.100.10:9108 , "),
            format!("{onion}:9108"),
        ])
        .unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].net_type, "onion");
        assert_eq!(list[1].net_type, "ipv4");
    }
}
