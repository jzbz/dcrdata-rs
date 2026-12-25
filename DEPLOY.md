# Deploying `dcrdata-rs` on a VPS

Turnkey production deployment guide for Debian / Ubuntu Linux VPS hosts (`amd64` or `arm64`). Because `dcrdata` is a single pure-Rust binary with embedded `redb` storage and built-in Decred P2P sync, **no `dcrd`, PostgreSQL, or Node.js installation is required**.

**Architecture**

```text
                 (TLS, auto)          (HTTP, loopback)
Internet ──────► Caddy ─────────────► dcrdata ───┬─► Decred P2P network (:9108)
:443             :443                 :8888      ├─► Embedded Arti Tor (.onion probes)
                                                 ├─► ip-api.com (cached geo, or local .mmdb)
                                                 └─► /var/lib/dcrdata (redb + LZ4 blocks)
```

---

## Hardware Guidelines

| Deployment | Minimum | Recommended |
| --- | --- | --- |
| Full Mainnet Explorer + Network Map | 2 vCPU, 4 GB RAM, 80 GB NVMe/SSD | 4 vCPU, 8 GB RAM, 120 GB NVMe SSD |

---

## Quick Start (Automated)

### Install or upgrade in one line

Point your domain's DNS `A`/`AAAA` records at the VPS, then run:

```sh
f=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/jzbz/dcrdata-rs/master/deploy.sh -o "$f" && sudo bash "$f" --domain data.dcr.pw; rm -f "$f"
```

One line handles both initial installs and upgrades:
- Downloads the full script before running it, so a dropped connection cannot execute a truncated script.
- Records your deployment choices in `/etc/default/dcrdata-deploy`, so re-runs inherit your domain, network, and options automatically.
- Installs a SHA-256 verified Rust toolchain under `/opt/rust` and Caddy from its official apt repository.
- Builds from a root-owned checkout (`/opt/dcrdata-src`) and only swaps `/usr/local/bin/dcrdata` into place after `cargo build --release --locked` succeeds — a failed build never takes down the running service.
- Detects hand-customized `/etc/caddy/Caddyfile` files (for example, Cloudflare edits) and leaves them untouched on upgrade.

### Useful flags

| Flag | Effect |
| --- | --- |
| `--domain <host>` | Domain to serve; Caddy provisions and renews a Let's Encrypt TLS certificate automatically. |
| `--http` | Serve plain HTTP on `:80` (no domain needed) — handy for quick testing. |
| `--testnet` | Index Decred testnet3 instead of mainnet. |
| `--network <net>` | Decred network: `main`, `test`, `sim`, or `reg` (default: `main`). |
| `--repo <url>` | Git repository to deploy (default: `https://github.com/jzbz/dcrdata-rs`). |
| `--branch <name>` | Git branch to deploy (default: `master`). |
| `--listen <ip:port>` | Internal bind address (default: `127.0.0.1:8888`). |
| `--data-dir <path>` | Persistent state directory (default: `/var/lib/dcrdata`). |
| `--cache-mb <n>` | `redb` cache size in MiB (default: auto-sized to ~12.5% of RAM, `128..8192`). |
| `--extra-args "<args>"` | Extra flags passed to `dcrdata serve` (e.g. `--no-tor` or `--socks5 127.0.0.1:9050`). |

---

## Cloudflare (Optional DDoS Protection)

To sit your explorer (for example `data.dcr.pw`) behind Cloudflare:

1. Point your Cloudflare `A`/`AAAA` record at the VPS (**DNS-only** first so Caddy can issue its Let's Encrypt cert, then flip to **Proxied**, or use a Cloudflare Origin Certificate).
2. Set SSL/TLS mode to **Full (strict)**.
3. Remove the `# Managed by dcrdata-rs deploy.sh` first line from `/etc/caddy/Caddyfile` (so future upgrades preserve your edit) and forward `Cf-Connecting-Ip` as `X-Real-IP` (`--trust-proxy` reads only `X-Real-IP`, ignoring `X-Forwarded-For` to prevent spoofing):

```caddyfile
data.dcr.pw {
	encode zstd gzip
	reverse_proxy 127.0.0.1:8888 {
		header_up -True-Client-IP
		header_up -X-Forwarded-For
		header_up X-Real-IP {http.request.header.Cf-Connecting-Ip}
	}

	@assets path /public/*
	header @assets Cache-Control "public, max-age=604800"

	header {
		-Server
	}
}
```

Then validate and reload Caddy:

```sh
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

---

## Common Operations

```sh
# Follow live logs
sudo journalctl -u dcrdata -f

# Check live sync & HTTP health while dcrdata.service is running
curl -sS http://127.0.0.1:8888/api/v1/status

# Inspect chain.redb offline (only when dcrdata.service is stopped; redb holds an exclusive lock while running)
sudo -u dcrdata /usr/local/bin/dcrdata --data-dir /var/lib/dcrdata status

# Roll back indexed blocks in chain.redb offline (up to 200 blocks; only when dcrdata.service is stopped)
sudo -u dcrdata /usr/local/bin/dcrdata --data-dir /var/lib/dcrdata rollback --to-height <height>

# Restart service cleanly (flushes redb & closes P2P sockets gracefully on SIGINT)
sudo systemctl restart dcrdata
```

## Running Outside `deploy.sh` (File Descriptor Limit)

`deploy.sh` configures `LimitNOFILE=65535` in `dcrdata.service`, and `dcrdata` best-effort raises its own soft `RLIMIT_NOFILE` up to `65535` on Unix startup. If you run `dcrdata` via a custom systemd unit, container, or shell whose **hard** `nofile` limit is capped at `1024`, concurrent P2P block syncing, embedded Arti Tor circuits, and 256-way clearnet crawling can hit `Too many open files (os error 24)`. Raise the limit explicitly:

- **systemd:** set `LimitNOFILE=65535` under `[Service]`
- **Shell / supervisor:** run `ulimit -n 65535` before starting `dcrdata`
- **Docker / Podman:** pass `--ulimit nofile=65535:65535`

## Optional Runtime Flags

Pass via `--extra-args` on `deploy.sh` or edit `/etc/default/dcrdata` and restart `dcrdata.service`:
- `DCRDATA_CACHE_MB=1024` — increase `redb` cache during Initial Block Download (IBD) for faster indexing.
- Tor v3 `.onion` probing is **enabled by default** via the embedded pure-Rust Arti client (state/cache under `/var/lib/dcrdata/arti`). Pass `--no-tor` (or `DCRDATA_NO_TOR=true`) to disable Tor probing, or `--socks5 127.0.0.1:9050` to use an external Tor daemon instead.
- `--crawl-seed <host[:port]>` (repeatable or comma-separated, or `DCRDATA_CRAWL_SEEDS=...`) — explicitly seed clearnet or Tor v3 `.onion` peers into the network crawler (useful for bootstrapping Tor `.onion` discovery).
- `--geoip-city /path/to/City.mmdb --geoip-asn /path/to/ASN.mmdb` — switch from cached `ip-api.com` batch lookups (which use plaintext HTTP on `ip-api.com`'s free tier) to local offline `.mmdb` databases for private, tamper-resistant geolocation.
- Background `DCR/USD` and `DCR/BTC` price polling (`GET /api/v1/price`, `GET /api/exchangerate`, `GET /api/exchanges/codes`) is **enabled by default on `main` only** (disabled on `test`, `sim`, and `reg` unless `--price` / `DCRDATA_PRICE=true` is passed). Pass `--no-price` (`DCRDATA_NO_PRICE=true`) to disable all outbound exchange requests, `--price-sources <list>` (`DCRDATA_PRICE_SOURCES=...`) to choose specific venues (`kraken,binance,mexc,pionex,gate,xt,dcrdex,coinbase,bitstamp`), `--price-interval-secs <n>` (default `60`, minimum `15`), or `--dcrdex-url <https-url>` to point at a custom DCRDEX spot API.
