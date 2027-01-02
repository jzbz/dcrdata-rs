# dcrdata-rs

Pure-Rust Decred block explorer, hybrid PoW/PoS staking tracker, decentralized treasury & consensus governance explorer, and global P2P network map — shipped as a single `dcrdata` binary (live at [data.dcr.pw](https://data.dcr.pw)) with **zero `dcrd`, zero PostgreSQL, and zero Node.js dependencies**.

## Highlights

- **Direct Decred P2P Sync (`dcrdata-sync`)**: Discovers peers via Decred HTTPS `dcrseeder` endpoints and DNS seeds, speaks protocol v12 (`addrv2`), verifies every header's BLAKE-256 (pre-DCP-0011) and BLAKE3 (DCP-0011) Proof-of-Work, verifies pre-DCP-0005 regular/stake merkle roots and DCP-0005 combined merkle roots, downloads blocks in parallel, streams live mempool transactions, and handles chain reorganizations + parent regular-tree disapprovals cleanly.
- **Embedded Storage (`dcrdata-db`)**: Stores headers, dual-tree transactions, UTXOs, O(1) address summaries, staking metrics, StakeShuffle / CoinShuffle++ mixing analytics, on-chain atomic swap history, decentralized treasury accounting (`TreasuryBase`, `TAdd`, `TSpend`), on-chain `SSGen` consensus agenda vote tallies, and daily chart aggregates in `redb` alongside LZ4-compressed block segment files (`blocks/blkNNNNN.dat`) with a rolling 200-block undo log.
- **Built-In Global P2P Network Map (`dcrdata-crawler`)**: Concurrently probes IPv4, IPv6, and Tor v3 `.onion` nodes (via an embedded pure-Rust Arti Tor client or optional SOCKS5 proxy), geolocates clearnet peers via cached `ip-api.com` batches or local `.mmdb` databases, and publishes atomic snapshots via `ArcSwap`.
- **Unified Web UI, JSON API & WebSocket (`dcrdata-web`)**: Server-rendered Askama HTML templates with embedded fonts/CSS/JS, interactive world map, pure-SVG chain charts, cached multi-source `DCR/USD` & `DCR/BTC` price feed (`/api/v1/price`, `/api/exchangerate`, `/api/exchanges/codes`, enabled by default on mainnet with `--no-price` / `--price-sources` controls), `/api/v1/*` JSON REST API, drop-in Go `decred/dcrdata` (`/api/*`, including `/api/supply` and `/api/supply/circulating`) and BitPay Insight (`/insight/api/*`) compatibility endpoints with CORS for wallets and bridges (such as Rosen Bridge), `/download/address/{addr}.csv` exports, protocol tools (decode raw tx, broadcast raw tx, verify `"Decred Signed Message:\n"` signatures), and `/ws` live event stream.

## Indexing Coverage & Storage Efficiency

### Full Dual-Tree Index (From Genesis Block 0)

Every consensus block and transaction across both the **Regular** and **Stake / Treasury** trees (`regular`, `coinbase`, `ticket`, `vote`, `revocation`, `treasurybase`, `tadd`, `tspend`, including stakeholder-disapproved regular-tree transactions) is indexed locally without an external `dcrd --txindex` or `--addrindex` node:

- **Transaction Index (`tx_loc` + `blocks/blkNNNNN.dat`)**: Maps every 32-byte `txid` to its `(height, tree, tx_index, kind, disapproved, fee, in/out totals)` record and paired LZ4-compressed raw block slice for full wire `MsgTx` decoding (inputs, scripts, outputs, `SSGen` vote bits).
- **Forward Spend Index (`spent_by`)**: Permanently records `(txid, vout) -> (spending_txid, vin)` so historical transaction outputs link directly to the transaction that spent them.
- **Address, UTXO & Rich-List Indexes (`addr_summary`, `addr_by_balance`, `addr_txs`, `addr_utxos`, `utxos`)**: Maintains O(1) per-address balance, received/spent totals, transaction counts, and UTXO counts, an O(limit) balance-sorted rich-list and wealth-distribution index (`/richlist`, `/api/v1/richlist`), full reverse-chronological per-address transaction history (with `/download/address/{addr}.csv` export, up to 10,000 rows), and live staked ticket supply (`OP_SSTX`) tracking.
- **Governance, Treasury, Mixing, Atomic Swaps & Reorg Undo (`treasury_events`, `vote_tallies`, `chart_daily`, `mix_*`, `swap_*`, `undo_log`)**: Indexes `TAdd`/`TSpend` treasury flows, consensus agenda vote tallies, daily chain series, StakeShuffle mixing rounds and live anonymity set (`/privacy`, `/api/v1/privacy`), v0 P2SH atomic swap redemptions/refunds with DCRDEX locktime buy/sell classification (`/swaps`, `/api/v1/swaps`, and per-tx swap annotations), and rolling 200-block undo logs for atomic reorgs and stakeholder regular-tree disapprovals.

### Expected Mainnet Disk Footprint (~25–35 GB)

| Path | Contents | Full Mainnet Size (~1.14M blocks) |
| --- | --- | --- |
| `blocks/blkNNNNN.dat` | Append-only 128 MiB LZ4-compressed raw consensus blocks | ~8–11 GB |
| `chain.redb` | Verified headers + all B-tree transaction, spend, UTXO, address, staking, treasury & chart indexes | ~16–24 GB |
| `crawler.redb` + `arti/` | P2P node state, geolocation cache, and embedded Tor directory cache | < 50 MB |

### Why Footprint Is ~4–6× Smaller Than Legacy `dcrd` + `dcrdata`

1. **One copy of raw transactions & scripts instead of three**: Legacy deployments stored chain data across `dcrd --txindex` (LevelDB), `dcrdata`'s BoltDB/SQLite stake database, and PostgreSQL relational tables + indexes + WAL (~140–180+ GB combined). Here, raw blocks (with all scripts and signatures) are stored once in LZ4 segment files, while `tx_loc` stores only a compact `postcard`-encoded pointer/summary and decompresses full transactions on demand.
2. **Fixed-width binary keys instead of SQL tuple headers & ASCII strings**: Replaces PostgreSQL's 23-byte per-row `HeapTupleHeader`, MVCC metadata, 64-character hex hashes, and Base58 address strings across hundreds of millions of `vins`/`vouts`/`addresses` rows with fixed 21-byte binary `AddrKey`s (`1-byte tag + 20-byte hash160`), raw 36-byte `([u8; 32], u32)` outpoints, one net-delta row per `(addr_key, height, tree, tx_index) -> i64` in `addr_txs`, O(1) running `AddrTotals`, and immediate pruning of spent outputs from live `utxos` / `addr_utxos`.
3. **In-process P2P decoding & batched `redb` transactions**: Parses Decred P2P wire messages directly in memory via `dcroxide` and commits 512-block IBD batches in single `redb` write transactions — eliminating `dcrd` JSON-RPC/WebSocket serialization, SQL parsing/planning overhead, and competing daemon caches.
4. **Compile-time Askama SSR & lock-free `ArcSwap` hot state**: Compiles HTML templates directly into native Rust formatting, embeds static assets into the binary, and serves live sync and crawler snapshots through lock-free `ArcSwap` pointers.

## Workspace Layout

| Crate | Responsibility |
| --- | --- |
| `crates/dcrdata-db` | `ChainStore` (`chain.redb`), LZ4 `BlockBlobStore`, `CrawlerStore` (`crawler.redb`), dual-tree & undo indexing |
| `crates/dcrdata-sync` | Async `dcroxide-wire` P2P client, HTTPS seeder/DNS discovery, header & parallel block sync, live mempool & broadcaster |
| `crates/dcrdata-crawler` | Multi-pass clearnet + embedded Arti Tor `.onion` crawler, geolocation, atomic `NetworkSnapshot` builder |
| `crates/dcrdata-web` | Axum router, Askama templates, embedded `public/` assets, tiered rate limiter, `/api/v1/*`, `/ws` |
| `src/main.rs` | Single `dcrdata` CLI (`serve`, `sync`, `crawl`, `status`, `rollback`) |

## Quick Start (Local)

Requires Rust 1.100+ (edition 2024).

```sh
# Build release binary
cargo build --release --locked

# Start unified explorer + P2P sync + network map on http://127.0.0.1:8888/
./target/release/dcrdata --data-dir ./dcrdata-state serve

# Or sync up to a fixed height for a quick test
./target/release/dcrdata --data-dir ./dcrdata-state sync --max-height 1000 --once
./target/release/dcrdata --data-dir ./dcrdata-state status

# Or run a single network-map crawl pass
./target/release/dcrdata --data-dir ./dcrdata-state crawl --once
```

`dcrdata` automatically raises its soft open-file limit (`RLIMIT_NOFILE`) toward `65535` on Unix startup; if your shell or container caps the hard limit at `1024`, raise it first (`ulimit -n 65535` / `LimitNOFILE=65535`) to avoid `Too many open files (os error 24)` during sync and crawling.

## Production Deployment

See [DEPLOY.md](DEPLOY.md) for turnkey Debian / Ubuntu VPS deployment with `deploy.sh`, systemd hardening, and Caddy automatic HTTPS.

## License

ISC — see [LICENSE](LICENSE).
