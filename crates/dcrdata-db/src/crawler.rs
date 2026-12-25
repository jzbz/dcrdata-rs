//! `crawler.redb` store: persisted P2P nodes and IP geolocation cache.
//!
//! Kept in a separate `redb` file from `chain.redb` so network-map crawl cycles
//! never contend with the block indexer's write lock.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use redb::{
    Database, ReadOnlyDatabase, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition,
};

use crate::error::Result;
use crate::types::{CrawledNode, GeoRecord};

const NODES: TableDefinition<&str, &[u8]> = TableDefinition::new("nodes");
const GEO_CACHE: TableDefinition<&str, &[u8]> = TableDefinition::new("geo_cache");

/// Maximum `redb` page-cache budget for `crawler.redb` (8 MiB; file is typically < 1 MiB).
const CRAWLER_CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Embedded `redb` store for the P2P network crawler and geolocation cache.
pub struct CrawlerStore {
    db: Database,
}

impl CrawlerStore {
    /// Opens or creates `crawler.redb` inside `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;
        let db_path = dir.join("crawler.redb");
        let (db, _) =
            crate::open_redb_with_repair_log(&db_path, "crawler.redb", CRAWLER_CACHE_BYTES, false)?;

        let txn = db.begin_write()?;
        {
            let _ = txn.open_table(NODES)?;
            let _ = txn.open_table(GEO_CACHE)?;
        }
        txn.commit()?;

        Ok(Self { db })
    }

    /// Returns the number of persisted node records by opening `crawler.redb` strictly
    /// read-only without creating files or starting write transactions.
    pub fn node_count_read_only(data_dir: impl AsRef<Path>) -> Result<u64> {
        let db_path = data_dir.as_ref().join("crawler.redb");
        let db = ReadOnlyDatabase::open(&db_path)?;
        let txn = db.begin_read()?;
        match txn.open_table(NODES) {
            Ok(tbl) => Ok(tbl.len()?),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(0),
            Err(e) => Err(e.into()),
        }
    }

    /// Returns the number of persisted node records without deserializing rows.
    pub fn node_count(&self) -> Result<u64> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(NODES)?;
        Ok(tbl.len()?)
    }

    /// Loads all persisted [`CrawledNode`] records on startup.
    pub fn load_nodes(&self) -> Result<Vec<CrawledNode>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(NODES)?;
        let mut out = Vec::new();
        for item in tbl.iter()? {
            let (_, v) = item?;
            out.push(postcard::from_bytes(v.value())?);
        }
        Ok(out)
    }

    /// Reconciles the persisted node table with `nodes` in a single atomic transaction,
    /// removing only absent keys and skipping rewrites for unchanged records.
    pub fn save_nodes(&self, nodes: &[CrawledNode]) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut tbl = txn.open_table(NODES)?;
            let keep_keys: HashSet<&str> = nodes.iter().map(|n| n.key.as_str()).collect();
            let stale_keys: Vec<String> = tbl
                .iter()?
                .filter_map(|r| match r {
                    Ok((k, _)) => {
                        let key = k.value();
                        (!keep_keys.contains(key)).then(|| Ok(key.to_string()))
                    }
                    Err(e) => Some(Err(e)),
                })
                .collect::<std::result::Result<_, _>>()?;
            for k in stale_keys {
                tbl.remove(k.as_str())?;
            }
            for node in nodes {
                let bytes = postcard::to_allocvec(node)?;
                let unchanged = tbl
                    .get(node.key.as_str())?
                    .is_some_and(|existing| existing.value() == bytes.as_slice());
                if !unchanged {
                    tbl.insert(node.key.as_str(), bytes.as_slice())?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Looks up a cached [`GeoRecord`] by IP string.
    pub fn get_geo(&self, ip: &str) -> Result<Option<GeoRecord>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(GEO_CACHE)?;
        tbl.get(ip)?
            .map(|v| Ok(postcard::from_bytes(v.value())?))
            .transpose()
    }

    /// Looks up a batch of cached [`GeoRecord`] entries in a single `redb` read transaction.
    pub fn get_geo_batch<S: AsRef<str>>(&self, ips: &[S]) -> Result<HashMap<String, GeoRecord>> {
        if ips.is_empty() {
            return Ok(HashMap::new());
        }
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(GEO_CACHE)?;
        let mut out = HashMap::with_capacity(ips.len());
        for ip in ips {
            let key = ip.as_ref();
            if out.contains_key(key) {
                continue;
            }
            if let Some(raw) = tbl.get(key)? {
                out.insert(key.to_string(), postcard::from_bytes(raw.value())?);
            }
        }
        Ok(out)
    }

    /// Upserts a batch of `(ip, GeoRecord)` entries into `geo_cache`.
    pub fn put_geo_batch(&self, entries: &[(String, GeoRecord)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let txn = self.db.begin_write()?;
        {
            let mut tbl = txn.open_table(GEO_CACHE)?;
            for (ip, rec) in entries {
                let bytes = postcard::to_allocvec(rec)?;
                tbl.insert(ip.as_str(), bytes.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Removes `geo_cache` entries older than `cutoff_ts` and trims oldest remaining rows
    /// if the table exceeds `max_entries`. Returns the number of removed entries.
    pub fn prune_geo_older_than(&self, cutoff_ts: u64, max_entries: usize) -> Result<usize> {
        let txn = self.db.begin_write()?;
        let mut removed = 0usize;
        {
            let mut tbl = txn.open_table(GEO_CACHE)?;
            let mut expired: Vec<String> = Vec::new();
            let mut kept: Vec<(u64, String)> = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let key = k.value().to_string();
                match postcard::from_bytes::<GeoRecord>(v.value()) {
                    Ok(rec) if rec.fetched_at >= cutoff_ts => {
                        kept.push((rec.fetched_at, key));
                    }
                    _ => {
                        expired.push(key);
                    }
                }
            }
            for key in expired {
                if tbl.remove(key.as_str())?.is_some() {
                    removed += 1;
                }
            }
            if kept.len() > max_entries {
                kept.sort_unstable_by_key(|(ts, _)| *ts);
                let excess = kept.len() - max_entries;
                for (_, key) in kept.into_iter().take(excess) {
                    if tbl.remove(key.as_str())?.is_some() {
                        removed += 1;
                    }
                }
            }
        }
        txn.commit()?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn sample_node(key: &str, last_seen: u64) -> CrawledNode {
        CrawledNode {
            key: key.to_string(),
            host: key.to_string(),
            port: 9108,
            net_type: "ipv4".to_string(),
            user_agent: "/dcrd:2.1.0/".to_string(),
            protocol_version: 13,
            services: 1,
            has_node_network: true,
            start_height: 100,
            last_seen,
            last_success: last_seen,
            first_seen: last_seen,
            latency_ms: 25,
        }
    }

    fn sample_geo(fetched_at: u64, code: &str) -> GeoRecord {
        GeoRecord {
            country_name: code.to_string(),
            country_code: code.to_string(),
            city: String::new(),
            lat: 0.0,
            lon: 0.0,
            asn: String::new(),
            fetched_at,
        }
    }

    #[test]
    fn crawler_store_diff_save_geo_batch_prune_and_read_only_count() {
        let dir = tempdir().unwrap();
        let store = CrawlerStore::open(dir.path()).unwrap();

        store
            .save_nodes(&[
                sample_node("1.1.1.1:9108", 100),
                sample_node("2.2.2.2:9108", 100),
                sample_node("3.3.3.3:9108", 100),
            ])
            .unwrap();
        assert_eq!(store.node_count().unwrap(), 3);

        // Update node 2, keep node 3 unchanged, drop node 1, add node 4.
        store
            .save_nodes(&[
                sample_node("2.2.2.2:9108", 200),
                sample_node("3.3.3.3:9108", 100),
                sample_node("4.4.4.4:9108", 200),
            ])
            .unwrap();
        let mut loaded = store.load_nodes().unwrap();
        loaded.sort_by(|a, b| a.key.cmp(&b.key));
        let keys: Vec<&str> = loaded.iter().map(|n| n.key.as_str()).collect();
        assert_eq!(keys, vec!["2.2.2.2:9108", "3.3.3.3:9108", "4.4.4.4:9108"]);
        assert_eq!(loaded[0].last_seen, 200);
        assert_eq!(loaded[1].last_seen, 100);

        // Batched geo lookup + age/cap pruning.
        store
            .put_geo_batch(&[
                ("1.1.1.1".into(), sample_geo(10, "AU")),
                ("2.2.2.2".into(), sample_geo(50, "US")),
                ("3.3.3.3".into(), sample_geo(80, "DE")),
                ("4.4.4.4".into(), sample_geo(90, "CA")),
            ])
            .unwrap();
        let batch = store
            .get_geo_batch(&["1.1.1.1", "3.3.3.3", "9.9.9.9", "1.1.1.1"])
            .unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch["1.1.1.1"].country_code, "AU");
        assert_eq!(batch["3.3.3.3"].country_code, "DE");

        let removed = store.prune_geo_older_than(40, 2).unwrap();
        assert_eq!(
            removed, 2,
            "expired 1.1.1.1 and oldest over-cap 2.2.2.2 must be pruned"
        );
        assert!(store.get_geo("1.1.1.1").unwrap().is_none());
        assert!(store.get_geo("2.2.2.2").unwrap().is_none());
        assert!(store.get_geo("3.3.3.3").unwrap().is_some());
        assert!(store.get_geo("4.4.4.4").unwrap().is_some());

        drop(store);
        assert_eq!(CrawlerStore::node_count_read_only(dir.path()).unwrap(), 3);
    }
}
