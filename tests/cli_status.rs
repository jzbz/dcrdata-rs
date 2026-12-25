use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use dcrdata_db::{ChainStore, DcrNetwork};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "dcrdata-cli-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn status_subcommand_does_not_create_databases_on_missing_or_sync_only_dir() {
    let bin = env!("CARGO_BIN_EXE_dcrdata");
    let guard = TempDirGuard::new("status");

    // 1. Missing directory: `dcrdata status` must fail and create zero directories or `.redb` files.
    let missing = guard.0.join("nonexistent-data-dir");
    let out_missing = Command::new(bin)
        .args(["--data-dir", missing.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(
        !out_missing.status.success(),
        "status on missing --data-dir must exit non-zero"
    );
    assert!(
        !missing.exists(),
        "status on missing --data-dir must not create {}",
        missing.display()
    );

    // 2. Sync-only directory (`chain.redb` exists, `crawler.redb` absent): `status` must succeed
    //    without creating an empty `crawler.redb` file as a side effect.
    let sync_only = guard.0.join("sync-only");
    {
        let store = ChainStore::open(&sync_only, DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let genesis = &DcrNetwork::Simnet.params().genesis_block;
        store.connect_blocks_batch(&[(0, genesis)]).unwrap();
    }
    assert!(!sync_only.join("crawler.redb").exists());

    let out_sync = Command::new(bin)
        .args([
            "--network",
            "sim",
            "--data-dir",
            sync_only.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert!(
        out_sync.status.success(),
        "status on initialized sync-only dir failed: {}",
        String::from_utf8_lossy(&out_sync.stderr)
    );
    assert!(
        !sync_only.join("crawler.redb").exists(),
        "status must not create crawler.redb when absent"
    );

    // 3. `status` must open strictly read-only: removing `spv_headers.dat` and planting an
    //    orphaned `blocks/blk00001.dat` must leave both untouched.
    let spv_path = sync_only.join("spv_headers.dat");
    let _ = fs::remove_file(&spv_path);
    let orphan_seg = sync_only.join("blocks").join("blk00001.dat");
    fs::write(&orphan_seg, b"orphan-must-stay").unwrap();

    let out_ro = Command::new(bin)
        .args([
            "--network",
            "sim",
            "--data-dir",
            sync_only.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert!(
        out_ro.status.success(),
        "read-only status failed: {}",
        String::from_utf8_lossy(&out_ro.stderr)
    );
    assert!(!spv_path.exists(), "status must not create spv_headers.dat");
    assert!(
        orphan_seg.exists(),
        "status must not truncate or remove orphaned segment files"
    );
}

#[test]
fn rollback_subcommand_handles_missing_dir_noop_and_valid_rollback() {
    let bin = env!("CARGO_BIN_EXE_dcrdata");
    let guard = TempDirGuard::new("rollback");

    // 1. Missing directory: `dcrdata rollback` must fail without creating directories or `.redb`.
    let missing = guard.0.join("nonexistent-rollback-dir");
    let out_missing = Command::new(bin)
        .args([
            "--data-dir",
            missing.to_str().unwrap(),
            "rollback",
            "--to-height",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        !out_missing.status.success(),
        "rollback on missing --data-dir must exit non-zero"
    );
    assert!(
        !missing.exists(),
        "rollback on missing --data-dir must not create {}",
        missing.display()
    );

    // 2. Initialized Simnet store with genesis + height 1 -> roll back to height 0.
    let db_dir = guard.0.join("sim-rollback");
    {
        let store = ChainStore::open(&db_dir, DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let mut blk1 = genesis.clone();
        blk1.header.prev_block = genesis.block_hash();
        blk1.header.height = 1;
        blk1.header.timestamp = genesis.header.timestamp + 60;
        blk1.header.vote_bits = 1;
        blk1.transactions.clear();
        blk1.stransactions.clear();
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();
    }

    let out_rb = Command::new(bin)
        .args([
            "--network",
            "sim",
            "--data-dir",
            db_dir.to_str().unwrap(),
            "rollback",
            "--to-height",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        out_rb.status.success(),
        "rollback to height 0 failed: {}",
        String::from_utf8_lossy(&out_rb.stderr)
    );
    assert!(
        !db_dir.join("crawler.redb").exists(),
        "rollback must not create crawler.redb"
    );

    let out_status = Command::new(bin)
        .args([
            "--network",
            "sim",
            "--data-dir",
            db_dir.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert!(out_status.status.success());
    let stdout = String::from_utf8_lossy(&out_status.stdout);
    assert!(
        stdout.contains("indexed:        0 ("),
        "expected indexed height 0 after rollback, got:\n{stdout}"
    );

    // 3. Target height >= current tip is a clean no-op.
    let out_noop = Command::new(bin)
        .args([
            "--network",
            "sim",
            "--data-dir",
            db_dir.to_str().unwrap(),
            "rollback",
            "--to-height",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        out_noop.status.success(),
        "no-op rollback failed: {}",
        String::from_utf8_lossy(&out_noop.stderr)
    );
}

#[test]
fn crawl_subcommand_succeeds_while_chain_store_is_locked_and_creates_no_chain_files() {
    let bin = env!("CARGO_BIN_EXE_dcrdata");
    let guard = TempDirGuard::new("crawl");

    // 1. `dcrdata crawl` must succeed while `chain.redb` is locked by another process/handle
    //    (e.g. `dcrdata serve --no-crawl` or `dcrdata sync`).
    let shared_dir = guard.0.join("shared-data-dir");
    let _held_chain_store =
        ChainStore::open(&shared_dir, DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
    let out_locked = Command::new(bin)
        .args([
            "--network",
            "sim",
            "--data-dir",
            shared_dir.to_str().unwrap(),
            "crawl",
            "--no-tor",
            "--max-probes",
            "0",
            "--skip-geo",
            "--once",
        ])
        .output()
        .unwrap();
    assert!(
        out_locked.status.success(),
        "crawl --once must succeed while chain.redb is locked, stderr:\n{}",
        String::from_utf8_lossy(&out_locked.stderr)
    );
    assert!(shared_dir.join("crawler.redb").is_file());

    // 2. Running `dcrdata crawl` on an empty crawl-only directory must create `crawler.redb`
    //    without creating stray `chain.redb`, `blocks/`, or `spv_headers.dat` files.
    let crawl_only = guard.0.join("crawl-only-dir");
    let out_fresh = Command::new(bin)
        .args([
            "--network",
            "sim",
            "--data-dir",
            crawl_only.to_str().unwrap(),
            "crawl",
            "--no-tor",
            "--max-probes",
            "0",
            "--skip-geo",
            "--once",
        ])
        .output()
        .unwrap();
    assert!(
        out_fresh.status.success(),
        "crawl --once on empty dir failed:\n{}",
        String::from_utf8_lossy(&out_fresh.stderr)
    );
    assert!(crawl_only.join("crawler.redb").is_file());
    assert!(
        !crawl_only.join("chain.redb").exists(),
        "crawl must not create chain.redb on a crawl-only directory"
    );
    assert!(!crawl_only.join("blocks").exists());
    assert!(!crawl_only.join("spv_headers.dat").exists());
}
