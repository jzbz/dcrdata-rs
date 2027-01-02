//! Embedded `redb` + LZ4 block storage and blockchain index for `dcrdata-rs`.

pub mod blobs;
pub mod chain;
pub mod crawler;
pub mod error;
pub mod network;
pub mod types;

pub use blobs::{BlockBlobStore, PreparedBlob};
pub use chain::{ChainStore, MAX_RAW_HEADERS_BATCH, MAX_UNDO_DEPTH, PreparedBlock};
pub use crawler::CrawlerStore;
pub use error::{DbError, Result};
pub use network::DcrNetwork;
pub use types::{
    AddrKey, AddrTotals, AddrUndoDelta, AgendaChoiceTally, AgendaSummary, BlockBlobPtr,
    BlockHeaderInfo, BlockMeta, BlockMixUndo, BlockSwapUndo, BlockUndo, CSPP_DENOM_EXPONENTS,
    CSPP_DENOMINATIONS, ChainSummary, CrawledNode, DEX_BUY_MAX_LOCKTIME_SECS,
    DEX_SELL_MAX_LOCKTIME_SECS, DailyMixStats, DailyStats, DailySwapStats, GeoRecord, HeaderMeta,
    MIN_SWAP_SIG_SCRIPT_LEN, MIX_UTXO_FLAG_STAKE_TREE, MIX_UTXO_FLAG_TICKET, MixEvent, MixTreeUndo,
    MixTxInfo, MixTxKind, MixingSummary, ParsedSwapSpend, PowEra, ResolvedAddrUtxo,
    SOLO_TICKET_MIX_FEE, ScriptKind, SwapDirection, SwapEvent, SwapStatus, SwapSummary,
    SwapUndoEvent, TreasuryEvent, TreasuryEventKind, TreeUndo, TxKind, TxLoc, TxSwapAnnotation,
    TxSwapRole, UtxoEntry, WealthBracket, classify_mix_tx, classify_standalone_tx, classify_tx,
    cspp_denom_index, extract_swap_from_sig_script, infer_dex_swap_direction, is_mix_tx,
    is_mixed_split_tx,
};

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use redb::Database;

/// Opens or creates a `redb` database with `cache_bytes` and logs allocator-repair progress
/// whenever the file was not shut down cleanly (or `check_integrity` is enabled).
pub(crate) fn open_redb_with_repair_log(
    db_path: &Path,
    label: &'static str,
    cache_bytes: usize,
    check_integrity: bool,
) -> std::result::Result<(Database, bool), redb::DatabaseError> {
    let started = Instant::now();
    let repaired = Arc::new(AtomicBool::new(false));
    let repaired_cb = Arc::clone(&repaired);
    let state = Mutex::new((None::<u8>, Instant::now()));

    let mut builder = Database::builder();
    builder
        .set_cache_size(cache_bytes)
        .set_check_integrity_on_open(check_integrity)
        .set_repair_callback(move |session| {
            let progress_pct = session.progress().clamp(0.0, 1.0) * 100.0;
            let pct = progress_pct.floor() as u8;
            let step = (pct / 5) * 5;
            if !repaired_cb.swap(true, Ordering::Relaxed) {
                if let Ok(mut guard) = state.lock() {
                    *guard = (Some(step), Instant::now());
                }
                tracing::warn!(
                    "{label} was not shut down cleanly; repairing redb allocator metadata ({pct}%)"
                );
                return;
            }
            if let Ok(mut guard) = state.lock() {
                let (last_step, last_log) = *guard;
                let advanced_step = last_step.is_none_or(|prev| step >= prev.saturating_add(5));
                let elapsed_tick = last_log.elapsed() >= Duration::from_secs(10);
                if advanced_step || elapsed_tick {
                    *guard = (Some(step), Instant::now());
                    tracing::info!(
                        "{label} repair progress: {progress_pct:.1}% ({:.1}s elapsed)",
                        started.elapsed().as_secs_f64()
                    );
                }
            }
        });

    let db = builder.create(db_path)?;
    let did_repair = repaired.load(Ordering::Relaxed);
    if did_repair {
        tracing::info!(
            "{label} repair complete in {:.1}s",
            started.elapsed().as_secs_f64()
        );
    }
    Ok((db, did_repair))
}

#[cfg(test)]
mod tests {
    use dcroxide_chainhash::Hash;
    use dcroxide_standalone::calc_combined_tx_tree_merkle_root;
    use dcroxide_txscript::stdaddr::{
        Address, new_address_pub_key_hash_ecdsa_secp256k1_v0, new_address_script_hash_v0_from_hash,
    };
    use dcroxide_txscript::{
        OP_0, OP_CHECKSIG, OP_DATA_20, OP_DUP, OP_EQUALVERIFY, OP_HASH160, OP_RETURN, OP_SSGEN,
        OP_SSRTX, OP_SSTX, OP_SSTXCHANGE, OP_TADD, OP_TGEN, OP_TSPEND, ScriptBuilder,
    };
    use dcroxide_wire::{
        BlockHeader, MsgBlock, MsgTx, NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX, OutPoint,
        TX_TREE_REGULAR, TX_TREE_STAKE, TxIn, TxOut, TxSerializeType,
    };
    use tempfile::tempdir;

    use super::*;

    fn p2pkh_script(hash: [u8; 20]) -> Vec<u8> {
        let mut s = Vec::with_capacity(25);
        s.push(OP_DUP);
        s.push(OP_HASH160);
        s.push(OP_DATA_20);
        s.extend_from_slice(&hash);
        s.push(OP_EQUALVERIFY);
        s.push(OP_CHECKSIG);
        s
    }

    fn stake_p2pkh_script(prefix_op: u8, hash: [u8; 20]) -> Vec<u8> {
        let mut s = Vec::with_capacity(26);
        s.push(prefix_op);
        s.extend_from_slice(&p2pkh_script(hash));
        s
    }

    fn make_coinbase(height: u32, payout_script: Vec<u8>, amount_atoms: i64) -> MsgTx {
        let mut sig_script = Vec::new();
        sig_script.extend_from_slice(&height.to_le_bytes());
        let mut height_return = vec![OP_RETURN, 0x0c];
        height_return.extend_from_slice(&height.to_le_bytes());
        height_return.extend_from_slice(&[0u8; 8]);
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: amount_atoms,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: sig_script,
            }],
            tx_out: vec![
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: height_return,
                },
                TxOut {
                    value: amount_atoms,
                    version: 0,
                    pk_script: payout_script,
                },
            ],
            lock_time: 0,
            expiry: 0,
        }
    }

    fn make_treasury_base(height: u32, amount_atoms: i64) -> MsgTx {
        let mut op_ret = vec![OP_RETURN, 0x0c];
        op_ret.extend_from_slice(&height.to_le_bytes());
        op_ret.extend_from_slice(&[0u8; 8]);
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: amount_atoms,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: amount_atoms,
                    version: 0,
                    pk_script: vec![OP_TADD],
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: op_ret,
                },
            ],
            lock_time: 0,
            expiry: 0,
        }
    }

    fn make_sstx(
        prev_hash: Hash,
        prev_vout: u32,
        prev_val: i64,
        ticket_price: i64,
        fee: i64,
        owner_hash: [u8; 20],
    ) -> MsgTx {
        let mut commit_data = Vec::with_capacity(30);
        commit_data.extend_from_slice(&owner_hash);
        commit_data.extend_from_slice(&(ticket_price as u64).to_le_bytes());
        commit_data.extend_from_slice(&0u16.to_le_bytes());
        let commit_script = ScriptBuilder::new()
            .add_op(OP_RETURN)
            .add_data(&commit_data)
            .script()
            .unwrap();
        let change = prev_val - ticket_price - fee;
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: prev_hash,
                    index: prev_vout,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: prev_val,
                block_height: 1,
                block_index: 0,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![
                TxOut {
                    value: ticket_price,
                    version: 0,
                    pk_script: stake_p2pkh_script(OP_SSTX, owner_hash),
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: commit_script,
                },
                TxOut {
                    value: change,
                    version: 0,
                    pk_script: stake_p2pkh_script(OP_SSTXCHANGE, owner_hash),
                },
            ],
            lock_time: 0,
            expiry: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_ssgen(
        voted_block_hash: Hash,
        voted_height: u32,
        ticket_hash: Hash,
        ticket_price: i64,
        vote_reward: i64,
        vote_bits: u16,
        vote_version: u32,
        owner_hash: [u8; 20],
    ) -> MsgTx {
        let block_ref =
            dcroxide_txscript::generate_ssgen_block_ref(voted_block_hash, voted_height).unwrap();
        let mut vb_data = Vec::with_capacity(6);
        vb_data.extend_from_slice(&vote_bits.to_le_bytes());
        vb_data.extend_from_slice(&vote_version.to_le_bytes());
        let vote_script = ScriptBuilder::new()
            .add_op(OP_RETURN)
            .add_data(&vb_data)
            .script()
            .unwrap();

        MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![
                TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: vote_reward,
                    block_height: NULL_BLOCK_HEIGHT,
                    block_index: NULL_BLOCK_INDEX,
                    signature_script: DcrNetwork::Simnet.params().stake_base_sig_script.clone(),
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: ticket_hash,
                        index: 0,
                        tree: TX_TREE_STAKE,
                    },
                    sequence: u32::MAX,
                    value_in: ticket_price,
                    block_height: 1,
                    block_index: 1,
                    signature_script: vec![OP_0],
                },
            ],
            tx_out: vec![
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: block_ref,
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: vote_script,
                },
                TxOut {
                    value: ticket_price + vote_reward,
                    version: 0,
                    pk_script: stake_p2pkh_script(OP_SSGEN, owner_hash),
                },
            ],
            lock_time: 0,
            expiry: 0,
        }
    }

    fn make_ssrtx(ticket_hash: Hash, ticket_price: i64, fee: i64, owner_hash: [u8; 20]) -> MsgTx {
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: ticket_hash,
                    index: 0,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: ticket_price,
                block_height: 1,
                block_index: 1,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![TxOut {
                value: ticket_price - fee,
                version: 0,
                pk_script: stake_p2pkh_script(OP_SSRTX, owner_hash),
            }],
            lock_time: 0,
            expiry: 0,
        }
    }

    fn make_tadd(
        prev_hash: Hash,
        prev_vout: u32,
        prev_val: i64,
        add_amount: i64,
        fee: i64,
        change_hash: [u8; 20],
    ) -> MsgTx {
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: prev_hash,
                    index: prev_vout,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: prev_val,
                block_height: 1,
                block_index: 0,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![
                TxOut {
                    value: add_amount,
                    version: 0,
                    pk_script: vec![OP_TADD],
                },
                TxOut {
                    value: prev_val - add_amount - fee,
                    version: 0,
                    pk_script: stake_p2pkh_script(OP_SSTXCHANGE, change_hash),
                },
            ],
            lock_time: 0,
            expiry: 0,
        }
    }

    fn make_tspend(payout: i64, fee: i64, recipient_hash: [u8; 20]) -> MsgTx {
        let mut op_ret = vec![OP_RETURN, 0x20];
        op_ret.extend_from_slice(&[0xab; 32]);
        let mut sig_script = Vec::with_capacity(100);
        sig_script.push(64);
        sig_script.extend_from_slice(&[0x11; 64]);
        sig_script.push(33);
        sig_script.extend_from_slice(&[
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ]);
        sig_script.push(OP_TSPEND);
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: payout + fee,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: sig_script,
            }],
            tx_out: vec![
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: op_ret,
                },
                TxOut {
                    value: payout,
                    version: 0,
                    pk_script: stake_p2pkh_script(OP_TGEN, recipient_hash),
                },
            ],
            lock_time: 0,
            expiry: 50,
        }
    }

    fn make_block(
        prev: &MsgBlock,
        height: u32,
        timestamp: u32,
        vote_bits: u16,
        transactions: Vec<MsgTx>,
        stransactions: Vec<MsgTx>,
    ) -> MsgBlock {
        let merkle_root = calc_combined_tx_tree_merkle_root(&transactions, &stransactions);
        let mut block = MsgBlock {
            header: BlockHeader {
                version: 9,
                prev_block: prev.block_hash(),
                merkle_root,
                stake_root: Hash::ZERO,
                vote_bits,
                final_state: [0; 6],
                voters: stransactions
                    .iter()
                    .filter(|t| dcroxide_stake::is_ssgen(t))
                    .count() as u16,
                fresh_stake: stransactions
                    .iter()
                    .filter(|t| dcroxide_stake::is_sstx(t))
                    .count() as u8,
                revocations: stransactions
                    .iter()
                    .filter(|t| dcroxide_stake::is_ssrtx(t))
                    .count() as u8,
                pool_size: 40_960,
                bits: 0x207f_ffff,
                sbits: 100_0000_0000,
                height,
                size: 0,
                timestamp,
                nonce: height,
                extra_data: [0; 32],
                stake_version: 11,
            },
            transactions,
            stransactions,
        };
        block.header.size = block.serialize_size() as u32;
        block
    }

    fn p2pkh_addr(hash: [u8; 20]) -> (Address, AddrKey) {
        let addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(&hash, DcrNetwork::Simnet.params())
            .unwrap();
        let key = AddrKey::from_address(&addr);
        (addr, key)
    }

    #[test]
    fn connect_dual_tree_stake_treasury_and_rollback() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 16 * 1024 * 1024).unwrap();

        let alice_h = [0x11; 20];
        let bob_h = [0x22; 20];
        let carol_h = [0x33; 20];
        let (_, alice_key) = p2pkh_addr(alice_h);
        let (_, bob_key) = p2pkh_addr(bob_h);
        let (_, carol_key) = p2pkh_addr(carol_h);
        let zero_addr_key = AddrKey([0u8; 21]);

        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();

        // Block 1: Coinbase (80 DCR to Alice + 20 DCR to Bob = 100 DCR) + TreasuryBase (10 DCR).
        let mut cb1 = make_coinbase(1, p2pkh_script(alice_h), 80_0000_0000);
        cb1.tx_in[0].value_in = 100_0000_0000;
        cb1.tx_out.push(TxOut {
            value: 20_0000_0000,
            version: 0,
            pk_script: p2pkh_script(bob_h),
        });
        let cb1_txid = cb1.tx_hash();
        let tbase1 = make_treasury_base(1, 10_0000_0000);
        assert!(dcroxide_stake::is_treasury_base(&tbase1));
        let blk1 = make_block(&genesis, 1, 1_700_000_000, 0x0001, vec![cb1], vec![tbase1]);

        // Block 2:
        // Stake (connected first): TreasuryBase (5 DCR) + Alice buys 30 DCR ticket from cb1:1 (0.005 fee, 49.995 SStxChange)
        //        + Bob submits TAdd 2 DCR from cb1:2 (0.001 fee, 17.999 change).
        // Regular (connected second): Coinbase (10 DCR + 0.01 fee) to Alice + Alice spends same-block SStxChange (ticket:2)
        //        sending 10 DCR to Bob (0.01 fee, 39.985 change to Alice).
        let tbase2 = make_treasury_base(2, 5_0000_0000);
        let ticket = make_sstx(cb1_txid, 1, 80_0000_0000, 30_0000_0000, 50_0000, alice_h);
        assert!(dcroxide_stake::is_sstx(&ticket));
        let ticket_txid = ticket.tx_hash();
        let tadd = make_tadd(cb1_txid, 2, 20_0000_0000, 2_0000_0000, 10_0000, bob_h);
        assert!(dcroxide_stake::is_tadd(&tadd));

        let pay_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: ticket_txid,
                    index: 2,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: 49_9950_0000,
                block_height: 2,
                block_index: 1,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![
                TxOut {
                    value: 10_0000_0000,
                    version: 0,
                    pk_script: p2pkh_script(bob_h),
                },
                TxOut {
                    value: 39_9850_0000,
                    version: 0,
                    pk_script: p2pkh_script(alice_h),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let mut cb2 = make_coinbase(2, p2pkh_script(alice_h), 10_0100_0000);
        cb2.tx_in[0].value_in = 10_0000_0000;
        let blk2 = make_block(
            &blk1,
            2,
            1_700_000_300,
            0x0001,
            vec![cb2, pay_tx],
            vec![tbase2, ticket, tadd],
        );

        // Block 3:
        // Regular: Coinbase (10 DCR).
        // Stake: TreasuryBase (5 DCR) + Vote on ticket (1.5 DCR reward, version 11, vote_bits 0x0005)
        //        + TSpend (4 DCR payout to Carol, 0.01 DCR fee).
        let cb3 = make_coinbase(3, p2pkh_script(alice_h), 10_0000_0000);
        let tbase3 = make_treasury_base(3, 5_0000_0000);
        let vote = make_ssgen(
            blk2.block_hash(),
            2,
            ticket_txid,
            30_0000_0000,
            1_5000_0000,
            0x0005,
            11,
            alice_h,
        );
        assert!(dcroxide_stake::is_ssgen(&vote));
        let tspend = make_tspend(4_0000_0000, 100_0000, carol_h);
        assert!(dcroxide_stake::is_tspend(&tspend));
        let blk3 = make_block(
            &blk2,
            3,
            1_700_000_600,
            0x0001,
            vec![cb3],
            vec![tbase3, vote, tspend],
        );

        let summary = store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2), (3, &blk3)])
            .unwrap();
        assert_eq!(summary.indexed_height, Some(3));
        assert_eq!(summary.total_tickets, 1);
        assert_eq!(summary.total_votes, 1);
        // Consensus-approved supply (matching dcrd getcoinsupply):
        // blk1 (100 approved by blk2 + 10 tbase) + blk2 (10 approved by blk3 + 5 tbase)
        // + blk3 (5 tbase + 1.5 vote; blk3's 10 PoW pending blk4 approval) = 131.5 DCR.
        assert_eq!(summary.total_issued_atoms, 131_5000_0000);
        // Treasury: +10 +5 +2 +5 - 4.01 = 17.99 DCR
        assert_eq!(summary.treasury_balance_atoms, 17_9900_0000);
        assert_eq!(summary.treasury_tbase_count, 3);
        assert_eq!(summary.treasury_tadd_count, 1);
        assert_eq!(summary.treasury_tspend_count, 1);

        // TreasuryBase must NEVER create a dummy zero-hash address UTXO.
        assert!(store.get_addr_summary(&zero_addr_key).unwrap().is_none());

        // Carol received 4 DCR from TSpend.
        let carol_tot = store.get_addr_summary(&carol_key).unwrap().unwrap();
        assert_eq!(carol_tot.balance_atoms, 4_0000_0000);
        assert_eq!(carol_tot.utxo_count, 1);

        // Bob received 20 DCR (cb1), spent 20 DCR in TAdd (17.999 DCR change), and received 10 DCR in pay_tx.
        let bob_tot = store.get_addr_summary(&bob_key).unwrap().unwrap();
        assert_eq!(bob_tot.balance_atoms, 27_9990_0000);
        assert_eq!(bob_tot.tx_count, 3);

        // Both TAdd and TSpend appear in treasury_events (TreasuryBase does not bloat it).
        let tevs = store.list_treasury_events(10).unwrap();
        assert_eq!(tevs.len(), 2);
        assert_eq!(tevs[0].kind, TreasuryEventKind::TSpend);
        assert_eq!(tevs[1].kind, TreasuryEventKind::TAdd);

        // Roll back to block 1 and verify exact pre-block-2 state.
        let rolled = store.rollback_to_height(1).unwrap();
        assert_eq!(rolled.indexed_height, Some(1));
        // At height 1, blk1's 10 DCR TreasuryBase is issued; its 100 DCR PoW awaits blk2 approval.
        assert_eq!(rolled.total_issued_atoms, 10_0000_0000);
        assert_eq!(rolled.treasury_balance_atoms, 10_0000_0000);
        assert_eq!(rolled.total_tickets, 0);
        assert_eq!(rolled.total_votes, 0);
        assert!(store.get_addr_summary(&carol_key).unwrap().is_none());
        let bob_after = store.get_addr_summary(&bob_key).unwrap().unwrap();
        assert_eq!(bob_after.balance_atoms, 20_0000_0000);
        assert_eq!(bob_after.utxo_count, 1);
        assert_eq!(store.list_treasury_events(10).unwrap().len(), 0);
        let alice_after = store.get_addr_summary(&alice_key).unwrap().unwrap();
        assert_eq!(alice_after.balance_atoms, 80_0000_0000);
        assert_eq!(alice_after.utxo_count, 1);
    }

    #[test]
    fn parent_regular_tree_disapproval_and_rollback_restore() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 16 * 1024 * 1024).unwrap();

        let alice_h = [0x41; 20];
        let bob_h = [0x42; 20];
        let (_, alice_key) = p2pkh_addr(alice_h);
        let (_, bob_key) = p2pkh_addr(bob_h);

        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let cb1 = make_coinbase(1, p2pkh_script(alice_h), 50_0000_0000);
        let cb1_txid = cb1.tx_hash();
        let blk1 = make_block(&genesis, 1, 1_700_000_000, 0x0001, vec![cb1], vec![]);

        // Block 2: Regular transfer of 20 DCR from Alice to Bob (0.01 fee) + Stake ticket of 10 DCR?
        // To keep block 2's stake tx valid independently, spend cb1 in regular tree AND have a separate
        // coinbase in block 2 (10.01 DCR to Alice) plus a TreasuryBase (5 DCR) in stake tree.
        let pay_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_txid,
                    index: 1,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 50_0000_0000,
                block_height: 1,
                block_index: 0,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![
                TxOut {
                    value: 20_0000_0000,
                    version: 0,
                    pk_script: p2pkh_script(bob_h),
                },
                TxOut {
                    value: 29_9900_0000,
                    version: 0,
                    pk_script: p2pkh_script(alice_h),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let pay_txid = pay_tx.tx_hash();
        let mut cb2 = make_coinbase(2, p2pkh_script(alice_h), 10_0100_0000);
        cb2.tx_in[0].value_in = 10_0000_0000;
        let tbase2 = make_treasury_base(2, 5_0000_0000);
        let blk2 = make_block(
            &blk1,
            2,
            1_700_000_300,
            0x0001,
            vec![cb2, pay_tx],
            vec![tbase2],
        );

        // Block 3 DISAPPROVES Block 2's regular tree (`vote_bits = 0x0000`)!
        let cb3 = make_coinbase(3, p2pkh_script(alice_h), 10_0000_0000);
        let blk3 = make_block(&blk2, 3, 1_700_000_600, 0x0000, vec![cb3], vec![]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();
        assert_eq!(
            store
                .get_addr_summary(&bob_key)
                .unwrap()
                .unwrap()
                .balance_atoms,
            20_0000_0000
        );

        // Connect disapproving block 3.
        let sum3 = store.connect_blocks_batch(&[(3, &blk3)]).unwrap();
        assert!(
            store
                .get_block_meta(2)
                .unwrap()
                .unwrap()
                .regular_disapproved
        );
        assert!(store.get_tx_loc(&pay_txid).unwrap().unwrap().disapproved);
        assert_eq!(
            store.has_txs(&[cb1_txid, pay_txid]).unwrap(),
            vec![true, false],
            "disapproved regular transactions must not be reported as active by has_txs"
        );
        // Bob's 20 DCR regular payment is undone, cb1 is unspent again, and Block 2's
        // stake tree TreasuryBase (5 DCR) remains valid!
        assert!(store.get_addr_summary(&bob_key).unwrap().is_none());
        assert!(store.get_utxo(&cb1_txid, 1).unwrap().is_some());
        // Alice has cb1 (50 DCR) + cb3 (10 DCR) = 60 DCR (cb2 was disapproved!).
        assert_eq!(
            store
                .get_addr_summary(&alice_key)
                .unwrap()
                .unwrap()
                .balance_atoms,
            60_0000_0000
        );
        // Consensus-approved supply: blk1 PoW (50, approved by blk2) + blk2 stake (5) = 55 DCR
        // (blk2 PoW was disapproved; blk3 PoW awaits blk4 approval).
        assert_eq!(sum3.total_issued_atoms, 55_0000_0000);
        assert_eq!(sum3.treasury_balance_atoms, 5_0000_0000);

        // Roll back block 3 -> Block 2's regular tree MUST be restored!
        let sum2 = store.rollback_to_height(2).unwrap();
        assert!(
            !store
                .get_block_meta(2)
                .unwrap()
                .unwrap()
                .regular_disapproved
        );
        assert!(!store.get_tx_loc(&pay_txid).unwrap().unwrap().disapproved);
        assert_eq!(
            store.has_txs(&[cb1_txid, pay_txid]).unwrap(),
            vec![true, true]
        );
        assert_eq!(
            store
                .get_addr_summary(&bob_key)
                .unwrap()
                .unwrap()
                .balance_atoms,
            20_0000_0000
        );
        assert!(store.get_utxo(&cb1_txid, 1).unwrap().is_none());
        // Consensus-approved supply back to blk1 PoW (50) + blk2 stake (5) = 55 DCR
        // (blk2 PoW is restored on the tip block and awaits approval by a child block).
        assert_eq!(sum2.total_issued_atoms, 55_0000_0000);
        // Alice back to 29.99 (change) + 10.01 (cb2) = 40.00 DCR.
        assert_eq!(
            store
                .get_addr_summary(&alice_key)
                .unwrap()
                .unwrap()
                .balance_atoms,
            40_0000_0000
        );
    }

    #[test]
    fn rollback_intra_block_spend_and_revocation_no_phantom_utxos() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 16 * 1024 * 1024).unwrap();

        let alice_h = [0x51; 20];
        let bob_h = [0x52; 20];
        let (_, alice_key) = p2pkh_addr(alice_h);
        let (_, bob_key) = p2pkh_addr(bob_h);
        let p2sh =
            new_address_script_hash_v0_from_hash(&[0x53; 20], DcrNetwork::Simnet.params()).unwrap();
        let p2sh_key = AddrKey::from_address(&p2sh);
        assert_eq!(
            p2sh_key.to_address_string(DcrNetwork::Simnet),
            Some(p2sh.encode())
        );

        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let cb1 = make_coinbase(1, p2pkh_script(alice_h), 50_0000_0000);
        let cb1_txid = cb1.tx_hash();
        let blk1 = make_block(&genesis, 1, 1_700_000_000, 0x0001, vec![cb1], vec![]);

        let ticket = make_sstx(cb1_txid, 1, 50_0000_0000, 10_0000_0000, 10_0000, alice_h);
        let ticket_id = ticket.tx_hash();
        let rev = make_ssrtx(ticket_id, 10_0000_0000, 10_0000, alice_h);
        assert!(dcroxide_stake::is_ssrtx(&rev));

        // Same-block stake->regular spend: tx1 spends ticket's SStxChange (39.999 DCR),
        // then tx2 spends tx1[0] inside the same block 2!
        let tx1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: ticket_id,
                    index: 2,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: 39_9900_0000,
                block_height: 2,
                block_index: 0,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![TxOut {
                value: 39_9800_0000,
                version: 0,
                pk_script: p2pkh_script(bob_h),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let tx1_id = tx1.tx_hash();

        let tx2 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: tx1_id,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 39_9800_0000,
                block_height: 2,
                block_index: 1,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![TxOut {
                value: 39_9700_0000,
                version: 0,
                pk_script: p2pkh_script(alice_h),
            }],
            lock_time: 0,
            expiry: 0,
        };

        let cb2 = make_coinbase(2, p2pkh_script(alice_h), 10_0200_0000);
        let blk2 = make_block(
            &blk1,
            2,
            1_700_000_300,
            0x0001,
            vec![cb2, tx1, tx2],
            vec![ticket, rev],
        );

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();
        assert!(store.get_utxo(&tx1_id, 0).unwrap().is_none());
        assert!(store.get_utxo(&ticket_id, 2).unwrap().is_none());

        store.rollback_to_height(1).unwrap();
        assert!(store.get_utxo(&tx1_id, 0).unwrap().is_none());
        assert!(store.get_utxo(&ticket_id, 2).unwrap().is_none());
        assert!(store.get_addr_summary(&bob_key).unwrap().is_none());
        assert!(store.get_utxo(&cb1_txid, 1).unwrap().is_some());
        assert_eq!(
            store
                .get_addr_summary(&alice_key)
                .unwrap()
                .unwrap()
                .balance_atoms,
            50_0000_0000
        );
    }

    #[test]
    fn chain_store_rejects_reopening_on_mismatched_network() {
        let dir = tempdir().unwrap();
        {
            let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
            let genesis = &DcrNetwork::Simnet.params().genesis_block;
            store.connect_blocks_batch(&[(0, genesis)]).unwrap();
        }

        let err = match ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024) {
            Ok(_) => panic!("opening a Simnet database as Mainnet must fail"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("Simnet") || err.contains("simnet") || err.contains("network"),
            "unexpected error message: {err}"
        );

        let reopened = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        assert_eq!(reopened.chain_summary().unwrap().indexed_height, Some(0));
    }

    #[test]
    fn agenda_summaries_do_not_mark_future_agendas_active_at_genesis() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Mainnet, 8 * 1024 * 1024).unwrap();

        let empty_agendas = store.agenda_summaries().unwrap();
        let blake3_empty = empty_agendas
            .iter()
            .find(|a| a.id == "blake3pow")
            .expect("mainnet blake3pow agenda present");
        assert_eq!(blake3_empty.activation_height, Some(794_368));
        assert_eq!(
            blake3_empty.status, "Defined",
            "future historical agenda must not report Active before blocks are indexed"
        );

        let genesis = &DcrNetwork::Mainnet.params().genesis_block;
        store.connect_blocks_batch(&[(0, genesis)]).unwrap();
        let gen_agendas = store.agenda_summaries().unwrap();
        let blake3_gen = gen_agendas
            .iter()
            .find(|a| a.id == "blake3pow")
            .expect("mainnet blake3pow agenda present");
        assert_eq!(
            blake3_gen.status, "Defined",
            "future historical agenda must not report Active at height 0"
        );
    }

    #[test]
    fn read_tx_resolves_regular_and_stake_txs_within_single_snapshot() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let alice_h = [0x91; 20];
        let cb1 = make_coinbase(1, p2pkh_script(alice_h), 50_0000_0000);
        let tbase1 = make_treasury_base(1, 5_0000_0000);
        let cb1_id = cb1.tx_hash();
        let tbase1_id = tbase1.tx_hash();
        let blk1 = make_block(&genesis, 1, 1_700_000_000, 0x0001, vec![cb1], vec![tbase1]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let (reg_loc, reg_tx) = store.read_tx(&cb1_id).unwrap().unwrap();
        assert_eq!(reg_loc.height, 1);
        assert_eq!(reg_loc.tree, 0);
        assert_eq!(reg_tx.tx_hash(), cb1_id);

        let (stk_loc, stk_tx) = store.read_tx(&tbase1_id).unwrap().unwrap();
        assert_eq!(stk_loc.height, 1);
        assert_eq!(stk_loc.tree, 1);
        assert_eq!(stk_tx.tx_hash(), tbase1_id);
        assert!(store.read_tx(&Hash([0xee; 32])).unwrap().is_none());
    }

    #[test]
    fn batch_tx_locs_and_spent_by_outputs_match_single_queries() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let alice_h = [0x92; 20];
        let bob_h = [0x93; 20];

        // Block 1: coinbase with 4 outputs (vout 0 = OP_RETURN, vout 1..=3 = P2PKH) + treasurybase.
        let mut cb1 = make_coinbase(1, p2pkh_script(alice_h), 10_0000_0000);
        cb1.tx_out.push(TxOut {
            value: 20_0000_0000,
            version: 0,
            pk_script: p2pkh_script(bob_h),
        });
        cb1.tx_out.push(TxOut {
            value: 30_0000_0000,
            version: 0,
            pk_script: p2pkh_script(alice_h),
        });
        let cb1_id = cb1.tx_hash();
        let tbase1 = make_treasury_base(1, 5_0000_0000);
        let tbase1_id = tbase1.tx_hash();
        let blk1 = make_block(&genesis, 1, 1_700_000_000, 0x0001, vec![cb1], vec![tbase1]);

        // Block 2: spend vout 3 (vin 0) and vout 1 (vin 1) of cb1, leaving vout 0 (OP_RETURN) and vout 2 unspent.
        let cb2 = make_coinbase(2, p2pkh_script(bob_h), 50_0000_0000);
        let cb2_id = cb2.tx_hash();
        let spend_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![
                TxIn {
                    previous_out_point: OutPoint {
                        hash: cb1_id,
                        index: 3,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 30_0000_0000,
                    block_height: 1,
                    block_index: 0,
                    signature_script: vec![0x51],
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: cb1_id,
                        index: 1,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 10_0000_0000,
                    block_height: 1,
                    block_index: 0,
                    signature_script: vec![0x51],
                },
            ],
            tx_out: vec![TxOut {
                value: 39_9999_0000,
                version: 0,
                pk_script: p2pkh_script(bob_h),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let spend_id = spend_tx.tx_hash();
        let blk2 = make_block(
            &blk1,
            2,
            1_700_000_300,
            0x0001,
            vec![cb2, spend_tx],
            vec![make_treasury_base(2, 5_0000_0000)],
        );

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        assert_eq!(store.get_tx_locs(&[]).unwrap().len(), 0);
        let missing = Hash([0xfe; 32]);
        let query_ids = [cb1_id, missing, tbase1_id, cb2_id, spend_id];
        let batch_locs = store.get_tx_locs(&query_ids).unwrap();
        assert_eq!(batch_locs.len(), query_ids.len());
        for (id, got) in query_ids.iter().zip(batch_locs.iter()) {
            assert_eq!(got, &store.get_tx_loc(id).unwrap());
        }

        assert_eq!(store.get_spent_by_outputs(&cb1_id, 0).unwrap().len(), 0);
        let spent_batch = store.get_spent_by_outputs(&cb1_id, 4).unwrap();
        assert_eq!(
            spent_batch,
            vec![None, Some((spend_id, 1)), None, Some((spend_id, 0))]
        );
        for vout in 0..4u32 {
            assert_eq!(
                spent_batch[vout as usize],
                store.get_spent_by(&cb1_id, vout).unwrap()
            );
        }
    }

    #[test]
    fn open_redb_with_repair_log_fires_callback_on_repair_and_stays_quiet_when_clean() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("chain.redb");
        {
            let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
            let genesis = &DcrNetwork::Simnet.params().genesis_block;
            store.connect_blocks_batch(&[(0, genesis)]).unwrap();
        }

        // Clean re-open does not trigger repair.
        let (db, did_repair) =
            open_redb_with_repair_log(&db_path, "chain.redb", 8 * 1024 * 1024, false).unwrap();
        assert!(!did_repair);
        drop(db);

        // Integrity-check re-open runs redb's repair path and invokes the callback.
        let (db, did_repair) =
            open_redb_with_repair_log(&db_path, "chain.redb", 8 * 1024 * 1024, true).unwrap();
        assert!(did_repair);
        drop(db);

        // Stored chain state remains intact after repair.
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        assert_eq!(store.chain_summary().unwrap().indexed_height, Some(0));
    }

    #[test]
    fn batch_connect_and_rollback_match_single_block_indexing_byte_for_byte() {
        let net = DcrNetwork::Simnet;
        let genesis = net.params().genesis_block.clone();

        let alice = [0x11; 20];
        let bob = [0x22; 20];
        let carol = [0x33; 20];
        let dave_only_reg1 = [0x44; 20];

        // Block 1: coinbase funding Alice, Bob, and Carol + TreasuryBase.
        let mut cb1 = make_coinbase(1, p2pkh_script(alice), 100_0000_0000);
        cb1.tx_out.push(TxOut {
            value: 40_0000_0000,
            version: 0,
            pk_script: p2pkh_script(bob),
        });
        cb1.tx_out.push(TxOut {
            value: 30_0000_0000,
            version: 0,
            pk_script: p2pkh_script(carol),
        });
        let cb1_id = cb1.tx_hash();
        let tbase1 = make_treasury_base(1, 5_0000_0000);
        let blk1 = make_block(&genesis, 1, 1_700_000_000, 0x0001, vec![cb1], vec![tbase1]);

        // Block 2: approves Block 1, buys a ticket & submits TAdd from Block 1 coinbase outputs,
        // and spends the same-block ticket SStxChange + Block 1 coinbase in Block 2's regular tree.
        let tbase2 = make_treasury_base(2, 5_0000_0000);
        let sstx2 = make_sstx(cb1_id, 2, 40_0000_0000, 20_0000_0000, 100_0000, bob);
        let tadd2 = make_tadd(cb1_id, 3, 30_0000_0000, 10_0000_0000, 100_0000, carol);
        let cb2 = make_coinbase(2, p2pkh_script(alice), 100_0000_0000);
        let reg2_spend = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![
                TxIn {
                    previous_out_point: OutPoint {
                        hash: cb1_id,
                        index: 1,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 100_0000_0000,
                    block_height: 1,
                    block_index: 0,
                    signature_script: vec![OP_0],
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: sstx2.tx_hash(),
                        index: 2,
                        tree: TX_TREE_STAKE,
                    },
                    sequence: u32::MAX,
                    value_in: 19_9900_0000,
                    block_height: 2,
                    block_index: 1,
                    signature_script: vec![OP_0],
                },
            ],
            tx_out: vec![
                TxOut {
                    value: 30_0000_0000,
                    version: 0,
                    pk_script: p2pkh_script(dave_only_reg1),
                },
                TxOut {
                    value: 89_9800_0000,
                    version: 0,
                    pk_script: p2pkh_script(carol),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let blk2 = make_block(
            &blk1,
            2,
            1_700_000_300,
            0x0001,
            vec![cb2, reg2_spend],
            vec![tbase2, sstx2.clone(), tadd2.clone()],
        );

        // Block 3 (next UTC day): disapproves Block 2's regular tree (`vote_bits = 0x0000`) mid-batch!
        // That restores both cb1:1 AND Block 2's same-block stake output sstx2:2, which Block 3's
        // regular tree immediately spends alongside tadd2:1, while Block 3's stake tree votes on
        // sstx2 and executes a TSpend.
        let cb3 = make_coinbase(3, p2pkh_script(alice), 100_0000_0000);
        let reg3_spend = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![
                TxIn {
                    previous_out_point: OutPoint {
                        hash: sstx2.tx_hash(),
                        index: 2,
                        tree: TX_TREE_STAKE,
                    },
                    sequence: u32::MAX,
                    value_in: 19_9900_0000,
                    block_height: 2,
                    block_index: 1,
                    signature_script: vec![OP_0],
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: tadd2.tx_hash(),
                        index: 1,
                        tree: TX_TREE_STAKE,
                    },
                    sequence: u32::MAX,
                    value_in: 19_9900_0000,
                    block_height: 2,
                    block_index: 2,
                    signature_script: vec![OP_0],
                },
            ],
            tx_out: vec![TxOut {
                value: 39_9700_0000,
                version: 0,
                pk_script: p2pkh_script(alice),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let tbase3 = make_treasury_base(3, 5_0000_0000);
        let ssgen3 = make_ssgen(
            blk2.block_hash(),
            2,
            sstx2.tx_hash(),
            20_0000_0000,
            2_0000_0000,
            0x0005,
            10,
            bob,
        );
        let tspend3 = make_tspend(8_0000_0000, 100_0000, carol);
        let blk3 = make_block(
            &blk2,
            3,
            1_700_086_400,
            0x0000,
            vec![cb3, reg3_spend],
            vec![tbase3, ssgen3, tspend3],
        );

        let dir_single = tempdir().unwrap();
        let store_single = ChainStore::open(dir_single.path(), net, 8 * 1024 * 1024).unwrap();
        for (h, blk) in [(0, &genesis), (1, &blk1), (2, &blk2), (3, &blk3)] {
            store_single.connect_blocks_batch(&[(h, blk)]).unwrap();
        }

        let dir_batch = tempdir().unwrap();
        let store_batch = ChainStore::open(dir_batch.path(), net, 8 * 1024 * 1024).unwrap();
        store_batch
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2), (3, &blk3)])
            .unwrap();

        assert_eq!(
            store_batch.debug_dump_all_tables().unwrap(),
            store_single.debug_dump_all_tables().unwrap(),
            "batched connect must match single-block connect byte-for-byte across all redb tables"
        );

        // Verify rollback equivalence across every step including restoring Block 2's disapproved regular tree.
        for target in [2u32, 1, 0] {
            store_single.rollback_to_height(target).unwrap();
            store_batch.rollback_to_height(target).unwrap();
            assert_eq!(
                store_batch.debug_dump_all_tables().unwrap(),
                store_single.debug_dump_all_tables().unwrap(),
                "rollback to height {target} diverged between batched and single-block stores"
            );
        }
    }

    #[test]
    fn connect_blocks_rejects_missing_utxo_in_regular_and_stake_trees() {
        let dir = tempdir().unwrap();
        let net = DcrNetwork::Simnet;
        let store = ChainStore::open(dir.path(), net, 8 * 1024 * 1024).unwrap();
        let genesis = net.params().genesis_block.clone();
        let alice = [0xaa; 20];

        let cb1 = make_coinbase(1, p2pkh_script(alice), 50_0000_0000);
        let bogus_reg = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0xde; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 10_0000_0000,
                block_height: 0,
                block_index: 0,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![TxOut {
                value: 9_9900_0000,
                version: 0,
                pk_script: p2pkh_script(alice),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk_bad_reg = make_block(
            &genesis,
            1,
            1_700_000_000,
            0x0001,
            vec![cb1.clone(), bogus_reg],
            vec![],
        );
        let err = store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk_bad_reg)])
            .unwrap_err();
        assert!(
            err.to_string().contains("spends missing UTXO"),
            "expected missing UTXO error for regular tx, got: {err}"
        );

        let bogus_sstx = make_sstx(
            Hash([0xef; 32]),
            0,
            20_0000_0000,
            10_0000_0000,
            10_0000,
            alice,
        );
        let blk_bad_stake = make_block(
            &genesis,
            1,
            1_700_000_000,
            0x0001,
            vec![cb1],
            vec![bogus_sstx],
        );
        let err = store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk_bad_stake)])
            .unwrap_err();
        assert!(
            err.to_string().contains("spends missing UTXO"),
            "expected missing UTXO error for stake tx, got: {err}"
        );
    }

    #[test]
    fn fast_utxo_header_txid_and_lru_cache_avoid_redundant_block_decodes() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 16 * 1024 * 1024).unwrap();
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let alice = [0x41u8; 20];
        let bob = [0x42u8; 20];

        let cb1 = make_coinbase(1, p2pkh_script(alice), 50_0000_0000);
        let cb1_hash = cb1.tx_hash();
        let spend1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_hash,
                    index: 1,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 50_0000_0000,
                block_height: 1,
                block_index: 0,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![
                TxOut {
                    value: 30_0000_0000,
                    version: 0,
                    pk_script: p2pkh_script(bob),
                },
                TxOut {
                    value: 19_9900_0000,
                    version: 0,
                    pk_script: p2pkh_script(alice),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let spend1_hash = spend1.tx_hash();
        let mut blk1 = make_block(
            &genesis,
            1,
            1_700_000_000,
            0x0001,
            vec![cb1, spend1],
            vec![],
        );
        blk1.header.final_state = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];

        let (_, txids) = store
            .connect_blocks_batch_with_txids(&[(0, &genesis), (1, &blk1)], true)
            .unwrap();
        assert!(txids.contains(&cb1_hash));
        assert!(txids.contains(&spend1_hash));

        // 1. Fast header lookup, txid lookup, positioned lookup, and fast UTXO resolution
        //    must all complete with ZERO full-block blob decodes.
        let misses_before = store.block_decode_misses();
        let hdr = store.get_block_header_info(1).unwrap().unwrap();
        assert_eq!(hdr.final_state, [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]);
        let hdr_by_hash = store
            .get_block_header_info_by_hash(&blk1.block_hash())
            .unwrap()
            .unwrap();
        assert_eq!(hdr_by_hash.final_state, hdr.final_state);

        let (reg_ids, stk_ids) = store.get_block_txids(1).unwrap().unwrap();
        assert_eq!(reg_ids, vec![cb1_hash, spend1_hash]);
        assert_eq!(stk_ids, [] as [Hash; 0]);

        let positioned = store
            .resolve_positioned_txids(&[(1, 0, 0), (1, 0, 1)])
            .unwrap();
        assert_eq!(positioned, vec![Some(cb1_hash), Some(spend1_hash)]);

        let (_, bob_key) = AddrKey::from_script(0, &p2pkh_script(bob), DcrNetwork::Simnet);
        let (tip, fast_utxos) = store
            .resolve_addr_utxos_fast(&bob_key.unwrap(), 10)
            .unwrap();
        assert_eq!(tip, 1);
        assert_eq!(fast_utxos.len(), 1);
        assert_eq!(
            fast_utxos[0].pk_script.as_deref(),
            Some(p2pkh_script(bob).as_slice())
        );
        assert_eq!(
            store.block_decode_misses(),
            misses_before,
            "fast header, txid, and UTXO queries must not decode block blobs"
        );

        // 2. Repeated `read_tx` lookups on the same block incur only 1 LRU decode miss.
        let _ = store.read_tx(&cb1_hash).unwrap().unwrap();
        let _ = store.read_tx(&spend1_hash).unwrap().unwrap();
        let _ = store.read_tx(&cb1_hash).unwrap().unwrap();
        assert_eq!(store.block_decode_misses(), misses_before + 1);

        // 3. Value-inflating regular transaction must be rejected on connect.
        let cb2 = make_coinbase(2, p2pkh_script(alice), 50_0000_0000);
        let inflating = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: spend1_hash,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 30_0000_0000,
                block_height: 1,
                block_index: 1,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![TxOut {
                value: 31_0000_0000,
                version: 0,
                pk_script: p2pkh_script(bob),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let blk_inflate = make_block(
            &blk1,
            2,
            1_700_000_300,
            0x0001,
            vec![cb2, inflating],
            vec![],
        );
        let err = store
            .connect_blocks_batch(&[(2, &blk_inflate)])
            .unwrap_err();
        assert!(
            err.to_string().contains("exceed inputs"),
            "expected value conservation error, got: {err}"
        );
    }

    #[test]
    fn stakeshuffle_mixing_lifecycle_propagation_disapproval_rollback_and_backfill() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 16 * 1024 * 1024).unwrap();

        let alice_h = [0x71; 20];
        let bob_h = [0x72; 20];
        let carol_h = [0x73; 20];
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let sbits = 5_0000_0000i64;

        // Block 1 (Day 1): Coinbase with three 30 DCR outputs (vout 1, 2, 3 -> 90 DCR total).
        let mut cb1 = make_coinbase(1, p2pkh_script(alice_h), 30_0000_0000);
        cb1.tx_in[0].value_in = 90_0000_0000;
        cb1.tx_out.push(TxOut {
            value: 30_0000_0000,
            version: 0,
            pk_script: p2pkh_script(bob_h),
        });
        cb1.tx_out.push(TxOut {
            value: 30_0000_0000,
            version: 0,
            pk_script: p2pkh_script(carol_h),
        });
        let cb1_id = cb1.tx_hash();
        let mut blk1 = make_block(&genesis, 1, 1_700_000_000, 0x0001, vec![cb1], vec![]);
        blk1.header.sbits = sbits;

        // Block 2 (Day 1): CoinShuffle++ mix (4 x 2^30 outputs + 3 change outputs, fee 0.001 DCR).
        let d30 = (1u64 << 30) as i64;
        let mix1 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: [1u32, 2, 3]
                .into_iter()
                .map(|vout| TxIn {
                    previous_out_point: OutPoint {
                        hash: cb1_id,
                        index: vout,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 30_0000_0000,
                    block_height: 1,
                    block_index: 0,
                    signature_script: vec![OP_0],
                })
                .collect(),
            tx_out: vec![
                TxOut {
                    value: d30,
                    version: 0,
                    pk_script: p2pkh_script(alice_h),
                },
                TxOut {
                    value: d30,
                    version: 0,
                    pk_script: p2pkh_script(bob_h),
                },
                TxOut {
                    value: d30,
                    version: 0,
                    pk_script: p2pkh_script(carol_h),
                },
                TxOut {
                    value: d30,
                    version: 0,
                    pk_script: p2pkh_script(alice_h),
                },
                TxOut {
                    value: 1_500_000_000,
                    version: 0,
                    pk_script: p2pkh_script(alice_h),
                },
                TxOut {
                    value: 1_500_000_000,
                    version: 0,
                    pk_script: p2pkh_script(bob_h),
                },
                TxOut {
                    value: 1_704_932_704,
                    version: 0,
                    pk_script: p2pkh_script(carol_h),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let mix1_id = mix1.tx_hash();
        let mut cb2 = make_coinbase(2, p2pkh_script(alice_h), 10_0010_0000);
        cb2.tx_in[0].value_in = 10_0000_0000;
        let mut blk2 = make_block(&blk1, 2, 1_700_000_300, 0x0001, vec![cb2, mix1], vec![]);
        blk2.header.sbits = sbits;

        // Block 3 (Day 1):
        // - Stake tree: Ticket (SStx) spending mixed output mix1:0 -> propagates mixed to OP_SSTX & OP_SSTXCHANGE.
        // - Regular tree: unmixed exit spending mix1:1, plus Mixed Ticket Split spending mix1:2, mix1:3, mix1:4.
        let ticket = make_sstx(mix1_id, 0, d30, sbits, 50_000, alice_h);
        let ticket_id = ticket.tx_hash();
        let exit_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: mix1_id,
                    index: 1,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: d30,
                block_height: 2,
                block_index: 1,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![TxOut {
                value: d30 - 41_824,
                version: 0,
                pk_script: p2pkh_script(bob_h),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let split_amt = sbits + SOLO_TICKET_MIX_FEE;
        let split_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![
                TxIn {
                    previous_out_point: OutPoint {
                        hash: mix1_id,
                        index: 2,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: d30,
                    block_height: 2,
                    block_index: 1,
                    signature_script: vec![OP_0],
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: mix1_id,
                        index: 3,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: d30,
                    block_height: 2,
                    block_index: 1,
                    signature_script: vec![OP_0],
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: mix1_id,
                        index: 4,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 1_500_000_000,
                    block_height: 2,
                    block_index: 1,
                    signature_script: vec![OP_0],
                },
            ],
            tx_out: vec![
                TxOut {
                    value: split_amt,
                    version: 0,
                    pk_script: p2pkh_script(alice_h),
                },
                TxOut {
                    value: split_amt,
                    version: 0,
                    pk_script: p2pkh_script(bob_h),
                },
                TxOut {
                    value: split_amt,
                    version: 0,
                    pk_script: p2pkh_script(carol_h),
                },
                TxOut {
                    value: 700_000_000,
                    version: 0,
                    pk_script: p2pkh_script(alice_h),
                },
                TxOut {
                    value: 700_000_000,
                    version: 0,
                    pk_script: p2pkh_script(bob_h),
                },
                TxOut {
                    value: 747_464_708,
                    version: 0,
                    pk_script: p2pkh_script(carol_h),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let split_id = split_tx.tx_hash();
        let mut cb3 = make_coinbase(3, p2pkh_script(alice_h), 1_000_051_824);
        cb3.tx_in[0].value_in = 10_0000_0000;
        let mut blk3 = make_block(
            &blk2,
            3,
            1_700_000_600,
            0x0001,
            vec![cb3, exit_tx, split_tx],
            vec![ticket],
        );
        blk3.header.sbits = sbits;

        // Block 4 (Day 2): Vote (SSGen) spending mixed ticket -> propagates mixed to vote reward.
        let vote = make_ssgen(
            blk3.block_hash(),
            3,
            ticket_id,
            sbits,
            1_5000_0000,
            0x0001,
            11,
            alice_h,
        );
        let vote_id = vote.tx_hash();
        let cb4 = make_coinbase(4, p2pkh_script(alice_h), 10_0000_0000);
        let mut blk4 = make_block(&blk3, 4, 1_700_086_400, 0x0001, vec![cb4], vec![vote]);
        blk4.header.sbits = sbits;

        // Block 5 (Day 2): CoinShuffle++ mix (4 x 2^28 outputs) spending unmixed split change.
        let d28 = (1u64 << 28) as i64;
        let mix2 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: [3u32, 4, 5]
                .into_iter()
                .zip([700_000_000i64, 700_000_000, 747_464_708])
                .map(|(vout, val)| TxIn {
                    previous_out_point: OutPoint {
                        hash: split_id,
                        index: vout,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: val,
                    block_height: 3,
                    block_index: 2,
                    signature_script: vec![OP_0],
                })
                .collect(),
            tx_out: vec![
                TxOut {
                    value: d28,
                    version: 0,
                    pk_script: p2pkh_script(alice_h),
                },
                TxOut {
                    value: d28,
                    version: 0,
                    pk_script: p2pkh_script(bob_h),
                },
                TxOut {
                    value: d28,
                    version: 0,
                    pk_script: p2pkh_script(carol_h),
                },
                TxOut {
                    value: d28,
                    version: 0,
                    pk_script: p2pkh_script(alice_h),
                },
                TxOut {
                    value: 500_000_000,
                    version: 0,
                    pk_script: p2pkh_script(bob_h),
                },
                TxOut {
                    value: 573_712_884,
                    version: 0,
                    pk_script: p2pkh_script(carol_h),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let mut cb5 = make_coinbase(5, p2pkh_script(alice_h), 10_0001_0000);
        cb5.tx_in[0].value_in = 10_0000_0000;
        let mut blk5 = make_block(&blk4, 5, 1_700_086_700, 0x0001, vec![cb5, mix2], vec![]);
        blk5.header.sbits = sbits;

        // Block 6 (Day 2): DISAPPROVES Block 5's regular tree (`vote_bits = 0x0000`).
        let cb6 = make_coinbase(6, p2pkh_script(alice_h), 10_0000_0000);
        let mut blk6 = make_block(&blk5, 6, 1_700_087_000, 0x0000, vec![cb6], vec![]);
        blk6.header.sbits = sbits;

        // Connect blocks 0..=2 and verify Block 2 CoinShuffle++ state.
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();
        let m2 = store.mixing_summary().unwrap();
        assert_eq!(m2.anonymity_set_atoms, 4 * (1u64 << 30));
        assert_eq!(m2.mixed_utxo_count, 4);
        assert_eq!(m2.total_mix_txs, 1);
        assert_eq!(m2.total_mix_outputs, 4);
        assert_eq!(m2.denom_tx_counts[3], 1);
        assert_eq!(m2.denom_output_counts[3], 4);
        assert_eq!(m2.first_mix_height, Some(2));
        assert_eq!(m2.last_mix_height, Some(2));
        assert!(store.is_mixed_utxo(&mix1_id, 0).unwrap());
        assert!(!store.is_mixed_utxo(&mix1_id, 4).unwrap());

        // Connect Block 3 (mixed ticket + unmixed exit + mixed ticket split).
        store.connect_blocks_batch(&[(3, &blk3)]).unwrap();
        let m3 = store.mixing_summary().unwrap();
        assert_eq!(m3.anonymity_set_atoms, 2_573_700_764);
        assert_eq!(m3.mixed_utxo_count, 5);
        assert_eq!(m3.mixed_ticket_count, 1);
        assert_eq!(m3.mixed_ticket_atoms, 500_000_000);
        assert_eq!(m3.total_mixed_split_txs, 1);
        assert_eq!(m3.total_split_outputs, 3);
        assert_eq!(m3.total_split_volume_atoms, 1_500_008_940);
        assert!(store.is_mixed_utxo(&ticket_id, 0).unwrap());
        assert!(store.is_mixed_utxo(&ticket_id, 2).unwrap());
        assert!(store.is_mixed_utxo(&split_id, 0).unwrap());
        assert!(!store.is_mixed_utxo(&split_id, 3).unwrap());

        // Connect Block 4 (vote on mixed ticket -> ticket spent, vote reward stays mixed).
        store.connect_blocks_batch(&[(4, &blk4)]).unwrap();
        let m4 = store.mixing_summary().unwrap();
        assert_eq!(m4.mixed_ticket_count, 0);
        assert_eq!(m4.mixed_ticket_atoms, 0);
        assert_eq!(m4.anonymity_set_atoms, 2_723_700_764);
        assert_eq!(m4.mixed_utxo_count, 5);
        assert!(!store.is_mixed_utxo(&ticket_id, 0).unwrap());
        assert!(store.is_mixed_utxo(&vote_id, 2).unwrap());

        // Connect Block 5 (2^28 mix), then Block 6 (disapproves Block 5's regular tree).
        store.connect_blocks_batch(&[(5, &blk5)]).unwrap();
        let m5 = store.mixing_summary().unwrap();
        assert_eq!(m5.total_mix_txs, 2);
        assert_eq!(m5.denom_tx_counts[4], 1);
        assert_eq!(m5.anonymity_set_atoms, 3_797_442_588);
        assert_eq!(m5.last_mix_height, Some(5));

        store.connect_blocks_batch(&[(6, &blk6)]).unwrap();
        let m6 = store.mixing_summary().unwrap();
        assert_eq!(m6.total_mix_txs, 1);
        assert_eq!(m6.denom_tx_counts[4], 0);
        assert_eq!(m6.anonymity_set_atoms, 2_723_700_764);
        assert_eq!(m6.mixed_utxo_count, 5);
        assert_eq!(m6.last_mix_height, Some(3));
        assert_eq!(store.list_mix_events(10).unwrap().len(), 2);
        assert_eq!(store.list_daily_mix_stats().unwrap().len(), 2);

        // Roll back Block 6 -> Block 5's disapproved regular mix is restored!
        store.rollback_to_height(5).unwrap();
        let m5_restored = store.mixing_summary().unwrap();
        assert_eq!(m5_restored, m5);
        assert_eq!(store.list_mix_events(10).unwrap().len(), 3);

        // Roll back to Block 1 -> mixing state returns cleanly to zero.
        store.rollback_to_height(1).unwrap();
        assert_eq!(store.mixing_summary().unwrap(), MixingSummary::default());
        assert_eq!(store.list_mix_events(10).unwrap(), [] as [MixEvent; 0]);
        assert_eq!(
            store.list_daily_mix_stats().unwrap(),
            [] as [(u32, DailyMixStats); 0]
        );
    }

    #[test]
    fn rollback_of_remined_tx_restores_earlier_disapproved_tx_loc() {
        let net = DcrNetwork::Simnet;
        let genesis = net.params().genesis_block.clone();
        let alice = [0xa1; 20];
        let bob = [0xb2; 20];

        // Block 1 funds `cb1:1` (remains approved forever).
        let cb1 = make_coinbase(1, p2pkh_script(alice), 50_0000_0000);
        let cb1_id = cb1.tx_hash();
        let blk1 = make_block(&genesis, 1, 1_700_000_000, 0x0001, vec![cb1], vec![]);

        // Block 2 mines regular tx `tx_t` spending `cb1:1`.
        let mut cb2 = make_coinbase(2, p2pkh_script(alice), 50_0000_0000);
        cb2.lock_time = 2;
        let tx_t = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_id,
                    index: 1,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 50_0000_0000,
                block_height: 1,
                block_index: 0,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: 49_9900_0000,
                version: 0,
                pk_script: p2pkh_script(bob),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let tx_t_id = tx_t.tx_hash();
        let blk2 = make_block(
            &blk1,
            2,
            1_700_000_300,
            0x0001,
            vec![cb2, tx_t.clone()],
            vec![],
        );

        // Block 3 disapproves Block 2's regular tree (`vote_bits = 0x0000`).
        let mut cb3 = make_coinbase(3, p2pkh_script(alice), 50_0000_0000);
        cb3.lock_time = 3;
        let blk3 = make_block(&blk2, 3, 1_700_000_600, 0x0000, vec![cb3], vec![]);

        // Block 4 re-mines `tx_t` (`vote_bits = 0x0001`).
        let mut cb4 = make_coinbase(4, p2pkh_script(alice), 50_0000_0000);
        cb4.lock_time = 4;
        let blk4 = make_block(&blk3, 4, 1_700_000_900, 0x0001, vec![cb4, tx_t], vec![]);

        let dir_single = tempdir().unwrap();
        let store_single = ChainStore::open(dir_single.path(), net, 8 * 1024 * 1024).unwrap();
        for (h, blk) in [
            (0, &genesis),
            (1, &blk1),
            (2, &blk2),
            (3, &blk3),
            (4, &blk4),
        ] {
            store_single.connect_blocks_batch(&[(h, blk)]).unwrap();
        }

        let dir_batch = tempdir().unwrap();
        let store_batch = ChainStore::open(dir_batch.path(), net, 8 * 1024 * 1024).unwrap();
        store_batch
            .connect_blocks_batch(&[
                (0, &genesis),
                (1, &blk1),
                (2, &blk2),
                (3, &blk3),
                (4, &blk4),
            ])
            .unwrap();

        assert_eq!(
            store_batch.debug_dump_all_tables().unwrap(),
            store_single.debug_dump_all_tables().unwrap()
        );
        let loc_at_4 = store_single.get_tx_loc(&tx_t_id).unwrap().unwrap();
        assert_eq!((loc_at_4.height, loc_at_4.disapproved), (4, false));

        // Rolling back Block 4 to height 3 must restore `{ height: 2, disapproved: true }`.
        store_single.rollback_to_height(3).unwrap();
        store_batch.rollback_to_height(3).unwrap();
        let loc_at_3 = store_single
            .get_tx_loc(&tx_t_id)
            .unwrap()
            .expect("rolling back re-mining block 4 must restore block 2 disapproved TxLoc");
        assert_eq!(loc_at_3.height, 2);
        assert_eq!(loc_at_3.tx_index, 1);
        assert!(loc_at_3.disapproved);
        assert!(store_single.read_tx(&tx_t_id).unwrap().is_some());
        assert_eq!(
            store_batch.debug_dump_all_tables().unwrap(),
            store_single.debug_dump_all_tables().unwrap()
        );

        // Rolling back Block 3 to height 2 reconnects Block 2 as approved.
        store_single.rollback_to_height(2).unwrap();
        store_batch.rollback_to_height(2).unwrap();
        let loc_at_2 = store_single.get_tx_loc(&tx_t_id).unwrap().unwrap();
        assert_eq!((loc_at_2.height, loc_at_2.disapproved), (2, false));
        assert_eq!(
            store_batch.debug_dump_all_tables().unwrap(),
            store_single.debug_dump_all_tables().unwrap()
        );

        // Rolling back to height 0 removes `tx_t` completely.
        store_single.rollback_to_height(0).unwrap();
        store_batch.rollback_to_height(0).unwrap();
        assert_eq!(store_single.get_tx_loc(&tx_t_id).unwrap(), None);
        assert_eq!(
            store_batch.debug_dump_all_tables().unwrap(),
            store_single.debug_dump_all_tables().unwrap()
        );
    }

    #[test]
    fn rollback_refreshes_chart_daily_tip_gauges_on_surviving_days() {
        let dir = tempdir().unwrap();
        let net = DcrNetwork::Simnet;
        let store = ChainStore::open(dir.path(), net, 8 * 1024 * 1024).unwrap();
        let genesis = net.params().genesis_block.clone();
        let alice = [0xc3; 20];

        // Two blocks on the same UTC day (`1_700_006_400` and `1_700_006_700`) with distinct
        // `bits`, `sbits`, and `pool_size`.
        let cb1 = make_coinbase(1, p2pkh_script(alice), 50_0000_0000);
        let mut blk1 = make_block(&genesis, 1, 1_700_006_400, 0x0001, vec![cb1], vec![]);
        blk1.header.bits = 0x1b01_ffff;
        blk1.header.sbits = 100_0000_0000;
        blk1.header.pool_size = 40_000;

        let mut cb2 = make_coinbase(2, p2pkh_script(alice), 50_0000_0000);
        cb2.lock_time = 2;
        let mut blk2 = make_block(&blk1, 2, 1_700_006_700, 0x0001, vec![cb2], vec![]);
        blk2.header.bits = 0x1b00_ffff;
        blk2.header.sbits = 150_0000_0000;
        blk2.header.pool_size = 40_123;

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let day = (1_700_006_400u64 / 86_400) as u32;
        let before_rb = store
            .list_daily_stats()
            .unwrap()
            .into_iter()
            .find(|&(d, _)| d == day)
            .unwrap()
            .1;
        assert_eq!(before_rb.block_count, 2);
        assert_eq!(before_rb.last_bits, 0x1b00_ffff);
        assert_eq!(before_rb.last_sbits, 150_0000_0000);
        assert_eq!(before_rb.last_pool_size, 40_123);

        store.rollback_to_height(1).unwrap();

        let after_rb = store
            .list_daily_stats()
            .unwrap()
            .into_iter()
            .find(|&(d, _)| d == day)
            .unwrap()
            .1;
        assert_eq!(after_rb.block_count, 1);
        assert_eq!(
            after_rb.last_bits, 0x1b01_ffff,
            "chart_daily.last_bits must revert to surviving tip block 1 on rollback"
        );
        assert_eq!(after_rb.last_sbits, 100_0000_0000);
        assert_eq!(after_rb.last_pool_size, 40_000);
    }

    #[test]
    fn read_only_status_leaves_orphan_segments_and_daily_cache_invalidates_on_reorg() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();
        let alice = [0x44u8; 20];
        let mut cb1 = make_coinbase(1, p2pkh_script(alice), 50_0000_0000);
        cb1.lock_time = 1;
        let mut blk1a = make_block(&genesis, 1, 1_700_086_400, 0x0001, vec![cb1], vec![]);
        blk1a.header.bits = 0x1b01_ffff;
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1a)])
            .unwrap();
        store.sync_spv_headers().unwrap();

        let day = (1_700_086_400u64 / 86_400) as u32;
        let cached_a = store.list_daily_stats_arc().unwrap();
        let cached_a2 = store.list_daily_stats_arc().unwrap();
        assert!(
            std::sync::Arc::ptr_eq(&cached_a, &cached_a2),
            "unchanged tip should reuse cached daily stats Arc"
        );
        assert_eq!(
            cached_a
                .iter()
                .find(|&&(d, _)| d == day)
                .unwrap()
                .1
                .last_bits,
            0x1b01_ffff
        );

        // Equal-height reorg with different block hash/bits must invalidate the daily cache.
        store.rollback_to_height(0).unwrap();
        let mut cb1b = make_coinbase(1, p2pkh_script(alice), 50_0000_0000);
        cb1b.lock_time = 99;
        let mut blk1b = make_block(&genesis, 1, 1_700_086_400, 0x0001, vec![cb1b], vec![]);
        blk1b.header.bits = 0x1b02_ffff;
        store.connect_blocks_batch(&[(1, &blk1b)]).unwrap();

        let cached_b = store.list_daily_stats_arc().unwrap();
        assert!(!std::sync::Arc::ptr_eq(&cached_a, &cached_b));
        assert_eq!(
            cached_b
                .iter()
                .find(|&&(d, _)| d == day)
                .unwrap()
                .1
                .last_bits,
            0x1b02_ffff
        );

        // get_mixed_outputs agrees with is_mixed_utxo on empty/unmixed outputs.
        let txid = blk1b.transactions[0].tx_hash();
        let flags = store.get_mixed_outputs(&txid, 2).unwrap();
        assert_eq!(flags, vec![false, false]);

        drop(store);

        // Remove spv_headers.dat and plant an orphaned higher segment: read-only status must NOT
        // recreate spv_headers.dat or delete blk00001.dat.
        let spv_path = dir.path().join("spv_headers.dat");
        let _ = std::fs::remove_file(&spv_path);
        let orphan_seg = dir.path().join("blocks").join("blk00001.dat");
        std::fs::write(&orphan_seg, b"keep me").unwrap();

        let (summary, _, _) = ChainStore::read_status_read_only(dir.path()).unwrap();
        assert_eq!(summary.indexed_height, Some(1));
        assert!(
            !spv_path.exists(),
            "read_status_read_only must not create spv_headers.dat"
        );
        assert!(
            orphan_seg.exists(),
            "read_status_read_only must not truncate or delete orphaned segments"
        );
    }

    #[test]
    fn subsidy_accounting_excludes_stake_fees_handles_unclaimed_fees_and_vote_rounding() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 16 * 1024 * 1024).unwrap();

        let alice_h = [0x81; 20];
        let bob_h = [0x82; 20];
        let genesis = DcrNetwork::Simnet.params().genesis_block.clone();

        // Block 1 (Day 1): Premine coinbase (100 DCR). Pending Block 2 approval.
        let mut cb1 = make_coinbase(1, p2pkh_script(alice_h), 80_0000_0000);
        cb1.tx_in[0].value_in = 100_0000_0000;
        cb1.tx_out.push(TxOut {
            value: 20_0000_0000,
            version: 0,
            pk_script: p2pkh_script(bob_h),
        });
        let cb1_id = cb1.tx_hash();
        let blk1 = make_block(&genesis, 1, 1_700_000_000, 0x0001, vec![cb1], vec![]);

        // Block 2 (Day 1, approves Block 1):
        // - Stake tree: TreasuryBase (5 DCR) + Ticket (30 DCR, 0.25 DCR stake fee!) + TAdd (2 DCR, 0.05 DCR stake fee!).
        // - Regular tree: regular tx (0.01 DCR fee) + Coinbase paying 10 DCR subsidy + 0.01 regular + 0.30 stake = 10.31 DCR.
        let tbase2 = make_treasury_base(2, 5_0000_0000);
        let ticket2 = make_sstx(cb1_id, 1, 80_0000_0000, 30_0000_0000, 2500_0000, alice_h);
        let ticket2_id = ticket2.tx_hash();
        let tadd2 = make_tadd(cb1_id, 2, 20_0000_0000, 2_0000_0000, 500_0000, bob_h);
        let pay2 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: ticket2_id,
                    index: 2,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: 49_7500_0000,
                block_height: 2,
                block_index: 1,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![TxOut {
                value: 49_7400_0000,
                version: 0,
                pk_script: p2pkh_script(alice_h),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let pay2_id = pay2.tx_hash();
        let mut cb2 = make_coinbase(2, p2pkh_script(alice_h), 10_3100_0000);
        cb2.tx_in[0].value_in = 10_0000_0000; // consensus subsidy without fees
        let blk2 = make_block(
            &blk1,
            2,
            1_700_000_300,
            0x0001,
            vec![cb2, pay2],
            vec![tbase2, ticket2, tadd2],
        );

        // Block 3 (Day 2, approves Block 2):
        // Miner leaves 0.10 DCR regular fee AND 0.80 DCR ticket fee completely unclaimed
        // (like historical mainnet block 4095): coinbase output == subsidy == 10 DCR.
        let tbase3 = make_treasury_base(3, 5_0000_0000);
        let ticket3 = make_sstx(pay2_id, 0, 49_7400_0000, 30_0000_0000, 8000_0000, alice_h);
        let ticket3_id = ticket3.tx_hash();
        let pay3 = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: ticket3_id,
                    index: 2,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: 18_9400_0000,
                block_height: 3,
                block_index: 1,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![TxOut {
                value: 18_8400_0000,
                version: 0,
                pk_script: p2pkh_script(bob_h),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let cb3 = make_coinbase(3, p2pkh_script(alice_h), 10_0000_0000);
        let blk3 = make_block(
            &blk2,
            3,
            1_700_086_400,
            0x0001,
            vec![cb3, pay3],
            vec![tbase3, ticket3],
        );

        // Block 4 (Day 2, approves Block 3):
        // SSGen vote with 1.50 DCR stakebase (`value_in`) whose payout truncates by 2 atoms
        // (split-ticket rounding dust).
        let tbase4 = make_treasury_base(4, 5_0000_0000);
        let mut vote4 = make_ssgen(
            blk3.block_hash(),
            3,
            ticket2_id,
            30_0000_0000,
            1_5000_0000,
            0x0001,
            11,
            alice_h,
        );
        vote4.tx_out[2].value -= 2; // 2-atom rounding truncation
        let cb4 = make_coinbase(4, p2pkh_script(alice_h), 10_0000_0000);
        let blk4 = make_block(
            &blk3,
            4,
            1_700_086_700,
            0x0001,
            vec![cb4],
            vec![tbase4, vote4],
        );

        // Block 5 (Day 2, DISAPPROVES Block 4's regular tree):
        let tbase5 = make_treasury_base(5, 5_0000_0000);
        let cb5 = make_coinbase(5, p2pkh_script(alice_h), 10_0000_0000);
        let blk5 = make_block(&blk4, 5, 1_700_087_000, 0x0000, vec![cb5], vec![tbase5]);

        let summary = store
            .connect_blocks_batch(&[
                (0, &genesis),
                (1, &blk1),
                (2, &blk2),
                (3, &blk3),
                (4, &blk4),
                (5, &blk5),
            ])
            .unwrap();

        // Stake fees MUST NOT inflate Block 2's pow_subsidy_atoms.
        assert_eq!(
            store.get_block_meta(2).unwrap().unwrap().pow_subsidy_atoms,
            10_0000_0000
        );
        // Unclaimed fees MUST NOT deflate Block 3's pow_subsidy_atoms.
        assert_eq!(
            store.get_block_meta(3).unwrap().unwrap().pow_subsidy_atoms,
            10_0000_0000
        );
        // Split-ticket vote rounding MUST still credit full consensus vote stakebase.
        assert_eq!(
            store.get_block_meta(4).unwrap().unwrap().pos_subsidy_atoms,
            1_5000_0000
        );

        // Approved cumulative supply at tip 5:
        // Day 1: blk2 approves blk1.pow (100) + blk2.tbase (5) = 105 DCR
        // Day 2: blk3 approves blk2.pow (10) + blk3.tbase (5) = 15 DCR
        //        blk4 approves blk3.pow (10) + blk4.tbase (5) + blk4.pos (1.5) = 16.5 DCR
        //        blk5 disapproves blk4.pow (0) + blk5.tbase (5) = 5 DCR
        // Total = 105 + 15 + 16.5 + 5 = 141.5 DCR (blk5.pow awaits blk6).
        let expected_total = 141_5000_0000u64;
        assert_eq!(summary.total_issued_atoms, expected_total);

        // Sum of daily issued_atoms must equal ChainSummary.total_issued_atoms exactly.
        let daily = store.list_daily_stats().unwrap();
        let daily_sum: u64 = daily.iter().map(|(_, d)| d.issued_atoms).sum();
        assert_eq!(daily_sum, expected_total);

        // Rollbacks must undo exact approved supply without drift.
        let after_rb4 = store.rollback_to_height(4).unwrap();
        assert_eq!(after_rb4.total_issued_atoms, 136_5000_0000);
        let after_rb3 = store.rollback_to_height(3).unwrap();
        assert_eq!(after_rb3.total_issued_atoms, 120_0000_0000);
        let after_rb1 = store.rollback_to_height(1).unwrap();
        assert_eq!(after_rb1.total_issued_atoms, 0);
        let daily_rb1: u64 = store
            .list_daily_stats()
            .unwrap()
            .iter()
            .map(|(_, d)| d.issued_atoms)
            .sum();
        assert_eq!(daily_rb1, 0);
    }

    #[test]
    fn rejects_legacy_schema_version_on_open_and_read_only_status() {
        let dir = tempdir().unwrap();
        {
            let store = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024).unwrap();
            store.debug_set_schema_version(1).unwrap();
        }
        let open_err = ChainStore::open(dir.path(), DcrNetwork::Simnet, 8 * 1024 * 1024)
            .err()
            .expect("v1 schema must fail fast");
        assert!(
            open_err
                .to_string()
                .contains("unsupported chain.redb schema version 1 (expected 2)"),
            "unexpected open error: {open_err}"
        );
        let status_err = ChainStore::read_status_read_only(dir.path())
            .expect_err("read-only status must reject v1 schema");
        assert!(
            status_err
                .to_string()
                .contains("unsupported chain.redb schema version 1 (expected 2)"),
            "unexpected status error: {status_err}"
        );
    }

    fn build_swap_contract(
        secret_hash: [u8; 32],
        recipient_h: [u8; 20],
        refund_h: [u8; 20],
        lock_time: i64,
    ) -> Vec<u8> {
        use dcroxide_txscript::{
            OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_ELSE, OP_ENDIF, OP_IF, OP_SHA256, OP_SIZE,
        };
        ScriptBuilder::new()
            .add_op(OP_IF)
            .add_op(OP_SIZE)
            .add_int64(32)
            .add_op(OP_EQUALVERIFY)
            .add_op(OP_SHA256)
            .add_data(&secret_hash)
            .add_op(OP_EQUALVERIFY)
            .add_op(OP_DUP)
            .add_op(OP_HASH160)
            .add_data(&recipient_h)
            .add_op(OP_ELSE)
            .add_int64(lock_time)
            .add_op(OP_CHECKLOCKTIMEVERIFY)
            .add_op(OP_DROP)
            .add_op(OP_DUP)
            .add_op(OP_HASH160)
            .add_data(&refund_h)
            .add_op(OP_ENDIF)
            .add_op(OP_EQUALVERIFY)
            .add_op(OP_CHECKSIG)
            .script()
            .unwrap()
    }

    fn p2sh_script_for(redeem_script: &[u8]) -> Vec<u8> {
        use dcroxide_txscript::OP_EQUAL;
        use dcroxide_txscript::stdaddr::hash160;
        let h = hash160(redeem_script);
        let mut s = Vec::with_capacity(23);
        s.push(OP_HASH160);
        s.push(OP_DATA_20);
        s.extend_from_slice(&h);
        s.push(OP_EQUAL);
        s
    }

    fn swap_redeem_sig_script(secret: &[u8], contract: &[u8]) -> Vec<u8> {
        use dcroxide_txscript::OP_1;
        ScriptBuilder::new()
            .add_data(&[0x30u8; 72])
            .add_data(&[0x02u8; 33])
            .add_data(secret)
            .add_op(OP_1)
            .add_data(contract)
            .script()
            .unwrap()
    }

    fn swap_refund_sig_script(contract: &[u8]) -> Vec<u8> {
        ScriptBuilder::new()
            .add_data(&[0x30u8; 72])
            .add_data(&[0x02u8; 33])
            .add_op(OP_0)
            .add_data(contract)
            .script()
            .unwrap()
    }

    #[test]
    fn atomic_swap_lifecycle_multi_input_direction_disapproval_rollback_and_batch_parity() {
        let net = DcrNetwork::Simnet;
        let genesis = net.params().genesis_block.clone();
        let alice = [0x11; 20];
        let bob = [0x22; 20];
        let carol = [0x33; 20];

        let dir_single = tempdir().unwrap();
        let dir_batch = tempdir().unwrap();
        let store = ChainStore::open(dir_single.path(), net, 16 * 1024 * 1024).unwrap();
        let store_batch = ChainStore::open(dir_batch.path(), net, 16 * 1024 * 1024).unwrap();

        let t1: u32 = 1_700_000_000; // Day 1
        let t2: u32 = 1_700_000_300; // Day 1 (funding block)
        let t3: u32 = 1_700_001_000; // Day 1 (multi-input redeem block)
        let t4: u32 = 1_700_086_400; // Day 2 (refund + unknown-direction redeem)
        let t5: u32 = 1_700_086_700; // Day 2 (same-block contract + redeem, later disapproved)
        let t6: u32 = 1_700_087_000; // Day 2 (disapproves block 5)
        let day1 = t1 / 86_400;
        let day2 = t4 / 86_400;
        assert_ne!(day1, day2);

        // Block 1: fund Alice with 500 DCR.
        let cb1 = make_coinbase(1, p2pkh_script(alice), 500_0000_0000);
        let cb1_id = cb1.tx_hash();
        let blk1 = make_block(&genesis, 1, t1, 0x0001, vec![cb1], vec![]);

        // Block 2: fund 4 atomic swap P2SH contracts + 1 ordinary non-swap P2SH + change.
        let sec0 = [0xa0u8; 32];
        let sh0 = [0xb0u8; 32];
        let lt_sell = i64::from(t2) + 8 * 3_600; // 8h => DCRDEX Sell
        let contract0 = build_swap_contract(sh0, bob, alice, lt_sell);

        let sec1 = [0xa1u8; 32];
        let sh1 = [0xb1u8; 32];
        let lt_buy = i64::from(t2) + 20 * 3_600; // 20h => DCRDEX Buy
        let contract1 = build_swap_contract(sh1, carol, alice, lt_buy);

        let sec2 = [0xa2u8; 32];
        let sh2 = [0xb2u8; 32];
        let lt_unknown = i64::from(t2) + 48 * 3_600; // 48h => None (non-DEX)
        let contract2 = build_swap_contract(sh2, bob, carol, lt_unknown);

        let sh3 = [0xb3u8; 32];
        let contract3 = build_swap_contract(sh3, bob, alice, lt_sell); // 8h => Sell, refunded

        let plain_p2sh_redeem = vec![0x51u8; 100]; // non-swap P2SH redeem script

        let fund_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: cb1_id,
                    index: 1,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 500_0000_0000,
                block_height: 1,
                block_index: 0,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![
                TxOut {
                    value: 40_0000_0000,
                    version: 0,
                    pk_script: p2sh_script_for(&contract0),
                },
                TxOut {
                    value: 25_0000_0000,
                    version: 0,
                    pk_script: p2sh_script_for(&contract1),
                },
                TxOut {
                    value: 15_0000_0000,
                    version: 0,
                    pk_script: p2sh_script_for(&contract2),
                },
                TxOut {
                    value: 10_0000_0000,
                    version: 0,
                    pk_script: p2sh_script_for(&contract3),
                },
                TxOut {
                    value: 5_0000_0000,
                    version: 0,
                    pk_script: p2sh_script_for(&plain_p2sh_redeem),
                },
                TxOut {
                    value: 404_9999_0000,
                    version: 0,
                    pk_script: p2pkh_script(alice),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let fund_txid = fund_tx.tx_hash();
        let cb2 = make_coinbase(2, p2pkh_script(alice), 10_0000_0000);
        let blk2 = make_block(&blk1, 2, t2, 0x0001, vec![cb2, fund_tx], vec![]);

        // Block 3: single multi-input tx redeems contract0 (Sell, 40 DCR), contract1 (Buy, 25 DCR),
        // AND spends plain_p2sh_redeem (5 DCR, must be ignored by swap indexer).
        let non_swap_sig = ScriptBuilder::new()
            .add_data(&[0x30u8; 72])
            .add_data(&[0x02u8; 33])
            .add_op(OP_0)
            .add_data(&plain_p2sh_redeem)
            .script()
            .unwrap();
        let multi_redeem_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![
                TxIn {
                    previous_out_point: OutPoint {
                        hash: fund_txid,
                        index: 0,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 40_0000_0000,
                    block_height: 2,
                    block_index: 1,
                    signature_script: swap_redeem_sig_script(&sec0, &contract0),
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: fund_txid,
                        index: 1,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 25_0000_0000,
                    block_height: 2,
                    block_index: 1,
                    signature_script: swap_redeem_sig_script(&sec1, &contract1),
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: fund_txid,
                        index: 4,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 5_0000_0000,
                    block_height: 2,
                    block_index: 1,
                    signature_script: non_swap_sig,
                },
            ],
            tx_out: vec![TxOut {
                value: 69_9999_0000,
                version: 0,
                pk_script: p2pkh_script(bob),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let multi_redeem_txid = multi_redeem_tx.tx_hash();
        let cb3 = make_coinbase(3, p2pkh_script(alice), 10_0000_0000);
        let blk3 = make_block(&blk2, 3, t3, 0x0001, vec![cb3, multi_redeem_tx], vec![]);

        // Block 4 (Day 2): refund contract3 (10 DCR, Sell) + redeem contract2 (15 DCR, 48h => None).
        let refund_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: fund_txid,
                    index: 3,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 10_0000_0000,
                block_height: 2,
                block_index: 1,
                signature_script: swap_refund_sig_script(&contract3),
            }],
            tx_out: vec![TxOut {
                value: 9_9999_0000,
                version: 0,
                pk_script: p2pkh_script(alice),
            }],
            lock_time: lt_sell as u32,
            expiry: 0,
        };
        let refund_txid = refund_tx.tx_hash();
        let unknown_dir_redeem_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: fund_txid,
                    index: 2,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 15_0000_0000,
                block_height: 2,
                block_index: 1,
                signature_script: swap_redeem_sig_script(&sec2, &contract2),
            }],
            tx_out: vec![TxOut {
                value: 14_9999_0000,
                version: 0,
                pk_script: p2pkh_script(bob),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let cb4 = make_coinbase(4, p2pkh_script(alice), 10_0000_0000);
        let blk4 = make_block(
            &blk3,
            4,
            t4,
            0x0001,
            vec![cb4, refund_tx, unknown_dir_redeem_tx],
            vec![],
        );

        // Block 5 (Day 2): same-block contract funding + redemption (30 DCR, 8h Sell).
        let sec5 = [0xa5u8; 32];
        let sh5 = [0xb5u8; 32];
        let contract5 = build_swap_contract(sh5, bob, alice, i64::from(t5) + 8 * 3_600);
        let fund5_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: fund_txid,
                    index: 5,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 404_9999_0000,
                block_height: 2,
                block_index: 1,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![
                TxOut {
                    value: 30_0000_0000,
                    version: 0,
                    pk_script: p2sh_script_for(&contract5),
                },
                TxOut {
                    value: 374_9998_0000,
                    version: 0,
                    pk_script: p2pkh_script(alice),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let fund5_txid = fund5_tx.tx_hash();
        let redeem5_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: fund5_txid,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 30_0000_0000,
                block_height: 5,
                block_index: 1,
                signature_script: swap_redeem_sig_script(&sec5, &contract5),
            }],
            tx_out: vec![TxOut {
                value: 29_9999_0000,
                version: 0,
                pk_script: p2pkh_script(bob),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let redeem5_txid = redeem5_tx.tx_hash();
        let cb5 = make_coinbase(5, p2pkh_script(alice), 10_0000_0000);
        let blk5 = make_block(
            &blk4,
            5,
            t5,
            0x0001,
            vec![cb5, fund5_tx, redeem5_tx],
            vec![],
        );

        // Block 6 (Day 2): DISAPPROVES Block 5's regular tree (`vote_bits = 0x0000`).
        let cb6 = make_coinbase(6, p2pkh_script(alice), 10_0000_0000);
        let blk6 = make_block(&blk5, 6, t6, 0x0000, vec![cb6], vec![]);

        // Connect single-block-at-a-time on `store` and assert state at every step.
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();
        store.connect_blocks_batch(&[(1, &blk1)]).unwrap();
        store.connect_blocks_batch(&[(2, &blk2)]).unwrap();
        assert_eq!(store.swap_summary().unwrap(), SwapSummary::default());

        // After Block 3: multi-input claim counted per input (2 redeems: 40 Sell + 25 Buy).
        store.connect_blocks_batch(&[(3, &blk3)]).unwrap();
        let s3 = store.swap_summary().unwrap();
        assert_eq!(s3.total_redeem_count, 2);
        assert_eq!(s3.total_redeem_atoms, 65_0000_0000);
        assert_eq!(s3.total_refund_count, 0);
        assert_eq!(s3.total_buy_count, 1);
        assert_eq!(s3.total_buy_atoms, 25_0000_0000);
        assert_eq!(s3.total_sell_count, 1);
        assert_eq!(s3.total_sell_atoms, 40_0000_0000);
        assert_eq!(s3.first_swap_height, Some(3));
        assert_eq!(s3.last_swap_height, Some(3));

        // After Block 4: refund + unknown-direction redeem do not inflate buy/sell counters.
        store.connect_blocks_batch(&[(4, &blk4)]).unwrap();
        let s4 = store.swap_summary().unwrap();
        assert_eq!(s4.total_redeem_count, 3);
        assert_eq!(s4.total_redeem_atoms, 80_0000_0000);
        assert_eq!(s4.total_refund_count, 1);
        assert_eq!(s4.total_refund_atoms, 10_0000_0000);
        assert_eq!(s4.total_buy_count, 1);
        assert_eq!(s4.total_buy_atoms, 25_0000_0000);
        assert_eq!(s4.total_sell_count, 1);
        assert_eq!(s4.total_sell_atoms, 40_0000_0000);
        assert_eq!(s4.first_swap_height, Some(3));
        assert_eq!(s4.last_swap_height, Some(4));

        // After Block 5: same-block contract + redeem detected with Sell direction.
        store.connect_blocks_batch(&[(5, &blk5)]).unwrap();
        let s5 = store.swap_summary().unwrap();
        assert_eq!(s5.total_redeem_count, 4);
        assert_eq!(s5.total_redeem_atoms, 110_0000_0000);
        assert_eq!(s5.total_sell_count, 2);
        assert_eq!(s5.total_sell_atoms, 70_0000_0000);
        assert_eq!(s5.last_swap_height, Some(5));

        // After Block 6: disapproval reverses Block 5's swap and refreshes last_swap_height.
        store.connect_blocks_batch(&[(6, &blk6)]).unwrap();
        assert_eq!(store.swap_summary().unwrap(), s4);

        // Batch-connect blocks 0..=6 in a single transaction -> byte-for-byte DB parity!
        store_batch
            .connect_blocks_batch(&[
                (0, &genesis),
                (1, &blk1),
                (2, &blk2),
                (3, &blk3),
                (4, &blk4),
                (5, &blk5),
                (6, &blk6),
            ])
            .unwrap();
        assert_eq!(
            store_batch.debug_dump_all_tables().unwrap(),
            store.debug_dump_all_tables().unwrap()
        );

        // Verify daily stats across both UTC days.
        let daily = store.list_daily_swap_stats().unwrap();
        assert_eq!(daily.len(), 2);
        assert_eq!(daily[0].0, day1);
        assert_eq!(daily[0].1.redeem_count, 2);
        assert_eq!(daily[0].1.redeem_atoms, 65_0000_0000);
        assert_eq!(daily[0].1.buy_count, 1);
        assert_eq!(daily[0].1.sell_count, 1);
        assert_eq!(daily[1].0, day2);
        assert_eq!(daily[1].1.redeem_count, 1);
        assert_eq!(daily[1].1.redeem_atoms, 15_0000_0000);
        assert_eq!(daily[1].1.refund_count, 1);
        assert_eq!(daily[1].1.refund_atoms, 10_0000_0000);
        assert_eq!(daily[1].1.buy_count, 0);
        assert_eq!(daily[1].1.sell_count, 0);

        // Verify reverse-chronological ordering and `?from=<height>&limit=<n>` pagination.
        let all_events = store.list_swap_events(None, 10).unwrap();
        assert_eq!(all_events.len(), 4);
        assert_eq!(
            all_events
                .iter()
                .map(|e| (e.height, e.event_idx, e.status, e.direction))
                .collect::<Vec<_>>(),
            vec![
                (4, 1, SwapStatus::Redeemed, None),
                (4, 0, SwapStatus::Refunded, Some(SwapDirection::Sell)),
                (3, 1, SwapStatus::Redeemed, Some(SwapDirection::Buy)),
                (3, 0, SwapStatus::Redeemed, Some(SwapDirection::Sell)),
            ]
        );
        let from_3 = store.list_swap_events(Some(3), 10).unwrap();
        assert_eq!(from_3.len(), 2);
        assert!(from_3.iter().all(|e| e.height == 3));
        assert_eq!(store.list_swap_events(None, 2).unwrap().len(), 2);
        assert_eq!(
            store.list_swap_events(Some(2), 10).unwrap(),
            [] as [SwapEvent; 0]
        );

        // Verify on-demand transaction swap inspection (contract funding tx, redeem tx, refund tx,
        // and disapproved tx).
        let (fund_loc, fund_decoded) = store.read_tx(&fund_txid).unwrap().unwrap();
        let fund_spent = store
            .get_spent_by_outputs(&fund_txid, fund_decoded.tx_out.len() as u32)
            .unwrap();
        let fund_swaps = store
            .inspect_tx_swaps(
                &fund_txid,
                &fund_decoded,
                Some(&fund_loc),
                Some(t2),
                &fund_spent,
            )
            .unwrap();
        assert_eq!(fund_swaps.len(), 4);
        assert!(fund_swaps.iter().all(|a| a.role == TxSwapRole::Contract));
        assert_eq!(fund_swaps[0].vout, Some(0));
        assert_eq!(fund_swaps[0].status, SwapStatus::Redeemed);
        assert_eq!(fund_swaps[0].direction, Some(SwapDirection::Sell));
        assert_eq!(fund_swaps[0].secret.as_deref(), Some(sec0.as_slice()));
        assert_eq!(fund_swaps[3].vout, Some(3));
        assert_eq!(fund_swaps[3].status, SwapStatus::Refunded);
        assert_eq!(fund_swaps[3].secret, None);

        let (mr_loc, mr_decoded) = store.read_tx(&multi_redeem_txid).unwrap().unwrap();
        let mr_swaps = store
            .inspect_tx_swaps(
                &multi_redeem_txid,
                &mr_decoded,
                Some(&mr_loc),
                Some(t3),
                &[],
            )
            .unwrap();
        assert_eq!(mr_swaps.len(), 2);
        assert_eq!(mr_swaps[0].role, TxSwapRole::Redeem);
        assert_eq!(mr_swaps[0].vin, Some(0));
        assert_eq!(mr_swaps[0].direction, Some(SwapDirection::Sell));
        assert_eq!(mr_swaps[0].funding_height, Some(2));
        assert_eq!(mr_swaps[1].vin, Some(1));
        assert_eq!(mr_swaps[1].direction, Some(SwapDirection::Buy));

        let (rf_loc, rf_decoded) = store.read_tx(&refund_txid).unwrap().unwrap();
        let rf_swaps = store
            .inspect_tx_swaps(&refund_txid, &rf_decoded, Some(&rf_loc), Some(t4), &[])
            .unwrap();
        assert_eq!(rf_swaps.len(), 1);
        assert_eq!(rf_swaps[0].role, TxSwapRole::Refund);
        assert_eq!(rf_swaps[0].status, SwapStatus::Refunded);
        assert_eq!(rf_swaps[0].secret, None);

        // Disapproved Block 5 redeem tx returns empty swap annotations.
        let (r5_loc, r5_decoded) = store.read_tx(&redeem5_txid).unwrap().unwrap();
        assert!(r5_loc.disapproved);
        assert_eq!(
            store
                .inspect_tx_swaps(&redeem5_txid, &r5_decoded, Some(&r5_loc), Some(t5), &[])
                .unwrap(),
            [] as [TxSwapAnnotation; 0]
        );

        // Rollback Block 6 -> Block 5 restores the disapproved Block 5 swap!
        store.rollback_to_height(5).unwrap();
        assert_eq!(store.swap_summary().unwrap(), s5);

        // Rollback to Block 3 removes Day 2 cleanly from swap_daily.
        store.rollback_to_height(3).unwrap();
        assert_eq!(store.swap_summary().unwrap(), s3);
        let daily_rb3 = store.list_daily_swap_stats().unwrap();
        assert_eq!(daily_rb3.len(), 1);
        assert_eq!(daily_rb3[0].0, day1);

        // Rollback to Block 1 clears all swap tables completely.
        store.rollback_to_height(1).unwrap();
        assert_eq!(store.swap_summary().unwrap(), SwapSummary::default());
        assert_eq!(
            store.list_swap_events(None, 10).unwrap(),
            [] as [SwapEvent; 0]
        );
        assert_eq!(
            store.list_daily_swap_stats().unwrap(),
            [] as [(u32, DailySwapStats); 0]
        );

        // Read-only status reports the same swap summary as live queries.
        drop(store_batch);
        let (_, _, ro_swaps) = ChainStore::read_status_read_only(dir_batch.path()).unwrap();
        assert_eq!(ro_swaps, s4);
    }

    #[test]
    fn staked_supply_rich_list_wealth_distribution_and_daily_gauges_survive_rollback() {
        let net = DcrNetwork::Simnet;
        let genesis = net.params().genesis_block.clone();
        let alice = [0x11; 20];
        let bob = [0x22; 20];
        let carol = [0x33; 20];
        let ak_alice = AddrKey::from_p2pkh_ecdsa(alice);
        let ak_bob = AddrKey::from_p2pkh_ecdsa(bob);
        let ak_carol = AddrKey::from_p2pkh_ecdsa(carol);

        let dir_single = tempdir().unwrap();
        let dir_batch = tempdir().unwrap();
        let store = ChainStore::open(dir_single.path(), net, 16 * 1024 * 1024).unwrap();
        let store_batch = ChainStore::open(dir_batch.path(), net, 16 * 1024 * 1024).unwrap();

        let t1: u32 = 1_700_000_000;
        let t2: u32 = 1_700_000_300;
        let t3: u32 = 1_700_086_400; // Day 2

        // Block 1: Alice receives 1,500 DCR coinbase.
        let cb1 = make_coinbase(1, p2pkh_script(alice), 1500_0000_0000);
        let cb1_id = cb1.tx_hash();
        let blk1 = make_block(&genesis, 1, t1, 0x0001, vec![cb1], vec![]);

        // Block 2 (Day 1): Alice buys a 100 DCR ticket from cb1:1 (1,399.99 DCR change)
        // and sends 500 DCR to Bob + 50 DCR to Carol + 849.98 DCR change to self.
        let ticket_price = 100_0000_0000i64;
        let sstx = make_sstx(cb1_id, 1, 1500_0000_0000, ticket_price, 1_000_000, alice);
        let sstx_id = sstx.tx_hash();
        let pay_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: sstx_id,
                    index: 2,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: 1399_9900_0000,
                block_height: 2,
                block_index: 0,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![
                TxOut {
                    value: 500_0000_0000,
                    version: 0,
                    pk_script: p2pkh_script(bob),
                },
                TxOut {
                    value: 50_0000_0000,
                    version: 0,
                    pk_script: p2pkh_script(carol),
                },
                TxOut {
                    value: 849_9800_0000,
                    version: 0,
                    pk_script: p2pkh_script(alice),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        let tbase2 = make_treasury_base(2, 20_0000_0000);
        let cb2 = make_coinbase(2, p2pkh_script(alice), 10_0000_0000);
        let blk2 = make_block(&blk1, 2, t2, 0x0001, vec![cb2, pay_tx], vec![tbase2, sstx]);

        // Block 3 (Day 2): SSGen votes on Alice's 100 DCR ticket (unlocks 100 DCR staked + 2 DCR reward),
        // Bob spends his entire 500 DCR to Carol -> Bob balance drops to 0 (removed from addr_by_balance!).
        let vote3 = make_ssgen(
            blk2.block_hash(),
            2,
            sstx_id,
            ticket_price,
            2_0000_0000,
            0x0001,
            11,
            alice,
        );
        let pay_tx_id = blk2.transactions[1].tx_hash();
        let bob_drain = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: pay_tx_id,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 500_0000_0000,
                block_height: 2,
                block_index: 1,
                signature_script: vec![OP_0],
            }],
            tx_out: vec![TxOut {
                value: 499_9900_0000,
                version: 0,
                pk_script: p2pkh_script(carol),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let cb3 = make_coinbase(3, p2pkh_script(alice), 10_0000_0000);
        let blk3 = make_block(&blk2, 3, t3, 0x0001, vec![cb3, bob_drain], vec![vote3]);

        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();
        store.connect_blocks_batch(&[(1, &blk1)]).unwrap();
        store.connect_blocks_batch(&[(2, &blk2)]).unwrap();

        let s2 = store.chain_summary().unwrap();
        assert_eq!(s2.staked_atoms, 100_0000_0000);
        assert_eq!(s2.live_ticket_count, 1);
        assert_eq!(s2.funded_address_count, 3);
        assert_eq!(s2.live_utxo_count, 5); // sstx:0, cb2:1, pay:0(bob), pay:1(carol), pay:2(alice)
        let rich2 = store.list_rich_addresses(10).unwrap();
        assert_eq!(rich2.len(), 3);
        assert_eq!(rich2[0].0, ak_alice);
        assert_eq!(rich2[0].1.balance_atoms, 959_9800_0000); // 100 sstx + 10 cb2 + 849.98 change
        assert_eq!(rich2[1].0, ak_bob);
        assert_eq!(rich2[1].1.balance_atoms, 500_0000_0000);
        assert_eq!(rich2[2].0, ak_carol);
        assert_eq!(rich2[2].1.balance_atoms, 50_0000_0000);

        let dist2 = store.wealth_distribution().unwrap();
        // Carol (50 DCR) in tier 2 ("10 – 100 DCR"); Alice (959.98 DCR) + Bob (500 DCR) in tier 3 ("100 – 1,000 DCR").
        assert_eq!(dist2[2].address_count, 1);
        assert_eq!(dist2[2].balance_atoms, 50_0000_0000);
        assert_eq!(dist2[3].address_count, 2);
        assert_eq!(dist2[3].balance_atoms, 1459_9800_0000);

        let day1 = t1 / 86_400;
        let day2 = t3 / 86_400;
        let daily2 = store.list_daily_stats().unwrap();
        assert_eq!(daily2.len(), 2); // genesis day + day1
        let d1_at_2 = daily2.iter().find(|(d, _)| *d == day1).unwrap().1;
        // blk2 approves blk1's cb1 (1500 DCR); blk2's own cb2 is credited when blk3 approves it.
        assert_eq!(d1_at_2.pow_subsidy_atoms, 1500_0000_0000);
        assert_eq!(d1_at_2.treasury_subsidy_atoms, 20_0000_0000);
        assert_eq!(d1_at_2.end_staked_atoms, 100_0000_0000);
        assert_eq!(d1_at_2.end_treasury_balance_atoms, 20_0000_0000);

        // Connect Block 3: ticket voted (staked_atoms -> 0), Bob drained to 0 -> only 2 funded addrs!
        store.connect_blocks_batch(&[(3, &blk3)]).unwrap();
        let s3 = store.chain_summary().unwrap();
        assert_eq!(s3.staked_atoms, 0);
        assert_eq!(s3.live_ticket_count, 0);
        assert_eq!(s3.funded_address_count, 2);
        let rich3 = store.list_rich_addresses(10).unwrap();
        assert_eq!(rich3.len(), 2);
        assert_eq!(rich3[0].0, ak_alice);
        assert_eq!(rich3[1].0, ak_carol);
        assert_eq!(rich3[1].1.balance_atoms, 549_9900_0000);

        let daily3 = store.list_daily_stats().unwrap();
        assert_eq!(daily3.len(), 3); // genesis day + day1 + day2
        let d2_at_3 = daily3.iter().find(|(d, _)| *d == day2).unwrap().1;
        // blk3 approves blk2's cb2 (10 DCR PoW subsidy from coinbase value_in); vote3 = 2 DCR PoS subsidy.
        assert_eq!(d2_at_3.pow_subsidy_atoms, 10_0000_0000);
        assert_eq!(d2_at_3.pos_subsidy_atoms, 2_0000_0000);
        assert_eq!(d2_at_3.end_staked_atoms, 0);
        assert_eq!(d2_at_3.end_treasury_balance_atoms, 20_0000_0000);

        // Batch-connect parity across all tables including addr_by_balance!
        store_batch
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2), (3, &blk3)])
            .unwrap();
        assert_eq!(
            store_batch.debug_dump_all_tables().unwrap(),
            store.debug_dump_all_tables().unwrap()
        );

        // Rollback to Block 2 restores staked_atoms, Bob's funded entry, rich list, and daily gauges!
        store.rollback_to_height(2).unwrap();
        assert_eq!(store.chain_summary().unwrap(), s2);
        assert_eq!(store.list_rich_addresses(10).unwrap(), rich2);
        assert_eq!(store.list_daily_stats().unwrap(), daily2);
    }
}
