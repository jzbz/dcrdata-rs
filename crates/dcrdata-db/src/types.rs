//! Compact binary records persisted in `chain.redb` and `crawler.redb`.

use dcroxide_stake::TxType as StakeTxType;
use dcroxide_txscript::stdaddr::{
    Address, hash160, new_address_pub_key_hash_ecdsa_secp256k1_v0,
    new_address_pub_key_hash_ed25519_v0, new_address_pub_key_hash_schnorr_secp256k1_v0,
    new_address_script_hash_v0_from_hash,
};
use dcroxide_txscript::stdscript::{ExtractedAddrHash, ScriptType, for_each_extracted_addr_hash};
use dcroxide_txscript::{
    OP_1, OP_2, OP_CHECKSIG, OP_CHECKSIGALT, OP_DATA_20, OP_DUP, OP_EQUAL, OP_EQUALVERIFY,
    OP_HASH160, OP_SSGEN, OP_SSRTX, OP_SSTX, OP_SSTXCHANGE, OP_TGEN,
};
use dcroxide_wire::MsgTx;
use serde::{Deserialize, Serialize};

use crate::network::DcrNetwork;

/// Decred proof-of-work algorithm era.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PowEra {
    /// Original BLAKE-256 PoW (pre-DCP-0011).
    Blake256 = 0,
    /// DCP-0011 BLAKE3 PoW + ASERT difficulty.
    Blake3 = 1,
}

impl PowEra {
    /// Derives the PoW era for a block at `height` on `network`.
    #[inline]
    pub const fn for_height(network: DcrNetwork, height: u32) -> Self {
        if network.is_blake3_pow_active(height) {
            Self::Blake3
        } else {
            Self::Blake256
        }
    }

    /// Human-readable label for explorer badges.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Blake256 => "BLAKE-256",
            Self::Blake3 => "BLAKE3",
        }
    }
}

/// High-level Decred transaction kind covering regular, coinbase, stake, and treasury trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TxKind {
    /// Standard regular-tree payment transaction.
    Regular = 0,
    /// Regular-tree PoW coinbase transaction.
    Coinbase = 1,
    /// Stake-tree ticket purchase (`SStx`).
    Ticket = 2,
    /// Stake-tree stakeholder vote (`SSGen`).
    Vote = 3,
    /// Stake-tree ticket revocation (`SSRtx`).
    Revocation = 4,
    /// Stake-tree decentralized treasury subsidy generation (`TreasuryBase`).
    TreasuryBase = 5,
    /// Stake-tree voluntary treasury deposit (`TAdd`).
    TreasuryAdd = 6,
    /// Stake-tree stakeholder-approved treasury payout (`TSpend`).
    TreasurySpend = 7,
}

impl TxKind {
    /// Human-readable display label.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Regular => "Regular",
            Self::Coinbase => "Coinbase",
            Self::Ticket => "Ticket",
            Self::Vote => "Vote",
            Self::Revocation => "Revocation",
            Self::TreasuryBase => "TreasuryBase",
            Self::TreasuryAdd => "TAdd",
            Self::TreasurySpend => "TSpend",
        }
    }

    /// Short API identifier string.
    #[inline]
    pub const fn api_name(self) -> &'static str {
        match self {
            Self::Regular => "regular",
            Self::Coinbase => "coinbase",
            Self::Ticket => "ticket",
            Self::Vote => "vote",
            Self::Revocation => "revocation",
            Self::TreasuryBase => "treasurybase",
            Self::TreasuryAdd => "tadd",
            Self::TreasurySpend => "tspend",
        }
    }

    /// Parses a [`TxKind`] from its [`Self::api_name`] identifier string.
    #[inline]
    pub fn from_api_name(name: &str) -> Option<Self> {
        match name {
            "regular" => Some(Self::Regular),
            "coinbase" => Some(Self::Coinbase),
            "ticket" => Some(Self::Ticket),
            "vote" => Some(Self::Vote),
            "revocation" => Some(Self::Revocation),
            "treasurybase" => Some(Self::TreasuryBase),
            "tadd" => Some(Self::TreasuryAdd),
            "tspend" => Some(Self::TreasurySpend),
            _ => None,
        }
    }
}

/// Classifies a Decred [`MsgTx`] given its tree (`0` = regular, `1` = stake), index,
/// and whether DCP-0006 treasury rules are active.
pub fn classify_tx(tx: &MsgTx, tree: u8, tx_index: u32, treasury_active: bool) -> TxKind {
    if tree == 0 {
        if tx_index == 0 && dcroxide_standalone::is_coin_base_tx(tx, treasury_active) {
            return TxKind::Coinbase;
        }
        return TxKind::Regular;
    }

    match dcroxide_stake::determine_tx_type(tx) {
        StakeTxType::Regular => TxKind::Regular,
        StakeTxType::SStx => TxKind::Ticket,
        StakeTxType::SSGen => TxKind::Vote,
        StakeTxType::SSRtx => TxKind::Revocation,
        StakeTxType::TAdd => TxKind::TreasuryAdd,
        StakeTxType::TSpend => TxKind::TreasurySpend,
        StakeTxType::TreasuryBase => TxKind::TreasuryBase,
    }
}

/// Classifies an unconfirmed or standalone transaction without block position context.
pub fn classify_standalone_tx(tx: &MsgTx) -> TxKind {
    match dcroxide_stake::determine_tx_type(tx) {
        StakeTxType::SStx => TxKind::Ticket,
        StakeTxType::SSGen => TxKind::Vote,
        StakeTxType::SSRtx => TxKind::Revocation,
        StakeTxType::TAdd => TxKind::TreasuryAdd,
        StakeTxType::TSpend => TxKind::TreasurySpend,
        StakeTxType::TreasuryBase => TxKind::TreasuryBase,
        StakeTxType::Regular => {
            if dcroxide_standalone::is_coin_base_tx(tx, true)
                || dcroxide_standalone::is_coin_base_tx(tx, false)
            {
                TxKind::Coinbase
            } else {
                TxKind::Regular
            }
        }
    }
}

/// Stored block header metadata (persisted during header-first sync).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderMeta {
    /// Block hash (internal little-endian bytes).
    pub hash: [u8; 32],
    /// Previous block hash.
    pub prev_hash: [u8; 32],
    /// Regular or DCP-0005 combined transaction merkle root.
    pub merkle_root: [u8; 32],
    /// Pre-DCP-0005 stake merkle root or DCP-0005 filter commitment root.
    pub stake_root: [u8; 32],
    /// Block header version.
    pub version: i32,
    /// Block height.
    pub height: u32,
    /// Serialized block size committed in the header.
    pub size: u32,
    /// Block Unix timestamp.
    pub time: u32,
    /// Compact PoW difficulty target (`bits`).
    pub bits: u32,
    /// Ticket price (`sbits`) in atoms.
    pub sbits: i64,
    /// Live ticket pool size.
    pub pool_size: u32,
    /// Participating stakeholder votes (`voters`).
    pub voters: u16,
    /// Newly purchased tickets (`fresh_stake`).
    pub fresh_stake: u8,
    /// Ticket revocations (`revocations`).
    pub revocations: u8,
    /// Header vote bits (bit 0 indicates approval of parent regular tree).
    pub vote_bits: u16,
    /// Block stake version.
    pub stake_version: u32,
    /// Proof-of-work algorithm era.
    pub pow_era: PowEra,
    /// Cumulative chain work up to and including this header (big-endian u256 bytes).
    pub chain_work: [u8; 32],
}

/// Pointer into an append-only compressed block segment file (`blocks/blkNNNNN.dat`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct BlockBlobPtr {
    /// Segment file number (`blk{file_id:05}.dat`).
    pub file_id: u32,
    /// Byte offset inside the segment file.
    pub offset: u64,
    /// Compressed payload length in bytes (excluding the 5-byte record framing).
    pub compressed_len: u32,
    /// Uncompressed serialized block length in bytes.
    pub raw_len: u32,
}

/// Indexed block summary stored in `blocks_by_height`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMeta {
    /// Block height.
    pub height: u32,
    /// Block hash (internal bytes).
    pub hash: [u8; 32],
    /// Previous block hash.
    pub prev_hash: [u8; 32],
    /// Regular or DCP-0005 combined merkle root.
    pub merkle_root: [u8; 32],
    /// Pre-DCP-0005 stake root or DCP-0005 filter commitment root.
    pub stake_root: [u8; 32],
    /// Block version.
    pub version: i32,
    /// Unix timestamp.
    pub time: u32,
    /// Compact PoW difficulty bits.
    pub bits: u32,
    /// Ticket price (`sbits`) in atoms.
    pub sbits: i64,
    /// Live ticket pool size.
    pub pool_size: u32,
    /// Participating voters in this block.
    pub voters: u16,
    /// New tickets in this block.
    pub fresh_stake: u8,
    /// Revocations in this block.
    pub revocations: u8,
    /// Header vote bits.
    pub vote_bits: u16,
    /// Header stake version.
    pub stake_version: u32,
    /// PoW era.
    pub pow_era: PowEra,
    /// Classic 32-bit header nonce.
    pub nonce: u32,
    /// Uncompressed serialized block size in bytes.
    pub size: u32,
    /// Number of transactions in the regular tree.
    pub regular_tx_count: u32,
    /// Number of transactions in the stake tree.
    pub stake_tx_count: u32,
    /// Sum of output values across non-coinbase regular and stake transactions in atoms.
    pub total_out_atoms: u64,
    /// Sum of transaction fees across regular and stake transactions in atoms.
    pub total_fees_atoms: u64,
    /// Newly issued PoW/premine/legacy-dev subsidy from the regular coinbase in atoms.
    pub pow_subsidy_atoms: u64,
    /// Newly issued PoS vote rewards in this block in atoms.
    pub pos_subsidy_atoms: u64,
    /// Newly issued decentralized TreasuryBase subsidy in this block in atoms.
    pub treasury_subsidy_atoms: u64,
    /// Whether this block's `vote_bits` approved its parent's regular transaction tree.
    pub approves_parent: bool,
    /// Whether this block's own regular transaction tree was disapproved by child `height + 1`.
    pub regular_disapproved: bool,
    /// Pointer to compressed raw block bytes in the segment store.
    pub blob: BlockBlobPtr,
}

impl BlockMeta {
    /// Total transactions across both regular and stake trees.
    #[inline]
    pub const fn total_tx_count(&self) -> u32 {
        self.regular_tx_count.saturating_add(self.stake_tx_count)
    }

    /// Total newly minted block subsidy (PoW + PoS + TreasuryBase) in atoms.
    #[inline]
    pub const fn total_subsidy_atoms(&self) -> u64 {
        let pow = if self.regular_disapproved {
            0
        } else {
            self.pow_subsidy_atoms
        };
        pow.saturating_add(self.pos_subsidy_atoms)
            .saturating_add(self.treasury_subsidy_atoms)
    }
}

/// Transaction location and summary stored in `tx_loc` (keyed by `txid`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxLoc {
    /// Block height containing this transaction.
    pub height: u32,
    /// Transaction tree (`0` = regular, `1` = stake).
    pub tree: u8,
    /// Zero-based index inside that tree's transaction list.
    pub tx_index: u32,
    /// Decred transaction kind.
    pub tx_kind: TxKind,
    /// Total input value in atoms.
    pub total_in_atoms: u64,
    /// Total output value in atoms.
    pub total_out_atoms: u64,
    /// Transaction fee in atoms.
    pub fee_atoms: u64,
    /// `true` if this regular-tree transaction was invalidated by child block stakeholder disapproval.
    pub disapproved: bool,
}

/// High-level output script classification for explorer display and indexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ScriptKind {
    /// Standard Pay-to-PubKey-Hash (ECDSA secp256k1).
    P2pkhEcdsa = 0,
    /// Standard Pay-to-PubKey-Hash (Ed25519).
    P2pkhEd25519 = 1,
    /// Standard Pay-to-PubKey-Hash (Schnorr secp256k1).
    P2pkhSchnorr = 2,
    /// Standard Pay-to-Script-Hash.
    P2sh = 3,
    /// Bare Pay-to-PubKey.
    P2pk = 4,
    /// Bare multisig.
    MultiSig = 5,
    /// Provably unspendable `OP_RETURN` data carrier / commitment.
    OpReturn = 6,
    /// Ticket submission output (`OP_SSTX`).
    TicketSubmission = 7,
    /// Ticket purchase / treasury-add change output (`OP_SSTXCHANGE`).
    TicketChange = 8,
    /// Vote reward / payout output (`OP_SSGEN`).
    VoteGen = 9,
    /// Revocation refund output (`OP_SSRTX`).
    RevocationGen = 10,
    /// Decentralized treasury deposit output (`OP_TADD`).
    TreasuryAdd = 11,
    /// Decentralized treasury payout / generation output (`OP_TGEN`).
    TreasuryGen = 12,
    /// Non-standard or unrecognized locking script.
    NonStandard = 255,
}

impl ScriptKind {
    /// Maps a `dcroxide_txscript::stdscript::ScriptType` into a compact [`ScriptKind`].
    pub const fn from_script_type(st: ScriptType) -> Self {
        match st {
            ScriptType::PubKeyHashEcdsaSecp256k1 => Self::P2pkhEcdsa,
            ScriptType::PubKeyHashEd25519 => Self::P2pkhEd25519,
            ScriptType::PubKeyHashSchnorrSecp256k1 => Self::P2pkhSchnorr,
            ScriptType::ScriptHash => Self::P2sh,
            ScriptType::PubKeyEcdsaSecp256k1
            | ScriptType::PubKeyEd25519
            | ScriptType::PubKeySchnorrSecp256k1 => Self::P2pk,
            ScriptType::MultiSig => Self::MultiSig,
            ScriptType::NullData => Self::OpReturn,
            ScriptType::StakeSubmissionPubKeyHash | ScriptType::StakeSubmissionScriptHash => {
                Self::TicketSubmission
            }
            ScriptType::StakeChangePubKeyHash | ScriptType::StakeChangeScriptHash => {
                Self::TicketChange
            }
            ScriptType::StakeGenPubKeyHash | ScriptType::StakeGenScriptHash => Self::VoteGen,
            ScriptType::StakeRevocationPubKeyHash | ScriptType::StakeRevocationScriptHash => {
                Self::RevocationGen
            }
            ScriptType::TreasuryAdd => Self::TreasuryAdd,
            ScriptType::TreasuryGenPubKeyHash | ScriptType::TreasuryGenScriptHash => {
                Self::TreasuryGen
            }
            ScriptType::NonStandard => Self::NonStandard,
        }
    }

    /// Human-readable label for transaction output display.
    pub const fn label(self) -> &'static str {
        match self {
            Self::P2pkhEcdsa => "P2PKH",
            Self::P2pkhEd25519 => "P2PKH (Ed25519)",
            Self::P2pkhSchnorr => "P2PKH (Schnorr)",
            Self::P2sh => "P2SH",
            Self::P2pk => "P2PK",
            Self::MultiSig => "Multisig",
            Self::OpReturn => "OP_RETURN",
            Self::TicketSubmission => "Ticket Submission",
            Self::TicketChange => "Stake Change",
            Self::VoteGen => "Vote Output",
            Self::RevocationGen => "Revocation Output",
            Self::TreasuryAdd => "Treasury Add",
            Self::TreasuryGen => "Treasury Gen",
            Self::NonStandard => "Non-Standard",
        }
    }
}

/// Compact 21-byte canonical Decred address key for `redb` B-tree indexing:
/// `byte[0]` = kind (`0 = P2PKH-ECDSA`, `1 = P2PKH-Ed25519`, `2 = P2PKH-Schnorr`, `3 = P2SH`),
/// `byte[1..21]` = 20-byte RIPEMD160(BLAKE256(key/script)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AddrKey(pub [u8; 21]);

impl AddrKey {
    /// Kind discriminant for P2PKH (ECDSA secp256k1).
    pub const KIND_P2PKH_ECDSA: u8 = 0;
    /// Kind discriminant for P2PKH (Ed25519).
    pub const KIND_P2PKH_ED25519: u8 = 1;
    /// Kind discriminant for P2PKH (Schnorr secp256k1).
    pub const KIND_P2PKH_SCHNORR: u8 = 2;
    /// Kind discriminant for P2SH.
    pub const KIND_P2SH: u8 = 3;

    /// Builds an [`AddrKey`] from a decoded Decred [`Address`].
    ///
    /// Bare `P2PK` addresses collapse onto their corresponding `P2PKH` key so
    /// balances and transaction histories unify naturally across both script forms.
    pub fn from_address(addr: &Address) -> Self {
        let mut raw = [0u8; 21];
        match addr {
            Address::PubKeyHashEcdsaSecp256k1V0 { hash, .. } => {
                raw[0] = Self::KIND_P2PKH_ECDSA;
                raw[1..].copy_from_slice(hash);
            }
            Address::PubKeyHashEd25519V0 { hash, .. } => {
                raw[0] = Self::KIND_P2PKH_ED25519;
                raw[1..].copy_from_slice(hash);
            }
            Address::PubKeyHashSchnorrSecp256k1V0 { hash, .. } => {
                raw[0] = Self::KIND_P2PKH_SCHNORR;
                raw[1..].copy_from_slice(hash);
            }
            Address::ScriptHashV0 { hash, .. } => {
                raw[0] = Self::KIND_P2SH;
                raw[1..].copy_from_slice(hash);
            }
            Address::PubKeyEcdsaSecp256k1V0 {
                serialized_pub_key, ..
            } => {
                raw[0] = Self::KIND_P2PKH_ECDSA;
                raw[1..].copy_from_slice(&hash160(serialized_pub_key));
            }
            Address::PubKeyEd25519V0 {
                serialized_pub_key, ..
            } => {
                raw[0] = Self::KIND_P2PKH_ED25519;
                raw[1..].copy_from_slice(&hash160(serialized_pub_key));
            }
            Address::PubKeySchnorrSecp256k1V0 {
                serialized_pub_key, ..
            } => {
                raw[0] = Self::KIND_P2PKH_SCHNORR;
                raw[1..].copy_from_slice(&hash160(serialized_pub_key));
            }
        }
        Self(raw)
    }

    /// Classifies an output script and extracts its [`AddrKey`] if it maps to a single address.
    ///
    /// Uses zero-allocation `for_each_extracted_addr_hash` to avoid constructing `Vec<Address>`
    /// on every output during initial block download.
    pub fn from_script(
        script_version: u16,
        pk_script: &[u8],
        _network: DcrNetwork,
    ) -> (ScriptKind, Option<Self>) {
        let mut count = 0usize;
        let mut single: Option<Self> = None;
        let st = for_each_extracted_addr_hash(script_version, pk_script, |h| {
            count += 1;
            if count == 1 {
                let mut raw = [0u8; 21];
                match h {
                    ExtractedAddrHash::PubKeyHashEcdsaSecp256k1(hash) => {
                        raw[0] = Self::KIND_P2PKH_ECDSA;
                        raw[1..].copy_from_slice(&hash);
                    }
                    ExtractedAddrHash::PubKeyHashEd25519(hash) => {
                        raw[0] = Self::KIND_P2PKH_ED25519;
                        raw[1..].copy_from_slice(&hash);
                    }
                    ExtractedAddrHash::PubKeyHashSchnorrSecp256k1(hash) => {
                        raw[0] = Self::KIND_P2PKH_SCHNORR;
                        raw[1..].copy_from_slice(&hash);
                    }
                    ExtractedAddrHash::ScriptHash(hash) => {
                        raw[0] = Self::KIND_P2SH;
                        raw[1..].copy_from_slice(&hash);
                    }
                }
                single = Some(Self(raw));
            } else {
                single = None;
            }
        });
        (ScriptKind::from_script_type(st), single)
    }

    /// Converts this compact key back into a formatted Decred [`Address`] for `network`.
    pub fn to_address(self, network: DcrNetwork) -> Option<Address> {
        let params = network.params();
        let h = &self.0[1..];
        match self.0[0] {
            Self::KIND_P2PKH_ECDSA => new_address_pub_key_hash_ecdsa_secp256k1_v0(h, params).ok(),
            Self::KIND_P2PKH_ED25519 => new_address_pub_key_hash_ed25519_v0(h, params).ok(),
            Self::KIND_P2PKH_SCHNORR => {
                new_address_pub_key_hash_schnorr_secp256k1_v0(h, params).ok()
            }
            Self::KIND_P2SH => new_address_script_hash_v0_from_hash(h, params).ok(),
            _ => None,
        }
    }

    /// Formats this key as a Base58Check Decred address string.
    pub fn to_address_string(self, network: DcrNetwork) -> Option<String> {
        self.to_address(network).map(|a| a.encode())
    }

    /// Human-readable address kind label.
    #[inline]
    pub const fn kind_label(self) -> &'static str {
        match self.0[0] {
            Self::KIND_P2PKH_ECDSA => "P2PKH (ECDSA)",
            Self::KIND_P2PKH_ED25519 => "P2PKH (Ed25519)",
            Self::KIND_P2PKH_SCHNORR => "P2PKH (Schnorr)",
            Self::KIND_P2SH => "P2SH",
            _ => "Unknown",
        }
    }

    /// Returns the raw 21-byte slice for `redb` table keys.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 21] {
        &self.0
    }

    /// Reconstructs the exact version-0 `pk_script` bytes for hash-based
    /// standard and stake/treasury-tagged outputs without reading the block blob.
    ///
    /// Returns `None` for scripts whose raw bytes cannot be recovered from
    /// `(script_kind, addr_key)` alone (e.g. bare `P2PK` or `MultiSig`).
    pub fn reconstruct_v0_pk_script(self, kind: ScriptKind) -> Option<Vec<u8>> {
        let h = &self.0[1..];
        let addr_kind = self.0[0];
        let build_p2pkh = |prefix: Option<u8>| {
            let mut out = Vec::with_capacity(25 + usize::from(prefix.is_some()));
            if let Some(op) = prefix {
                out.push(op);
            }
            out.extend_from_slice(&[OP_DUP, OP_HASH160, OP_DATA_20]);
            out.extend_from_slice(h);
            out.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
            out
        };
        let build_p2sh = |prefix: Option<u8>| {
            let mut out = Vec::with_capacity(23 + usize::from(prefix.is_some()));
            if let Some(op) = prefix {
                out.push(op);
            }
            out.extend_from_slice(&[OP_HASH160, OP_DATA_20]);
            out.extend_from_slice(h);
            out.push(OP_EQUAL);
            out
        };

        match kind {
            ScriptKind::P2pkhEcdsa if addr_kind == Self::KIND_P2PKH_ECDSA => {
                Some(build_p2pkh(None))
            }
            ScriptKind::P2pkhEd25519 if addr_kind == Self::KIND_P2PKH_ED25519 => {
                let mut out = Vec::with_capacity(26);
                out.extend_from_slice(&[OP_DUP, OP_HASH160, OP_DATA_20]);
                out.extend_from_slice(h);
                out.extend_from_slice(&[OP_EQUALVERIFY, OP_1, OP_CHECKSIGALT]);
                Some(out)
            }
            ScriptKind::P2pkhSchnorr if addr_kind == Self::KIND_P2PKH_SCHNORR => {
                let mut out = Vec::with_capacity(26);
                out.extend_from_slice(&[OP_DUP, OP_HASH160, OP_DATA_20]);
                out.extend_from_slice(h);
                out.extend_from_slice(&[OP_EQUALVERIFY, OP_2, OP_CHECKSIGALT]);
                Some(out)
            }
            ScriptKind::P2sh if addr_kind == Self::KIND_P2SH => Some(build_p2sh(None)),
            ScriptKind::TicketSubmission
            | ScriptKind::TicketChange
            | ScriptKind::VoteGen
            | ScriptKind::RevocationGen
            | ScriptKind::TreasuryGen => {
                let prefix = match kind {
                    ScriptKind::TicketSubmission => OP_SSTX,
                    ScriptKind::TicketChange => OP_SSTXCHANGE,
                    ScriptKind::VoteGen => OP_SSGEN,
                    ScriptKind::RevocationGen => OP_SSRTX,
                    ScriptKind::TreasuryGen => OP_TGEN,
                    _ => unreachable!(),
                };
                match addr_kind {
                    Self::KIND_P2PKH_ECDSA => Some(build_p2pkh(Some(prefix))),
                    Self::KIND_P2SH => Some(build_p2sh(Some(prefix))),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Fast-resolved address UTXO row returned from a single `redb` read transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAddrUtxo {
    /// Creating transaction hash.
    pub txid: dcroxide_chainhash::Hash,
    /// Output index within the transaction.
    pub vout: u32,
    /// Output value in atoms.
    pub value_atoms: u64,
    /// Block height containing the UTXO.
    pub height: u32,
    /// Block Unix timestamp.
    pub block_time: u32,
    /// Block hash bytes.
    pub block_hash: [u8; 32],
    /// Transaction tree (`0` = regular, `1` = stake).
    pub tree: u8,
    /// Reconstructed version-0 `pk_script` if recoverable without reading the block blob.
    pub pk_script: Option<Vec<u8>>,
}

/// Single-transaction block header bundle for fast header API responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeaderInfo {
    /// Block metadata row.
    pub meta: BlockMeta,
    /// Current indexed tip height.
    pub tip_height: u32,
    /// Hash of the next block (`height + 1`), if present.
    pub next_hash: Option<[u8; 32]>,
    /// 11-block median time past.
    pub median_time: u32,
    /// 6-byte consensus lottery `final_state`.
    pub final_state: [u8; 6],
}

/// Active unspent transaction output stored in `utxos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    /// Output value in atoms.
    pub value_atoms: u64,
    /// Block height that created this UTXO.
    pub height: u32,
    /// Transaction tree (`0` = regular, `1` = stake).
    pub tree: u8,
    /// Creating transaction kind.
    pub tx_kind: TxKind,
    /// Output script classification.
    pub script_kind: ScriptKind,
    /// Optional 21-byte indexed address key.
    pub addr_key: Option<AddrKey>,
}

/// Running O(1) summary for a Decred address in `addr_summary`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AddrTotals {
    /// Current unspent balance in atoms.
    pub balance_atoms: u64,
    /// Cumulative atoms received.
    pub received_atoms: u64,
    /// Cumulative atoms spent.
    pub spent_atoms: u64,
    /// Number of transactions touching this address.
    pub tx_count: u64,
    /// Current number of unspent outputs.
    pub utxo_count: u64,
}

/// Kind of indexed decentralized treasury transaction event (`TAdd` / `TSpend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TreasuryEventKind {
    /// Voluntary treasury addition (`TAdd`).
    TAdd = 0,
    /// Stakeholder-approved treasury spend (`TSpend`).
    TSpend = 1,
}

impl TreasuryEventKind {
    /// Human-readable display label.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::TAdd => "TAdd",
            Self::TSpend => "TSpend",
        }
    }
}

/// Indexed `TAdd` or `TSpend` event stored in `treasury_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreasuryEvent {
    /// Block height containing this transaction.
    pub height: u32,
    /// Index inside `block.stransactions`.
    pub tx_index: u32,
    /// Transaction hash.
    pub txid: [u8; 32],
    /// Event kind (`TAdd` or `TSpend`).
    pub kind: TreasuryEventKind,
    /// Credited (`TAdd`) or paid-out (`TSpend`) amount in atoms.
    pub amount_atoms: u64,
    /// Transaction fee in atoms.
    pub fee_atoms: u64,
}

/// Aggregated vote tally for one choice of a Decred consensus agenda.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgendaChoiceTally {
    /// Choice identifier (e.g. `"abstain"`, `"no"`, `"yes"`).
    pub id: String,
    /// Choice description.
    pub description: String,
    /// Masked bits for this choice.
    pub bits: u16,
    /// Whether this is the abstain choice.
    pub is_abstain: bool,
    /// Whether this is the hard-no choice.
    pub is_no: bool,
    /// Total indexed `SSGen` votes selecting this choice.
    pub votes: u64,
    /// Share of all votes for this agenda (`0.0..=100.0`).
    pub percent: f64,
}

/// Computed on-chain consensus agenda summary derived from `chaincfg` deployments and `vote_tallies`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgendaSummary {
    /// Stake version introducing this deployment.
    pub stake_version: u32,
    /// Canonical agenda identifier (e.g. `"blake3pow"`).
    pub id: String,
    /// Human-readable description.
    pub description: String,
    /// Bit mask inside `vote_bits`.
    pub mask: u16,
    /// Voting start Unix timestamp.
    pub start_time: u64,
    /// Voting expiry Unix timestamp.
    pub expire_time: u64,
    /// Derived status (`"Active"`, `"Voting"`, `"Defined"`, `"Finished"`).
    pub status: String,
    /// Known activation height if activated.
    pub activation_height: Option<u32>,
    /// Total indexed `SSGen` votes observed for this stake version.
    pub total_votes: u64,
    /// Per-choice vote tallies.
    pub choices: Vec<AgendaChoiceTally>,
}

/// Pre-aggregated UTC daily metrics stored in `chart_daily` (keyed by `time / 86400`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DailyStats {
    /// Blocks mined on this UTC day.
    pub block_count: u32,
    /// Transactions confirmed on this UTC day (approved regular + stake).
    pub tx_count: u64,
    /// Tickets (`SStx`) purchased on this UTC day.
    pub ticket_count: u64,
    /// Votes (`SSGen`) cast on this UTC day.
    pub vote_count: u64,
    /// Revocations (`SSRtx`) on this UTC day.
    pub revoke_count: u64,
    /// Sum of uncompressed block sizes in bytes.
    pub total_size_bytes: u64,
    /// Sum of transaction fees in atoms.
    pub total_fees_atoms: u64,
    /// Sum of newly minted supply (PoW + PoS + TreasuryBase) in atoms.
    pub issued_atoms: u64,
    /// Last block's compact PoW difficulty target (`bits`).
    pub last_bits: u32,
    /// Last block's ticket price (`sbits`) in atoms.
    pub last_sbits: u64,
    /// Last block's live ticket pool size.
    pub last_pool_size: u32,
}

/// Per-address undo delta `(addr_key, rec_atoms, sp_atoms, Vec<(tree, tx_index)>)` for one tree.
pub type AddrUndoDelta = (AddrKey, u64, u64, Vec<(u8, u32)>);

/// Per-tree undo record used for both chain reorgs and Decred regular-tree disapprovals.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TreeUndo {
    /// Transaction count contributed by this tree.
    pub tx_count: u32,
    /// Transaction fees contributed by this tree in atoms.
    pub total_fees_atoms: u64,
    /// Newly issued supply contributed by this tree in atoms.
    pub issued_atoms: u64,
    /// Txids created in this tree.
    pub created_txids: Vec<[u8; 32]>,
    /// Outpoints created in this tree (`(txid, vout, addr_key)`).
    pub created_utxos: Vec<([u8; 32], u32, Option<AddrKey>)>,
    /// UTXOs spent in this tree (`(prev_txid, prev_vout, utxo_entry)`).
    pub spent_utxos: Vec<([u8; 32], u32, UtxoEntry)>,
    /// Address deltas applied by this tree (`(addr_key, rec_atoms, sp_atoms, Vec<(tree, tx_index)>)`).
    pub addr_deltas: Vec<AddrUndoDelta>,
}

/// Per-block undo entry stored in `undo_log` (rolling last 200 blocks) for sub-ms reorgs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockUndo {
    /// Block hash being undone.
    pub block_hash: [u8; 32],
    /// UTC day key (`time / 86400`) to reverse `chart_daily`.
    pub day: u32,
    /// Uncompressed block size in bytes.
    pub size: u32,
    /// Whether connecting this block disapproved its parent's regular tree (`height > 1 && vote_bits & 1 == 0`).
    pub disapproved_parent: bool,
    /// Undo record for this block's regular transaction tree (`tree = 0`).
    pub regular_undo: TreeUndo,
    /// Undo record for this block's stake transaction tree (`tree = 1`).
    pub stake_undo: TreeUndo,
    /// `(stake_version, vote_bits)` tuples for `SSGen` votes cast in this block.
    pub votes_cast: Vec<(u32, u16)>,
    /// Stake-tree indices of `TreasuryEvent` rows (`TAdd` / `TSpend`) inserted in this block.
    pub treasury_event_indices: Vec<u32>,
    /// Treasury balance deltas: `(tbase_added, tadd_added, tspend_debited_incl_fee, tspend_payout_atoms, tbase_count, tadd_count, tspend_count)`.
    pub treasury_delta: (u64, u64, u64, u64, u64, u64, u64),
    /// Stake transaction counts `(tickets, votes, revocations)`.
    pub stake_counts: (u32, u32, u32),
}

/// High-level chain sync status snapshot stored in `meta`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChainSummary {
    /// Highest synced header height (`None` before genesis is initialized).
    pub header_height: Option<u32>,
    /// Hash of the highest synced header.
    pub header_hash: [u8; 32],
    /// Highest fully indexed block height.
    pub indexed_height: Option<u32>,
    /// Hash of the highest indexed block.
    pub indexed_hash: [u8; 32],
    /// Cumulative newly minted DCR supply across indexed blocks in atoms.
    pub total_issued_atoms: u64,
    /// Total indexed approved transactions (regular + stake).
    pub total_txs: u64,
    /// Total indexed ticket purchases (`SStx`).
    pub total_tickets: u64,
    /// Total indexed stakeholder votes (`SSGen`).
    pub total_votes: u64,
    /// Total indexed ticket revocations (`SSRtx`).
    pub total_revocations: u64,
    /// Latest block's ticket price (`sbits`) in atoms.
    pub current_sbits: u64,
    /// Latest block's live ticket pool size.
    pub current_pool_size: u32,
    /// Latest block's stake version.
    pub current_stake_version: u32,
    /// Current decentralized treasury balance in atoms.
    pub treasury_balance_atoms: u64,
    /// Cumulative `TreasuryBase` inflows in atoms.
    pub treasury_tbase_atoms: u64,
    /// Cumulative `TAdd` inflows in atoms.
    pub treasury_tadd_atoms: u64,
    /// Cumulative `TSpend` payout volume in atoms.
    pub treasury_tspend_atoms: u64,
    /// Total `TreasuryBase` transactions indexed.
    pub treasury_tbase_count: u64,
    /// Total `TAdd` transactions indexed.
    pub treasury_tadd_count: u64,
    /// Total `TSpend` transactions indexed.
    pub treasury_tspend_count: u64,
}

/// Persisted P2P node record stored in `crawler.redb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawledNode {
    /// Canonical node address key (e.g. `1.2.3.4:9108`, `[2001:db8::1]:9108`, `xxx.onion:9108`).
    pub key: String,
    /// Host / IP string without brackets or port.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Network class (`ipv4`, `ipv6`, `onion`).
    pub net_type: String,
    /// Last advertised user-agent string.
    pub user_agent: String,
    /// Last advertised protocol version.
    pub protocol_version: i32,
    /// Last advertised service flags bitmask.
    pub services: u64,
    /// Last advertised chain height.
    pub start_height: i32,
    /// Last measured handshake RTT in milliseconds.
    pub latency_ms: u32,
    /// Whether this node advertises `SFNodeNetwork` (full node capable of serving blocks).
    pub has_node_network: bool,
    /// First seen Unix timestamp (seconds).
    pub first_seen: u64,
    /// Last advertised/seen Unix timestamp (seconds).
    pub last_seen: u64,
    /// Last successful P2P handshake Unix timestamp (seconds; `0` if never reachable).
    pub last_success: u64,
}

/// Cached IP geolocation entry stored in `crawler.redb` (`geo_cache`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoRecord {
    /// ISO 3166-1 alpha-2 country code (e.g. `"US"`, `"DE"`).
    pub country_code: String,
    /// Full country name.
    pub country_name: String,
    /// City name (may be empty).
    pub city: String,
    /// Latitude in degrees.
    pub lat: f64,
    /// Longitude in degrees.
    pub lon: f64,
    /// Autonomous system string (e.g. `"AS24940 Hetzner Online GmbH"`).
    pub asn: String,
    /// Unix timestamp (seconds) when this record was fetched.
    pub fetched_at: u64,
}

#[cfg(test)]
mod tests {
    use dcroxide_txscript::stdscript::extract_addrs;
    use dcroxide_txscript::{
        OP_1, OP_2, OP_CHECKMULTISIG, OP_CHECKSIG, OP_DATA_20, OP_DUP, OP_EQUAL, OP_EQUALVERIFY,
        OP_HASH160, OP_RETURN, OP_SSGEN, OP_SSRTX, OP_SSTX, OP_SSTXCHANGE, OP_TADD, OP_TGEN,
    };

    use super::*;

    fn reference_from_script(
        script_version: u16,
        pk_script: &[u8],
        network: DcrNetwork,
    ) -> (ScriptKind, Option<AddrKey>) {
        let (st, addrs) = extract_addrs(script_version, pk_script, network.params());
        let kind = ScriptKind::from_script_type(st);
        let ak = if addrs.len() == 1 {
            Some(AddrKey::from_address(&addrs[0]))
        } else {
            None
        };
        (kind, ak)
    }

    #[test]
    fn addr_key_from_script_matches_extract_addrs_across_script_types() {
        let h20 = [0x42u8; 20];
        let mut p2pkh = vec![OP_DUP, OP_HASH160, OP_DATA_20];
        p2pkh.extend_from_slice(&h20);
        p2pkh.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);

        let mut p2sh = vec![OP_HASH160, OP_DATA_20];
        p2sh.extend_from_slice(&h20);
        p2sh.push(OP_EQUAL);

        let mut sstx = vec![OP_SSTX];
        sstx.extend_from_slice(&p2pkh);
        let mut ssgen = vec![OP_SSGEN];
        ssgen.extend_from_slice(&p2pkh);
        let mut ssrtx = vec![OP_SSRTX];
        ssrtx.extend_from_slice(&p2sh);
        let mut sstxchange = vec![OP_SSTXCHANGE];
        sstxchange.extend_from_slice(&p2pkh);
        let mut tgen = vec![OP_TGEN];
        tgen.extend_from_slice(&p2pkh);

        let pk_bytes = [
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ];
        let mut p2pk = vec![33u8];
        p2pk.extend_from_slice(&pk_bytes);
        p2pk.push(OP_CHECKSIG);

        let mut ms_1of1 = vec![OP_1, 33u8];
        ms_1of1.extend_from_slice(&pk_bytes);
        ms_1of1.extend_from_slice(&[OP_1, OP_CHECKMULTISIG]);

        let mut ms_1of2 = vec![OP_1, 33u8];
        ms_1of2.extend_from_slice(&pk_bytes);
        ms_1of2.push(33u8);
        ms_1of2.extend_from_slice(&pk_bytes);
        ms_1of2.extend_from_slice(&[OP_2, OP_CHECKMULTISIG]);

        let cases: Vec<(u16, Vec<u8>)> = vec![
            (0, p2pkh.clone()),
            (0, p2sh),
            (0, sstx),
            (0, ssgen),
            (0, ssrtx),
            (0, sstxchange),
            (0, tgen),
            (0, vec![OP_TADD]),
            (0, vec![OP_RETURN, 4, 1, 2, 3, 4]),
            (0, p2pk),
            (0, ms_1of1),
            (0, ms_1of2),
            (0, vec![0x00, 0xff]),
            (1, p2pkh),
        ];

        for (ver, script) in cases {
            assert_eq!(
                AddrKey::from_script(ver, &script, DcrNetwork::Mainnet),
                reference_from_script(ver, &script, DcrNetwork::Mainnet),
                "mismatch for script_version={ver}, len={}",
                script.len()
            );
        }
    }
}
