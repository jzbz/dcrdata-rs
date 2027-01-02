//! Compact binary records persisted in `chain.redb` and `crawler.redb`.

use dcroxide_stake::TxType as StakeTxType;
use dcroxide_txscript::stdaddr::{
    Address, hash160, new_address_pub_key_hash_ecdsa_secp256k1_v0,
    new_address_pub_key_hash_ed25519_v0, new_address_pub_key_hash_schnorr_secp256k1_v0,
    new_address_script_hash_v0_from_hash,
};
use dcroxide_txscript::stdscript::{
    ExtractedAddrHash, ScriptType, extract_atomic_swap_data_pushes_v0, for_each_extracted_addr_hash,
};
use dcroxide_txscript::{
    LOCK_TIME_THRESHOLD, OP_0, OP_1, OP_2, OP_CHECKSIG, OP_CHECKSIGALT, OP_DATA_20, OP_DUP,
    OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_SSGEN, OP_SSRTX, OP_SSTX, OP_SSTXCHANGE, OP_TGEN,
    ScriptTokenizer,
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

    /// Builds a version-0 ECDSA secp256k1 P2PKH [`AddrKey`] from a 20-byte public-key hash.
    #[inline]
    #[must_use]
    pub fn from_p2pkh_ecdsa(hash: [u8; 20]) -> Self {
        let mut raw = [0u8; 21];
        raw[0] = Self::KIND_P2PKH_ECDSA;
        raw[1..].copy_from_slice(&hash);
        Self(raw)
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

/// Balance-tier bucket summarizing address wealth distribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WealthBracket {
    /// Human-readable tier label (e.g. `">= 100,000 DCR"`).
    pub label: String,
    /// Inclusive lower bound in atoms (`1` for the lowest non-zero tier).
    pub min_atoms: u64,
    /// Exclusive upper bound in atoms (`None` for the top unbounded tier).
    pub max_atoms: Option<u64>,
    /// Number of funded addresses in this balance tier.
    pub address_count: u64,
    /// Total balance in atoms held by addresses in this tier.
    pub balance_atoms: u64,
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
    /// Sum of consensus-approved newly minted supply (approved parent PoW + PoS + TreasuryBase) in atoms.
    pub issued_atoms: u64,
    /// Consensus-approved PoW/premine/legacy-dev subsidy credited on this UTC day in atoms.
    pub pow_subsidy_atoms: u64,
    /// PoS vote reward subsidy credited on this UTC day in atoms.
    pub pos_subsidy_atoms: u64,
    /// Decentralized `TreasuryBase` subsidy credited on this UTC day in atoms.
    pub treasury_subsidy_atoms: u64,
    /// Exact total DCR locked in unspent `OP_SSTX` tickets at the end of this UTC day in atoms.
    pub end_staked_atoms: u64,
    /// Decentralized treasury balance at the end of this UTC day in atoms.
    pub end_treasury_balance_atoms: u64,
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
    /// Approved parent PoW subsidy credited in this block (stored on `stake_undo`).
    pub pow_issued_atoms: u64,
    /// PoS vote subsidy credited in this block (stored on `stake_undo`).
    pub pos_issued_atoms: u64,
    /// `TreasuryBase` subsidy credited in this block (stored on `stake_undo`).
    pub treasury_issued_atoms: u64,
    /// Total atoms locked into newly created `OP_SSTX` ticket UTXOs in this tree.
    pub staked_created_atoms: u64,
    /// Total atoms unlocked from spent `OP_SSTX` ticket UTXOs in this tree.
    pub staked_spent_atoms: u64,
    /// Count of newly created `OP_SSTX` ticket UTXOs in this tree.
    pub staked_created_count: u32,
    /// Count of spent `OP_SSTX` ticket UTXOs in this tree.
    pub staked_spent_count: u32,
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
    /// Cumulative consensus-approved newly minted DCR supply in atoms (excluding the tip
    /// block's unapproved regular-tree PoW coinbase, matching `dcrd` `getcoinsupply`).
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
    /// Exact total DCR currently locked in unspent `OP_SSTX` ticket outputs in atoms.
    pub staked_atoms: u64,
    /// Exact count of currently unspent `OP_SSTX` ticket outputs (live + immature + unrevoked expired).
    pub live_ticket_count: u64,
    /// Total active unspent transaction outputs across the UTXO set.
    pub live_utxo_count: u64,
    /// Total Decred addresses with a positive unspent balance (`balance_atoms > 0`).
    pub funded_address_count: u64,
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

impl ChainSummary {
    /// Share of consensus-approved circulating supply currently locked in `OP_SSTX` tickets (`0.0..=100.0`).
    #[inline]
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn staked_percent(&self) -> f64 {
        if self.total_issued_atoms == 0 {
            0.0
        } else {
            ((self.staked_atoms as f64 / self.total_issued_atoms as f64) * 100.0).clamp(0.0, 100.0)
        }
    }
}

// ── StakeShuffle / CoinShuffle++ (CSPP) mixing analytics ─────────────────────

/// Standard CoinShuffle++ (CSPP) power-of-two split-point denominations in atoms,
/// ordered from largest (`2^36` ≈ `687.19476736 DCR`) to smallest (`2^18` ≈ `0.00262144 DCR`),
/// matching `decred/dcrdata`'s `txhelpers/cspp.go`.
pub const CSPP_DENOMINATIONS: [u64; 10] = [
    1u64 << 36,
    1u64 << 34,
    1u64 << 32,
    1u64 << 30,
    1u64 << 28,
    1u64 << 26,
    1u64 << 24,
    1u64 << 22,
    1u64 << 20,
    1u64 << 18,
];

/// Binary exponents corresponding 1-to-1 with [`CSPP_DENOMINATIONS`].
pub const CSPP_DENOM_EXPONENTS: [u8; 10] = [36, 34, 32, 30, 28, 26, 24, 22, 20, 18];

/// Default solo ticket purchase transaction fee in atoms (`298 B * 10 atoms/B = 2,980`),
/// added to `sBits` when detecting mixed ticket-purchase split transactions (`txhelpers/cspp.go`).
pub const SOLO_TICKET_MIX_FEE: i64 = 2_980;

/// Bit flag in `mixed_utxos` marking a live ticket submission output (`OP_SSTX`).
pub const MIX_UTXO_FLAG_TICKET: u8 = 0x01;
/// Bit flag in `mixed_utxos` marking an output created in the stake tree (`tree == 1`).
pub const MIX_UTXO_FLAG_STAKE_TREE: u8 = 0x02;

/// Maps a standard CoinShuffle++ denomination in atoms to its `0..10` index in
/// [`CSPP_DENOMINATIONS`], or `None` if `atoms` is not a standard split-point denomination.
#[inline]
#[must_use]
pub const fn cspp_denom_index(atoms: u64) -> Option<usize> {
    if !atoms.is_power_of_two() {
        return None;
    }
    let tz = atoms.trailing_zeros();
    if tz < 18 || tz > 36 || (tz & 1) != 0 {
        return None;
    }
    Some(((36 - tz) / 2) as usize)
}

/// Classification of a confirmed or unconfirmed StakeShuffle mixing transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MixTxKind {
    /// Standard CoinShuffle++ power-of-two denomination mix transaction.
    CoinShuffle,
    /// Mixed ticket-purchase split transaction preparing equal `sBits + 2,980` ticket outputs.
    MixedSplit,
}

impl MixTxKind {
    /// Human-readable display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::CoinShuffle => "CoinShuffle++",
            Self::MixedSplit => "Mixed Split",
        }
    }

    /// Compact table badge label.
    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::CoinShuffle => "Mix",
            Self::MixedSplit => "Split",
        }
    }

    /// Stable JSON API identifier.
    #[must_use]
    pub const fn api_name(self) -> &'static str {
        match self {
            Self::CoinShuffle => "coinshuffle",
            Self::MixedSplit => "mixed_split",
        }
    }
}

/// Detected StakeShuffle mixing metadata for a single regular-tree transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixTxInfo {
    /// Mixing transaction subtype (`CoinShuffle` or `MixedSplit`).
    pub kind: MixTxKind,
    /// Mixed output denomination in atoms (standard power-of-2 or `sBits + 2,980`).
    pub denom_atoms: u64,
    /// Number of outputs matching `denom_atoms`.
    pub mix_count: u32,
}

impl MixTxInfo {
    /// Total mixed output volume in atoms (`denom_atoms * mix_count`).
    #[inline]
    #[must_use]
    pub const fn mixed_volume_atoms(self) -> u64 {
        self.denom_atoms.saturating_mul(self.mix_count as u64)
    }
}

/// Detects a standard CoinShuffle++ (CSPP) mix transaction, matching `txhelpers.IsMixTx`:
/// at least 3 inputs, at least 3 outputs, and the largest standard CSPP denomination with
/// at least 3 outputs accounts for at least half (`tx_out.len() / 2`) of all outputs.
#[must_use]
pub fn is_mix_tx(tx: &MsgTx) -> Option<MixTxInfo> {
    let out_len = tx.tx_out.len();
    if out_len < 3 || tx.tx_in.len() < 3 {
        return None;
    }
    let mut counts = [0u32; CSPP_DENOMINATIONS.len()];
    for out in &tx.tx_out {
        if out.value <= 0 {
            continue;
        }
        if let Some(idx) = cspp_denom_index(out.value as u64) {
            counts[idx] = counts[idx].saturating_add(1);
        }
    }
    let min_half = (out_len / 2) as u32;
    for (idx, &count) in counts.iter().enumerate() {
        if count >= 3 {
            return (count >= min_half).then_some(MixTxInfo {
                kind: MixTxKind::CoinShuffle,
                denom_atoms: CSPP_DENOMINATIONS[idx],
                mix_count: count,
            });
        }
    }
    None
}

/// Detects a mixed ticket-purchase split transaction, matching `txhelpers.IsMixedSplitTx`:
/// at least 3 inputs, at least 6 outputs, at least 3 outputs equal to
/// `ticket_price + SOLO_TICKET_MIX_FEE`, and at least 3 other outputs.
#[must_use]
pub fn is_mixed_split_tx(tx: &MsgTx, ticket_price: i64) -> Option<MixTxInfo> {
    if ticket_price <= 0 || tx.tx_out.len() < 6 || tx.tx_in.len() < 3 {
        return None;
    }
    let ticket_out_amt = ticket_price.checked_add(SOLO_TICKET_MIX_FEE)?;
    let mut num_tickets = 0u32;
    for out in &tx.tx_out {
        if out.value == ticket_out_amt {
            num_tickets = num_tickets.saturating_add(1);
        }
    }
    let num_other = (tx.tx_out.len() as u32).saturating_sub(num_tickets);
    if num_tickets >= 3 && num_other >= 3 {
        Some(MixTxInfo {
            kind: MixTxKind::MixedSplit,
            denom_atoms: ticket_out_amt as u64,
            mix_count: num_tickets,
        })
    } else {
        None
    }
}

/// Classifies a non-coinbase regular-tree transaction as either a standard CoinShuffle++
/// mix or a mixed ticket-purchase split transaction.
#[must_use]
pub fn classify_mix_tx(tx: &MsgTx, ticket_price: i64) -> Option<MixTxInfo> {
    is_mix_tx(tx).or_else(|| is_mixed_split_tx(tx, ticket_price))
}

/// Indexed StakeShuffle mixing transaction record stored in `mix_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixEvent {
    /// Block height containing this mixing transaction.
    pub height: u32,
    /// Regular-tree transaction index within the block.
    pub tx_index: u32,
    /// Transaction hash (internal byte order).
    pub txid: [u8; 32],
    /// Block header Unix timestamp (seconds).
    pub time: u32,
    /// Mixing subtype (`CoinShuffle` or `MixedSplit`).
    pub kind: MixTxKind,
    /// Mixed denomination value in atoms.
    pub denom_atoms: u64,
    /// Number of outputs matching `denom_atoms`.
    pub mix_count: u32,
    /// Total transaction input count.
    pub vin_count: u32,
    /// Total transaction output count.
    pub vout_count: u32,
    /// Sum of all transaction outputs in atoms.
    pub total_out_atoms: u64,
    /// Transaction fee in atoms.
    pub fee_atoms: u64,
}

impl MixEvent {
    /// Mixed output volume in atoms (`denom_atoms * mix_count`).
    #[inline]
    #[must_use]
    pub const fn mixed_volume_atoms(&self) -> u64 {
        self.denom_atoms.saturating_mul(self.mix_count as u64)
    }
}

/// Per-UTC-day StakeShuffle mixing statistics stored in `mix_daily`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyMixStats {
    /// Number of blocks indexed on this UTC day after mixing began.
    pub block_count: u32,
    /// Confirmed standard CoinShuffle++ mix transactions on this UTC day.
    pub mix_tx_count: u64,
    /// Confirmed mixed ticket-purchase split transactions on this UTC day.
    pub mixed_split_tx_count: u64,
    /// Total standard CoinShuffle++ mixed output volume in atoms on this UTC day.
    pub mix_volume_atoms: u64,
    /// Total mixed ticket-split output volume in atoms on this UTC day.
    pub split_volume_atoms: u64,
    /// Total standard CoinShuffle++ equal-denomination outputs on this UTC day.
    pub mix_outputs: u64,
    /// Total mixed ticket-split outputs on this UTC day.
    pub split_outputs: u64,
    /// Live anonymity set (unspent mixed UTXOs in atoms) at the end of this UTC day.
    pub end_anonymity_set_atoms: u64,
    /// Live mixed tickets (`OP_SSTX` atoms) at the end of this UTC day.
    pub end_mixed_ticket_atoms: u64,
    /// Cumulative issued supply in atoms at the end of this UTC day.
    pub end_total_issued_atoms: u64,
}

impl DailyMixStats {
    /// Combined CoinShuffle++ and mixed ticket-split transaction count for the day.
    #[inline]
    #[must_use]
    pub const fn total_tx_count(&self) -> u64 {
        self.mix_tx_count.saturating_add(self.mixed_split_tx_count)
    }

    /// Combined CoinShuffle++ and mixed ticket-split output volume in atoms for the day.
    #[inline]
    #[must_use]
    pub const fn total_volume_atoms(&self) -> u64 {
        self.mix_volume_atoms
            .saturating_add(self.split_volume_atoms)
    }

    /// Combined mixed outputs created on this UTC day.
    #[inline]
    #[must_use]
    pub const fn total_outputs(&self) -> u64 {
        self.mix_outputs.saturating_add(self.split_outputs)
    }

    /// End-of-day mixed supply percentage (`0.0..=100.0`).
    #[inline]
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn end_mixed_percent(&self) -> f64 {
        if self.end_total_issued_atoms == 0 {
            0.0
        } else {
            ((self.end_anonymity_set_atoms as f64 / self.end_total_issued_atoms as f64) * 100.0)
                .clamp(0.0, 100.0)
        }
    }
}

/// Global StakeShuffle / CoinShuffle++ mixing summary stored in `meta["mixing_summary"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixingSummary {
    /// Current live anonymity set: sum of all unspent mixed UTXOs in atoms
    /// (CSPP outputs, mixed ticket splits, mixed tickets, mixed vote/revocation outputs).
    pub anonymity_set_atoms: u64,
    /// Count of currently unspent mixed UTXOs.
    pub mixed_utxo_count: u64,
    /// Total atoms locked in currently unspent mixed tickets (`OP_SSTX`).
    pub mixed_ticket_atoms: u64,
    /// Count of currently unspent mixed tickets (`OP_SSTX`).
    pub mixed_ticket_count: u64,
    /// Cumulative confirmed standard CoinShuffle++ mix transactions.
    pub total_mix_txs: u64,
    /// Cumulative confirmed mixed ticket-purchase split transactions.
    pub total_mixed_split_txs: u64,
    /// Cumulative CoinShuffle++ mixed output volume in atoms.
    pub total_mix_volume_atoms: u64,
    /// Cumulative mixed ticket-split output volume in atoms.
    pub total_split_volume_atoms: u64,
    /// Cumulative CoinShuffle++ mixed outputs created.
    pub total_mix_outputs: u64,
    /// Cumulative mixed ticket-split outputs created.
    pub total_split_outputs: u64,
    /// Per-denomination confirmed CoinShuffle++ transaction counts (indexed like [`CSPP_DENOMINATIONS`]).
    pub denom_tx_counts: [u64; 10],
    /// Per-denomination confirmed CoinShuffle++ mixed output counts (indexed like [`CSPP_DENOMINATIONS`]).
    pub denom_output_counts: [u64; 10],
    /// Block height of the first confirmed mixing transaction observed.
    pub first_mix_height: Option<u32>,
    /// Block height of the most recent confirmed mixing transaction observed.
    pub last_mix_height: Option<u32>,
}

impl MixingSummary {
    /// Live mixed supply share of `total_issued_atoms` (`0.0..=100.0`).
    #[inline]
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn mixed_percent(&self, total_issued_atoms: u64) -> f64 {
        if total_issued_atoms == 0 {
            0.0
        } else {
            ((self.anonymity_set_atoms as f64 / total_issued_atoms as f64) * 100.0)
                .clamp(0.0, 100.0)
        }
    }

    /// Combined cumulative CoinShuffle++ and mixed-split transaction count.
    #[inline]
    #[must_use]
    pub const fn total_all_mix_txs(&self) -> u64 {
        self.total_mix_txs
            .saturating_add(self.total_mixed_split_txs)
    }

    /// Combined cumulative CoinShuffle++ and mixed-split output volume in atoms.
    #[inline]
    #[must_use]
    pub const fn total_all_volume_atoms(&self) -> u64 {
        self.total_mix_volume_atoms
            .saturating_add(self.total_split_volume_atoms)
    }
}

/// Per-tree mixing mutations recorded for rollback and parent regular-tree disapproval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixTreeUndo {
    /// Mixed UTXOs created by this tree: `(txid, vout, value_atoms, flags)`.
    pub created_mixed: Vec<([u8; 32], u32, u64, u8)>,
    /// Mixed UTXOs spent by this tree: `(txid, vout, value_atoms, orig_height, flags)`.
    pub spent_mixed: Vec<([u8; 32], u32, u64, u32, u8)>,
    /// Mixing events added by this tree: `(tx_index, kind, denom_atoms, mix_count)`.
    pub mix_events: Vec<(u32, MixTxKind, u64, u32)>,
}

/// Rolling per-block mixing undo record stored in `mix_undo`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMixUndo {
    /// UTC day bucket (`header.timestamp / 86_400`).
    pub day: u32,
    /// Whether this block incremented `mix_daily[day].block_count`.
    pub had_daily_entry: bool,
    /// Regular-tree mixing undo mutations (cleared if disapproved by next block).
    pub regular_undo: MixTreeUndo,
    /// Stake-tree mixing undo mutations.
    pub stake_undo: MixTreeUndo,
}

// ── Atomic swap analytics ────────────────────────────────────────────────────

/// Upper bound (in seconds after the funding block timestamp) classifying a DCRDEX
/// atomic swap contract as a taker sell (DCRDEX locks taker DCR for 8 hours).
pub const DEX_SELL_MAX_LOCKTIME_SECS: u64 = 12 * 3_600;

/// Upper bound (in seconds after the funding block timestamp) classifying a DCRDEX
/// atomic swap contract as a maker buy (DCRDEX locks maker DCR for 20 hours).
pub const DEX_BUY_MAX_LOCKTIME_SECS: u64 = 21 * 3_600;

/// Minimum byte length of a valid version-0 P2SH atomic swap spending `signature_script`
/// (the contract redeem script alone is at least 93 bytes plus `OP_PUSHDATA1` framing).
pub const MIN_SWAP_SIG_SCRIPT_LEN: usize = 96;

/// Resolution outcome of an on-chain atomic swap contract spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SwapStatus {
    /// Contract redeemed via the `OP_TRUE` (`OP_1`) secret-reveal branch.
    Redeemed = 0,
    /// Contract refunded after locktime expiry via the `OP_FALSE` (`OP_0`) branch.
    Refunded = 1,
}

impl SwapStatus {
    /// Human-readable display label.
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Redeemed => "Redeemed",
            Self::Refunded => "Refunded",
        }
    }

    /// Stable JSON API identifier.
    #[inline]
    #[must_use]
    pub const fn api_name(self) -> &'static str {
        match self {
            Self::Redeemed => "redeemed",
            Self::Refunded => "refunded",
        }
    }
}

/// Inferred DCRDEX trade direction (from the taker's perspective on the DCR leg),
/// derived from `lock_time - funding_time`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SwapDirection {
    /// Maker locked DCR (DCRDEX 20h locktime window: `> 12h` and `<= 21h`), meaning the
    /// taker bought DCR.
    Buy = 0,
    /// Taker locked DCR (DCRDEX 8h locktime window: `<= 12h`), meaning the taker sold DCR.
    Sell = 1,
}

impl SwapDirection {
    /// Human-readable display label.
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Buy => "Buy",
            Self::Sell => "Sell",
        }
    }

    /// Stable JSON API identifier.
    #[inline]
    #[must_use]
    pub const fn api_name(self) -> &'static str {
        match self {
            Self::Buy => "buy",
            Self::Sell => "sell",
        }
    }
}

/// Infers the DCRDEX taker trade direction from a contract's `lock_time` and its funding
/// block's Unix timestamp (`funding_time`).
///
/// DCRDEX locks taker DCR contracts for 8 hours and maker DCR contracts for 20 hours from
/// the match timestamp:
/// - `0 <= lock_time - funding_time <= 12h` -> `Some(SwapDirection::Sell)` (taker locked DCR)
/// - `12h < lock_time - funding_time <= 21h` -> `Some(SwapDirection::Buy)` (maker locked DCR)
/// - block-height locktimes (`< LOCK_TIME_THRESHOLD`), unknown funding times, expired
///   locktimes (`lock_time < funding_time`), or locktimes beyond `21h` -> `None`.
#[inline]
#[must_use]
pub const fn infer_dex_swap_direction(lock_time: u64, funding_time: u32) -> Option<SwapDirection> {
    if lock_time < LOCK_TIME_THRESHOLD as u64 || funding_time == 0 {
        return None;
    }
    let Some(diff) = lock_time.checked_sub(funding_time as u64) else {
        return None;
    };
    if diff <= DEX_SELL_MAX_LOCKTIME_SECS {
        Some(SwapDirection::Sell)
    } else if diff <= DEX_BUY_MAX_LOCKTIME_SECS {
        Some(SwapDirection::Buy)
    } else {
        None
    }
}

/// Parsed fields extracted from a P2SH atomic swap redemption or refund `signature_script`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSwapSpend {
    /// Whether this input redeemed (`OP_1`) or refunded (`OP_0`) the contract.
    pub status: SwapStatus,
    /// Recipient 20-byte pubkey hash from the `OP_IF` branch.
    pub recipient_hash160: [u8; 20],
    /// Refund 20-byte pubkey hash from the `OP_ELSE` branch.
    pub refund_hash160: [u8; 20],
    /// SHA-256 hash of the atomic swap secret committed in the contract.
    pub secret_hash: [u8; 32],
    /// Required byte length of the secret committed in the contract.
    pub secret_size: u32,
    /// Revealed secret bytes (present on `Redeemed` spends, `None` on `Refunded`).
    pub secret: Option<Vec<u8>>,
    /// CLTV refund locktime from the contract (`>= LOCK_TIME_THRESHOLD` for Unix timestamps).
    pub lock_time: u64,
}

/// Extracts version-0 Decred atomic swap metadata from a P2SH spending input's
/// `signature_script`, matching `decred/dcrdata`'s `txhelpers.ExtractSwapDataFromInputScript`.
///
/// Recognized push layouts:
/// - **Redeem (5 pushes):** `<sig> <pubkey> <secret> OP_1 <contract>`
/// - **Refund (4 pushes):** `<sig> <pubkey> OP_0 <contract>`
///
/// Returns `None` without heap allocation for all non-swap scripts.
#[must_use]
pub fn extract_swap_from_sig_script(sig_script: &[u8]) -> Option<ParsedSwapSpend> {
    if sig_script.len() < MIN_SWAP_SIG_SCRIPT_LEN {
        return None;
    }

    let mut tokens: [(u8, &[u8]); 5] = [(0, &[]); 5];
    let mut count = 0usize;
    let mut tokenizer = ScriptTokenizer::new(0, sig_script);
    while tokenizer.next() {
        if count >= tokens.len() {
            return None;
        }
        tokens[count] = (tokenizer.opcode(), tokenizer.data());
        count += 1;
    }
    if tokenizer.err().is_some() {
        return None;
    }

    let is_data_push = |op: u8| (0x01..=0x4e).contains(&op);

    match count {
        // Redeem: <sig> <pubkey> <secret> OP_1 <contract>
        5 => {
            if !is_data_push(tokens[0].0)
                || !is_data_push(tokens[1].0)
                || tokens[3].0 != OP_1
                || !is_data_push(tokens[4].0)
            {
                return None;
            }
            let secret = if is_data_push(tokens[2].0) {
                tokens[2].1
            } else if tokens[2].0 == OP_0 {
                &[]
            } else {
                return None;
            };
            let pushes = extract_atomic_swap_data_pushes_v0(tokens[4].1)?;
            let secret_size = u32::try_from(pushes.secret_size).ok()?;
            let lock_time = u64::try_from(pushes.lock_time).ok()?;
            if secret.len() != secret_size as usize {
                return None;
            }
            Some(ParsedSwapSpend {
                status: SwapStatus::Redeemed,
                recipient_hash160: pushes.recipient_hash160,
                refund_hash160: pushes.refund_hash160,
                secret_hash: pushes.secret_hash,
                secret_size,
                secret: Some(secret.to_vec()),
                lock_time,
            })
        }
        // Refund: <sig> <pubkey> OP_0 <contract>
        4 => {
            if !is_data_push(tokens[0].0)
                || !is_data_push(tokens[1].0)
                || tokens[2].0 != OP_0
                || !is_data_push(tokens[3].0)
            {
                return None;
            }
            let pushes = extract_atomic_swap_data_pushes_v0(tokens[3].1)?;
            let secret_size = u32::try_from(pushes.secret_size).ok()?;
            let lock_time = u64::try_from(pushes.lock_time).ok()?;
            Some(ParsedSwapSpend {
                status: SwapStatus::Refunded,
                recipient_hash160: pushes.recipient_hash160,
                refund_hash160: pushes.refund_hash160,
                secret_hash: pushes.secret_hash,
                secret_size,
                secret: None,
                lock_time,
            })
        }
        _ => None,
    }
}

/// Indexed atomic swap spend record stored in `swap_events` (keyed by `(height, event_idx)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapEvent {
    /// Block height of the redemption or refund transaction.
    pub height: u32,
    /// Per-block zero-based atomic swap input index (distinct across multi-input claims).
    pub event_idx: u32,
    /// Block Unix timestamp of the redemption or refund transaction.
    pub time: u32,
    /// Spending (redemption or refund) transaction hash (internal byte order).
    pub txid: [u8; 32],
    /// Input index (`vin`) within the spending transaction.
    pub spend_vin: u32,
    /// Funded contract transaction hash (internal byte order).
    pub contract_txid: [u8; 32],
    /// Funded contract output index (`vout`).
    pub contract_vout: u32,
    /// Block height that funded the contract output.
    pub funding_height: u32,
    /// Block Unix timestamp of the funding block.
    pub funding_time: u32,
    /// Contract value in atoms.
    pub amount_atoms: u64,
    /// Swap outcome (`Redeemed` or `Refunded`).
    pub status: SwapStatus,
    /// Inferred DCRDEX direction (`Buy`, `Sell`, or `None` when outside DCRDEX locktime windows).
    pub direction: Option<SwapDirection>,
    /// Contract CLTV refund locktime.
    pub lock_time: u64,
    /// SHA-256 secret hash committed in the contract.
    pub secret_hash: [u8; 32],
}

/// Per-UTC-day atomic swap statistics stored in `swap_daily` (keyed by `time / 86_400`).
///
/// `buy_*` and `sell_*` track **redeemed** swaps whose locktime falls within DCRDEX's
/// maker (`buy`) or taker (`sell`) windows; refunded swaps are counted only in `refund_*`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailySwapStats {
    /// Number of redeemed atomic swap inputs on this UTC day.
    pub redeem_count: u64,
    /// Total redeemed atomic swap volume in atoms on this UTC day.
    pub redeem_atoms: u64,
    /// Number of refunded atomic swap inputs on this UTC day.
    pub refund_count: u64,
    /// Total refunded atomic swap volume in atoms on this UTC day.
    pub refund_atoms: u64,
    /// Number of redeemed swaps inferred as taker buys (maker locked DCR) on this UTC day.
    pub buy_count: u64,
    /// Total volume in atoms of redeemed swaps inferred as taker buys on this UTC day.
    pub buy_atoms: u64,
    /// Number of redeemed swaps inferred as taker sells (taker locked DCR) on this UTC day.
    pub sell_count: u64,
    /// Total volume in atoms of redeemed swaps inferred as taker sells on this UTC day.
    pub sell_atoms: u64,
}

impl DailySwapStats {
    /// Combined redeemed and refunded atomic swap input count for the day.
    #[inline]
    #[must_use]
    pub const fn total_count(&self) -> u64 {
        self.redeem_count.saturating_add(self.refund_count)
    }

    /// Combined redeemed and refunded atomic swap volume in atoms for the day.
    #[inline]
    #[must_use]
    pub const fn total_atoms(&self) -> u64 {
        self.redeem_atoms.saturating_add(self.refund_atoms)
    }

    /// Returns `true` when no swaps remain in this UTC day bucket.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.redeem_count == 0 && self.refund_count == 0
    }
}

/// Global atomic swap summary stored in `meta["swap_summary"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapSummary {
    /// Cumulative redeemed atomic swap inputs.
    pub total_redeem_count: u64,
    /// Cumulative redeemed atomic swap volume in atoms.
    pub total_redeem_atoms: u64,
    /// Cumulative refunded atomic swap inputs.
    pub total_refund_count: u64,
    /// Cumulative refunded atomic swap volume in atoms.
    pub total_refund_atoms: u64,
    /// Cumulative redeemed swaps inferred as taker buys.
    pub total_buy_count: u64,
    /// Cumulative volume in atoms of redeemed swaps inferred as taker buys.
    pub total_buy_atoms: u64,
    /// Cumulative redeemed swaps inferred as taker sells.
    pub total_sell_count: u64,
    /// Cumulative volume in atoms of redeemed swaps inferred as taker sells.
    pub total_sell_atoms: u64,
    /// Lowest block height containing an indexed atomic swap spend.
    pub first_swap_height: Option<u32>,
    /// Highest block height containing an indexed atomic swap spend.
    pub last_swap_height: Option<u32>,
}

impl SwapSummary {
    /// Combined redeemed and refunded atomic swap count.
    #[inline]
    #[must_use]
    pub const fn total_swap_count(&self) -> u64 {
        self.total_redeem_count
            .saturating_add(self.total_refund_count)
    }

    /// Combined redeemed and refunded atomic swap volume in atoms.
    #[inline]
    #[must_use]
    pub const fn total_swap_atoms(&self) -> u64 {
        self.total_redeem_atoms
            .saturating_add(self.total_refund_atoms)
    }

    /// Share of classified redeemed volume attributable to taker buys (`0.0..=100.0`).
    #[inline]
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn buy_volume_percent(&self) -> f64 {
        let classified = self.total_buy_atoms.saturating_add(self.total_sell_atoms);
        if classified == 0 {
            0.0
        } else {
            ((self.total_buy_atoms as f64 / classified as f64) * 100.0).clamp(0.0, 100.0)
        }
    }
}

/// Compact per-input swap undo item stored inside [`BlockSwapUndo`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapUndoEvent {
    /// Per-block swap event index matching the key `(height, event_idx)` in `swap_events`.
    pub event_idx: u32,
    /// Swap outcome (`Redeemed` or `Refunded`).
    pub status: SwapStatus,
    /// Inferred DCRDEX direction.
    pub direction: Option<SwapDirection>,
    /// Contract amount in atoms.
    pub amount_atoms: u64,
}

/// Rolling per-block atomic swap undo record stored in `swap_undo` (only for blocks
/// containing at least one atomic swap spend).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSwapUndo {
    /// UTC day bucket (`header.timestamp / 86_400`).
    pub day: u32,
    /// Swap events recorded by this block's regular tree.
    pub events: Vec<SwapUndoEvent>,
}

/// Role of a transaction in an atomic swap annotation returned by transaction inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TxSwapRole {
    /// This transaction funded an atomic swap P2SH contract output (identified via its spend).
    Contract,
    /// This transaction redeemed an atomic swap contract output by revealing the secret.
    Redeem,
    /// This transaction refunded an expired atomic swap contract output.
    Refund,
}

impl TxSwapRole {
    /// Human-readable display label.
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Contract => "Contract",
            Self::Redeem => "Redemption",
            Self::Refund => "Refund",
        }
    }

    /// Stable JSON API identifier.
    #[inline]
    #[must_use]
    pub const fn api_name(self) -> &'static str {
        match self {
            Self::Contract => "contract",
            Self::Redeem => "redeem",
            Self::Refund => "refund",
        }
    }
}

/// On-demand atomic swap metadata extracted for a transaction detail view or API response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxSwapAnnotation {
    /// Role played by the inspected transaction (`Contract`, `Redeem`, or `Refund`).
    pub role: TxSwapRole,
    /// Outcome of the swap (`Redeemed` or `Refunded`).
    pub status: SwapStatus,
    /// Input index on the inspected transaction (set for `Redeem` and `Refund`).
    pub vin: Option<u32>,
    /// Output index on the inspected transaction (set for `Contract`).
    pub vout: Option<u32>,
    /// Funding contract transaction hash (internal byte order).
    pub contract_txid: [u8; 32],
    /// Funding contract output index.
    pub contract_vout: u32,
    /// Spending (redemption or refund) transaction hash (internal byte order).
    pub spend_txid: [u8; 32],
    /// Spending transaction input index.
    pub spend_vin: u32,
    /// Block height that funded the contract, if confirmed.
    pub funding_height: Option<u32>,
    /// Block Unix timestamp of the funding block, if confirmed.
    pub funding_time: Option<u32>,
    /// Block height of the spending transaction, if confirmed.
    pub spend_height: Option<u32>,
    /// Contract value in atoms.
    pub amount_atoms: u64,
    /// Inferred DCRDEX direction (`Buy`, `Sell`, or `None`).
    pub direction: Option<SwapDirection>,
    /// Contract CLTV refund locktime.
    pub lock_time: u64,
    /// SHA-256 hash of the atomic swap secret.
    pub secret_hash: [u8; 32],
    /// Revealed secret bytes (present when `status == SwapStatus::Redeemed`).
    pub secret: Option<Vec<u8>>,
    /// Formatted Decred recipient address from the contract's `OP_IF` branch.
    pub recipient_address: Option<String>,
    /// Formatted Decred refund address from the contract's `OP_ELSE` branch.
    pub refund_address: Option<String>,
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

    fn dummy_tx(num_inputs: usize, out_values: &[i64]) -> MsgTx {
        use dcroxide_chainhash::Hash;
        use dcroxide_wire::{
            NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX, OutPoint, TX_TREE_REGULAR, TxIn, TxOut,
            TxSerializeType,
        };
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: (0..num_inputs)
                .map(|i| TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash([i as u8 + 1; 32]),
                        index: 0,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: 1_0000_0000,
                    block_height: NULL_BLOCK_HEIGHT,
                    block_index: NULL_BLOCK_INDEX,
                    signature_script: Vec::new(),
                })
                .collect(),
            tx_out: out_values
                .iter()
                .map(|&value| TxOut {
                    value,
                    version: 0,
                    pk_script: Vec::new(),
                })
                .collect(),
            lock_time: 0,
            expiry: 0,
        }
    }

    #[test]
    fn cspp_denom_index_and_mix_classification_match_dcrdata_rules() {
        for (i, &denom) in CSPP_DENOMINATIONS.iter().enumerate() {
            assert_eq!(cspp_denom_index(denom), Some(i));
            assert_eq!(denom, 1u64 << CSPP_DENOM_EXPONENTS[i]);
        }
        assert_eq!(cspp_denom_index(0), None);
        assert_eq!(cspp_denom_index(1 << 16), None);
        assert_eq!(cspp_denom_index(1 << 19), None);
        assert_eq!(cspp_denom_index(1 << 35), None);
        assert_eq!(cspp_denom_index(1 << 38), None);
        assert_eq!(cspp_denom_index((1 << 30) + 1), None);

        // Standard CoinShuffle++ mix: 3 inputs, 3 x 2^30 + 2 change (3 >= 5/2).
        let d30 = (1u64 << 30) as i64;
        let d28 = (1u64 << 28) as i64;
        let tx = dummy_tx(3, &[d30, d30, d30, 123_456, 789_012]);
        assert_eq!(
            is_mix_tx(&tx),
            Some(MixTxInfo {
                kind: MixTxKind::CoinShuffle,
                denom_atoms: 1u64 << 30,
                mix_count: 3,
            })
        );

        // Largest denomination with >= 3 outputs wins when >= half of outputs.
        let tx_multi = dummy_tx(4, &[d30, d30, d30, d30, d28, d28, d28]);
        assert_eq!(
            is_mix_tx(&tx_multi),
            Some(MixTxInfo {
                kind: MixTxKind::CoinShuffle,
                denom_atoms: 1u64 << 30,
                mix_count: 4,
            })
        );

        // Rejected: fewer than 3 inputs, or mix_count < out_len / 2.
        assert_eq!(is_mix_tx(&dummy_tx(2, &[d30, d30, d30])), None);
        assert_eq!(
            is_mix_tx(&dummy_tx(3, &[d30, d30, d30, 1, 2, 3, 4, 5])),
            None
        );

        // Mixed ticket split (exact decred/dcrdata cspp_test.go ticket price + 2,980 fee).
        let ticket_price = 139_0927_4457i64;
        let split_amt = ticket_price + SOLO_TICKET_MIX_FEE;
        assert_eq!(split_amt, 139_0927_7437);
        let split_tx = dummy_tx(3, &[split_amt, split_amt, split_amt, 1000, 2000, 3000]);
        assert_eq!(
            classify_mix_tx(&split_tx, ticket_price),
            Some(MixTxInfo {
                kind: MixTxKind::MixedSplit,
                denom_atoms: split_amt as u64,
                mix_count: 3,
            })
        );
        // Rejected when fewer than 3 other outputs or non-positive ticket price.
        assert_eq!(
            is_mixed_split_tx(
                &dummy_tx(3, &[split_amt, split_amt, split_amt, 1000, 2000]),
                ticket_price
            ),
            None
        );
        assert_eq!(is_mixed_split_tx(&split_tx, 0), None);
    }

    fn decode_hex_bytes(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn extract_swap_parses_real_mainnet_redeem_and_synthetic_refund() {
        use dcroxide_txscript::ScriptBuilder;

        // Real Decred mainnet block 1,146,360 atomic swap redemption
        // (tx 350ba7b6a748317f811bc5f669c44a633fc255dd6ed1865761eaae8806f94205,
        // spending 40 DCR contract e224a6ee8e0bbd0e3c3fb665940ec47f860cf6a75de005258464bc460c5cb028:0).
        let sig = decode_hex_bytes(
            "30450221009c1472b88d018f38d72e9be5a3540aec171aaa98cb9b40747df55ebe970ce86f02206e0ad01e82dcf5e12921d6dda4fcb3c0f3735babb50026f88fbc233f9a560cae01",
        );
        let pubkey =
            decode_hex_bytes("02bf2b96456983b55c2964221da1dfa58ef98680c3aace6dd9baf81558102186be");
        let secret =
            decode_hex_bytes("86a1785f2d2eda4087585d8c02cb3d90f3bf1d56664d4f6a1830ddd3b28d347b");
        let contract = decode_hex_bytes(
            "6382012088c020c2fa2b7aba2e7b21cb2be2c79d266f226debee8d44a497f47a0863c7c0308c678876a91464be69008e4113d141df5957cde881307210f4dd670422e4386bb17576a91424224e031108b43e041c6c26994c24780b428c086888ac",
        );
        assert_eq!(contract.len(), 97);
        // Verify contract hashes to mainnet P2SH DcqAN9fTSZMRFrySnuEXJ6osUjP5LYXbQK3.
        assert_eq!(
            hash160(&contract),
            decode_hex_bytes("c2306a9e6ada29b575039673b8c4385012f6ba86").as_slice()
        );

        let redeem_sig_script = ScriptBuilder::new()
            .add_data(&sig)
            .add_data(&pubkey)
            .add_data(&secret)
            .add_op(OP_1)
            .add_data(&contract)
            .script()
            .unwrap();
        let parsed = extract_swap_from_sig_script(&redeem_sig_script)
            .expect("mainnet atomic swap redeem must parse");
        assert_eq!(parsed.status, SwapStatus::Redeemed);
        assert_eq!(parsed.secret_size, 32);
        assert_eq!(parsed.secret.as_deref(), Some(secret.as_slice()));
        assert_eq!(parsed.lock_time, 0x6b38_e422);
        assert_eq!(
            parsed.secret_hash,
            decode_hex_bytes("c2fa2b7aba2e7b21cb2be2c79d266f226debee8d44a497f47a0863c7c0308c67")
                .as_slice()
        );
        assert_eq!(
            parsed.recipient_hash160,
            decode_hex_bytes("64be69008e4113d141df5957cde881307210f4dd").as_slice()
        );
        assert_eq!(
            parsed.refund_hash160,
            decode_hex_bytes("24224e031108b43e041c6c26994c24780b428c08").as_slice()
        );

        // Refund layout for the same contract: <sig> <pubkey> OP_0 <contract>.
        let refund_sig_script = ScriptBuilder::new()
            .add_data(&sig)
            .add_data(&pubkey)
            .add_op(OP_0)
            .add_data(&contract)
            .script()
            .unwrap();
        let refunded = extract_swap_from_sig_script(&refund_sig_script)
            .expect("atomic swap refund must parse");
        assert_eq!(refunded.status, SwapStatus::Refunded);
        assert_eq!(refunded.secret, None);
        assert_eq!(refunded.lock_time, 0x6b38_e422);
        assert_eq!(refunded.secret_hash, parsed.secret_hash);

        // Reject wrong secret length on redeem.
        let bad_secret_sig_script = ScriptBuilder::new()
            .add_data(&sig)
            .add_data(&pubkey)
            .add_data(&secret[..16])
            .add_op(OP_1)
            .add_data(&contract)
            .script()
            .unwrap();
        assert_eq!(extract_swap_from_sig_script(&bad_secret_sig_script), None);

        // Reject trailing extra push or wrong branch op.
        let extra_push = ScriptBuilder::new()
            .add_data(&sig)
            .add_data(&pubkey)
            .add_data(&secret)
            .add_op(OP_1)
            .add_data(&contract)
            .add_op(OP_0)
            .script()
            .unwrap();
        assert_eq!(extract_swap_from_sig_script(&extra_push), None);

        let wrong_branch = ScriptBuilder::new()
            .add_data(&sig)
            .add_data(&pubkey)
            .add_op(OP_2)
            .add_data(&contract)
            .script()
            .unwrap();
        assert_eq!(extract_swap_from_sig_script(&wrong_branch), None);

        // Reject non-swap P2SH redeem script of similar length.
        let non_swap = ScriptBuilder::new()
            .add_data(&sig)
            .add_data(&pubkey)
            .add_op(OP_0)
            .add_data(&[0x51u8; 97])
            .script()
            .unwrap();
        assert_eq!(extract_swap_from_sig_script(&non_swap), None);
    }

    #[test]
    fn dex_swap_direction_respects_locktime_windows_and_height_threshold() {
        let funding_time: u32 = 1_700_000_000;
        // Block-height locktime (< 500,000,000) is always unknown.
        assert_eq!(infer_dex_swap_direction(499_999_999, funding_time), None);
        assert_eq!(infer_dex_swap_direction(0, funding_time), None);
        // Missing funding timestamp or expired locktime (< funding_time) is unknown.
        assert_eq!(
            infer_dex_swap_direction(u64::from(funding_time) + 8 * 3_600, 0),
            None
        );
        assert_eq!(
            infer_dex_swap_direction(u64::from(funding_time) - 1, funding_time),
            None
        );
        // <= 12h => Sell (taker locked DCR, DCRDEX 8h window).
        assert_eq!(
            infer_dex_swap_direction(u64::from(funding_time) + 8 * 3_600, funding_time),
            Some(SwapDirection::Sell)
        );
        assert_eq!(
            infer_dex_swap_direction(u64::from(funding_time) + 12 * 3_600, funding_time),
            Some(SwapDirection::Sell)
        );
        // (12h, 21h] => Buy (maker locked DCR, DCRDEX 20h window).
        assert_eq!(
            infer_dex_swap_direction(u64::from(funding_time) + 12 * 3_600 + 1, funding_time),
            Some(SwapDirection::Buy)
        );
        assert_eq!(
            infer_dex_swap_direction(u64::from(funding_time) + 20 * 3_600, funding_time),
            Some(SwapDirection::Buy)
        );
        assert_eq!(
            infer_dex_swap_direction(u64::from(funding_time) + 21 * 3_600, funding_time),
            Some(SwapDirection::Buy)
        );
        // > 21h => None (e.g. non-DCRDEX 24h / 48h contracts).
        assert_eq!(
            infer_dex_swap_direction(u64::from(funding_time) + 21 * 3_600 + 1, funding_time),
            None
        );
        assert_eq!(
            infer_dex_swap_direction(u64::from(funding_time) + 48 * 3_600, funding_time),
            None
        );
    }
}
