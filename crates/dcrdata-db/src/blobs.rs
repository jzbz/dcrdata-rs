//! Append-only LZ4-compressed flat block segment store (`blocks/blkNNNNN.dat`).
//!
//! Keeping raw serialized blocks outside `chain.redb` avoids copy-on-write page
//! bloat during IBD and keeps the indexed B-trees hot in RAM while still
//! providing sub-millisecond random access to any historical block or tx.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use dcroxide_wire::{BlockHeader, MsgBlock};

use crate::error::{DbError, Result};
use crate::types::BlockBlobPtr;

/// Target maximum byte size per segment file (128 MiB).
const MAX_SEGMENT_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum number of decoded [`MsgBlock`]s retained in the in-memory LRU cache.
const DEFAULT_BLOCK_CACHE_ENTRIES: usize = 64;

/// Maximum cumulative uncompressed block bytes retained in the in-memory LRU cache (32 MiB).
const DEFAULT_BLOCK_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// Decred serialized block header length in bytes.
const BLOCK_HEADER_BYTES: usize = 180;

/// Framing codec tag for uncompressed bytes.
const CODEC_RAW: u8 = 0;

/// Framing codec tag for LZ4 block compression.
const CODEC_LZ4: u8 = 1;

/// 5-byte on-disk record header: `[codec: u8, payload_len: u32 LE]`.
const RECORD_HEADER_BYTES: usize = 5;

/// Maximum open read-only segment file descriptors cached for random block reads.
const MAX_CACHED_READ_FDS: usize = 16;

/// Returns the exact byte offset immediately following the stored record at `ptr`.
#[inline]
pub(crate) fn record_end_offset(ptr: BlockBlobPtr) -> u64 {
    ptr.offset
        .saturating_add(RECORD_HEADER_BYTES as u64)
        .saturating_add(u64::from(ptr.compressed_len))
}

struct WriterState {
    file_id: u32,
    file: File,
    offset: u64,
}

#[derive(Default)]
struct DecodedBlockCache {
    entries: HashMap<BlockBlobPtr, (u64, Arc<MsgBlock>)>,
    lru: BTreeSet<(u64, BlockBlobPtr)>,
    next_seq: u64,
    total_raw_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl DecodedBlockCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru: BTreeSet::new(),
            next_seq: 0,
            total_raw_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    fn get(&mut self, ptr: BlockBlobPtr) -> Option<Arc<MsgBlock>> {
        let entry = self.entries.get_mut(&ptr)?;
        self.lru.remove(&(entry.0, ptr));
        self.next_seq = self.next_seq.wrapping_add(1);
        entry.0 = self.next_seq;
        self.lru.insert((entry.0, ptr));
        Some(Arc::clone(&entry.1))
    }

    fn insert(&mut self, ptr: BlockBlobPtr, block: Arc<MsgBlock>) {
        let raw_len = ptr.raw_len as usize;
        if self.max_entries == 0 || raw_len > self.max_bytes {
            return;
        }
        if let Some((old_seq, _)) = self.entries.remove(&ptr) {
            self.lru.remove(&(old_seq, ptr));
            self.total_raw_bytes = self.total_raw_bytes.saturating_sub(raw_len);
        }
        while self.entries.len() >= self.max_entries
            || self.total_raw_bytes.saturating_add(raw_len) > self.max_bytes
        {
            let Some((_, oldest)) = self.lru.pop_first() else {
                break;
            };
            if self.entries.remove(&oldest).is_some() {
                self.total_raw_bytes = self.total_raw_bytes.saturating_sub(oldest.raw_len as usize);
            }
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.entries.insert(ptr, (seq, block));
        self.lru.insert((seq, ptr));
        self.total_raw_bytes = self.total_raw_bytes.saturating_add(raw_len);
    }

    fn evict_from(&mut self, file_id: u32, offset: u64) {
        let to_remove: Vec<(u64, BlockBlobPtr)> = self
            .entries
            .iter()
            .filter_map(|(&ptr, &(seq, _))| {
                (ptr.file_id > file_id || (ptr.file_id == file_id && ptr.offset >= offset))
                    .then_some((seq, ptr))
            })
            .collect();
        for (seq, ptr) in to_remove {
            self.lru.remove(&(seq, ptr));
            if self.entries.remove(&ptr).is_some() {
                self.total_raw_bytes = self.total_raw_bytes.saturating_sub(ptr.raw_len as usize);
            }
        }
    }
}

/// Pre-compressed block payload ready to append directly into a [`BlockBlobStore`]
/// without running serialization or LZ4 compression on the single indexer thread.
#[derive(Debug, Clone)]
pub struct PreparedBlob {
    /// Framing codec tag (`0 = raw`, `1 = LZ4`).
    pub codec: u8,
    /// Compressed (or raw if compression did not shrink) block bytes.
    pub payload: Vec<u8>,
    /// Uncompressed serialized block length in bytes.
    pub raw_len: u32,
}

impl PreparedBlob {
    fn from_raw_cow(raw: Cow<'_, [u8]>) -> Result<Self> {
        let compressed = lz4_flex::block::compress(&raw);
        let raw_len = u32::try_from(raw.len())
            .map_err(|_| DbError::Invariant("raw block exceeds 4 GiB".into()))?;
        let (codec, payload) = if compressed.len() < raw.len() {
            (CODEC_LZ4, compressed)
        } else {
            (CODEC_RAW, raw.into_owned())
        };
        let _ = u32::try_from(payload.len())
            .map_err(|_| DbError::Invariant("block payload exceeds 4 GiB".into()))?;
        Ok(Self {
            codec,
            payload,
            raw_len,
        })
    }

    /// Compresses raw serialized block bytes with LZ4 whenever compression shrinks the payload.
    pub fn from_raw_bytes(raw: &[u8]) -> Result<Self> {
        Self::from_raw_cow(Cow::Borrowed(raw))
    }

    /// Serializes and compresses a [`MsgBlock`] into a [`PreparedBlob`].
    pub fn from_block(block: &MsgBlock) -> Result<Self> {
        Self::from_raw_cow(Cow::Owned(block.serialize()))
    }
}

/// Append-only LZ4-compressed raw block storage directory.
pub struct BlockBlobStore {
    dir: PathBuf,
    writer: Mutex<WriterState>,
    read_fds: Mutex<VecDeque<(u32, Arc<File>)>>,
    cache: Mutex<DecodedBlockCache>,
    sync_calls: AtomicU64,
    #[cfg(test)]
    decode_misses: AtomicUsize,
}

impl BlockBlobStore {
    /// Opens or creates the block segment store under `dir`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut max_id: Option<u32> = None;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && let Some(num) = s.strip_prefix("blk").and_then(|r| r.strip_suffix(".dat"))
                && let Ok(id) = num.parse::<u32>()
            {
                max_id = Some(max_id.map_or(id, |cur| cur.max(id)));
            }
        }

        let file_id = max_id.unwrap_or(0);
        let path = segment_path(&dir, file_id);
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        let offset = file.seek(SeekFrom::End(0))?;

        Ok(Self {
            dir,
            writer: Mutex::new(WriterState {
                file_id,
                file,
                offset,
            }),
            read_fds: Mutex::new(VecDeque::with_capacity(MAX_CACHED_READ_FDS)),
            cache: Mutex::new(DecodedBlockCache::new(
                DEFAULT_BLOCK_CACHE_ENTRIES,
                DEFAULT_BLOCK_CACHE_BYTES,
            )),
            sync_calls: AtomicU64::new(0),
            #[cfg(test)]
            decode_misses: AtomicUsize::new(0),
        })
    }

    /// Appends a serialized [`MsgBlock`] to the active segment file, compressing with
    /// pure-Rust LZ4 whenever compression shrinks the payload, and returns its [`BlockBlobPtr`].
    pub fn append_block(&self, block: &MsgBlock) -> Result<BlockBlobPtr> {
        let raw = block.serialize();
        self.append_raw_bytes(&raw)
    }

    /// Appends raw block bytes and returns the resulting [`BlockBlobPtr`].
    pub fn append_raw_bytes(&self, raw: &[u8]) -> Result<BlockBlobPtr> {
        let compressed = lz4_flex::block::compress(raw);
        let (codec, payload): (u8, &[u8]) = if compressed.len() < raw.len() {
            (CODEC_LZ4, &compressed)
        } else {
            (CODEC_RAW, raw)
        };

        let payload_len = u32::try_from(payload.len())
            .map_err(|_| DbError::Invariant("block payload exceeds 4 GiB".into()))?;
        let raw_len = u32::try_from(raw.len())
            .map_err(|_| DbError::Invariant("raw block exceeds 4 GiB".into()))?;

        let mut guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;

        let record_total = (RECORD_HEADER_BYTES as u64) + u64::from(payload_len);
        if guard.offset > 0 && guard.offset + record_total > MAX_SEGMENT_BYTES {
            guard.file.sync_data()?;
            let next_id = guard.file_id + 1;
            let next_path = segment_path(&self.dir, next_id);
            let next_file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&next_path)?;
            guard.file_id = next_id;
            guard.file = next_file;
            guard.offset = 0;
        }

        let offset = guard.offset;
        let file_id = guard.file_id;
        let mut header = [0u8; RECORD_HEADER_BYTES];
        header[0] = codec;
        header[1..5].copy_from_slice(&payload_len.to_le_bytes());

        guard.file.seek(SeekFrom::Start(offset))?;
        if let Err(e) = guard
            .file
            .write_all(&header)
            .and_then(|()| guard.file.write_all(payload))
        {
            let _ = guard.file.seek(SeekFrom::Start(offset));
            let _ = guard.file.set_len(offset);
            return Err(e.into());
        }
        guard.offset += record_total;

        Ok(BlockBlobPtr {
            file_id,
            offset,
            compressed_len: payload_len,
            raw_len,
        })
    }

    /// Appends a batch of pre-compressed [`PreparedBlob`] records to the active segment file
    /// using one contiguous buffered write per segment (avoiding per-block `seek` + `write_all`
    /// syscalls), rolling to a new segment file whenever `MAX_SEGMENT_BYTES` would be exceeded.
    pub fn append_prepared_batch(&self, blobs: &[PreparedBlob]) -> Result<Vec<BlockBlobPtr>> {
        let refs: Vec<&PreparedBlob> = blobs.iter().collect();
        self.append_prepared_refs(&refs)
    }

    /// Appends a slice of borrowed [`PreparedBlob`] records to the active segment file
    /// using one contiguous buffered write per segment.
    pub fn append_prepared_refs(&self, blobs: &[&PreparedBlob]) -> Result<Vec<BlockBlobPtr>> {
        if blobs.is_empty() {
            return Ok(Vec::new());
        }
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;

        let mut ptrs = Vec::with_capacity(blobs.len());
        let mut batch_buf: Vec<u8> = Vec::new();
        let mut idx = 0usize;

        while idx < blobs.len() {
            let first_payload_len = u32::try_from(blobs[idx].payload.len())
                .map_err(|_| DbError::Invariant("block payload exceeds 4 GiB".into()))?;
            let first_record_total = (RECORD_HEADER_BYTES as u64) + u64::from(first_payload_len);
            if guard.offset > 0 && guard.offset + first_record_total > MAX_SEGMENT_BYTES {
                guard.file.sync_data()?;
                let next_id = guard.file_id + 1;
                let next_path = segment_path(&self.dir, next_id);
                let next_file = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(&next_path)?;
                guard.file_id = next_id;
                guard.file = next_file;
                guard.offset = 0;
            }

            let seg_file_id = guard.file_id;
            let seg_start_offset = guard.offset;
            let mut cur_offset = seg_start_offset;
            batch_buf.clear();

            while idx < blobs.len() {
                let blob = blobs[idx];
                let payload_len = u32::try_from(blob.payload.len())
                    .map_err(|_| DbError::Invariant("block payload exceeds 4 GiB".into()))?;
                let record_total = (RECORD_HEADER_BYTES as u64) + u64::from(payload_len);
                if cur_offset > 0 && cur_offset + record_total > MAX_SEGMENT_BYTES {
                    break;
                }
                batch_buf.reserve(RECORD_HEADER_BYTES + blob.payload.len());
                batch_buf.push(blob.codec);
                batch_buf.extend_from_slice(&payload_len.to_le_bytes());
                batch_buf.extend_from_slice(&blob.payload);
                ptrs.push(BlockBlobPtr {
                    file_id: seg_file_id,
                    offset: cur_offset,
                    compressed_len: payload_len,
                    raw_len: blob.raw_len,
                });
                cur_offset += record_total;
                idx += 1;
            }

            guard.file.seek(SeekFrom::Start(seg_start_offset))?;
            if let Err(e) = guard.file.write_all(&batch_buf) {
                let _ = guard.file.seek(SeekFrom::Start(seg_start_offset));
                let _ = guard.file.set_len(seg_start_offset);
                return Err(e.into());
            }
            guard.offset = cur_offset;
        }

        Ok(ptrs)
    }

    /// Flushes and fsyncs the active segment file to disk (called before committing a `redb` batch).
    pub fn sync(&self) -> Result<()> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;
        guard.file.flush()?;
        guard.file.sync_data()?;
        self.sync_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn sync_count(&self) -> u64 {
        self.sync_calls.load(Ordering::Relaxed)
    }

    fn invalidate_read_fds_from(&self, min_file_id: u32) {
        if let Ok(mut fds) = self.read_fds.lock() {
            fds.retain(|(id, _)| *id < min_file_id);
        }
    }

    fn open_read_fd(&self, file_id: u32) -> Result<Arc<File>> {
        if let Ok(mut fds) = self.read_fds.lock()
            && let Some(pos) = fds.iter().position(|(id, _)| *id == file_id)
            && let Some((id, file)) = fds.remove(pos)
        {
            fds.push_back((id, Arc::clone(&file)));
            return Ok(file);
        }
        let path = segment_path(&self.dir, file_id);
        let file = Arc::new(File::open(&path)?);
        if let Ok(mut fds) = self.read_fds.lock() {
            if let Some(pos) = fds.iter().position(|(id, _)| *id == file_id) {
                fds.remove(pos);
            }
            if fds.len() >= MAX_CACHED_READ_FDS {
                fds.pop_front();
            }
            fds.push_back((file_id, Arc::clone(&file)));
        }
        Ok(file)
    }

    /// Returns the active writer cursor `(file_id, byte_offset)`.
    pub(crate) fn cursor(&self) -> Result<(u32, u64)> {
        let guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;
        Ok((guard.file_id, guard.offset))
    }

    /// Rewinds the segment store to `(target_file_id, target_offset)`, removing any
    /// higher-numbered segment files and truncating `target_file_id` back to `target_offset`.
    ///
    /// Returns the total number of orphaned bytes reclaimed. Never extends a file if the
    /// on-disk target segment is shorter than `target_offset`.
    pub(crate) fn truncate_to(&self, target_file_id: u32, target_offset: u64) -> Result<u64> {
        if let Ok(mut cache) = self.cache.lock() {
            cache.evict_from(target_file_id, target_offset);
        }
        self.invalidate_read_fds_from(target_file_id);

        let mut guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;

        let mut higher_segments: Vec<(u32, PathBuf, u64)> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && let Some(num) = s.strip_prefix("blk").and_then(|r| r.strip_suffix(".dat"))
                && let Ok(id) = num.parse::<u32>()
                && id > target_file_id
            {
                let len = entry.metadata().map_or(0, |m| m.len());
                higher_segments.push((id, entry.path(), len));
            }
        }

        let (mut target_file, switched) = if guard.file_id == target_file_id {
            (None, false)
        } else {
            let target_path = segment_path(&self.dir, target_file_id);
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&target_path)?;
            (Some(file), true)
        };

        let current_len = if let Some(ref file) = target_file {
            file.metadata()?.len()
        } else {
            guard.file.metadata()?.len()
        };

        if current_len < target_offset {
            return Ok(0);
        }

        if switched && let Some(file) = target_file.take() {
            guard.file_id = target_file_id;
            guard.file = file;
        }

        let mut reclaimed = 0u64;
        for (_, path, len) in higher_segments {
            fs::remove_file(&path)?;
            reclaimed = reclaimed.saturating_add(len);
        }

        if current_len > target_offset {
            guard.file.set_len(target_offset)?;
            guard.file.seek(SeekFrom::Start(target_offset))?;
            guard.file.sync_data()?;
            reclaimed = reclaimed.saturating_add(current_len - target_offset);
        } else if switched {
            guard.file.seek(SeekFrom::Start(target_offset))?;
        }
        guard.offset = target_offset;
        self.invalidate_read_fds_from(target_file_id);

        Ok(reclaimed)
    }

    /// Reads and decompresses the raw block bytes at `ptr`.
    pub fn read_raw_bytes(&self, ptr: BlockBlobPtr) -> Result<Vec<u8>> {
        let expected_total = RECORD_HEADER_BYTES
            .checked_add(ptr.compressed_len as usize)
            .ok_or_else(|| DbError::Invariant("blob record size overflow".into()))?;

        #[cfg(unix)]
        let (codec, stored_len, payload) = {
            let file = self.open_read_fd(ptr.file_id)?;
            let mut record = vec![0u8; expected_total];
            file.read_exact_at(&mut record, ptr.offset)?;
            let codec = record[0];
            let stored_len = u32::from_le_bytes([record[1], record[2], record[3], record[4]]);
            let payload = record.split_off(RECORD_HEADER_BYTES);
            (codec, stored_len, payload)
        };

        #[cfg(not(unix))]
        let (codec, stored_len, payload) = {
            let _ = expected_total;
            let path = segment_path(&self.dir, ptr.file_id);
            let mut file = File::open(&path)?;
            file.seek(SeekFrom::Start(ptr.offset))?;
            let mut header = [0u8; RECORD_HEADER_BYTES];
            file.read_exact(&mut header)?;
            let codec = header[0];
            let stored_len = u32::from_le_bytes([header[1], header[2], header[3], header[4]]);
            let mut payload = vec![0u8; ptr.compressed_len as usize];
            if stored_len == ptr.compressed_len {
                file.read_exact(&mut payload)?;
            }
            (codec, stored_len, payload)
        };

        if stored_len != ptr.compressed_len {
            return Err(DbError::Invariant(format!(
                "blob length mismatch at file {} offset {}: expected {}, got {}",
                ptr.file_id, ptr.offset, ptr.compressed_len, stored_len
            )));
        }

        match codec {
            CODEC_RAW => Ok(payload),
            CODEC_LZ4 => Ok(lz4_flex::block::decompress(&payload, ptr.raw_len as usize)?),
            other => Err(DbError::Invariant(format!("unknown blob codec {other}"))),
        }
    }

    /// Reads and returns the exact raw consensus-serialized [`MsgBlock`] bytes at `ptr`.
    pub fn read_raw_block_bytes(&self, ptr: BlockBlobPtr) -> Result<Vec<u8>> {
        self.read_raw_bytes(ptr)
    }

    /// Reads the exact 180-byte wire [`BlockHeader`] at `ptr` by reading only the
    /// record prefix (reusing cached segment [`File`] handles) instead of decompressing
    /// the entire block payload. Falls back to [`Self::read_raw_bytes`] if needed.
    pub fn read_raw_header_bytes_with_files(
        &self,
        ptr: BlockBlobPtr,
        files: &mut BTreeMap<u32, File>,
    ) -> Result<[u8; BLOCK_HEADER_BYTES]> {
        if let Ok(mut cache) = self.cache.lock()
            && let Some(blk) = cache.get(ptr)
        {
            return Ok(blk.header.serialize());
        }

        let file = match files.entry(ptr.file_id) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let path = segment_path(&self.dir, ptr.file_id);
                e.insert(File::open(&path)?)
            }
        };

        let prefix_payload_len = (ptr.compressed_len as usize).min(512);
        let mut buf = [0u8; RECORD_HEADER_BYTES + 512];
        let to_read = RECORD_HEADER_BYTES + prefix_payload_len;
        file.seek(SeekFrom::Start(ptr.offset))?;
        file.read_exact(&mut buf[..to_read])?;

        let codec = buf[0];
        let stored_len = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
        if stored_len != ptr.compressed_len {
            return Err(DbError::Invariant(format!(
                "blob length mismatch at file {} offset {}: expected {}, got {}",
                ptr.file_id, ptr.offset, ptr.compressed_len, stored_len
            )));
        }

        let payload = &buf[RECORD_HEADER_BYTES..to_read];
        match codec {
            CODEC_RAW => {
                if payload.len() >= BLOCK_HEADER_BYTES {
                    let mut out = [0u8; BLOCK_HEADER_BYTES];
                    out.copy_from_slice(&payload[..BLOCK_HEADER_BYTES]);
                    return Ok(out);
                }
            }
            CODEC_LZ4 => {
                if let Some(out) = decode_lz4_prefix_180(payload) {
                    return Ok(out);
                }
            }
            other => {
                return Err(DbError::Invariant(format!("unknown blob codec {other}")));
            }
        }

        let raw = self.read_raw_bytes(ptr)?;
        if raw.len() < BLOCK_HEADER_BYTES {
            return Err(DbError::Invariant(format!(
                "stored block blob shorter than 180-byte header: {} bytes",
                raw.len()
            )));
        }
        let mut out = [0u8; BLOCK_HEADER_BYTES];
        out.copy_from_slice(&raw[..BLOCK_HEADER_BYTES]);
        Ok(out)
    }

    /// Reads and decodes only the fixed 180-byte [`BlockHeader`] at `ptr`
    /// without parsing or allocating any transactions.
    pub fn read_block_header(&self, ptr: BlockBlobPtr) -> Result<BlockHeader> {
        if let Ok(mut cache) = self.cache.lock()
            && let Some(blk) = cache.get(ptr)
        {
            return Ok(blk.header);
        }
        let mut files = BTreeMap::new();
        let raw_hdr = self.read_raw_header_bytes_with_files(ptr, &mut files)?;
        let (header, _) = BlockHeader::from_bytes(&raw_hdr)?;
        Ok(header)
    }

    /// Reads and decodes a full consensus [`MsgBlock`] at `ptr`, reusing a
    /// bounded LRU cache keyed by the immutable [`BlockBlobPtr`].
    pub fn read_block_arc(&self, ptr: BlockBlobPtr) -> Result<Arc<MsgBlock>> {
        if let Ok(mut cache) = self.cache.lock()
            && let Some(blk) = cache.get(ptr)
        {
            return Ok(blk);
        }
        #[cfg(test)]
        self.decode_misses.fetch_add(1, Ordering::Relaxed);
        let raw = self.read_raw_bytes(ptr)?;
        let (block, consumed) = MsgBlock::from_bytes(&raw)?;
        if consumed != raw.len() {
            return Err(DbError::Invariant(format!(
                "trailing bytes in stored block blob: consumed {consumed} of {} bytes",
                raw.len()
            )));
        }
        let arc = Arc::new(block);
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(ptr, Arc::clone(&arc));
        }
        Ok(arc)
    }

    /// Reads and decodes a full consensus [`MsgBlock`] at `ptr`.
    pub fn read_block(&self, ptr: BlockBlobPtr) -> Result<MsgBlock> {
        Ok((*self.read_block_arc(ptr)?).clone())
    }

    /// Returns the number of full-block decode cache misses (test helper).
    #[cfg(test)]
    pub(crate) fn decode_misses(&self) -> usize {
        self.decode_misses.load(Ordering::Relaxed)
    }
}

fn segment_path(dir: &Path, file_id: u32) -> PathBuf {
    dir.join(format!("blk{file_id:05}.dat"))
}

/// Decodes only the first 180 uncompressed bytes from a raw LZ4 block stream,
/// avoiding full-block decompression when serving Web-SPV block headers.
fn decode_lz4_prefix_180(src: &[u8]) -> Option<[u8; BLOCK_HEADER_BYTES]> {
    let mut out = Vec::with_capacity(BLOCK_HEADER_BYTES);
    let mut pos = 0usize;

    while out.len() < BLOCK_HEADER_BYTES {
        let token = *src.get(pos)?;
        pos += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let extra = *src.get(pos)?;
                pos += 1;
                lit_len = lit_len.checked_add(usize::from(extra))?;
                if extra != 255 {
                    break;
                }
            }
        }

        let need_lit = (BLOCK_HEADER_BYTES - out.len()).min(lit_len);
        let lit_end = pos.checked_add(need_lit)?;
        out.extend_from_slice(src.get(pos..lit_end)?);
        if out.len() >= BLOCK_HEADER_BYTES {
            break;
        }
        pos = pos.checked_add(lit_len)?;
        if pos >= src.len() {
            return None;
        }

        let off_lo = *src.get(pos)?;
        let off_hi = *src.get(pos + 1)?;
        pos += 2;
        let offset = usize::from(u16::from_le_bytes([off_lo, off_hi]));
        if offset == 0 || offset > out.len() {
            return None;
        }

        let mut match_len = usize::from(token & 0x0f) + 4;
        if (token & 0x0f) == 15 {
            loop {
                let extra = *src.get(pos)?;
                pos += 1;
                match_len = match_len.checked_add(usize::from(extra))?;
                if extra != 255 {
                    break;
                }
            }
        }

        let need_match = (BLOCK_HEADER_BYTES - out.len()).min(match_len);
        for _ in 0..need_match {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }

    let arr: [u8; BLOCK_HEADER_BYTES] = out.try_into().ok()?;
    Some(arr)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn read_raw_header_bytes_matches_full_decompress_for_raw_and_lz4_blocks() {
        let dir = tempdir().unwrap();
        let store = BlockBlobStore::open(dir.path()).unwrap();

        // 1. Highly compressible RLE-zero-heavy block (triggers LZ4 codec + offset=1 matches)
        let mut compressible = vec![0u8; 4096];
        for (i, b) in compressible[..40].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(7);
        }
        compressible[100..140].fill(0xAB);
        compressible[140..180].copy_from_slice(&[0x55; 40]);

        // 2. Pseudo-random incompressible block (triggers CODEC_RAW)
        let mut random_like = vec![0u8; 512];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for b in &mut random_like {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xff) as u8;
        }

        // 3. Mixed header with repeating chunks + large compressible body
        let mut mixed = vec![0u8; 16_384];
        for (i, b) in mixed.iter_mut().enumerate().take(180) {
            *b = ((i * 37 + 11) % 251) as u8;
        }
        for (i, b) in mixed.iter_mut().enumerate().skip(180) {
            *b = (i % 4) as u8;
        }

        let ptr1 = store.append_raw_bytes(&compressible).unwrap();
        let ptr2 = store.append_raw_bytes(&random_like).unwrap();
        let ptr3 = store.append_raw_bytes(&mixed).unwrap();

        let mut files = BTreeMap::new();
        assert_eq!(
            store
                .read_raw_header_bytes_with_files(ptr1, &mut files)
                .unwrap(),
            compressible[..BLOCK_HEADER_BYTES]
        );
        assert_eq!(
            store
                .read_raw_header_bytes_with_files(ptr2, &mut files)
                .unwrap(),
            random_like[..BLOCK_HEADER_BYTES]
        );
        assert_eq!(
            store
                .read_raw_header_bytes_with_files(ptr3, &mut files)
                .unwrap(),
            mixed[..BLOCK_HEADER_BYTES]
        );
        assert_eq!(files.len(), 1);
    }

    #[test]
    fn append_raw_bytes_recovers_after_partial_write_cursor_desync() {
        let dir = tempdir().unwrap();
        let store = BlockBlobStore::open(dir.path()).unwrap();

        let first = b"first committed block payload";
        let ptr1 = store.append_raw_bytes(first).unwrap();
        assert_eq!(store.read_raw_bytes(ptr1).unwrap(), first);

        {
            let mut guard = store.writer.lock().unwrap();
            let partial = [CODEC_RAW, 0xff, 0x00, 0x00, 0x00, b'b', b'a', b'd'];
            guard.file.write_all(&partial).unwrap();
        }

        let second = b"second block payload written after disk space recovered";
        let ptr2 = store.append_raw_bytes(second).unwrap();
        assert_eq!(
            store.read_raw_bytes(ptr2).unwrap(),
            second,
            "append_raw_bytes must write at guard.offset rather than a desynchronized OS cursor"
        );
        assert_eq!(store.read_raw_bytes(ptr1).unwrap(), first);
    }

    #[test]
    fn truncate_to_reclaims_trailing_bytes_higher_segments_and_cache() {
        let dir = tempdir().unwrap();
        let store = BlockBlobStore::open(dir.path()).unwrap();

        let blk1 = crate::DcrNetwork::Simnet.params().genesis_block.clone();
        let mut blk2 = blk1.clone();
        blk2.header.height = 1;
        blk2.header.timestamp = blk1.header.timestamp + 60;

        let ptr1 = store.append_block(&blk1).unwrap();
        let (file_id1, offset1) = store.cursor().unwrap();
        assert_eq!(file_id1, 0);
        assert_eq!(offset1, record_end_offset(ptr1));

        let ptr2 = store.append_block(&blk2).unwrap();
        let (_, offset2) = store.cursor().unwrap();
        assert!(offset2 > offset1);

        // Populate the decoded-block LRU cache for both ptr1 and ptr2 before truncating.
        assert_eq!(store.read_block_arc(ptr1).unwrap().header.height, 0);
        assert_eq!(store.read_block_arc(ptr2).unwrap().header.height, 1);
        let misses_after_warm = store.decode_misses();
        assert_eq!(store.read_block_arc(ptr2).unwrap().header.height, 1);
        assert_eq!(
            store.decode_misses(),
            misses_after_warm,
            "second read of ptr2 must hit the decoded block cache"
        );

        // Seed an extra higher segment file as if a failed batch rolled over to blk00001.dat.
        let orphan_seg = segment_path(dir.path(), 1);
        fs::write(&orphan_seg, b"orphaned segment bytes").unwrap();

        let reclaimed = store.truncate_to(file_id1, offset1).unwrap();
        assert_eq!(
            reclaimed,
            (offset2 - offset1) + b"orphaned segment bytes".len() as u64
        );
        assert!(!orphan_seg.exists(), "higher segment must be removed");
        assert_eq!(
            fs::metadata(segment_path(dir.path(), 0)).unwrap().len(),
            offset1
        );
        assert_eq!(store.cursor().unwrap(), (file_id1, offset1));
        assert_eq!(store.read_block_arc(ptr1).unwrap().header.height, 0);
        assert_eq!(
            store.decode_misses(),
            misses_after_warm,
            "committed ptr1 should remain cached after truncating tail"
        );
        assert!(
            store.read_block_arc(ptr2).is_err(),
            "truncated ptr2 must be evicted from decoded block cache and fail to read"
        );
        assert!(
            store.read_raw_bytes(ptr2).is_err(),
            "truncated payload must no longer be readable"
        );
        let syncs_before = store.sync_count();
        store.sync().unwrap();
        assert_eq!(store.sync_count(), syncs_before + 1);
    }
}
