// SPDX-License-Identifier: AGPL-3.0-only
//! Single-writer paged history, using the same authenticated file and durable
//! rename pattern as live-messages' protected snapshot. All paths are flat
//! owner-prefixed files suitable for Violet's /data service.
use crate::{Direction, HistoricalText, HistoryProjection};
use bincode::Options;
use hkdf::Hkdf;
use libsignal_core::{Aci, ServiceId};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const BUCKETS: usize = 128;
const MAX_PAGE: usize = 48 * 1024;
const MAX_MANIFEST: usize = 24 * 1024;
const MAX_PAGE_ROWS: usize = 256;
const MAX_TEXT: usize = 16 * 1024;
pub const MAX_BATCH_ROWS: usize = 128;
pub const MAX_QUERY_ROWS: usize = 128;
const HEADER: usize = 4 + 1 + 8 + 12;
const TAG: usize = 16;
const MAGIC: &[u8; 4] = b"VHP1";
const CHECKPOINT_KIND: u8 = 1;
const PAGE_KIND: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    Invalid,
    Capacity,
    Storage,
    Authentication,
    Conflict,
    Stale,
    CommitUncertain,
    Entropy,
}
impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "Invalid protected history data",
            Self::Capacity => "History page or request exceeds its bounded size",
            Self::Storage => "Protected history storage unavailable",
            Self::Authentication => "Protected history authentication failed",
            Self::Conflict => "Different history content has the same Signal message identity",
            Self::Stale => "History checkpoint changed; reopen before continuing",
            Self::CommitUncertain => "History commit interrupted; reopen to recover the checkpoint",
            Self::Entropy => "Secure history storage randomness unavailable",
        })
    }
}
impl std::error::Error for StoreError {}
impl From<std::io::Error> for StoreError {
    fn from(_: std::io::Error) -> Self {
        Self::Storage
    }
}
type Result<T> = std::result::Result<T, StoreError>;

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn codec(limit: usize) -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(limit as u64)
        .reject_trailing_bytes()
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
struct PageRef {
    generation: u64,
    hash: [u8; 32],
}
impl PageRef {
    fn empty(self) -> bool {
        self.generation == 0 && self.hash == [0; 32]
    }
    fn valid(self, generation: u64) -> bool {
        self.empty()
            || (self.generation > 0 && self.generation <= generation && self.hash != [0; 32])
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, Default)]
struct Head {
    page: PageRef,
    pages: u32,
    rows: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Retired {
    bucket: u8,
    page: PageRef,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportProgress {
    pub archive_digest: [u8; 32],
    pub total_rows: u64,
    pub next_row: u64,
    pub finished: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct Checkpoint {
    generation: u64,
    total_rows: u64,
    heads: Vec<Head>,
    importing: Option<ImportProgress>,
    retired: Vec<Retired>,
}
impl Checkpoint {
    fn empty() -> Self {
        Self {
            generation: 1,
            total_rows: 0,
            heads: vec![Head::default(); BUCKETS],
            importing: None,
            retired: Vec::new(),
        }
    }
    fn validate(&self) -> Result<()> {
        if self.generation == 0 || self.heads.len() != BUCKETS || self.retired.len() > BUCKETS {
            return Err(StoreError::Invalid);
        }
        let mut rows = 0u64;
        for head in &self.heads {
            if !head.page.valid(self.generation)
                || head.page.empty() != (head.pages == 0)
                || (head.pages == 0) != (head.rows == 0)
                || u64::from(head.pages) > head.rows
            {
                return Err(StoreError::Invalid);
            }
            rows = rows.checked_add(head.rows).ok_or(StoreError::Capacity)?;
        }
        if rows != self.total_rows
            || self.importing.is_some_and(|value| {
                value.archive_digest == [0; 32]
                    || value.next_row > value.total_rows
                    || (value.finished && value.next_row != value.total_rows)
            })
        {
            return Err(StoreError::Invalid);
        }
        for retired in &self.retired {
            if usize::from(retired.bucket) >= BUCKETS
                || retired.page.empty()
                || !retired.page.valid(self.generation)
                || self.heads.iter().any(|head| head.page == retired.page)
            {
                return Err(StoreError::Invalid);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize)]
struct RowIdentity {
    peer: [u8; 17],
    author: [u8; 17],
    timestamp_ms: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Origin {
    Live,
    Archive { digest: [u8; 32], index: u64 },
}

/// The body stays private to this process and is erased when its row drops.
#[derive(Clone, Serialize, Deserialize)]
pub struct HistoryRow {
    id: RowIdentity,
    outgoing: bool,
    read: bool,
    missing_details: bool,
    body: String,
    origin: Origin,
}
impl Drop for HistoryRow {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}
impl HistoryRow {
    pub fn peer(&self) -> ServiceId {
        ServiceId::parse_from_service_id_fixed_width_binary(&self.id.peer).expect("validated peer")
    }
    pub fn author(&self) -> ServiceId {
        ServiceId::parse_from_service_id_fixed_width_binary(&self.id.author)
            .expect("validated author")
    }
    pub fn timestamp_ms(&self) -> u64 {
        self.id.timestamp_ms
    }
    pub fn outgoing(&self) -> bool {
        self.outgoing
    }
    pub fn read(&self) -> bool {
        self.read
    }
    pub fn body(&self) -> &str {
        &self.body
    }
    pub fn missing_details(&self) -> bool {
        self.missing_details
    }
    pub fn archive_origin(&self) -> Option<([u8; 32], u64)> {
        match self.origin {
            Origin::Live => None,
            Origin::Archive { digest, index } => Some((digest, index)),
        }
    }
    pub fn cursor(&self) -> HistoryCursor {
        HistoryCursor {
            timestamp_ms: self.id.timestamp_ms,
            author: self.id.author,
        }
    }
    fn from_text(text: &HistoricalText, origin: Origin) -> Self {
        Self {
            id: RowIdentity {
                peer: text.peer.service_id_fixed_width_binary(),
                author: text.author.service_id_fixed_width_binary(),
                timestamp_ms: text.timestamp_ms,
            },
            outgoing: text.direction == Direction::Outgoing,
            read: text.read,
            missing_details: text.has_unsupported_details,
            body: text.body.to_string(),
            origin,
        }
    }
    fn validate(&self, own: [u8; 17]) -> Result<()> {
        let peer = ServiceId::parse_from_service_id_fixed_width_binary(&self.id.peer)
            .ok_or(StoreError::Invalid)?;
        let author = ServiceId::parse_from_service_id_fixed_width_binary(&self.id.author)
            .ok_or(StoreError::Invalid)?;
        if peer.raw_uuid().is_nil()
            || author.raw_uuid().is_nil()
            || self.id.timestamp_ms == 0
            || self.body.is_empty()
            || self.body.len() > MAX_TEXT
            || self.outgoing != (self.id.author == own)
            || (!self.outgoing && self.id.peer != self.id.author)
            || matches!(self.origin, Origin::Archive { digest, .. } if digest == [0;32])
        {
            return Err(StoreError::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HistoryCursor {
    timestamp_ms: u64,
    author: [u8; 17],
}

pub struct HistoricalPeer {
    pub peer: ServiceId,
    pub latest_timestamp_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct Page {
    bucket: u8,
    previous: PageRef,
    rows: Vec<HistoryRow>,
}
impl Page {
    fn empty(bucket: u8, previous: PageRef) -> Self {
        Self {
            bucket,
            previous,
            rows: Vec::new(),
        }
    }
}

pub struct ImportOutcome {
    pub inserted: usize,
    pub duplicates: usize,
    pub next_row: u64,
}
pub struct Audit {
    pub rows: u64,
    pub pages: u64,
    pub encrypted_bytes: u64,
}

/// One foreground owner/writer. Callers serialize all mutation and close this
/// handle on lock. Stale handles are detected by the authenticated commit hash.
pub struct HistoryStore {
    directory: PathBuf,
    prefix: String,
    key: Zeroizing<[u8; 32]>,
    own: [u8; 17],
    checkpoint: Checkpoint,
    commit_hash: [u8; 32],
    interrupted: bool,
}

impl HistoryStore {
    fn make(directory: &Path, prefix: &str, owner: Aci, key: &[u8; 32]) -> Result<Self> {
        if prefix.is_empty()
            || prefix.len() > 48
            || !prefix.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
            })
        {
            return Err(StoreError::Invalid);
        }
        let own = owner.service_id_fixed_width_binary();
        let mut derived = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, key)
            .expand_multi_info(
                &[b"Violet Signal paged history v1:", &own, prefix.as_bytes()],
                &mut *derived,
            )
            .map_err(|_| StoreError::Authentication)?;
        Ok(Self {
            directory: directory.to_path_buf(),
            prefix: prefix.to_owned(),
            key: derived,
            own,
            checkpoint: Checkpoint::empty(),
            commit_hash: [0; 32],
            interrupted: false,
        })
    }
    pub fn create(directory: &Path, prefix: &str, owner: Aci, key: &[u8; 32]) -> Result<Self> {
        let mut store = Self::make(directory, prefix, owner, key)?;
        if store.active().try_exists()? || store.staging().try_exists()? {
            return Err(StoreError::Stale);
        }
        let encrypted = store.seal(CHECKPOINT_KIND, 1, &store.checkpoint, MAX_MANIFEST)?;
        store.write_stage(&encrypted)?;
        fs::rename(store.staging(), store.active())?;
        store
            .sync_directory()
            .map_err(|_| StoreError::CommitUncertain)?;
        store.commit_hash = digest(&encrypted);
        Ok(store)
    }
    pub fn open(directory: &Path, prefix: &str, owner: Aci, key: &[u8; 32]) -> Result<Self> {
        let mut store = Self::make(directory, prefix, owner, key)?;
        let encrypted = read_bounded(&store.active(), MAX_MANIFEST)?;
        let (generation, checkpoint) =
            store.unseal::<Checkpoint>(CHECKPOINT_KIND, &encrypted, MAX_MANIFEST)?;
        checkpoint.validate()?;
        if generation != checkpoint.generation {
            return Err(StoreError::Invalid);
        }
        store.commit_hash = digest(&encrypted);
        store.checkpoint = checkpoint;
        // Establish the visible checkpoint's durability before removing any
        // unreachable pages from an interrupted transaction or old tail.
        store.sync_directory()?;
        store.cleanup_future_pages()?;
        store.cleanup_retired()?;
        remove_if_exists(&store.staging())?;
        store.sync_directory()?;
        Ok(store)
    }
    fn active(&self) -> PathBuf {
        self.directory
            .join(format!("{}.history.index", self.prefix))
    }
    fn staging(&self) -> PathBuf {
        self.directory
            .join(format!("{}.history.index.new", self.prefix))
    }
    fn page_prefix(&self) -> String {
        format!("{}.history.p.", self.prefix)
    }
    fn page_path(&self, page: PageRef) -> PathBuf {
        self.directory.join(format!(
            "{}{:016x}.{}",
            self.page_prefix(),
            page.generation,
            hex(&page.hash)
        ))
    }
    fn sync_directory(&self) -> Result<()> {
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
    fn cipher(&self) -> Result<aead::LessSafeKey> {
        Ok(aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &*self.key)
                .map_err(|_| StoreError::Authentication)?,
        ))
    }
    fn seal<T: Serialize>(
        &self,
        kind: u8,
        generation: u64,
        value: &T,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| StoreError::Entropy)?;
        let mut header = Vec::with_capacity(HEADER);
        header.extend_from_slice(MAGIC);
        header.push(kind);
        header.extend_from_slice(&generation.to_le_bytes());
        header.extend_from_slice(&nonce);
        let mut plaintext = Zeroizing::new(
            codec(limit)
                .serialize(value)
                .map_err(|_| StoreError::Capacity)?,
        );
        if plaintext.len() > limit {
            return Err(StoreError::Capacity);
        }
        self.cipher()?
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&header),
                &mut *plaintext,
            )
            .map_err(|_| StoreError::Authentication)?;
        header.extend_from_slice(&plaintext);
        Ok(header)
    }
    fn unseal<T: DeserializeOwned>(
        &self,
        kind: u8,
        bytes: &[u8],
        limit: usize,
    ) -> Result<(u64, T)> {
        if bytes.len() < HEADER + TAG
            || bytes.len() > HEADER + limit + TAG
            || &bytes[..4] != MAGIC
            || bytes[4] != kind
        {
            return Err(StoreError::Authentication);
        }
        let generation =
            u64::from_le_bytes(bytes[5..13].try_into().map_err(|_| StoreError::Invalid)?);
        let nonce: [u8; 12] = bytes[13..HEADER]
            .try_into()
            .map_err(|_| StoreError::Invalid)?;
        let mut body = Zeroizing::new(bytes[HEADER..].to_vec());
        let plaintext = self
            .cipher()?
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&bytes[..HEADER]),
                &mut body,
            )
            .map_err(|_| StoreError::Authentication)?;
        let value = codec(limit)
            .deserialize(plaintext)
            .map_err(|_| StoreError::Invalid)?;
        Ok((generation, value))
    }
    fn write_stage(&self, encrypted: &[u8]) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.staging())?;
        file.write_all(encrypted)?;
        file.sync_all()?;
        Ok(())
    }
    fn assert_current(&self) -> Result<()> {
        if self.interrupted {
            return Err(StoreError::CommitUncertain);
        }
        let bytes = read_bounded(&self.active(), MAX_MANIFEST)?;
        if digest(&bytes) != self.commit_hash {
            return Err(StoreError::Stale);
        }
        Ok(())
    }
    fn next_checkpoint(&self) -> Result<Checkpoint> {
        self.assert_current()?;
        self.cleanup_retired()?;
        let mut next = self.checkpoint.clone();
        next.generation = next.generation.checked_add(1).ok_or(StoreError::Capacity)?;
        next.retired.clear();
        Ok(next)
    }
    fn stage_checkpoint(&self, next: &Checkpoint) -> Result<Vec<u8>> {
        next.validate()?;
        let bytes = self.seal(CHECKPOINT_KIND, next.generation, next, MAX_MANIFEST)?;
        // Durable directory entries for all newly written immutable pages must
        // exist before making a checkpoint that references them visible.
        self.sync_directory()?;
        self.write_stage(&bytes)?;
        Ok(bytes)
    }
    fn commit(&mut self, next: Checkpoint) -> Result<()> {
        self.assert_current()?;
        self.interrupted = true;
        let result = (|| {
            let bytes = self.stage_checkpoint(&next)?;
            fs::rename(self.staging(), self.active())?;
            self.sync_directory()?;
            Ok::<[u8; 32], StoreError>(digest(&bytes))
        })();
        let hash = result.map_err(|_| StoreError::CommitUncertain)?;
        self.checkpoint = next;
        self.commit_hash = hash;
        self.interrupted = false;
        // The updated checkpoint is durable. A cleanup failure cannot roll
        // it back; the recorded retired tails are retried at the next open.
        let _ = self.cleanup_retired();
        Ok(())
    }
    fn write_page(&self, generation: u64, page: &Page) -> Result<PageRef> {
        if page.rows.is_empty() || page.rows.len() > MAX_PAGE_ROWS {
            return Err(StoreError::Invalid);
        }
        let encoded = self.seal(PAGE_KIND, generation, page, MAX_PAGE)?;
        let reference = PageRef {
            generation,
            hash: digest(&encoded),
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.page_path(reference))?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        Ok(reference)
    }
    fn load_page(&self, reference: PageRef, bucket: u8) -> Result<(Page, u64)> {
        if reference.empty() || !reference.valid(self.checkpoint.generation) {
            return Err(StoreError::Invalid);
        }
        let encrypted = read_bounded(&self.page_path(reference), MAX_PAGE)?;
        if digest(&encrypted) != reference.hash {
            return Err(StoreError::Authentication);
        }
        let (generation, page) = self.unseal::<Page>(PAGE_KIND, &encrypted, MAX_PAGE)?;
        if generation != reference.generation
            || page.bucket != bucket
            || !page.previous.valid(generation)
            || page.rows.is_empty()
            || page.rows.len() > MAX_PAGE_ROWS
        {
            return Err(StoreError::Invalid);
        }
        for row in &page.rows {
            row.validate(self.own)?;
            if bucket_of(&row.id.peer) != bucket {
                return Err(StoreError::Invalid);
            }
        }
        Ok((page, encrypted.len() as u64))
    }
    fn walk_bucket(
        &self,
        bucket: u8,
        mut visit: impl FnMut(PageRef, &Page) -> Result<()>,
    ) -> Result<Audit> {
        let head = self.checkpoint.heads[usize::from(bucket)];
        let mut reference = head.page;
        let mut audit = Audit {
            rows: 0,
            pages: 0,
            encrypted_bytes: 0,
        };
        for _ in 0..head.pages {
            let (page, bytes) = self.load_page(reference, bucket)?;
            visit(reference, &page)?;
            audit.rows += page.rows.len() as u64;
            audit.pages += 1;
            audit.encrypted_bytes += bytes;
            reference = page.previous;
        }
        if !reference.empty() || audit.rows != head.rows {
            return Err(StoreError::Invalid);
        }
        Ok(audit)
    }
    fn cleanup_future_pages(&self) -> Result<()> {
        let prefix = self.page_prefix();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(tail) = name.to_str().and_then(|name| name.strip_prefix(&prefix)) else {
                continue;
            };
            let Some((generation, hash)) = tail.split_once('.') else {
                continue;
            };
            if generation.len() != 16
                || hash.len() != 64
                || !hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            if u64::from_str_radix(generation, 16)
                .is_ok_and(|number| number > self.checkpoint.generation)
            {
                remove_if_exists(&entry.path())?;
            }
        }
        Ok(())
    }
    fn cleanup_retired(&self) -> Result<()> {
        for retired in &self.checkpoint.retired {
            if !self.page_path(retired.page).try_exists()? {
                continue;
            }
            // Confirm a tail is unreachable before its file is removed.
            self.walk_bucket(retired.bucket, |reference, _| {
                if reference == retired.page {
                    Err(StoreError::Invalid)
                } else {
                    Ok(())
                }
            })?;
            remove_if_exists(&self.page_path(retired.page))?;
        }
        Ok(())
    }

    pub fn import_progress(&self) -> Option<ImportProgress> {
        self.checkpoint.importing
    }
    pub fn row_count(&self) -> u64 {
        self.checkpoint.total_rows
    }
    pub fn begin_projected(&mut self, projection: &HistoryProjection) -> Result<ImportProgress> {
        self.begin_import(projection.archive_digest, projection.texts.len() as u64)
    }
    /// The archive identifier must be the digest of a fully authenticated
    /// archive. Its validated projection order determines the row cursor.
    pub fn begin_import(
        &mut self,
        archive_digest: [u8; 32],
        total_rows: u64,
    ) -> Result<ImportProgress> {
        self.assert_current()?;
        if archive_digest == [0; 32] {
            return Err(StoreError::Invalid);
        }
        if let Some(current) = self.checkpoint.importing {
            if current.archive_digest == archive_digest {
                if current.total_rows != total_rows {
                    return Err(StoreError::Conflict);
                }
                return Ok(current);
            }
            if !current.finished {
                return Err(StoreError::Conflict);
            }
        }
        let progress = ImportProgress {
            archive_digest,
            total_rows,
            next_row: 0,
            finished: false,
        };
        let mut next = self.next_checkpoint()?;
        next.importing = Some(progress);
        self.commit(next)?;
        Ok(progress)
    }
    pub fn import_batch(
        &mut self,
        archive_digest: [u8; 32],
        expected_row: u64,
        texts: &[HistoricalText],
    ) -> Result<ImportOutcome> {
        let current = self.checkpoint.importing.ok_or(StoreError::Invalid)?;
        let end = expected_row
            .checked_add(texts.len() as u64)
            .ok_or(StoreError::Capacity)?;
        if current.archive_digest != archive_digest
            || current.finished
            || current.next_row != expected_row
            || end > current.total_rows
            || texts.is_empty()
        {
            return Err(StoreError::Stale);
        }
        if texts.len() > MAX_BATCH_ROWS {
            return Err(StoreError::Capacity);
        }
        let mut next = self.next_checkpoint()?;
        next.importing = Some(ImportProgress {
            next_row: end,
            ..current
        });
        let rows = texts
            .iter()
            .enumerate()
            .map(|(index, text)| {
                HistoryRow::from_text(
                    text,
                    Origin::Archive {
                        digest: archive_digest,
                        index: expected_row + index as u64,
                    },
                )
            })
            .collect();
        let (inserted, duplicates) = self.append_transaction(next, rows)?;
        Ok(ImportOutcome {
            inserted,
            duplicates,
            next_row: end,
        })
    }
    pub fn finish_import(&mut self, archive_digest: [u8; 32]) -> Result<()> {
        let current = self.checkpoint.importing.ok_or(StoreError::Invalid)?;
        if current.archive_digest != archive_digest || current.next_row != current.total_rows {
            return Err(StoreError::Stale);
        }
        self.assert_current()?;
        if current.finished {
            return Ok(());
        }
        let mut next = self.next_checkpoint()?;
        next.importing = Some(ImportProgress {
            finished: true,
            ..current
        });
        self.commit(next)
    }
    pub fn insert_live_batch(&mut self, texts: &[HistoricalText]) -> Result<ImportOutcome> {
        if texts.is_empty() || texts.len() > MAX_BATCH_ROWS {
            return Err(StoreError::Capacity);
        }
        let next = self.next_checkpoint()?;
        let rows = texts
            .iter()
            .map(|text| HistoryRow::from_text(text, Origin::Live))
            .collect();
        let (inserted, duplicates) = self.append_transaction(next, rows)?;
        Ok(ImportOutcome {
            inserted,
            duplicates,
            next_row: self.checkpoint.importing.map_or(0, |value| value.next_row),
        })
    }

    fn deduplicate(&self, mut rows: Vec<HistoryRow>) -> Result<(Vec<HistoryRow>, usize)> {
        let mut identities = HashMap::<RowIdentity, usize>::new();
        let mut duplicate = vec![false; rows.len()];
        let mut buckets = [false; BUCKETS];
        for (index, row) in rows.iter().enumerate() {
            row.validate(self.own)?;
            if let Some(&previous) = identities.get(&row.id) {
                if rows[previous].body != row.body {
                    return Err(StoreError::Conflict);
                }
                duplicate[index] = true;
            } else {
                identities.insert(row.id, index);
            }
            buckets[usize::from(bucket_of(&row.id.peer))] = true;
        }
        for (bucket, needed) in buckets.into_iter().enumerate() {
            if !needed {
                continue;
            }
            self.walk_bucket(bucket as u8, |_, page| {
                for existing in &page.rows {
                    if let Some(&index) = identities.get(&existing.id) {
                        if rows[index].body != existing.body {
                            return Err(StoreError::Conflict);
                        }
                        duplicate[index] = true;
                    }
                }
                Ok(())
            })?;
        }
        let mut index = 0;
        rows.retain(|_| {
            let keep = !duplicate[index];
            index += 1;
            keep
        });
        Ok((rows, duplicate.into_iter().filter(|value| *value).count()))
    }

    fn append_transaction(
        &mut self,
        mut next: Checkpoint,
        rows: Vec<HistoryRow>,
    ) -> Result<(usize, usize)> {
        let (rows, duplicates) = self.deduplicate(rows)?;
        let inserted = rows.len();
        // Only errors after this point may leave unpublished page files. A
        // failed transaction requires reopening, which discards future pages.
        let written = self.append_pages(&mut next, rows);
        if written.is_err() {
            self.interrupted = true;
            return Err(StoreError::CommitUncertain);
        }
        if let Err(error) = self.commit(next) {
            self.interrupted = true;
            return Err(error);
        }
        Ok((inserted, duplicates))
    }
    fn append_pages(&self, next: &mut Checkpoint, rows: Vec<HistoryRow>) -> Result<()> {
        let mut groups: Vec<Vec<HistoryRow>> = (0..BUCKETS).map(|_| Vec::new()).collect();
        for row in rows {
            groups[usize::from(bucket_of(&row.id.peer))].push(row);
        }
        for (index, new_rows) in groups.into_iter().enumerate() {
            if new_rows.is_empty() {
                continue;
            }
            let bucket = index as u8;
            let mut head = next.heads[index];
            let new_count = new_rows.len() as u64;
            let mut page = if head.page.empty() {
                Page::empty(bucket, PageRef::default())
            } else {
                let (tail, _) = self.load_page(head.page, bucket)?;
                next.retired.push(Retired {
                    bucket,
                    page: head.page,
                });
                head.pages = head.pages.checked_sub(1).ok_or(StoreError::Invalid)?;
                head.rows = head
                    .rows
                    .checked_sub(tail.rows.len() as u64)
                    .ok_or(StoreError::Invalid)?;
                head.page = tail.previous;
                tail
            };
            let mut page_bytes = codec(MAX_PAGE)
                .serialized_size(&page)
                .map_err(|_| StoreError::Invalid)? as usize;
            for row in new_rows {
                let row_bytes = codec(MAX_PAGE)
                    .serialized_size(&row)
                    .map_err(|_| StoreError::Capacity)? as usize;
                if page.rows.len() >= MAX_PAGE_ROWS || page_bytes + row_bytes > MAX_PAGE {
                    self.flush_page(next.generation, &mut head, &page)?;
                    page = Page::empty(bucket, head.page);
                    page_bytes = codec(MAX_PAGE)
                        .serialized_size(&page)
                        .map_err(|_| StoreError::Invalid)?
                        as usize;
                }
                if page_bytes + row_bytes > MAX_PAGE {
                    return Err(StoreError::Capacity);
                }
                page.rows.push(row);
                page_bytes += row_bytes;
            }
            self.flush_page(next.generation, &mut head, &page)?;
            next.heads[index] = head;
            next.total_rows = next
                .total_rows
                .checked_add(new_count)
                .ok_or(StoreError::Capacity)?;
        }
        Ok(())
    }
    fn flush_page(&self, generation: u64, head: &mut Head, page: &Page) -> Result<()> {
        head.page = self.write_page(generation, page)?;
        head.pages = head.pages.checked_add(1).ok_or(StoreError::Capacity)?;
        head.rows = head
            .rows
            .checked_add(page.rows.len() as u64)
            .ok_or(StoreError::Capacity)?;
        Ok(())
    }

    /// Returns a fixed-size newest-first window ordered by sent timestamp and
    /// author. The scan holds one page plus the requested result window.
    pub fn recent(
        &self,
        peer: ServiceId,
        before: Option<HistoryCursor>,
        limit: usize,
    ) -> Result<Vec<HistoryRow>> {
        self.assert_current()?;
        if limit == 0 || limit > MAX_QUERY_ROWS {
            return Err(StoreError::Capacity);
        }
        let peer = peer.service_id_fixed_width_binary();
        let mut results: Vec<HistoryRow> = Vec::with_capacity(limit);
        self.walk_bucket(bucket_of(&peer), |_, page| {
            for row in &page.rows {
                if row.id.peer != peer || before.is_some_and(|cursor| row.cursor() >= cursor) {
                    continue;
                }
                let position = results.partition_point(|other| other.cursor() > row.cursor());
                if position >= limit {
                    continue;
                }
                results.insert(position, row.clone());
                if results.len() > limit {
                    results.pop();
                }
            }
            Ok(())
        })?;
        Ok(results)
    }
    pub fn lookup(
        &self,
        peer: ServiceId,
        author: ServiceId,
        timestamp_ms: u64,
    ) -> Result<Option<HistoryRow>> {
        self.assert_current()?;
        let id = RowIdentity {
            peer: peer.service_id_fixed_width_binary(),
            author: author.service_id_fixed_width_binary(),
            timestamp_ms,
        };
        let mut found = None;
        self.walk_bucket(bucket_of(&id.peer), |_, page| {
            for row in &page.rows {
                if row.id == id {
                    if found.is_some() {
                        return Err(StoreError::Invalid);
                    }
                    found = Some(row.clone());
                }
            }
            Ok(())
        })?;
        Ok(found)
    }

    /// Bounded list of most recently active historical conversations. For a
    /// large history this walks each shard once, retaining only `limit` peers.
    pub fn recent_peers(&self, limit: usize) -> Result<Vec<HistoricalPeer>> {
        self.assert_current()?;
        if limit == 0 || limit > MAX_QUERY_ROWS {
            return Err(StoreError::Capacity);
        }
        let mut peers: Vec<HistoricalPeer> = Vec::with_capacity(limit);
        for bucket in 0..BUCKETS {
            self.walk_bucket(bucket as u8, |_, page| {
                for row in &page.rows {
                    let peer = row.peer();
                    let timestamp = row.timestamp_ms();
                    if let Some(index) = peers.iter().position(|entry| entry.peer == peer) {
                        if peers[index].latest_timestamp_ms >= timestamp {
                            continue;
                        }
                        peers.remove(index);
                    }
                    let sort_key = (timestamp, peer.service_id_fixed_width_binary());
                    let position = peers.partition_point(|other| {
                        (
                            other.latest_timestamp_ms,
                            other.peer.service_id_fixed_width_binary(),
                        ) > sort_key
                    });
                    if position >= limit {
                        continue;
                    }
                    peers.insert(
                        position,
                        HistoricalPeer {
                            peer,
                            latest_timestamp_ms: timestamp,
                        },
                    );
                    if peers.len() > limit {
                        peers.pop();
                    }
                }
                Ok(())
            })?;
        }
        Ok(peers)
    }

    /// Lexicographic peer-ID windows so callers can create all conversation
    /// identifiers without collecting the whole peer index in memory.
    pub fn peer_page(&self, after: Option<ServiceId>, limit: usize) -> Result<Vec<HistoricalPeer>> {
        self.assert_current()?;
        if limit == 0 || limit > MAX_QUERY_ROWS {
            return Err(StoreError::Capacity);
        }
        let after = after.map(|peer| peer.service_id_fixed_width_binary());
        let mut peers: Vec<HistoricalPeer> = Vec::with_capacity(limit);
        for bucket in 0..BUCKETS {
            self.walk_bucket(bucket as u8, |_, page| {
                for row in &page.rows {
                    let peer = row.peer();
                    let id = peer.service_id_fixed_width_binary();
                    if after.is_some_and(|value| id <= value) {
                        continue;
                    }
                    let position = peers
                        .partition_point(|other| other.peer.service_id_fixed_width_binary() < id);
                    if peers.get(position).is_some_and(|other| other.peer == peer) {
                        peers[position].latest_timestamp_ms =
                            peers[position].latest_timestamp_ms.max(row.timestamp_ms());
                        continue;
                    }
                    if position >= limit {
                        continue;
                    }
                    peers.insert(
                        position,
                        HistoricalPeer {
                            peer,
                            latest_timestamp_ms: row.timestamp_ms(),
                        },
                    );
                    if peers.len() > limit {
                        peers.pop();
                    }
                }
                Ok(())
            })?;
        }
        Ok(peers)
    }
    pub fn audit(&self) -> Result<Audit> {
        self.assert_current()?;
        let mut total = Audit {
            rows: 0,
            pages: 0,
            encrypted_bytes: 0,
        };
        for bucket in 0..BUCKETS {
            let audit = self.walk_bucket(bucket as u8, |_, _| Ok(()))?;
            total.rows += audit.rows;
            total.pages += audit.pages;
            total.encrypted_bytes += audit.encrypted_bytes;
        }
        if total.rows != self.checkpoint.total_rows {
            return Err(StoreError::Invalid);
        }
        Ok(total)
    }
}

fn bucket_of(peer: &[u8; 17]) -> u8 {
    digest(peer)[0] & (BUCKETS as u8 - 1)
}
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((limit + HEADER + TAG + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit + HEADER + TAG {
        return Err(StoreError::Capacity);
    }
    Ok(bytes)
}
fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Account-free executable fixture. It uses an authenticated upstream archive
/// projection, durable interrupted writes, live dedup and real page files.
pub fn synthetic_store_self_test(
    directory: &Path,
    prefix: &str,
    projection: &HistoryProjection,
    large: bool,
) -> Result<Audit> {
    let owner = Aci::from_uuid_bytes([0x11; 16]);
    let key = [0x4d; 32];
    assert_eq!(projection.texts.len(), 2);
    let source = projection.archive_digest;
    let mut store = HistoryStore::create(directory, prefix, owner, &key)?;
    assert_eq!(store.begin_projected(projection)?.next_row, 0);
    assert_eq!(
        store
            .import_batch(source, 0, &projection.texts[..1])?
            .inserted,
        1
    );
    assert!(matches!(
        store.finish_import(source),
        Err(StoreError::Stale)
    ));
    assert!(matches!(
        store.begin_import([0x44; 32], 3),
        Err(StoreError::Conflict)
    ));

    // Interrupt after durable page writes and staging, before index rename.
    let mut pending = store.next_checkpoint()?;
    pending.importing.as_mut().unwrap().next_row = 2;
    store.append_pages(
        &mut pending,
        vec![HistoryRow::from_text(
            &projection.texts[1],
            Origin::Archive {
                digest: source,
                index: 1,
            },
        )],
    )?;
    store.stage_checkpoint(&pending)?;
    let orphan = pending.heads[usize::from(bucket_of(
        &projection.texts[1].peer.service_id_fixed_width_binary(),
    ))]
    .page;
    let orphan_path = store.page_path(orphan);
    assert!(orphan_path.is_file());
    drop(store);
    let mut store = HistoryStore::open(directory, prefix, owner, &key)?;
    assert_eq!(store.import_progress().unwrap().next_row, 1);
    assert_eq!(store.row_count(), 1);
    assert!(!orphan_path.exists());
    assert!(!store.staging().exists());
    assert!(
        store
            .lookup(
                projection.texts[1].peer,
                projection.texts[1].author,
                projection.texts[1].timestamp_ms
            )?
            .is_none()
    );

    // Simulate a last-response loss after the complete index rename, before
    // the writer returned success. Reopen resolves the visible checkpoint.
    let mut next = store.next_checkpoint()?;
    next.importing.as_mut().unwrap().next_row = 2;
    store.append_pages(
        &mut next,
        vec![HistoryRow::from_text(
            &projection.texts[1],
            Origin::Archive {
                digest: source,
                index: 1,
            },
        )],
    )?;
    store.stage_checkpoint(&next)?;
    fs::rename(store.staging(), store.active())?;
    drop(store);
    let mut store = HistoryStore::open(directory, prefix, owner, &key)?;
    assert_eq!(store.import_progress().unwrap().next_row, 2);
    assert_eq!(store.row_count(), 2);
    assert!(matches!(
        store.import_batch(source, 1, &projection.texts[1..]),
        Err(StoreError::Stale)
    ));
    store.finish_import(source)?;
    assert!(store.begin_projected(projection)?.finished);
    let restored = store
        .lookup(
            projection.texts[1].peer,
            projection.texts[1].author,
            projection.texts[1].timestamp_ms,
        )?
        .unwrap();
    assert_eq!(restored.archive_origin(), Some((source, 1)));
    assert_eq!(restored.body(), projection.texts[1].body.as_str());
    println!(
        "PASS paged archive import resumes both pre-rename interruption and visible commit with lost response"
    );

    let duplicate = store.insert_live_batch(&projection.texts)?;
    assert_eq!(
        (duplicate.inserted, duplicate.duplicates, store.row_count()),
        (0, 2, 2)
    );
    let message = &projection.texts[0];
    let conflict = HistoricalText {
        peer: message.peer,
        author: message.author,
        timestamp_ms: message.timestamp_ms,
        direction: message.direction,
        read: false,
        body: Zeroizing::new("different fixture text".into()),
        has_unsupported_details: false,
    };
    assert!(matches!(
        store.insert_live_batch(&[conflict]),
        Err(StoreError::Conflict)
    ));
    assert_eq!(store.row_count(), 2);
    println!(
        "PASS archive/live overlap deduplicates peer, author and sent timestamp and rejects conflicting text"
    );

    let peers: Vec<ServiceId> = (0..16)
        .map(|index| Aci::from_uuid_bytes([0x60 + index; 16]).into())
        .collect();
    let count = if large { 2400 } else { 300 };
    let text_bytes = if large { 4200 } else { 1600 };
    let stale = HistoryStore::open(directory, prefix, owner, &key)?;
    let epoch = 1_800_000_000_000u64;
    for start in (0..count).step_by(MAX_BATCH_ROWS) {
        let rows: Vec<_> = (start..(start + MAX_BATCH_ROWS).min(count))
            .map(|index| {
                let peer = peers[index % peers.len()];
                let outgoing = index % 2 == 0;
                let mut body = format!("synthetic-private-history-{index:05}-");
                body.push_str(&"x".repeat(text_bytes - body.len()));
                HistoricalText {
                    peer,
                    author: if outgoing { owner.into() } else { peer },
                    timestamp_ms: epoch + index as u64,
                    direction: if outgoing {
                        Direction::Outgoing
                    } else {
                        Direction::Incoming
                    },
                    read: true,
                    body: Zeroizing::new(body),
                    has_unsupported_details: false,
                }
            })
            .collect();
        assert_eq!(store.insert_live_batch(&rows)?.inserted, rows.len());
    }
    assert!(matches!(stale.audit(), Err(StoreError::Stale)));
    drop(stale);
    drop(store);
    let store = HistoryStore::open(directory, prefix, owner, &key)?;
    let window = store.recent(peers[0], None, 3)?;
    assert_eq!(window.len(), 3);
    assert!(
        window
            .windows(2)
            .all(|pair| pair[0].timestamp_ms() > pair[1].timestamp_ms())
    );
    assert!(
        window
            .iter()
            .all(|row| row.peer() == peers[0] && row.outgoing())
    );
    let older = store.recent(peers[0], Some(window.last().unwrap().cursor()), 3)?;
    assert!(older[0].timestamp_ms() < window.last().unwrap().timestamp_ms());
    let expected = store.lookup(peers[0], owner.into(), epoch)?.unwrap();
    assert!(
        expected
            .body()
            .starts_with("synthetic-private-history-00000-")
    );
    let audit = store.audit()?;
    assert_eq!(audit.rows, count as u64 + 2);
    assert!(audit.pages > 1);
    if large {
        assert!(audit.encrypted_bytes > 8 * 1024 * 1024);
    }
    println!(
        "PASS bounded newest-first paging and exact lookup over {} durable rows / {} encrypted pages / {} bytes",
        audit.rows, audit.pages, audit.encrypted_bytes
    );

    let reference = store.checkpoint.heads
        [usize::from(bucket_of(&peers[0].service_id_fixed_width_binary()))]
    .page;
    let path = store.page_path(reference);
    let original = fs::read(&path)?;
    assert!(
        !original
            .windows(b"synthetic-private-history".len())
            .any(|window| window == b"synthetic-private-history")
    );
    let mut tampered = original.clone();
    tampered[HEADER + 3] ^= 1;
    fs::write(&path, tampered)?;
    assert!(matches!(
        store.recent(peers[0], None, 2),
        Err(StoreError::Authentication)
    ));
    fs::write(&path, original)?;
    assert!(matches!(
        HistoryStore::open(directory, prefix, owner, &[0x33; 32]),
        Err(StoreError::Authentication)
    ));
    assert!(matches!(
        HistoryStore::open(directory, prefix, Aci::from_uuid_bytes([0x22; 16]), &key),
        Err(StoreError::Authentication)
    ));
    let active = store.active();
    let original = fs::read(&active)?;
    let mut tampered = original.clone();
    tampered[HEADER + 3] ^= 1;
    fs::write(&active, tampered)?;
    assert!(matches!(
        HistoryStore::open(directory, prefix, owner, &key),
        Err(StoreError::Authentication)
    ));
    fs::write(&active, original)?;
    assert_eq!(store.audit()?.rows, audit.rows);
    println!(
        "PASS page and checkpoint tamper rejection, wrong vault key, wrong account, and no plaintext in page ciphertext"
    );
    // Remove only the exact random-prefix files created by this proof.
    let proof_prefix = format!("{prefix}.history.");
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(&proof_prefix))
        {
            remove_if_exists(&entry.path())?;
        }
    }
    store.sync_directory()?;
    Ok(audit)
}
