//! Durable resumable ciphertext staging. Chunks stay in the phone's original
//! encrypted archive format. Only the authenticated metadata stores CDN key,
//! length, validator and committed chunk digests.
use crate::{Error, Result, transport::ArchivePointer};
use hkdf::Hkdf;
use http::{HeaderMap, StatusCode, header};
use libsignal_core::Aci;
use rand::{SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use signal_live_link::{Environment, history_cdn_get};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

#[path = "../../live-messages/src/snapshot.rs"]
mod snapshot;

pub const CHUNK_BYTES: usize = 256 * 1024;
pub const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CHUNKS: usize = (MAX_ARCHIVE_BYTES as usize).div_ceil(CHUNK_BYTES);

#[derive(Serialize, Deserialize)]
struct Pointer {
    cdn: u32,
    key: String,
}
impl Drop for Pointer {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Chunk {
    len: u32,
    digest: [u8; 32],
}
#[derive(Serialize, Deserialize)]
struct State {
    pointer: Option<Pointer>,
    total: Option<u64>,
    etag: Option<String>,
    downloaded: u64,
    chunks: Vec<Chunk>,
    imported: bool,
    skipped: bool,
    partial: bool,
}
impl State {
    fn empty() -> Self {
        Self {
            pointer: None,
            total: None,
            etag: None,
            downloaded: 0,
            chunks: Vec::new(),
            imported: false,
            skipped: false,
            partial: false,
        }
    }
    fn validate(&self) -> Result<()> {
        if self.chunks.len() > MAX_CHUNKS
            || self
                .total
                .is_some_and(|n| n < 64 || n > MAX_ARCHIVE_BYTES || self.downloaded > n)
            || self
                .pointer
                .as_ref()
                .is_some_and(|p| !valid_pointer(p.cdn, &p.key))
            || self.etag.as_ref().is_some_and(|tag| !valid_etag(tag))
            || (self.total.is_none() && self.downloaded != 0)
            || self.pointer.is_none()
                && (self.downloaded != 0
                    || self.total.is_some()
                    || self.etag.is_some()
                    || self.imported)
            || self.imported && self.total != Some(self.downloaded)
            || self.skipped && self.imported
            || self.partial && !self.imported
        {
            return Err(Error::InvalidArchive);
        }
        let mut sum = 0u64;
        for (index, chunk) in self.chunks.iter().enumerate() {
            if chunk.len == 0
                || chunk.len as usize > CHUNK_BYTES
                || chunk.digest == [0; 32]
                || chunk.len as usize != CHUNK_BYTES
                    && (index + 1 != self.chunks.len() || self.total != Some(self.downloaded))
            {
                return Err(Error::InvalidArchive);
            }
            sum = sum
                .checked_add(u64::from(chunk.len))
                .ok_or(Error::Capacity)?;
        }
        if sum != self.downloaded {
            return Err(Error::InvalidArchive);
        }
        Ok(())
    }
}
fn valid_pointer(cdn: u32, key: &str) -> bool {
    [0, 2, 3].contains(&cdn)
        && !key.is_empty()
        && key.len() <= 512
        && key != "."
        && key != ".."
        && !key.chars().any(char::is_control)
}
fn valid_etag(tag: &str) -> bool {
    tag.len() >= 2
        && tag.len() <= 256
        && tag.starts_with('"')
        && tag.ends_with('"')
        && !tag.chars().any(char::is_control)
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn storage<T>(result: io::Result<T>) -> Result<T> {
    result.map_err(|_| Error::Storage)
}

#[derive(Clone, Copy)]
pub struct DownloadProgress {
    pub downloaded: u64,
    pub total: Option<u64>,
    pub imported: bool,
    pub skipped: bool,
    pub partial: bool,
}
impl DownloadProgress {
    pub fn complete(self) -> bool {
        self.total == Some(self.downloaded)
    }
}

pub struct ArchiveSpool {
    directory: PathBuf,
    prefix: String,
    key: Zeroizing<[u8; 32]>,
    sequence: u64,
    state: State,
    interrupted: bool,
}
impl ArchiveSpool {
    pub fn open(directory: &Path, prefix: &str, owner: Aci, vault_key: &[u8; 32]) -> Result<Self> {
        if prefix.is_empty()
            || prefix.len() > 48
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        {
            return Err(Error::InvalidArchive);
        }
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(None, vault_key)
            .expand_multi_info(
                &[
                    b"Violet Signal archive spool v1:",
                    &owner.service_id_fixed_width_binary(),
                    prefix.as_bytes(),
                ],
                &mut *key,
            )
            .map_err(|_| Error::Authentication)?;
        let mut spool = Self {
            directory: directory.to_owned(),
            prefix: prefix.to_owned(),
            key,
            sequence: 0,
            state: State::empty(),
            interrupted: false,
        };
        let loaded = spool
            .vault()
            .load::<State>()
            .map_err(|_| Error::Authentication)?;
        if let Some((sequence, state)) = loaded {
            state.validate()?;
            spool.sequence = sequence;
            spool.state = state;
            storage(File::open(directory).and_then(|dir| dir.sync_all()))?;
        } else if spool
            .vault()
            .staging
            .try_exists()
            .map_err(|_| Error::Storage)?
        {
            return Err(Error::Storage);
        } else {
            spool.commit()?;
        }
        Ok(spool)
    }
    fn vault(&self) -> snapshot::Vault<'_> {
        snapshot::Vault::new(
            self.directory
                .join(format!("{}.archive.index", self.prefix)),
            self.directory
                .join(format!("{}.archive.index.new", self.prefix)),
            "signal history archive spool v1",
            &self.key,
        )
    }
    fn chunk_path(&self, index: usize) -> PathBuf {
        self.directory
            .join(format!("{}.archive.{index:06}", self.prefix))
    }
    fn chunk_stage(&self) -> PathBuf {
        self.directory
            .join(format!("{}.archive.chunk.new", self.prefix))
    }
    fn commit(&mut self) -> Result<()> {
        if self.interrupted {
            return Err(Error::Storage);
        }
        self.state.validate()?;
        self.interrupted = true;
        let mut rng = StdRng::try_from_os_rng().map_err(|_| Error::Storage)?;
        let next = self
            .vault()
            .commit(self.sequence, &self.state, &mut rng)
            .map_err(|_| Error::Storage)?;
        self.sequence = next;
        self.interrupted = false;
        Ok(())
    }
    pub fn progress(&self) -> DownloadProgress {
        DownloadProgress {
            downloaded: self.state.downloaded,
            total: self.state.total,
            imported: self.state.imported,
            skipped: self.state.skipped,
            partial: self.state.partial,
        }
    }
    pub fn has_pointer(&self) -> bool {
        self.state.pointer.is_some()
    }
    pub fn set_pointer(&mut self, pointer: ArchivePointer) -> Result<()> {
        if self.interrupted
            || self.state.skipped
            || self.state.imported
            || !valid_pointer(pointer.cdn, &pointer.key)
        {
            return Err(Error::InvalidArchive);
        }
        if let Some(existing) = &self.state.pointer {
            return if existing.cdn == pointer.cdn && existing.key == pointer.key.as_str() {
                Ok(())
            } else {
                Err(Error::RangeMismatch)
            };
        }
        self.state.pointer = Some(Pointer {
            cdn: pointer.cdn,
            key: pointer.key.to_string(),
        });
        self.commit()
    }
    pub fn mark_skipped(&mut self) -> Result<()> {
        if self.state.imported {
            return Err(Error::InvalidArchive);
        }
        self.state.skipped = true;
        self.commit()
    }
    pub fn mark_imported(&mut self, partial: bool) -> Result<()> {
        if !self.progress().complete() || self.state.skipped {
            return Err(Error::Incomplete);
        }
        self.state.imported = true;
        self.state.partial = partial;
        self.commit()
    }
    /// Explicit retry after a CDN refused Range or archive authentication
    /// failed. Only uncommitted download ciphertext is reset. Paged history
    /// has an independent checkpoint and is never deleted by this operation.
    pub fn restart_download(&mut self) -> Result<()> {
        if self.interrupted
            || self.state.imported
            || self.state.skipped
            || self.state.pointer.is_none()
        {
            return Err(Error::InvalidArchive);
        }
        let old_chunks = self.state.chunks.len();
        self.state.total = None;
        self.state.etag = None;
        self.state.downloaded = 0;
        self.state.chunks.clear();
        self.commit()?;
        for index in 0..old_chunks {
            match fs::remove_file(self.chunk_path(index)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(Error::Storage),
            }
        }
        storage(File::open(&self.directory).and_then(|dir| dir.sync_all()))
    }
    fn accept_response(&mut self, status: StatusCode, headers: &HeaderMap) -> Result<RangeInfo> {
        let range = range_info(
            status,
            headers,
            self.state.downloaded,
            self.state.total,
            self.state.etag.as_deref(),
        )?;
        if self.state.total.is_none() {
            self.state.total = Some(range.total);
            self.state.etag = range.etag.clone();
            self.commit()?;
        }
        Ok(range)
    }
    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        if self.interrupted {
            return Err(Error::Storage);
        }
        let total = self.state.total.ok_or(Error::InvalidArchive)?;
        let next = self
            .state
            .downloaded
            .checked_add(bytes.len() as u64)
            .ok_or(Error::Capacity)?;
        if bytes.is_empty()
            || bytes.len() > CHUNK_BYTES
            || next > total
            || (bytes.len() != CHUNK_BYTES && next != total)
        {
            return Err(Error::InvalidArchive);
        }
        // Only the uncommitted next chunk can be replaced after an interrupted
        // attempt. Previous committed chunks are immutable and hash checked.
        let stage = self.chunk_stage();
        let mut file = storage(
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&stage),
        )?;
        storage(file.write_all(bytes))?;
        storage(file.sync_all())?;
        storage(fs::rename(&stage, self.chunk_path(self.state.chunks.len())))?;
        storage(File::open(&self.directory).and_then(|dir| dir.sync_all()))?;
        self.state.chunks.push(Chunk {
            len: bytes.len() as u32,
            digest: hash(bytes),
        });
        self.state.downloaded = next;
        self.commit()
    }
    /// One bounded streaming GET. A lost connection retains every committed
    /// full chunk. Any final partial bytes are discarded unless EOF validates.
    pub async fn download(
        &mut self,
        environment: Environment,
        mut progress: impl FnMut(DownloadProgress),
    ) -> Result<()> {
        use http_body_util::BodyExt;
        if self.progress().complete() {
            return Ok(());
        }
        if self.interrupted || self.state.skipped || self.state.imported {
            return Err(Error::Storage);
        }
        let pointer = self.state.pointer.as_ref().ok_or(Error::Incomplete)?;
        let mut response = history_cdn_get(
            environment,
            pointer.cdn,
            &pointer.key,
            self.state.downloaded,
            self.state.etag.as_deref(),
        )
        .await
        .map_err(|_| Error::Network)?;
        let range =
            self.accept_response(response.response.status(), response.response.headers())?;
        let mut transferred = 0u64;
        let mut buffer = Vec::with_capacity(CHUNK_BYTES);
        while let Some(frame) = tokio::time::timeout(
            Duration::from_secs(45),
            response.response.body_mut().frame(),
        )
        .await
        .map_err(|_| Error::Network)?
        {
            let frame = frame.map_err(|_| Error::Network)?;
            let Ok(mut data) = frame.into_data() else {
                continue;
            };
            transferred = transferred
                .checked_add(data.len() as u64)
                .ok_or(Error::Capacity)?;
            if transferred > range.length {
                return Err(Error::RangeMismatch);
            }
            while !data.is_empty() {
                let count = (CHUNK_BYTES - buffer.len()).min(data.len());
                buffer.extend_from_slice(&data.split_to(count));
                // Hold the final chunk until clean response EOF and exact range
                // length have been observed.
                if buffer.len() == CHUNK_BYTES
                    && self.state.downloaded + (CHUNK_BYTES as u64) < range.total
                {
                    self.append(&buffer)?;
                    buffer.clear();
                    progress(self.progress());
                }
            }
        }
        if transferred != range.length {
            return Err(Error::Network);
        }
        if !buffer.is_empty() {
            self.append(&buffer)?;
            progress(self.progress());
        }
        if !self.progress().complete() {
            return Err(Error::Incomplete);
        }
        Ok(())
    }
    pub fn reader(&self) -> Result<ArchiveReader<'_>> {
        if !self.progress().complete() {
            return Err(Error::Incomplete);
        }
        Ok(ArchiveReader {
            spool: self,
            index: 0,
            offset: 0,
            buffer: Vec::new(),
        })
    }
    pub fn length(&self) -> Result<u64> {
        if self.progress().complete() {
            Ok(self.state.downloaded)
        } else {
            Err(Error::Incomplete)
        }
    }
}

struct RangeInfo {
    total: u64,
    length: u64,
    etag: Option<String>,
}
fn range_info(
    status: StatusCode,
    headers: &HeaderMap,
    offset: u64,
    existing_total: Option<u64>,
    existing_tag: Option<&str>,
) -> Result<RangeInfo> {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return Err(Error::RateLimited);
    }
    if headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|value| value != "identity")
    {
        return Err(Error::RangeMismatch);
    }
    let content_length = headers
        .get(header::CONTENT_LENGTH)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|text| text.parse::<u64>().ok())
                .ok_or(Error::RangeMismatch)
        })
        .transpose()?;
    let tag = headers
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_etag(value))
        .map(str::to_owned);
    if existing_tag.is_some_and(|old| tag.as_deref() != Some(old)) {
        return Err(Error::RangeMismatch);
    }
    let (start, end, total) = if status == StatusCode::PARTIAL_CONTENT {
        let range = headers
            .get(header::CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("bytes "))
            .ok_or(Error::RangeMismatch)?;
        let (bounds, total) = range.split_once('/').ok_or(Error::RangeMismatch)?;
        let (start, end) = bounds.split_once('-').ok_or(Error::RangeMismatch)?;
        (
            start.parse::<u64>().map_err(|_| Error::RangeMismatch)?,
            end.parse::<u64>().map_err(|_| Error::RangeMismatch)?,
            total.parse::<u64>().map_err(|_| Error::RangeMismatch)?,
        )
    } else if status == StatusCode::OK && offset == 0 {
        let total = content_length.ok_or(Error::RangeMismatch)?;
        (0, total.checked_sub(1).ok_or(Error::RangeMismatch)?, total)
    } else {
        return Err(Error::RangeMismatch);
    };
    if start != offset
        || end < start
        || end.checked_add(1) != Some(total)
        || existing_total.is_some_and(|size| size != total)
        || total < 64
        || total > MAX_ARCHIVE_BYTES
    {
        return Err(Error::RangeMismatch);
    }
    let length = total - start;
    if content_length.is_some_and(|size| size != length) {
        return Err(Error::RangeMismatch);
    }
    Ok(RangeInfo {
        total,
        length,
        etag: tag,
    })
}

/// Bounded sequential reader of immutable, ciphertext-hash-verified chunks.
pub struct ArchiveReader<'a> {
    spool: &'a ArchiveSpool,
    index: usize,
    offset: usize,
    buffer: Vec<u8>,
}
impl Read for ArchiveReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.offset == self.buffer.len() {
            let Some(expected) = self.spool.state.chunks.get(self.index) else {
                return Ok(0);
            };
            self.buffer.clear();
            File::open(self.spool.chunk_path(self.index))?
                .take(u64::from(expected.len) + 1)
                .read_to_end(&mut self.buffer)?;
            if self.buffer.len() != expected.len as usize || hash(&self.buffer) != expected.digest {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Ciphertext chunk authentication",
                ));
            }
            self.index += 1;
            self.offset = 0;
        }
        let n = output.len().min(self.buffer.len() - self.offset);
        output[..n].copy_from_slice(&self.buffer[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

/// Local range/spool/restore regression using a synthetic upstream-format
/// encrypted archive supplied by the proof binary. It never dials a service.
pub fn synthetic_restore_self_test(
    directory: &Path,
    prefix: &str,
    owner: Aci,
    root: &[u8; 32],
    archive: &[u8],
) -> Result<()> {
    use crate::{
        history_store::HistoryStore,
        restore::{RestoreOutcome, VerifiedArchive, import_downloaded},
    };
    let key = [0x38; 32];
    assert!(archive.len() > CHUNK_BYTES && archive.len() < CHUNK_BYTES * 2);
    let total = archive.len() as u64;
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_LENGTH, total.to_string().parse().unwrap());
    let mut spool = ArchiveSpool::open(directory, prefix, owner, &key)?;
    spool.set_pointer(ArchivePointer {
        cdn: 3,
        key: Zeroizing::new("opaque-fixture-cdn-key".into()),
    })?;
    spool.accept_response(StatusCode::OK, &headers)?;
    spool.append(&archive[..CHUNK_BYTES])?;
    drop(spool);
    let mut spool = ArchiveSpool::open(directory, prefix, owner, &key)?;
    assert_eq!(spool.progress().downloaded, CHUNK_BYTES as u64);
    assert!(matches!(
        spool.accept_response(StatusCode::OK, &headers),
        Err(Error::RangeMismatch)
    ));
    assert!(matches!(
        spool.accept_response(StatusCode::RANGE_NOT_SATISFIABLE, &headers),
        Err(Error::RangeMismatch)
    ));
    let remaining = (total - CHUNK_BYTES as u64).to_string();
    let mut range = HeaderMap::new();
    range.insert(header::CONTENT_LENGTH, remaining.parse().unwrap());
    range.insert(
        header::CONTENT_RANGE,
        format!("bytes {}-{}/{}", CHUNK_BYTES, total - 1, total)
            .parse()
            .unwrap(),
    );
    // Resume without an ETag, as permitted by the immutable archive pointer;
    // end-to-end HMAC and length checks still precede import.
    spool.accept_response(StatusCode::PARTIAL_CONTENT, &range)?;
    spool.append(&archive[CHUNK_BYTES..])?;
    assert!(spool.progress().complete());
    println!(
        "PASS interrupted ciphertext download resumes exact 206 range without ETag and rejects ignored range/416"
    );
    let path = spool.chunk_path(1);
    let mut corrupt = fs::read(&path).map_err(|_| Error::Storage)?;
    corrupt[0] ^= 1;
    storage(fs::write(&path, corrupt))?;
    assert!(matches!(
        VerifiedArchive::verify(&spool, root, owner, &|| false),
        Err(Error::Authentication)
    ));
    spool.restart_download()?;
    assert_eq!(spool.progress().downloaded, 0);
    assert!(!path.exists());
    spool.accept_response(StatusCode::OK, &headers)?;
    spool.append(&archive[..CHUNK_BYTES])?;
    spool.append(&archive[CHUNK_BYTES..])?;
    println!(
        "PASS authenticated complete spool can explicitly restart after ciphertext corruption, with no history deletion"
    );
    let mut store =
        HistoryStore::create(directory, prefix, owner, &key).map_err(|_| Error::Storage)?;
    let mut contacts = 0;
    let result = import_downloaded(
        &mut spool,
        &mut store,
        root,
        owner,
        &|| false,
        |_| {},
        |_| {
            contacts += 1;
            Ok(())
        },
    )?;
    assert!(matches!(
        result,
        RestoreOutcome::Restored {
            rows: 2,
            partial: true
        }
    ));
    assert_eq!(contacts, 1);
    assert!(spool.progress().imported && spool.progress().partial);
    drop(store);
    drop(spool);
    let store = HistoryStore::open(directory, prefix, owner, &key).map_err(|_| Error::Storage)?;
    let spool = ArchiveSpool::open(directory, prefix, owner, &key)?;
    let peers = store.recent_peers(8).map_err(|_| Error::Storage)?;
    assert_eq!(peers.len(), 1);
    let rows = store
        .recent(peers[0].peer, None, 8)
        .map_err(|_| Error::Storage)?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].body(), "Who said that?");
    assert_eq!(rows[1].body(), "He's no good to me dead");
    assert!(spool.progress().imported);
    println!(
        "PASS real streaming HMAC/CBC/gzip protobuf projection imported two historical chats into durable paged store and reopened them"
    );
    for entry in storage(fs::read_dir(directory))? {
        let entry = storage(entry)?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(&format!("{prefix}.")))
        {
            storage(fs::remove_file(entry.path()))?;
        }
    }
    storage(File::open(directory).and_then(|dir| dir.sync_all()))?;
    Ok(())
}
