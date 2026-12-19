// SPDX-License-Identifier: AGPL-3.0-only
//! Authenticated Signal attachment pointers and app-private encrypted sidecars.
//! The original message journal layout is unchanged; pointer provenance is the
//! authenticated Content already committed alongside a visible message.
use super::*;
use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use ring::hmac;

const MAX_MEDIA_BYTES: usize = 4 * 1024 * 1024;
const MAX_LONG_TEXT_BYTES: usize = 128 * 1024;
const MAX_CDN_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_MEDIA_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ATTACHMENTS: usize = 32;
const MAX_MEDIA_JOBS: usize = 512;
const INDEX_DOMAIN: &str = "violet signal attachment index v1";
const FILE_DOMAIN: &str = "violet signal protected attachment v1";
const LONG_TEXT_MIME: &str = "text/x-signal-plain";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AttachmentId {
    pub message: u64,
    pub index: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachmentKind {
    LongText,
    Image,
    Text,
    Audio,
    Video,
    Document,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachmentState {
    Remote,
    Queued,
    Downloaded,
    Failed,
    Unavailable,
    OutboundQueued,
    Uploading,
    UploadFailed,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentView {
    pub id: AttachmentId,
    pub kind: AttachmentKind,
    pub name: String,
    pub mime: String,
    pub size: Option<u32>,
    pub state: AttachmentState,
}
impl Drop for AttachmentView {
    fn drop(&mut self) {
        self.name.zeroize();
        self.mime.zeroize();
    }
}
#[derive(Clone)]
pub struct AttachmentJob {
    pub id: AttachmentId,
    pub cdn_number: u32,
    pub cdn_key: Option<String>,
    pub cdn_id: Option<u64>,
}
impl Drop for AttachmentJob {
    fn drop(&mut self) {
        self.cdn_key.zeroize();
    }
}
pub struct AttachmentData {
    pub view: AttachmentView,
    pub bytes: Zeroizing<Vec<u8>>,
}
#[derive(Default, Serialize, Deserialize)]
struct MediaIndex {
    queued: BTreeSet<AttachmentId>,
    failed: BTreeSet<AttachmentId>,
}
#[derive(Serialize, Deserialize)]
struct MediaRecord {
    id: AttachmentId,
    digest: [u8; 32],
    data: SecretBytes,
}

pub(crate) fn validate_pointer(pointer: &wire::AttachmentPointer, max: usize) -> Result<()> {
    if pointer.key.as_ref().is_none_or(|k| k.len() != 64)
        || pointer.digest.as_ref().is_none_or(|d| d.len() != 32)
        || pointer.size.is_none_or(|size| size as usize > max)
        || !matches!(pointer.cdn_number.unwrap_or_default(), 0 | 2 | 3)
        || pointer.cdn_key.is_some() == pointer.cdn_id.is_some()
        || pointer.cdn_key.as_ref().is_some_and(|key| {
            key.is_empty()
                || key.len() > 512
                || key == "."
                || key == ".."
                || key.chars().any(char::is_control)
        })
        || pointer.cdn_id == Some(0)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
/// Signal's regular transit attachment encryption: SHA-256 and HMAC over the
/// complete IV/ciphertext before CBC/PKCS#7, with the authenticated cleartext
/// length used to remove the service's additional privacy padding.
pub(crate) fn decrypt(
    pointer: &wire::AttachmentPointer,
    encrypted: &[u8],
    max_plain: usize,
    max_encrypted: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    validate_pointer(pointer, max_plain)?;
    if encrypted.len() < 64 || encrypted.len() > max_encrypted || (encrypted.len() - 48) % 16 != 0 {
        return Err(Error::Invalid);
    }
    let key = pointer.key.as_deref().ok_or(Error::Invalid)?;
    let expected = pointer.digest.as_deref().ok_or(Error::Invalid)?;
    if digest::digest(&SHA256, encrypted).as_ref() != expected {
        return Err(Error::Decryption);
    }
    let mac_start = encrypted.len() - 32;
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, &key[32..]),
        &encrypted[..mac_start],
        &encrypted[mac_start..],
    )
    .map_err(|_| Error::Decryption)?;
    let mut plaintext = Zeroizing::new(encrypted[16..mac_start].to_vec());
    let cipher = cbc::Decryptor::<Aes256>::new_from_slices(&key[..32], &encrypted[..16])
        .map_err(|_| Error::Decryption)?;
    let unpadded = cipher
        .decrypt_padded::<Pkcs7>(&mut plaintext)
        .map_err(|_| Error::Decryption)?;
    let size = pointer.size.ok_or(Error::Invalid)? as usize;
    if size > unpadded.len() {
        return Err(Error::Invalid);
    }
    let output = Zeroizing::new(unpadded[..size].to_vec());
    Ok(output)
}
pub(super) fn mime(pointer: &wire::AttachmentPointer) -> String {
    let value = pointer
        .content_type
        .as_deref()
        .unwrap_or("application/octet-stream")
        .split(';')
        .next()
        .unwrap_or_default()
        .trim();
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'-' | b'.' | b'_'))
    {
        "application/octet-stream".into()
    } else {
        value.to_ascii_lowercase()
    }
}
pub(super) fn kind(mime: &str) -> AttachmentKind {
    if mime == LONG_TEXT_MIME {
        AttachmentKind::LongText
    } else if mime.starts_with("image/") {
        AttachmentKind::Image
    } else if mime.starts_with("text/") {
        AttachmentKind::Text
    } else if mime.starts_with("audio/") {
        AttachmentKind::Audio
    } else if mime.starts_with("video/") {
        AttachmentKind::Video
    } else {
        AttachmentKind::Document
    }
}
pub(super) fn label(pointer: &wire::AttachmentPointer, kind: AttachmentKind) -> String {
    if kind == AttachmentKind::LongText {
        return "Full message".into();
    }
    if let Some(name) = pointer.file_name.as_deref() {
        let name = name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(100)
            .collect::<String>();
        if !name.trim().is_empty() {
            return name;
        }
    }
    match kind {
        AttachmentKind::LongText => "Full message",
        AttachmentKind::Image => "Photo",
        AttachmentKind::Text => "Text file",
        AttachmentKind::Audio => "Audio",
        AttachmentKind::Video => "Video",
        AttachmentKind::Document => "Attachment",
    }
    .into()
}
fn max_plain(kind: AttachmentKind) -> usize {
    if kind == AttachmentKind::LongText {
        MAX_LONG_TEXT_BYTES
    } else {
        MAX_MEDIA_BYTES
    }
}
fn pointers(state: &Journal, message_id: u64) -> Result<Vec<Vec<u8>>> {
    let Some(message) = state
        .messages
        .iter()
        .find(|m| m.id == message_id && !m.deleted)
    else {
        return Ok(Vec::new());
    };
    let Some(raw) = state.raw_content.get(&message.id) else {
        return Ok(Vec::new());
    };
    let content = wire::Content::decode(raw.0.as_slice()).map_err(|_| Error::Storage)?;
    let data = if message.outgoing {
        content
            .sync
            .and_then(|s| s.sent)
            .and_then(|sent| sent.message)
    } else {
        content.data
    };
    let Some(data) = data else {
        return Ok(Vec::new());
    };
    // Group media is only stored against a row after fresh authenticated
    // membership. Reject mismatched contexts, view-once and timed content.
    if (data.group.is_some() && !groups::attachment_matches_group(state, message, &data)?)
        || data.view_once == Some(true)
        || data.expire_timer.unwrap_or_default() > 0
    {
        return Ok(Vec::new());
    }
    Ok(data.attachments)
}
fn pointer(state: &Journal, id: AttachmentId) -> Result<wire::AttachmentPointer> {
    if id.index as usize >= MAX_ATTACHMENTS {
        return Err(Error::State);
    }
    let bytes = pointers(state, id.message)?;
    let bytes = bytes.get(id.index as usize).ok_or(Error::State)?;
    wire::AttachmentPointer::decode(bytes.as_slice()).map_err(|_| Error::Invalid)
}
impl MessageStore {
    pub(super) fn media_path(&self, suffix: &str) -> Result<PathBuf> {
        let stem = self
            .paths
            .active
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".messages"))
            .ok_or(Error::Storage)?;
        Ok(self.paths.active.with_file_name(format!("{stem}.{suffix}")))
    }
    fn media_index_vault(&self) -> Result<Vault<'_>> {
        Ok(Vault::new(
            self.media_path("media-index")?,
            self.media_path("media-index.new")?,
            INDEX_DOMAIN,
            &self.key,
        ))
    }
    fn media_index(&self) -> Result<(u64, MediaIndex)> {
        Ok(self
            .media_index_vault()?
            .load::<MediaIndex>()
            .map_err(|_| Error::Storage)?
            .unwrap_or_default())
    }
    fn commit_media_index(&self, seq: u64, index: &MediaIndex) -> Result<()> {
        self.media_index_vault()?
            .commit(seq, index, &mut rng()?)
            .map_err(|_| Error::Storage)?;
        Ok(())
    }
    fn blob_path(&self, id: AttachmentId) -> Result<PathBuf> {
        self.media_path(&format!("media.{}.{}", id.message, id.index))
    }
    fn blob_key(
        &self,
        id: AttachmentId,
        pointer: &wire::AttachmentPointer,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let digest = pointer.digest.as_deref().ok_or(Error::Invalid)?;
        let mut context = b"violet signal attachment file key v1".to_vec();
        context.extend_from_slice(&id.message.to_le_bytes());
        context.extend_from_slice(&id.index.to_le_bytes());
        context.extend_from_slice(digest);
        let key = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &*self.key), &context);
        Ok(Zeroizing::new(
            key.as_ref().try_into().expect("HMAC SHA256 width"),
        ))
    }
    fn blob_vault<'a>(&self, id: AttachmentId, key: &'a [u8; 32]) -> Result<Vault<'a>> {
        Ok(Vault::new(
            self.blob_path(id)?,
            self.media_path(&format!("media.{}.{}.new", id.message, id.index))?,
            FILE_DOMAIN,
            key,
        ))
    }
    fn view_pointer(
        &self,
        id: AttachmentId,
        raw: &[u8],
        media: &MediaIndex,
    ) -> Result<AttachmentView> {
        let Ok(pointer) = wire::AttachmentPointer::decode(raw) else {
            return Ok(AttachmentView {
                id,
                kind: AttachmentKind::Document,
                name: "Attachment".into(),
                mime: "application/octet-stream".into(),
                size: None,
                state: AttachmentState::Unavailable,
            });
        };
        let mime = mime(&pointer);
        let kind = kind(&mime);
        let state = if validate_pointer(&pointer, max_plain(kind)).is_err() {
            AttachmentState::Unavailable
        } else if self.blob_path(id)?.try_exists()? {
            AttachmentState::Downloaded
        } else if media.failed.contains(&id) {
            AttachmentState::Failed
        } else if media.queued.contains(&id) || kind == AttachmentKind::LongText {
            AttachmentState::Queued
        } else {
            AttachmentState::Remote
        };
        Ok(AttachmentView {
            id,
            kind,
            name: label(&pointer, kind),
            mime,
            size: pointer.size,
            state,
        })
    }
    pub fn attachment_views(&self) -> Result<Vec<AttachmentView>> {
        let (_, state) = self.load()?;
        self.attachment_views_for(&state)
    }
    pub(super) fn attachment_views_for(&self, state: &Journal) -> Result<Vec<AttachmentView>> {
        let (_, media) = self.media_index()?;
        let mut views = Vec::new();
        for message in state
            .messages
            .iter()
            .filter(|m| !m.deleted && state.raw_content.contains_key(&m.id))
        {
            let records = pointers(state, message.id)?;
            for (index, raw) in records.iter().take(MAX_ATTACHMENTS).enumerate() {
                views.push(self.view_pointer(
                    AttachmentId {
                        message: message.id,
                        index: index as u32,
                    },
                    raw,
                    &media,
                )?);
            }
            if records.len() > MAX_ATTACHMENTS {
                views.push(AttachmentView {
                    id: AttachmentId {
                        message: message.id,
                        index: MAX_ATTACHMENTS as u32,
                    },
                    kind: AttachmentKind::Document,
                    name: "Additional attachments retained".into(),
                    mime: "application/octet-stream".into(),
                    size: None,
                    state: AttachmentState::Unavailable,
                });
            }
        }
        views.extend(self.outbound_attachment_views_for(state)?);
        Ok(views)
    }
    pub fn request_attachment(&mut self, id: AttachmentId) -> Result<()> {
        let (_, state) = self.load()?;
        let ptr = pointer(&state, id)?;
        validate_pointer(&ptr, max_plain(kind(&mime(&ptr))))?;
        if self.blob_path(id)?.try_exists()? {
            return Ok(());
        }
        let (seq, mut media) = self.media_index()?;
        if media.queued.len() >= MAX_MEDIA_JOBS && !media.queued.contains(&id) {
            return Err(Error::Capacity);
        }
        media.failed.remove(&id);
        media.queued.insert(id);
        self.commit_media_index(seq, &media)
    }
    pub fn pending_attachment_jobs(&self) -> Result<Vec<AttachmentJob>> {
        let (_, state) = self.load()?;
        let views = self.attachment_views_for(&state)?;
        let (_, media) = self.media_index()?;
        // Explicit requests precede automatic full-text restoration to avoid
        // blocking someone's chosen attachment behind old messages.
        let ids = media.queued.iter().copied().chain(
            views
                .iter()
                .filter(|v| {
                    v.kind == AttachmentKind::LongText
                        && v.state == AttachmentState::Queued
                        && !media.queued.contains(&v.id)
                })
                .map(|v| v.id),
        );
        let mut jobs = Vec::new();
        for id in ids {
            if media.failed.contains(&id) || self.blob_path(id)?.try_exists()? {
                continue;
            }
            let Ok(ptr) = pointer(&state, id) else {
                continue;
            };
            if validate_pointer(&ptr, max_plain(kind(&mime(&ptr)))).is_err() {
                continue;
            }
            jobs.push(AttachmentJob {
                id,
                cdn_number: ptr.cdn_number.unwrap_or_default(),
                cdn_key: ptr.cdn_key,
                cdn_id: ptr.cdn_id,
            });
            if jobs.len() >= 16 {
                break;
            }
        }
        Ok(jobs)
    }
    pub fn mark_attachment_failed(&mut self, id: AttachmentId) -> Result<()> {
        let (_, state) = self.load()?;
        if pointer(&state, id).is_err() {
            return Ok(());
        }
        let (seq, mut media) = self.media_index()?;
        media.queued.remove(&id);
        if media.failed.len() >= MAX_MEDIA_JOBS && !media.failed.contains(&id) {
            return Err(Error::Capacity);
        }
        media.failed.insert(id);
        self.commit_media_index(seq, &media)
    }
    /// Authenticate all bytes before any decrypted attachment is persisted. The
    /// pointer is loaded only from a previously authenticated message record.
    pub fn apply_attachment_blob(&mut self, id: AttachmentId, encrypted: &[u8]) -> Result<()> {
        let (_, state) = self.load()?;
        let ptr = pointer(&state, id)?;
        let attachment_kind = kind(&mime(&ptr));
        let plaintext = decrypt(&ptr, encrypted, max_plain(attachment_kind), MAX_CDN_BYTES)?;
        if attachment_kind == AttachmentKind::LongText && core::str::from_utf8(&plaintext).is_err()
        {
            return Err(Error::Invalid);
        }
        let key = self.blob_key(id, &ptr)?;
        let vault = self.blob_vault(id, &key)?;
        let digest = ptr
            .digest
            .as_deref()
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        if let Some((_, record)) = vault.load::<MediaRecord>().map_err(|_| Error::Storage)? {
            if record.id != id || record.digest != digest || record.data.0 != *plaintext {
                return Err(Error::Storage);
            }
        } else {
            // Count existing committed and staged files under this app's
            // fixed media prefix. Explicitly refuse capacity without eviction.
            let total = self.media_disk_bytes()?;
            if total.saturating_add(plaintext.len() as u64 + 128) > MAX_TOTAL_MEDIA_BYTES {
                return Err(Error::Capacity);
            }
            let record = MediaRecord {
                id,
                digest,
                data: SecretBytes(plaintext.to_vec()),
            };
            vault
                .commit(0, &record, &mut rng()?)
                .map_err(|_| Error::Storage)?;
        }
        // A crash after the authenticated blob commit is safe: job projection
        // treats the blob as downloaded and will never redownload it blindly.
        let (seq, mut media) = self.media_index()?;
        if media.queued.remove(&id) | media.failed.remove(&id) {
            self.commit_media_index(seq, &media)?;
        }
        Ok(())
    }
    pub fn read_attachment(&self, id: AttachmentId) -> Result<AttachmentData> {
        let (_, state) = self.load()?;
        let ptr = pointer(&state, id)?;
        let kind = kind(&mime(&ptr));
        validate_pointer(&ptr, max_plain(kind))?;
        let key = self.blob_key(id, &ptr)?;
        let vault = self.blob_vault(id, &key)?;
        let (_, record) = vault
            .load::<MediaRecord>()
            .map_err(|_| Error::Storage)?
            .ok_or(Error::State)?;
        if record.id != id
            || record.digest.as_slice() != ptr.digest.as_deref().ok_or(Error::Invalid)?
            || record.data.0.len() != ptr.size.ok_or(Error::Invalid)? as usize
        {
            return Err(Error::Storage);
        }
        let (_, media) = self.media_index()?;
        let view = self.view_pointer(id, &ptr.encode_to_vec(), &media)?;
        Ok(AttachmentData {
            view,
            bytes: Zeroizing::new(record.data.0.clone()),
        })
    }
    pub(super) fn purge_deleted_media(&self, state: &Journal) -> Result<()> {
        let deleted: BTreeSet<u64> = state
            .messages
            .iter()
            .filter(|m| m.deleted)
            .map(|m| m.id)
            .collect();
        if deleted.is_empty() {
            return Ok(());
        }
        let prefix = self.media_path("media.")?;
        let name = prefix
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::Storage)?;
        let parent = prefix.parent().ok_or(Error::Storage)?;
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            let file = entry.file_name();
            let Some(rest) = file.to_str().and_then(|file| file.strip_prefix(name)) else {
                continue;
            };
            let Some((message, _)) = rest.split_once('.') else {
                continue;
            };
            if message.parse::<u64>().is_ok_and(|id| deleted.contains(&id)) {
                fs::remove_file(entry.path())?;
            }
        }
        File::open(parent)?.sync_all()?;
        let (seq, mut index) = self.media_index()?;
        let count = index.queued.len() + index.failed.len();
        index.queued.retain(|id| !deleted.contains(&id.message));
        index.failed.retain(|id| !deleted.contains(&id.message));
        if index.queued.len() + index.failed.len() != count {
            self.commit_media_index(seq, &index)?;
        }
        Ok(())
    }
    fn media_disk_bytes(&self) -> Result<u64> {
        let prefix = self.media_path("media.")?;
        let name = prefix
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::Storage)?;
        let mut total = 0u64;
        for entry in fs::read_dir(prefix.parent().ok_or(Error::Storage)?)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|value| value.starts_with(name))
            {
                total = total
                    .checked_add(entry.metadata()?.len())
                    .ok_or(Error::Capacity)?;
            }
        }
        Ok(total)
    }
}
