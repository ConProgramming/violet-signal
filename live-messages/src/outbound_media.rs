// SPDX-License-Identifier: AGPL-3.0-only
//! Durable encrypted attachment jobs. A transit upload acknowledgement
//! atomically promotes to the normal direct or deferred GroupV2 send path.
use super::*;
use aes::Aes256;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use ring::hmac;

pub const MAX_OUTBOUND_MEDIA_BYTES: usize = 4 * 1024 * 1024;
const MAX_PENDING: usize = 4;
const MAX_PENDING_DISK: u64 = 20 * 1024 * 1024;
const UPLOAD_DOMAIN: &str = "violet signal outbound attachment v1";

#[derive(Serialize, Deserialize)]
struct UploadBlob {
    queue: u64,
    message: u64,
    digest: [u8; 32],
    ciphertext: SecretBytes,
}

pub struct MediaUpload {
    pub id: u64,
    pub ciphertext: Zeroizing<Vec<u8>>,
    pub group: Option<GroupFetchJob>,
}

pub fn valid_outbound_metadata(name: &str, mime: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 240
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
        && mime.len() <= 96
        && !mime.eq_ignore_ascii_case("text/x-signal-plain")
        && mime.split_once('/').is_some_and(|(kind, subtype)| {
            !kind.is_empty() && !subtype.is_empty() && !subtype.contains('/')
        })
        && mime
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'-' | b'.' | b'_'))
}

/// Signal pads attachments into logarithmic size buckets before CBC/PKCS#7.
/// Keeping the original size in the authenticated pointer allows receivers to
/// discard these zero bytes. The 541-byte minimum and 5% buckets match the
/// transit padding used by the public Signal client.
fn padding_size(size: usize) -> usize {
    // Calculate using log quotient (not integer division), and protect against
    // floating point rounding at an exact bucket boundary.
    let bucket = (1.05f64.powf(((size as f64).ln() / 1.05f64.ln()).ceil())).floor() as usize;
    bucket.max(size).max(541)
}

fn encrypt_attachment(
    name: &str,
    mime: &str,
    data: &[u8],
) -> Result<(wire::AttachmentPointer, Zeroizing<Vec<u8>>)> {
    if data.is_empty()
        || data.len() > MAX_OUTBOUND_MEDIA_BYTES
        || !valid_outbound_metadata(name, mime)
    {
        return Err(Error::Invalid);
    }
    let mut rng = rng()?;
    let mut key = Zeroizing::new([0u8; 64]);
    let mut iv = [0u8; 16];
    rng.fill_bytes(&mut *key);
    rng.fill_bytes(&mut iv);
    let mut padded = Zeroizing::new(data.to_vec());
    padded.resize(padding_size(data.len()), 0);
    let cipher =
        cbc::Encryptor::<Aes256>::new_from_slices(&key[..32], &iv).map_err(|_| Error::Invalid)?;
    let mut encrypted = Zeroizing::new(iv.to_vec());
    encrypted.extend_from_slice(&cipher.encrypt_padded_vec::<Pkcs7>(&padded));
    let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key[32..]), &encrypted);
    encrypted.extend_from_slice(mac.as_ref());
    let pointer = wire::AttachmentPointer {
        content_type: Some(mime.to_ascii_lowercase()),
        file_name: Some(name.to_owned()),
        size: Some(data.len() as u32),
        key: Some(key.to_vec()),
        digest: Some(hex_sha(&encrypted).to_vec()),
        ..Default::default()
    };
    Ok((pointer, encrypted))
}

fn pending_pointer(job: &Queued) -> Result<(wire::Content, wire::AttachmentPointer)> {
    if job.kind != QueueKind::MediaUpload {
        return Err(Error::State);
    }
    let content = wire::Content::decode(wire::unpad(&job.payload.0).ok_or(Error::State)?)
        .map_err(|_| Error::Storage)?;
    let data = content.data.as_ref().ok_or(Error::Storage)?;
    if data.attachments.len() != 1 {
        return Err(Error::Storage);
    }
    let pointer = wire::AttachmentPointer::decode(data.attachments[0].as_slice())
        .map_err(|_| Error::Storage)?;
    if pointer.cdn_key.is_some()
        || pointer.cdn_id.is_some()
        || pointer.key.as_ref().is_none_or(|key| key.len() != 64)
        || pointer
            .digest
            .as_ref()
            .is_none_or(|digest| digest.len() != 32)
        || pointer
            .size
            .is_none_or(|size| size == 0 || size as usize > MAX_OUTBOUND_MEDIA_BYTES)
    {
        return Err(Error::Storage);
    }
    Ok((content, pointer))
}

impl MessageStore {
    fn upload_path(&self, id: u64) -> Result<PathBuf> {
        self.media_path(&format!("outbound.{id}"))
    }
    fn upload_vault(&self, id: u64) -> Result<Vault<'_>> {
        Ok(Vault::new(
            self.upload_path(id)?,
            self.media_path(&format!("outbound.{id}.new"))?,
            UPLOAD_DOMAIN,
            &self.key,
        ))
    }
    fn upload_blob(&self, job: &Queued, pointer: &wire::AttachmentPointer) -> Result<UploadBlob> {
        let (_, blob) = self
            .upload_vault(job.id)?
            .load::<UploadBlob>()
            .map_err(|_| Error::Storage)?
            .ok_or(Error::Storage)?;
        if blob.queue != job.id
            || Some(blob.message) != job.message
            || pointer.digest.as_deref() != Some(blob.digest.as_slice())
            || blob.digest != hex_sha(&blob.ciphertext.0)
        {
            return Err(Error::Storage);
        }
        Ok(blob)
    }
    fn remove_upload_blob(&self, id: u64) -> Result<()> {
        for path in [
            self.upload_path(id)?,
            self.media_path(&format!("outbound.{id}.new"))?,
        ] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        File::open(self.paths.active.parent().ok_or(Error::Storage)?)?.sync_all()?;
        Ok(())
    }

    /// Delete only orphaned/completed upload files and turn an interrupted
    /// upload into an explicit retry after a restart. No recipient send occurs
    /// while a queue entry is in its upload state.
    pub fn pause_interrupted_media_uploads(&self) -> Result<bool> {
        let (seq, mut state) = self.load()?;
        let interrupted = state
            .outbox
            .iter()
            .filter(|job| job.kind == QueueKind::MediaUpload && job.state == Delivery::Ready)
            .map(|job| job.id)
            .collect::<Vec<_>>();
        for id in &interrupted {
            state.set_state(*id, Delivery::Paused)?;
        }
        if interrupted.is_empty() {
            return Ok(false);
        }
        self.commit(seq, &state)?;
        Ok(true)
    }

    pub(super) fn recover_outbound_uploads(&self) -> Result<()> {
        self.pause_interrupted_media_uploads()?;
        let (_, state) = self.load()?;
        let live: BTreeSet<_> = state
            .outbox
            .iter()
            .filter(|job| job.kind == QueueKind::MediaUpload)
            .map(|job| job.id)
            .collect();
        let prefix = self.media_path("outbound.")?;
        let stem = prefix
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::Storage)?;
        let parent = prefix.parent().ok_or(Error::Storage)?;
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(rest) = name.to_str().and_then(|name| name.strip_prefix(stem)) else {
                continue;
            };
            let id = rest
                .strip_suffix(".new")
                .unwrap_or(rest)
                .parse::<u64>()
                .ok();
            if id.is_some_and(|id| !live.contains(&id)) {
                fs::remove_file(entry.path())?;
            }
        }
        File::open(parent)?.sync_all()?;
        Ok(())
    }

    fn prepare_outbound_attachment(
        &self,
        state: &Journal,
        name: &str,
        mime: &str,
        bytes: &[u8],
    ) -> Result<(wire::AttachmentPointer, Zeroizing<Vec<u8>>)> {
        let pending = state
            .outbox
            .iter()
            .filter(|job| job.kind == QueueKind::MediaUpload)
            .count();
        if pending >= MAX_PENDING {
            return Err(Error::Capacity);
        }
        let (pointer, encrypted) = encrypt_attachment(name, mime, bytes)?;
        let mut used = 0u64;
        for job in state
            .outbox
            .iter()
            .filter(|job| job.kind == QueueKind::MediaUpload)
        {
            used = used
                .checked_add(fs::metadata(self.upload_path(job.id)?)?.len())
                .ok_or(Error::Capacity)?;
        }
        if used.saturating_add(encrypted.len() as u64 + 512) > MAX_PENDING_DISK {
            return Err(Error::Capacity);
        }
        Ok((pointer, encrypted))
    }

    fn persist_outbound_attachment(
        &self,
        seq: u64,
        state: &mut Journal,
        target: ServiceId,
        message: u64,
        timestamp: u64,
        data: wire::DataMessage,
        encrypted: &[u8],
    ) -> Result<u64> {
        let id = state.add_queue(
            target,
            timestamp,
            QueueKind::MediaUpload,
            wire::Content {
                data: Some(data),
                ..Default::default()
            },
            Some(message),
        )?;
        // The journal must never refer to an uncommitted file. An orphan after
        // a failed journal commit is removed at reopen, but an uncertain commit
        // keeps the file so that its authenticated job can be recovered.
        self.remove_upload_blob(id)?;
        let blob = UploadBlob {
            queue: id,
            message,
            digest: hex_sha(encrypted),
            ciphertext: SecretBytes(encrypted.to_vec()),
        };
        self.upload_vault(id)?
            .commit(0, &blob, &mut rng()?)
            .map_err(|_| Error::Storage)?;
        self.commit(seq, state)?;
        Ok(id)
    }

    pub fn queue_attachment(
        &mut self,
        target: ServiceId,
        caption: &str,
        name: &str,
        mime: &str,
        bytes: &[u8],
        requested: Timestamp,
    ) -> Result<u64> {
        if target.raw_uuid().is_nil() || caption.len() > MAX_INLINE_TEXT_BYTES {
            return Err(Error::Invalid);
        }
        let (seq, mut state) = self.load()?;
        if state.messages.len() >= MAX_RECORDS {
            return Err(Error::Capacity);
        }
        if state
            .contacts
            .get(&target.service_id_string())
            .is_some_and(|c| c.expire_timer.unwrap_or_default() > 0)
        {
            return Err(Error::Unsupported);
        }
        let (pointer, encrypted) = self.prepare_outbound_attachment(&state, name, mime, bytes)?;
        let timestamp = state.timestamp(requested)?;
        let message = state.id()?;
        let data = wire::DataMessage {
            body: (!caption.trim().is_empty()).then(|| caption.to_owned()),
            attachments: vec![pointer.encode_to_vec()],
            timestamp: Some(timestamp),
            profile_key: Some(self.account.profile.to_vec()),
            required_protocol_version: Some(0),
            expire_timer: Some(0),
            expire_timer_version: Some(1),
            ..Default::default()
        };
        state.contact_for(target)?;
        state.messages.push(Message {
            id: message,
            peer: target.service_id_string(),
            sender: self.account.aci.service_id_string(),
            sender_device: self.account.device.into(),
            outgoing: true,
            timestamp,
            body: caption.to_owned(),
            state: Delivery::Pending,
            deleted: false,
        });
        self.persist_outbound_attachment(
            seq, &mut state, target, message, timestamp, data, &encrypted,
        )
    }

    pub fn queue_group_attachment(
        &mut self,
        conversation: u64,
        caption: &str,
        name: &str,
        mime: &str,
        bytes: &[u8],
        requested: Timestamp,
    ) -> Result<u64> {
        if caption.len() > MAX_INLINE_TEXT_BYTES {
            return Err(Error::Invalid);
        }
        let (seq, mut state) = self.load()?;
        let timestamp = state.timestamp(requested)?;
        let (message, mut data) = groups::queue_media_row(
            &mut state,
            conversation,
            self.account.aci,
            self.account.device,
            timestamp,
            caption,
            &self.account.profile[..],
        )?;
        let (pointer, encrypted) = self.prepare_outbound_attachment(&state, name, mime, bytes)?;
        data.attachments = vec![pointer.encode_to_vec()];
        // The placeholder own ACI cannot leave MediaUpload as a recipient;
        // the verified group context controls deferred fanout after CDN ACK.
        self.persist_outbound_attachment(
            seq,
            &mut state,
            self.account.aci,
            message,
            timestamp,
            data,
            &encrypted,
        )
    }

    /// Persist the upload's in-progress state before returning its encrypted
    /// bytes. Ready is reserved for this stage until the network confirms it.
    pub fn begin_media_upload(&mut self) -> Result<Option<MediaUpload>> {
        let (seq, mut state) = self.load()?;
        let Some(job) = state
            .outbox
            .iter()
            .find(|job| job.kind == QueueKind::MediaUpload && job.state == Delivery::Pending)
        else {
            return Ok(None);
        };
        let (_, pointer) = pending_pointer(job)?;
        let blob = self.upload_blob(job, &pointer)?;
        let group = groups::media_upload_fetch(&state, job)?;
        let id = job.id;
        state.set_state(id, Delivery::Ready)?;
        self.commit(seq, &state)?;
        Ok(Some(MediaUpload {
            id,
            ciphertext: Zeroizing::new(blob.ciphertext.0.clone()),
            group,
        }))
    }

    /// Cancel a file that has not started uploading or is awaiting explicit
    /// retry. Once an acknowledged pointer becomes a regular send, this
    /// operation cannot remove it or interfere with the recipient ratchet.
    pub fn discard_media_upload(&mut self, attachment: AttachmentId) -> Result<()> {
        if attachment.index != 0 {
            return Err(Error::State);
        }
        let (seq, mut state) = self.load()?;
        let at = state
            .outbox
            .iter()
            .position(|job| {
                job.kind == QueueKind::MediaUpload && job.message == Some(attachment.message)
            })
            .ok_or(Error::State)?;
        let job = &state.outbox[at];
        if !matches!(
            job.state,
            Delivery::Pending | Delivery::Paused | Delivery::Failed
        ) {
            return Err(Error::State);
        }
        let id = job.id;
        state.outbox.remove(at);
        state
            .messages
            .retain(|message| message.id != attachment.message);
        self.commit(seq, &state)?;
        let _ = self.remove_upload_blob(id);
        Ok(())
    }

    pub fn fail_media_upload(&mut self, id: u64) -> Result<()> {
        let (seq, mut state) = self.load()?;
        let job = state
            .outbox
            .iter()
            .find(|job| job.id == id)
            .ok_or(Error::State)?;
        if job.kind != QueueKind::MediaUpload || job.state != Delivery::Ready {
            return Err(Error::State);
        }
        state.set_state(id, Delivery::Failed)?;
        self.commit(seq, &state)
    }

    /// Once the CDN acknowledged the exact ciphertext, replace the internal
    /// upload job with a normal direct/Note-to-Self outbox entry or an existing
    /// deferred group send. The pointer and next stage commit together.
    pub fn finish_media_upload(
        &mut self,
        id: u64,
        cdn: u32,
        key: &str,
        timestamp: Timestamp,
    ) -> Result<()> {
        let (seq, mut state) = self.load()?;
        let at = state
            .outbox
            .iter()
            .position(|job| job.id == id)
            .ok_or(Error::State)?;
        let job = &state.outbox[at];
        if job.state != Delivery::Ready || cdn != 3 {
            return Err(Error::State);
        }
        if key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            || timestamp.epoch_millis() == 0
        {
            return Err(Error::Invalid);
        }
        let (mut content, mut pointer) = pending_pointer(job)?;
        let blob = self.upload_blob(job, &pointer)?;
        pointer.cdn_number = Some(cdn);
        pointer.cdn_key = Some(key.to_owned());
        pointer.upload_timestamp = Some(timestamp.epoch_millis());
        attachments::validate_pointer(&pointer, MAX_OUTBOUND_MEDIA_BYTES)?;
        let mut data = content.data.take().ok_or(Error::Storage)?;
        data.attachments = vec![pointer.encode_to_vec()];
        let message = job.message.ok_or(Error::State)?;
        let target = service(&job.target)?;
        let stamp = job.timestamp;
        if !groups::stage_uploaded_media(&mut state, at, &data)? {
            let sent = sent_content(target, stamp, data.clone());
            state
                .raw_content
                .insert(message, SecretBytes(sent.encode_to_vec()));
            let (kind, payload) = if target == self.account.aci {
                (QueueKind::Sync, sent)
            } else {
                content.data = Some(data);
                (QueueKind::Text, content)
            };
            let job = &mut state.outbox[at];
            job.kind = kind;
            job.payload = SecretBytes(wire::padded(&payload));
            state.set_state(id, Delivery::Pending)?;
        }
        self.commit(seq, &state)?;
        // A committed normal outbox contains the complete pointer. Any orphan
        // blob after a cleanup error is harmless and removed at reopen.
        // Keep the sender's own copy encrypted in the standard media cache if
        // space permits. A cache failure leaves the verified remote pointer
        // available for a normal explicit download and cannot undo the queue.
        let _ = self.remove_upload_blob(id);
        let _ = self.apply_attachment_blob(AttachmentId { message, index: 0 }, &blob.ciphertext.0);
        Ok(())
    }

    pub(super) fn outbound_attachment_views_for(
        &self,
        state: &Journal,
    ) -> Result<Vec<AttachmentView>> {
        let mut views = Vec::new();
        for job in state
            .outbox
            .iter()
            .filter(|job| job.kind == QueueKind::MediaUpload)
        {
            let (_, pointer) = pending_pointer(job)?;
            let mime = attachments::mime(&pointer);
            let kind = attachments::kind(&mime);
            views.push(AttachmentView {
                id: AttachmentId {
                    message: job.message.ok_or(Error::Storage)?,
                    index: 0,
                },
                kind,
                name: attachments::label(&pointer, kind),
                mime,
                size: pointer.size,
                state: match job.state {
                    Delivery::Pending => AttachmentState::OutboundQueued,
                    Delivery::Ready => AttachmentState::Uploading,
                    _ => AttachmentState::UploadFailed,
                },
            });
        }
        Ok(views)
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    #[test]
    fn encryption_roundtrips_and_rejects_tampering() {
        let clear = b"private synthetic attachment";
        let (mut pointer, mut encrypted) =
            encrypt_attachment("fixture.txt", "text/plain", clear).unwrap();
        assert!(encrypted.len() > 541);
        pointer.cdn_number = Some(3);
        pointer.cdn_key = Some("fixture-key".into());
        assert_eq!(
            &*attachments::decrypt(
                &pointer,
                &encrypted,
                MAX_OUTBOUND_MEDIA_BYTES,
                6 * 1024 * 1024
            )
            .unwrap(),
            clear
        );
        encrypted[17] ^= 1;
        assert_eq!(
            attachments::decrypt(
                &pointer,
                &encrypted,
                MAX_OUTBOUND_MEDIA_BYTES,
                6 * 1024 * 1024
            )
            .unwrap_err(),
            Error::Decryption
        );
        assert!(encrypt_attachment("../fixture", "text/plain", clear).is_err());
        assert!(encrypt_attachment("fixture", "text/x-signal-plain", clear).is_err());
        assert!(encrypt_attachment("fixture", "text/plain", &[]).is_err());
    }
}
