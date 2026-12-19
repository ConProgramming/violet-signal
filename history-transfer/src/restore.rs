//! Streaming, authenticated direct-text history restore. Ciphertext is fully
//! verified before any parsing; every later pass reads the same committed
//! per-chunk digest. Import batches use the paged store's atomic cursor.
use crate::{
    Error, HistoricalContact, HistoricalText, HistorySummary, KeyMaterial, Result, derive,
    history_store::{HistoryStore, MAX_BATCH_ROWS},
    scan_frames,
    spool::ArchiveSpool,
    transport::{TransferStatus, poll_archive},
};
use aes::cipher::{Block, BlockModeDecrypt, KeyIvInit};
use flate2::bufread::GzDecoder;
use hmac::{Hmac, KeyInit, Mac};
use libsignal_core::Aci;
use sha2::{Digest, Sha256};
use signal_live_link::{LinkedAccount, connect_history_transport};
use std::{
    io::{self, BufReader, Read},
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

const STREAM_FRAMES: usize = 4_000_000;

pub struct VerifiedArchive<'a> {
    spool: &'a ArchiveSpool,
    keys: KeyMaterial,
    digest: [u8; 32],
    length: u64,
    owner: Aci,
}
impl<'a> VerifiedArchive<'a> {
    pub fn verify(
        spool: &'a ArchiveSpool,
        root: &[u8; 32],
        owner: Aci,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Self> {
        let length = spool.length()?;
        if length < 64 || (length - 48) % 16 != 0 {
            return Err(Error::InvalidArchive);
        }
        let keys = derive(root, owner);
        let mut source = spool.reader()?;
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&keys.0.hmac_key)
            .map_err(|_| Error::Authentication)?;
        let mut hash = Sha256::new();
        let mut remaining = length - 32;
        let mut buffer = Zeroizing::new(vec![0u8; 64 * 1024]);
        while remaining > 0 {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            let count = buffer.len().min(remaining as usize);
            source
                .read_exact(&mut buffer[..count])
                .map_err(|_| Error::Authentication)?;
            mac.update(&buffer[..count]);
            hash.update(&buffer[..count]);
            remaining -= count as u64;
        }
        let mut tag = [0u8; 32];
        source
            .read_exact(&mut tag)
            .map_err(|_| Error::Authentication)?;
        if source
            .read(&mut buffer[..1])
            .map_err(|_| Error::Authentication)?
            != 0
        {
            return Err(Error::InvalidArchive);
        }
        mac.verify_slice(&tag).map_err(|_| Error::Authentication)?;
        hash.update(tag);
        Ok(Self {
            spool,
            keys,
            digest: hash.finalize().into(),
            length,
            owner,
        })
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn scan(
        &self,
        cancelled: &impl Fn() -> bool,
        contact: impl FnMut(HistoricalContact) -> Result<()>,
        text: impl FnMut(HistoricalText) -> Result<()>,
    ) -> Result<HistorySummary> {
        // A later parse never trusts new bytes: each chunk is verified against
        // the authenticated spool's recorded hash before it reaches CBC.
        let mut source = self.spool.reader()?;
        let mut iv = [0u8; 16];
        source
            .read_exact(&mut iv)
            .map_err(|_| Error::InvalidArchive)?;
        let cipher =
            cbc::Decryptor::<aes::Aes256>::new((&self.keys.0.aes_key).into(), (&iv).into());
        let reader = CbcReader {
            source,
            cipher,
            remaining: self.length - 48,
            block: [0; 16],
            position: 0,
            end: 0,
            cancelled,
        };
        let mut gzip = GzDecoder::new(BufReader::with_capacity(64 * 1024, reader));
        let parsed = scan_frames(self.owner, &mut gzip, STREAM_FRAMES, contact, text);
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let summary = parsed?;
        // Read through the complete authenticated CBC payload, including
        // Signal's bucketed zero padding after the gzip member and PKCS7.
        let mut tail = gzip.into_inner();
        let mut buffer = Zeroizing::new(vec![0u8; 8192]);
        loop {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            let count = tail.read(&mut buffer).map_err(|_| Error::InvalidArchive)?;
            if count == 0 {
                break;
            }
            if buffer[..count].iter().any(|byte| *byte != 0) {
                return Err(Error::InvalidArchive);
            }
        }
        Ok(summary)
    }
}

type Cipher = cbc::Decryptor<aes::Aes256>;
struct CbcReader<'a, R, F> {
    source: R,
    cipher: Cipher,
    remaining: u64,
    block: [u8; 16],
    position: usize,
    end: usize,
    cancelled: &'a F,
}
impl<R, F> Drop for CbcReader<'_, R, F> {
    fn drop(&mut self) {
        self.block.zeroize();
    }
}
impl<R: Read, F: Fn() -> bool> Read for CbcReader<'_, R, F> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if (self.cancelled)() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "History restore paused",
            ));
        }
        let mut written = 0;
        while written < output.len() {
            if self.position == self.end {
                if self.remaining == 0 {
                    break;
                }
                let mut block = Block::<Cipher>::default();
                self.source.read_exact(&mut block)?;
                self.cipher.decrypt_block(&mut block);
                self.block.copy_from_slice(&block);
                block.as_mut_slice().zeroize();
                self.remaining -= 16;
                self.position = 0;
                self.end = 16;
                if self.remaining == 0 {
                    let padding = self.block[15] as usize;
                    if padding == 0
                        || padding > 16
                        || self.block[16 - padding..]
                            .iter()
                            .any(|value| usize::from(*value) != padding)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Invalid archive padding",
                        ));
                    }
                    self.end = 16 - padding;
                    if self.end == 0 {
                        break;
                    }
                }
            }
            let count = (output.len() - written).min(self.end - self.position);
            output[written..written + count]
                .copy_from_slice(&self.block[self.position..self.position + count]);
            self.position += count;
            written += count;
        }
        Ok(written)
    }
}

#[derive(Clone, Copy)]
pub enum RestoreProgress {
    Waiting,
    Downloading { received: u64, total: Option<u64> },
    Validating,
    Importing { done: u64, total: u64 },
}
#[derive(Clone, Copy)]
pub enum RestoreOutcome {
    NoKey,
    Restored { rows: u64, partial: bool },
    Skipped,
    RelinkRequested,
}

/// Complete direct-text import from a durable downloaded archive. The first
/// structural pass counts and validates every frame before inserting any row.
/// Unsupported message content remains in the retained encrypted archive.
pub fn import_downloaded(
    spool: &mut ArchiveSpool,
    store: &mut HistoryStore,
    root: &[u8; 32],
    owner: Aci,
    cancelled: &impl Fn() -> bool,
    mut progress: impl FnMut(RestoreProgress),
    mut contact: impl FnMut(HistoricalContact) -> Result<()>,
) -> Result<RestoreOutcome> {
    progress(RestoreProgress::Validating);
    let archive = VerifiedArchive::verify(spool, root, owner, cancelled)?;
    let source = archive.digest();
    let summary = archive.scan(cancelled, |_| Ok(()), |_| Ok(()))?;
    let checkpoint = store
        .begin_import(source, summary.text_rows)
        .map_err(|_| Error::Storage)?;
    let mut index = 0u64;
    let mut cursor = checkpoint.next_row;
    let mut batch = Vec::<HistoricalText>::with_capacity(MAX_BATCH_ROWS);
    progress(RestoreProgress::Importing {
        done: cursor,
        total: summary.text_rows,
    });
    if !checkpoint.finished {
        let second = archive.scan(
            cancelled,
            |value| contact(value),
            |value| {
                let row = index;
                index += 1;
                if row < cursor {
                    return Ok(());
                }
                batch.push(value);
                if batch.len() == MAX_BATCH_ROWS {
                    cursor = store
                        .import_batch(source, cursor, &batch)
                        .map_err(|_| Error::Storage)?
                        .next_row;
                    batch.clear();
                    progress(RestoreProgress::Importing {
                        done: cursor,
                        total: summary.text_rows,
                    });
                }
                Ok(())
            },
        )?;
        if second != summary || index != summary.text_rows {
            return Err(Error::InvalidArchive);
        }
        if !batch.is_empty() {
            cursor = store
                .import_batch(source, cursor, &batch)
                .map_err(|_| Error::Storage)?
                .next_row;
        }
        if cursor != summary.text_rows {
            return Err(Error::Storage);
        }
        store.finish_import(source).map_err(|_| Error::Storage)?;
    }
    drop(archive);
    // The full upstream semantic validator and non-text history types are not
    // part of this backend yet. Keep original authenticated ciphertext and
    // protected ephemeral key for a later lossless restore.
    let partial = true;
    spool.mark_imported(partial)?;
    progress(RestoreProgress::Importing {
        done: summary.text_rows,
        total: summary.text_rows,
    });
    Ok(RestoreOutcome::Restored {
        rows: summary.text_rows,
        partial,
    })
}

/// Real owner-linked endpoint, resumable CDN download, and paged import. The
/// app must gate live messaging until this returns an explicit outcome.
pub async fn restore_linked(
    account: &LinkedAccount,
    spool: &mut ArchiveSpool,
    store: &mut HistoryStore,
    cancelled: &impl Fn() -> bool,
    mut progress: impl FnMut(RestoreProgress),
    contact: impl FnMut(HistoricalContact) -> Result<()>,
) -> Result<RestoreOutcome> {
    let Some(root) = account.ephemeral_backup_key() else {
        return Ok(RestoreOutcome::NoKey);
    };
    let owner = Aci::parse_from_service_id_string(account.aci()).ok_or(Error::InvalidArchive)?;
    if spool.progress().skipped {
        return Ok(RestoreOutcome::Skipped);
    }
    if spool.progress().imported {
        return Ok(RestoreOutcome::Restored {
            rows: store.import_progress().map_or(0, |state| state.total_rows),
            partial: spool.progress().partial,
        });
    }
    if !spool.has_pointer() {
        progress(RestoreProgress::Waiting);
        let connection = connect_history_transport(account)
            .await
            .map_err(|_| Error::Network)?;
        let result = loop {
            if cancelled() {
                break Err(Error::Cancelled);
            }
            match poll_archive(&connection).await? {
                TransferStatus::Waiting => {}
                TransferStatus::Ready(pointer) => {
                    spool.set_pointer(pointer)?;
                    break Ok(None);
                }
                TransferStatus::RelinkRequested => break Ok(Some(RestoreOutcome::RelinkRequested)),
                TransferStatus::ContinueWithoutUpload => {
                    spool.mark_skipped()?;
                    break Ok(Some(RestoreOutcome::Skipped));
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(3), connection.disconnect()).await;
        if let Some(outcome) = result? {
            return Ok(outcome);
        }
    }
    if cancelled() {
        return Err(Error::Cancelled);
    }
    if !spool.progress().complete() {
        let start = spool.progress();
        progress(RestoreProgress::Downloading {
            received: start.downloaded,
            total: start.total,
        });
        spool
            .download(account.environment(), |value| {
                progress(RestoreProgress::Downloading {
                    received: value.downloaded,
                    total: value.total,
                })
            })
            .await?;
    }
    if cancelled() {
        return Err(Error::Cancelled);
    }
    import_downloaded(spool, store, root, owner, cancelled, progress, contact)
}
