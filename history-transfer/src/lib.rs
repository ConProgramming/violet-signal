//! Isolated linked-device history proof. The active app does not yet enable it.
use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use flate2::bufread::GzDecoder;
use hmac::{Hmac, KeyInit, Mac};
use libsignal_account_keys::BackupKey;
use libsignal_core::{Aci, Pni, ServiceId};
use prost::Message;
use sha2::Sha256;
use std::{
    collections::{HashMap, HashSet},
    io::Read,
};
use zeroize::{Zeroize, Zeroizing};

// Compile the exact pinned upstream key derivation. The larger upstream
// semantic validator remains a future integration requirement.
#[path = "../../libsignal/rust/message-backup/src/key.rs"]
mod key;

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/signal.backup.rs"));
}
pub mod history_store;
pub mod restore;
pub mod spool;
pub mod transport;

const MAX_ENCRYPTED: usize = 16 * 1024 * 1024;
const MAX_DECOMPRESSED: usize = 64 * 1024 * 1024;
const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_FRAMES: usize = 200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidArchive,
    Authentication,
    Capacity,
    Unsupported,
    Network,
    RateLimited,
    Storage,
    Incomplete,
    RangeMismatch,
    Cancelled,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidArchive => "Invalid Signal transfer archive",
            Self::Authentication => "Signal transfer archive authentication failed",
            Self::Capacity => "Signal transfer exceeds the proof's memory limit",
            Self::Unsupported => "Unsupported Signal transfer format",
            Self::Network => "Signal transfer request failed",
            Self::RateLimited => "Signal transfer is rate limited",
            Self::Storage => "Protected history storage unavailable",
            Self::Incomplete => "Signal history transfer has not completed",
            Self::RangeMismatch => "Signal archive changed or did not honor the resume range",
            Self::Cancelled => "Signal history restore paused",
        })
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

struct KeyMaterial(key::MessageBackupKey);
impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.0.aes_key.zeroize();
        self.0.hmac_key.zeroize();
    }
}
fn derive(root: &[u8; 32], aci: Aci) -> KeyMaterial {
    let backup_key: &BackupKey = root.into();
    KeyMaterial(key::MessageBackupKey::derive(
        backup_key,
        &backup_key.derive_backup_id(&aci),
        None,
    ))
}

/// Fully authenticates the linked-device archive before any plaintext is
/// decoded. Stored bytes are immutable throughout this bounded proof.
fn decrypt(root: &[u8; 32], aci: Aci, archive: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if archive.len() > MAX_ENCRYPTED {
        return Err(Error::Capacity);
    }
    if archive.len() < 64 || (archive.len() - 48) % 16 != 0 {
        return Err(Error::InvalidArchive);
    }
    let keys = derive(root, aci);
    let (authenticated, their_mac) = archive.split_at(archive.len() - 32);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&keys.0.hmac_key)
        .map_err(|_| Error::InvalidArchive)?;
    mac.update(authenticated);
    mac.verify_slice(their_mac)
        .map_err(|_| Error::Authentication)?;

    let (iv, ciphertext) = authenticated.split_at(16);
    let mut work = Zeroizing::new(ciphertext.to_vec());
    let decrypted = cbc::Decryptor::<aes::Aes256>::new_from_slices(&keys.0.aes_key, iv)
        .map_err(|_| Error::InvalidArchive)?
        .decrypt_padded::<Pkcs7>(&mut work)
        .map_err(|_| Error::InvalidArchive)?;
    let mut gzip = GzDecoder::new(decrypted as &[u8]);
    let mut output = Zeroizing::new(Vec::new());
    gzip.by_ref()
        .take((MAX_DECOMPRESSED as u64) + 1)
        .read_to_end(&mut output)
        .map_err(|_| Error::InvalidArchive)?;
    if output.len() > MAX_DECOMPRESSED {
        return Err(Error::Capacity);
    }
    // Signal's local/link archive format permits zero padding after the gzip
    // member to make compressed file lengths coarser.
    if gzip.into_inner().iter().any(|byte| *byte != 0) {
        return Err(Error::InvalidArchive);
    }
    Ok(output)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Incoming,
    Outgoing,
}

/// An intentionally limited projection. Group, call, attachment-only,
/// disappearing, edited and other records are not imported by this proof.
pub struct HistoricalText {
    pub peer: ServiceId,
    pub author: ServiceId,
    pub timestamp_ms: u64,
    pub direction: Direction,
    pub read: bool,
    pub body: Zeroizing<String>,
    pub has_unsupported_details: bool,
}

pub struct HistoricalContact {
    pub service_id: ServiceId,
    pub name: Zeroizing<String>,
    pub blocked: bool,
    pub e164: Option<u64>,
}

pub struct HistoryProjection {
    pub archive_digest: [u8; 32],
    pub backup_time_ms: u64,
    pub contacts: Vec<HistoricalContact>,
    pub texts: Vec<HistoricalText>,
    pub frames: usize,
    pub unsupported_frames: usize,
    pub unsupported_chat_items: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HistorySummary {
    pub backup_time_ms: u64,
    pub frames: usize,
    pub contacts: usize,
    pub text_rows: u64,
    pub unsupported_frames: usize,
    pub unsupported_chat_items: usize,
}

fn next_frame(input: &mut impl Read, total: &mut u64) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut byte = [0u8; 1];
    if input.read(&mut byte).map_err(|_| Error::InvalidArchive)? == 0 {
        return Ok(None);
    }
    let mut length = u64::from(byte[0] & 0x7f);
    let mut shift = 7u32;
    while byte[0] & 0x80 != 0 {
        if shift >= 35 {
            return Err(Error::Capacity);
        }
        input
            .read_exact(&mut byte)
            .map_err(|_| Error::InvalidArchive)?;
        length |= u64::from(byte[0] & 0x7f) << shift;
        shift += 7;
    }
    if length == 0 || length > MAX_FRAME as u64 {
        return Err(Error::Capacity);
    }
    *total = total
        .checked_add(length + u64::from(shift / 7))
        .ok_or(Error::Capacity)?;
    if *total > 2 * 1024 * 1024 * 1024 {
        return Err(Error::Capacity);
    }
    let mut bytes = Zeroizing::new(vec![0; length as usize]);
    input
        .read_exact(&mut bytes)
        .map_err(|_| Error::InvalidArchive)?;
    Ok(Some(bytes))
}

fn contact_id(contact: &proto::Contact) -> Result<Option<ServiceId>> {
    if let Some(bytes) = &contact.aci {
        let raw: [u8; 16] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidArchive)?;
        if raw == [0; 16] {
            return Err(Error::InvalidArchive);
        }
        return Ok(Some(Aci::from_uuid_bytes(raw).into()));
    }
    if let Some(bytes) = &contact.pni {
        let raw: [u8; 16] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidArchive)?;
        if raw == [0; 16] {
            return Err(Error::InvalidArchive);
        }
        return Ok(Some(Pni::from_uuid_bytes(raw).into()));
    }
    Ok(None)
}

fn project_contact(contact: proto::Contact, id: ServiceId) -> HistoricalContact {
    let name = match contact.nickname {
        Some(name) if !name.given.is_empty() || !name.family.is_empty() => {
            [name.given, name.family].join(" ")
        }
        _ if !contact.system_given_name.is_empty() || !contact.system_family_name.is_empty() => {
            [contact.system_given_name, contact.system_family_name].join(" ")
        }
        _ => [
            contact.profile_given_name.unwrap_or_default(),
            contact.profile_family_name.unwrap_or_default(),
        ]
        .join(" "),
    };
    HistoricalContact {
        service_id: id,
        name: Zeroizing::new(name.trim().to_owned()),
        blocked: contact.blocked,
        e164: contact
            .e164
            .filter(|number| *number > 0 && *number < 1_000_000_000_000_000),
    }
}

fn project_item(
    item: proto::ChatItem,
    peer: Option<ServiceId>,
    author: Option<ServiceId>,
    own: ServiceId,
) -> Option<HistoricalText> {
    use proto::chat_item::{DirectionalDetails, Item};
    if item.date_sent == 0
        || item.sms
        || item.expires_in_ms.is_some()
        || item.expire_start_date.is_some()
        || !item.revisions.is_empty()
    {
        return None;
    }
    let peer = peer?;
    let author = author?;
    let (direction, read) = match item.directional_details? {
        DirectionalDetails::Incoming(details) if author == peer && author != own => {
            (Direction::Incoming, details.read)
        }
        DirectionalDetails::Outgoing(details) if author == own => {
            let read = details.send_status.iter().any(|status| {
                matches!(
                    status.delivery_status,
                    Some(
                        proto::send_status::DeliveryStatus::Read(_)
                            | proto::send_status::DeliveryStatus::Viewed(_)
                    )
                )
            });
            (Direction::Outgoing, read)
        }
        _ => return None,
    };
    let Item::StandardMessage(message) = item.item? else {
        return None;
    };
    let text = message.text?;
    if text.body.is_empty() || text.body.len() > 16 * 1024 {
        return None;
    }
    Some(HistoricalText {
        peer,
        author,
        timestamp_ms: item.date_sent,
        direction,
        read,
        body: Zeroizing::new(text.body),
        has_unsupported_details: !text.body_ranges.is_empty()
            || message.quote.is_some()
            || !message.attachments.is_empty()
            || !message.link_preview.is_empty()
            || message.long_text.is_some()
            || !message.reactions.is_empty()
            || item.pin_details.is_some(),
    })
}

pub(crate) fn scan_frames(
    aci: Aci,
    input: &mut impl Read,
    max_frames: usize,
    mut contact: impl FnMut(HistoricalContact) -> Result<()>,
    mut text: impl FnMut(HistoricalText) -> Result<()>,
) -> Result<HistorySummary> {
    use proto::{frame::Item, recipient::Destination};
    let mut total = 0u64;
    let header_bytes = next_frame(input, &mut total)?.ok_or(Error::InvalidArchive)?;
    let header =
        proto::BackupInfo::decode(header_bytes.as_slice()).map_err(|_| Error::InvalidArchive)?;
    if header.version != 1 {
        return Err(Error::Unsupported);
    }
    if header.backup_time_ms == 0 || header.media_root_backup_key.len() != 32 {
        return Err(Error::InvalidArchive);
    }
    let mut projection = HistorySummary {
        backup_time_ms: header.backup_time_ms,
        contacts: 0,
        text_rows: 0,
        frames: 0,
        unsupported_frames: 0,
        unsupported_chat_items: 0,
    };
    let mut recipients = HashMap::<u64, Option<ServiceId>>::new();
    let mut chats = HashMap::<u64, Option<ServiceId>>::new();
    let mut service_ids = HashSet::<ServiceId>::new();
    let mut self_seen = false;
    while let Some(bytes) = next_frame(input, &mut total)? {
        if projection.frames >= max_frames {
            return Err(Error::Capacity);
        }
        let frame = proto::Frame::decode(bytes.as_slice()).map_err(|_| Error::InvalidArchive)?;
        projection.frames += 1;
        match frame.item {
            Some(Item::Account(account))
                if projection.frames == 1 && account.profile_key.len() == 32 => {}
            _ if projection.frames == 1 => return Err(Error::InvalidArchive),
            Some(Item::Account(_)) => return Err(Error::InvalidArchive),
            Some(Item::Recipient(recipient)) => {
                if recipients.len() >= 200_000 {
                    return Err(Error::Capacity);
                }
                if recipient.id == 0 || recipients.contains_key(&recipient.id) {
                    return Err(Error::InvalidArchive);
                }
                let id = match recipient.destination {
                    Some(Destination::Contact(details)) => {
                        let id = contact_id(&details)?;
                        if let Some(id) = id {
                            if !service_ids.insert(id) {
                                return Err(Error::InvalidArchive);
                            }
                            let blocked = details.blocked;
                            contact(project_contact(details, id))?;
                            projection.contacts += 1;
                            // The live client does not yet support historical
                            // block state; do not expose such conversations as
                            // writable until that metadata is enforced.
                            if blocked {
                                projection.unsupported_frames += 1;
                                recipients.insert(recipient.id, None);
                                continue;
                            }
                        } else {
                            projection.unsupported_frames += 1;
                        }
                        id
                    }
                    Some(Destination::Self_(_)) if !self_seen => {
                        self_seen = true;
                        Some(aci.into())
                    }
                    Some(Destination::Self_(_)) => return Err(Error::InvalidArchive),
                    _ => {
                        projection.unsupported_frames += 1;
                        None
                    }
                };
                recipients.insert(recipient.id, id);
            }
            Some(Item::Chat(chat)) => {
                if chats.len() >= 200_000 {
                    return Err(Error::Capacity);
                }
                let peer = recipients
                    .get(&chat.recipient_id)
                    .ok_or(Error::InvalidArchive)?;
                if chat.id == 0 || chats.insert(chat.id, *peer).is_some() {
                    return Err(Error::InvalidArchive);
                }
            }
            Some(Item::ChatItem(item)) => {
                let peer = *chats.get(&item.chat_id).ok_or(Error::InvalidArchive)?;
                let author = *recipients
                    .get(&item.author_id)
                    .ok_or(Error::InvalidArchive)?;
                if let Some(message) = project_item(*item, peer, author, aci.into()) {
                    if message.has_unsupported_details {
                        projection.unsupported_chat_items += 1;
                    }
                    text(message)?;
                    projection.text_rows += 1;
                } else {
                    projection.unsupported_chat_items += 1;
                }
            }
            _ => projection.unsupported_frames += 1,
        }
    }
    if projection.frames == 0 || !self_seen {
        return Err(Error::InvalidArchive);
    }
    Ok(projection)
}

fn parse(aci: Aci, mut input: &[u8]) -> Result<HistoryProjection> {
    let mut contacts = Vec::new();
    let mut texts = Vec::new();
    let summary = scan_frames(
        aci,
        &mut input,
        MAX_FRAMES,
        |contact| {
            contacts.push(contact);
            Ok(())
        },
        |text| {
            texts.push(text);
            Ok(())
        },
    )?;
    Ok(HistoryProjection {
        archive_digest: [0; 32],
        backup_time_ms: summary.backup_time_ms,
        contacts,
        texts,
        frames: summary.frames,
        unsupported_frames: summary.unsupported_frames,
        unsupported_chat_items: summary.unsupported_chat_items,
    })
}

pub fn project_link_archive(
    root: &[u8; 32],
    aci: Aci,
    encrypted: &[u8],
) -> Result<HistoryProjection> {
    let decrypted = decrypt(root, aci, encrypted)?;
    let mut projection = parse(aci, &decrypted)?;
    use sha2::Digest;
    projection.archive_digest = Sha256::digest(encrypted).into();
    Ok(projection)
}
