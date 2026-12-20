// SPDX-License-Identifier: AGPL-3.0-only
//! Durable local linked-device Signal messaging. Every successful protocol
//! mutation and its corresponding app record share one encrypted commit.
mod attachments;
mod groups;
pub use groups::{
    GroupConversationView, GroupCreationJob, GroupCreationProfile, GroupFetchJob, GroupId,
    GroupMemberState, GroupState, MAX_CREATE_MEMBERS, MAX_CREATE_TITLE_BYTES,
};
mod contacts;
mod outbound_media;
pub use attachments::{
    AttachmentData, AttachmentId, AttachmentJob, AttachmentKind, AttachmentState, AttachmentView,
};
pub use outbound_media::{MAX_OUTBOUND_MEDIA_BYTES, MediaUpload, valid_outbound_metadata};
#[cfg(feature = "fixture")]
pub mod fixture;
mod protocol_store;
mod snapshot;
pub mod wire;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use libsignal_protocol::*;
use prost::Message as _;
use protocol_store::{LocalState, SecretBytes};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use ring::digest::{self, SHA256};
use serde::{Deserialize, Serialize};
use snapshot::Vault;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::SystemTime,
};
use zeroize::{Zeroize, Zeroizing};

const DOMAIN: &str = "violet signal live message store v1";
const SLOT: &str = "signal-messages";
const VERSION: u32 = 1;
// Match signal-live-link's authenticated incoming envelope bound so a
// transport-accepted envelope is always eligible for durable quarantine.
const MAX_WIRE: usize = 1024 * 1024;
/// Signal Android rejects larger inline UTF-8 bodies; long text requires an
/// attachment and is outside this client's current text-only path.
pub const MAX_INLINE_TEXT_BYTES: usize = 2 * 1024;
const MAX_DEVICES: usize = 127;
const MAX_RECORDS: usize = 20_000;
const MAX_SEEN: usize = 100_000;
const MAX_CONTACTS: usize = 20_000;
const MAX_JOBS: usize = 128;
const MAX_PREKEYS: usize = 512;
const KEY_BYTES: usize = 165;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Storage,
    Vault,
    Capacity,
    Invalid,
    UntrustedIdentity,
    Decryption,
    Unsupported,
    State,
    CommitUncertain,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self{
    Self::Storage=>"Could not commit or authenticate the protected message store",Self::CommitUncertain=>"Local write outcome is uncertain; reopen the protected message store before retrying",Self::Vault=>"The protected message key is unavailable",Self::Capacity=>"The protected message store is full",Self::Invalid=>"Invalid Signal message or device data",Self::UntrustedIdentity=>"Signal identity changed; verification is required",Self::Decryption=>"Signal message authentication or decryption failed",Self::Unsupported=>"Unsupported Signal content",Self::State=>"The requested message state is unavailable"})
    }
}
impl std::error::Error for Error {}
impl From<SignalProtocolError> for Error {
    fn from(error: SignalProtocolError) -> Self {
        match error {
            SignalProtocolError::UntrustedIdentity(_) => Self::UntrustedIdentity,
            _ => Self::Decryption,
        }
    }
}
impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Storage
    }
}
pub type Result<T> = std::result::Result<T, Error>;

fn rng() -> Result<StdRng> {
    StdRng::try_from_os_rng().map_err(|_| Error::Vault)
}
fn now() -> Result<Timestamp> {
    Timestamp::try_from(SystemTime::now()).map_err(|_| Error::Invalid)
}
fn service(value: &str) -> Result<ServiceId> {
    wire::service_id(Some(value), None).ok_or(Error::Invalid)
}
pub fn parse_recipient(value: &str) -> Result<ServiceId> {
    service(value.trim())
}
fn address(service: ServiceId, device: DeviceId) -> ProtocolAddress {
    ProtocolAddress::new(service.service_id_string(), device)
}
fn device(value: u32) -> Result<DeviceId> {
    DeviceId::try_from(value).map_err(|_| Error::Invalid)
}
fn hex_sha(bytes: &[u8]) -> [u8; 32] {
    digest::digest(&SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 width")
}

/// The account provides seed records from actual linked registration. These
/// serialized originals are accessed only inside the protected process.
#[derive(Clone)]
struct IdentitySeed {
    identity: SecretBytes,
    signed: SecretBytes,
    kyber: SecretBytes,
    registration_id: u32,
}
#[derive(Clone)]
struct AccountSeed {
    aci: ServiceId,
    pni: Option<ServiceId>,
    device: DeviceId,
    aci_keys: IdentitySeed,
    pni_keys: Option<IdentitySeed>,
    profile: Zeroizing<[u8; 32]>,
    read_receipts: bool,
    trust_roots: Vec<PublicKey>,
}
#[cfg(feature = "linked-account")]
impl AccountSeed {
    fn from_linked(account: &signal_live_link::LinkedAccount) -> Result<Self> {
        fn identity(
            identity: &[u8],
            signed: &[u8],
            kyber: &[u8],
            registration_id: u32,
        ) -> IdentitySeed {
            IdentitySeed {
                identity: SecretBytes(identity.to_vec()),
                signed: SecretBytes(signed.to_vec()),
                kyber: SecretBytes(kyber.to_vec()),
                registration_id,
            }
        }
        let aci = service(account.aci())?;
        let pni = account
            .pni()
            .map(|id| service(&format!("PNI:{id}")))
            .transpose()?;
        let pni_keys = match (
            account.pni_identity(),
            account.pni_signed_prekey(),
            account.pni_kyber_prekey(),
            account.pni_registration_id(),
        ) {
            (Some(i), Some(s), Some(k), Some(reg)) => Some(identity(i, s, k, reg)),
            (None, None, None, None) => None,
            _ => return Err(Error::Invalid),
        };
        if pni.is_some() != pni_keys.is_some() {
            return Err(Error::Invalid);
        }
        // Official Signal Desktop production.json / default.json trust roots.
        let trust_roots = match account.environment() {
            signal_live_link::Environment::Production => [
                "BXu6QIKVz5MA8gstzfOgRQGqyLqOwNKHL6INkv3IHWMF",
                "BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6",
            ],
            signal_live_link::Environment::Staging => [
                "BbqY1DzohE4NUZoVF+L18oUPrK3kILllLEJh2UnPSsEx",
                "BYhU6tPjqP46KGZEzRs1OL4U39V5dlPJ/X09ha4rErkm",
            ],
        };
        let trust_roots = trust_roots
            .iter()
            .map(|root| {
                PublicKey::deserialize(&STANDARD.decode(root).map_err(|_| Error::Invalid)?)
                    .map_err(|_| Error::Invalid)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            aci,
            pni,
            device: device(account.device_id())?,
            aci_keys: identity(
                account.aci_identity(),
                account.aci_signed_prekey(),
                account.aci_kyber_prekey(),
                account.aci_registration_id(),
            ),
            pni_keys,
            profile: Zeroizing::new(*account.profile_key()),
            read_receipts: account.read_receipts(),
            trust_roots,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
pub enum Delivery {
    Pending,
    Ready,
    Paused,
    Failed,
    Uncertain,
    Submitted,
    Delivered,
    Read,
}
impl Delivery {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Ready => "Ready",
            Self::Paused => "Paused",
            Self::Failed => "Failed",
            Self::Uncertain => "Send uncertain",
            Self::Submitted => "Sent",
            Self::Delivered => "Delivered",
            Self::Read => "Read",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueueKind {
    Text,
    Sync,
    Receipt,
    GroupText,
    MediaUpload,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Message {
    pub id: u64,
    pub peer: String,
    pub sender: String,
    pub sender_device: u32,
    pub outgoing: bool,
    pub timestamp: u64,
    pub body: String,
    pub state: Delivery,
    pub deleted: bool,
}
impl Drop for Message {
    fn drop(&mut self) {
        self.body.zeroize();
        self.peer.zeroize();
        self.sender.zeroize();
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Contact {
    pub id: u64,
    pub service_id: Option<String>,
    pub number: Option<String>,
    pub name: Option<String>,
    pub expire_timer: Option<u32>,
    pub expire_timer_version: Option<u32>,
    synced_at: u64,
}
impl Drop for Contact {
    fn drop(&mut self) {
        self.service_id.zeroize();
        self.number.zeroize();
        self.name.zeroize();
    }
}
pub struct MessageView {
    pub id: u64,
    pub mine: bool,
    pub sender_label: Option<String>,
    pub text: String,
    pub timestamp: u64,
    pub delivery: Delivery,
    pub deleted: bool,
}
impl MessageView {
    fn from_message(m: &Message) -> Self {
        Self {
            id: m.id,
            mine: m.outgoing,
            sender_label: None,
            text: m.body.clone(),
            timestamp: m.timestamp,
            delivery: m.state,
            deleted: m.deleted,
        }
    }
}
impl Drop for MessageView {
    fn drop(&mut self) {
        self.text.zeroize();
        self.sender_label.zeroize();
    }
}
pub struct ConversationView {
    pub id: u64,
    pub target: ServiceId,
    pub name: String,
    pub unread: u32,
    pub messages: Vec<MessageView>,
}
impl Drop for ConversationView {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}
pub struct ContactView {
    pub id: u64,
    pub target: Option<ServiceId>,
    pub name: String,
    pub address_hint: String,
}
impl ContactView {
    fn from_contact(contact: &Contact) -> Result<Self> {
        let target = contact.service_id.as_deref().map(service).transpose()?;
        let address_hint = contact
            .number
            .clone()
            .or_else(|| contact.service_id.clone())
            .unwrap_or_default();
        Ok(Self {
            id: contact.id,
            target,
            name: contact.name.clone().unwrap_or_else(|| address_hint.clone()),
            address_hint,
        })
    }
}
impl Drop for ContactView {
    fn drop(&mut self) {
        self.name.zeroize();
        self.address_hint.zeroize();
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct DeviceWire {
    device: u32,
    registration_id: u32,
    kind: u8,
    bytes: SecretBytes,
}
impl DeviceWire {
    fn new(device: DeviceId, registration_id: u32, ciphertext: CiphertextMessage) -> Self {
        Self {
            device: device.into(),
            registration_id,
            kind: match ciphertext.message_type() {
                CiphertextMessageType::PreKey => wire::PREKEY as u8,
                CiphertextMessageType::Whisper => wire::DOUBLE_RATCHET as u8,
                _ => 0,
            },
            bytes: SecretBytes(ciphertext.serialize().to_vec()),
        }
    }
    fn decode(&self) -> Result<OutgoingDevice> {
        Ok(OutgoingDevice {
            device_id: device(self.device)?,
            registration_id: self.registration_id,
            ciphertext: parse_cipher(self.kind as i32, &self.bytes.0)?,
        })
    }
}
pub struct OutgoingDevice {
    pub device_id: DeviceId,
    pub registration_id: u32,
    pub ciphertext: CiphertextMessage,
}
pub struct RecipientDevice {
    pub device_id: DeviceId,
    pub bundle: Option<PreKeyBundle>,
}
impl RecipientDevice {
    pub fn from_bundle(bundle: PreKeyBundle) -> Result<Self> {
        Ok(Self {
            device_id: bundle.device_id()?,
            bundle: Some(bundle),
        })
    }
}
#[derive(Clone)]
pub struct OutboxItem {
    pub id: u64,
    pub message_id: Option<u64>,
    pub target: ServiceId,
    pub timestamp: Timestamp,
    pub kind: QueueKind,
    /// GroupText and group MediaUpload entries must never route to direct UI retry.
    pub group: bool,
    /// This item requires only the direct-text protocol, including its
    /// ordinary contact/receipt/sent-device synchronization.
    pub direct_text_compatible: bool,
    pub state: Delivery,
    pub device_ids: Vec<DeviceId>,
    pub required_devices: Vec<DeviceId>,
    pub urgent: bool,
}
#[derive(Serialize, Deserialize)]
struct Queued {
    id: u64,
    target: String,
    timestamp: u64,
    kind: QueueKind,
    state: Delivery,
    payload: SecretBytes,
    devices: Vec<DeviceWire>,
    prepared_complete: bool,
    repair_required: BTreeSet<u32>,
    message: Option<u64>,
}
impl Queued {
    fn direct_text_compatible(&self) -> bool {
        if self.kind == QueueKind::Receipt {
            return true;
        }
        if !matches!(self.kind, QueueKind::Text | QueueKind::Sync) {
            return false;
        }
        let Some(content) = wire::unpad(&self.payload.0)
            .and_then(|bytes| wire::Content::decode(bytes).ok()) else {
            return false;
        };
        let direct = |data: &wire::DataMessage| data.group.is_none() && data.attachments.is_empty();
        match self.kind {
            QueueKind::Text => content.data.as_ref().is_some_and(direct),
            QueueKind::Sync => content.sync.as_ref().is_some_and(|sync| {
                sync.sent.as_ref().and_then(|sent| sent.message.as_ref()).is_none_or(direct)
            }),
            _ => false,
        }
    }

    /// Signal clients mark the initial contact request urgent so the primary
    /// wakes promptly. Ordinary sent/read sync and delivery receipts are not.
    fn urgent(&self) -> Result<bool> {
        if matches!(self.kind, QueueKind::Text | QueueKind::GroupText) {
            return Ok(true);
        }
        if self.kind != QueueKind::Sync || self.payload.0.is_empty() {
            return Ok(false);
        }
        let content = wire::Content::decode(wire::unpad(&self.payload.0).ok_or(Error::State)?)
            .map_err(|_| Error::State)?;
        Ok(content
            .sync
            .and_then(|sync| sync.request)
            .is_some_and(|request| request.kind == Some(1)))
    }
    fn view(&self) -> Result<OutboxItem> {
        Ok(OutboxItem {
            id: self.id,
            message_id: self.message,
            target: service(&self.target)?,
            timestamp: Timestamp::from_epoch_millis(self.timestamp),
            kind: self.kind,
            group: self.kind == QueueKind::GroupText || groups::is_group_upload(self)?,
            direct_text_compatible: self.direct_text_compatible(),
            state: self.state,
            device_ids: self
                .devices
                .iter()
                .map(|d| device(d.device))
                .collect::<Result<_>>()?,
            required_devices: self
                .repair_required
                .iter()
                .map(|id| device(*id))
                .collect::<Result<_>>()?,
            urgent: self.urgent()?,
        })
    }
}
#[derive(Serialize, Deserialize)]
struct Deferred {
    _id: u64,
    _source: String,
    _timestamp: u64,
    _content: SecretBytes,
}
#[derive(Serialize, Deserialize)]
struct Quarantined {
    id: u64,
    key: String,
    hash: [u8; 32],
    delivery_timestamp: u64,
    raw: SecretBytes,
}
#[derive(Serialize, Deserialize)]
struct ContactJobRecord {
    id: u64,
    pointer: SecretBytes,
    complete: bool,
    timestamp: u64,
}
#[derive(Clone)]
pub struct ContactJob {
    pub id: u64,
    pub cdn_number: u32,
    pub cdn_key: Option<String>,
    pub cdn_id: Option<u64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveOutcome {
    Message(u64),
    Receipt,
    Sync,
    ContactSync(u64),
    StoredUnsupported,
    Duplicate,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreKeyKind {
    Ec,
    Kyber,
}
pub struct PreKeyBatch {
    pub identity: ServiceIdKind,
    pub ec: Vec<PreKeyRecord>,
    pub kyber: Vec<KyberPreKeyRecord>,
    pub ec_uncertain: bool,
    pub kyber_uncertain: bool,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    version: u32,
    aci_name: String,
    pni_name: Option<String>,
    device: u32,
    aci: LocalState,
    pni: Option<LocalState>,
    next_id: u64,
    last_local_timestamp: u64,
    messages: Vec<Message>,
    raw_content: BTreeMap<u64, SecretBytes>,
    tombstones: BTreeSet<(String, String, u64)>,
    outbox: Vec<Queued>,
    seen: BTreeMap<String, [u8; 32]>,
    contacts: BTreeMap<String, Contact>,
    opened: BTreeSet<u64>,
    contact_jobs: Vec<ContactJobRecord>,
    deferred: Vec<Deferred>,
    quarantine: Vec<Quarantined>,
    contact_request: Option<u64>,
    last_contact_sync: u64,
}
impl Journal {
    fn new(account: &AccountSeed) -> Result<Self> {
        let aci_name = account.aci.service_id_string();
        let own_key = IdentityKeyPair::try_from(account.aci_keys.identity.0.as_slice())?;
        let aci = LocalState::from_seed(&aci_name, own_key.identity_key(), &account.aci_keys)?;
        let pni = account
            .pni_keys
            .as_ref()
            .map(|seed| LocalState::from_seed(&aci_name, own_key.identity_key(), seed))
            .transpose()?;
        Ok(Self {
            version: VERSION,
            aci_name,
            pni_name: account.pni.map(|id| id.service_id_string()),
            device: account.device.into(),
            aci,
            pni,
            next_id: 1,
            last_local_timestamp: 0,
            messages: Vec::new(),
            raw_content: BTreeMap::new(),
            tombstones: BTreeSet::new(),
            outbox: Vec::new(),
            seen: BTreeMap::new(),
            contacts: BTreeMap::new(),
            opened: BTreeSet::new(),
            contact_jobs: Vec::new(),
            deferred: Vec::new(),
            quarantine: Vec::new(),
            contact_request: None,
            last_contact_sync: 0,
        })
    }
    fn validates(&self, account: &AccountSeed) -> bool {
        self.version == VERSION
            && self.aci_name == account.aci.service_id_string()
            && self.pni_name == account.pni.map(|id| id.service_id_string())
            && self.device == u32::from(account.device)
            && self.aci.identity_matches(&account.aci_keys)
            && match (&self.pni, &account.pni_keys) {
                (Some(state), Some(seed)) => state.identity_matches(seed),
                (None, None) => true,
                _ => false,
            }
    }
    fn id(&mut self) -> Result<u64> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(Error::Capacity)?;
        Ok(id)
    }
    fn timestamp(&mut self, requested: Timestamp) -> Result<u64> {
        let requested = requested.epoch_millis();
        if requested == 0 {
            return Err(Error::Invalid);
        }
        let t = requested.max(
            self.last_local_timestamp
                .checked_add(1)
                .ok_or(Error::Capacity)?,
        );
        self.last_local_timestamp = t;
        Ok(t)
    }
    fn local_mut(&mut self, identity: ServiceIdKind) -> Result<&mut LocalState> {
        match identity {
            ServiceIdKind::Aci => Ok(&mut self.aci),
            ServiceIdKind::Pni => self.pni.as_mut().ok_or(Error::State),
        }
    }
    fn local(&self, identity: ServiceIdKind) -> Result<&LocalState> {
        match identity {
            ServiceIdKind::Aci => Ok(&self.aci),
            ServiceIdKind::Pni => self.pni.as_ref().ok_or(Error::State),
        }
    }
    fn add_queue(
        &mut self,
        target: ServiceId,
        timestamp: u64,
        kind: QueueKind,
        content: wire::Content,
        message: Option<u64>,
    ) -> Result<u64> {
        if self.outbox.len() >= MAX_RECORDS {
            return Err(Error::Capacity);
        }
        let id = self.id()?;
        self.outbox.push(Queued {
            id,
            target: target.service_id_string(),
            timestamp,
            kind,
            state: Delivery::Pending,
            payload: SecretBytes(wire::padded(&content)),
            devices: Vec::new(),
            prepared_complete: false,
            repair_required: BTreeSet::new(),
            message,
        });
        Ok(id)
    }
    fn set_state(&mut self, id: u64, state: Delivery) -> Result<()> {
        let item = self
            .outbox
            .iter_mut()
            .find(|q| q.id == id)
            .ok_or(Error::State)?;
        if item.state >= Delivery::Submitted && state < Delivery::Submitted {
            return Err(Error::State);
        }
        item.state = state;
        if item.kind == QueueKind::GroupText {
            if let Some(message) = item.message {
                groups::update_group_delivery(self, message)?;
            }
            return Ok(());
        }
        if let Some(message) = item.message {
            if let Some(row) = self.messages.iter_mut().find(|row| row.id == message) {
                if row.state <= Delivery::Submitted || state >= row.state {
                    row.state = state;
                }
            }
        }
        Ok(())
    }
    fn contact_for(&mut self, id: ServiceId) -> Result<()> {
        let canonical = id.service_id_string();
        if !self.contacts.contains_key(&canonical) {
            if self.contacts.len() >= MAX_CONTACTS {
                return Err(Error::Capacity);
            }
            let id = self.id()?;
            self.contacts.insert(
                canonical.clone(),
                Contact {
                    id,
                    service_id: Some(canonical),
                    number: None,
                    name: None,
                    expire_timer: None,
                    expire_timer_version: None,
                    synced_at: 0,
                },
            );
        }
        Ok(())
    }
    fn retain_unknown(
        &mut self,
        source: String,
        timestamp: u64,
        bytes: &[u8],
    ) -> Result<ReceiveOutcome> {
        if self.deferred.len() >= MAX_RECORDS {
            return Err(Error::Capacity);
        }
        let id = self.id()?;
        self.deferred.push(Deferred {
            _id: id,
            _source: source,
            _timestamp: timestamp,
            _content: SecretBytes(bytes.to_vec()),
        });
        Ok(ReceiveOutcome::StoredUnsupported)
    }
}

struct Paths {
    active: PathBuf,
    stage: PathBuf,
    wrapper: PathBuf,
    wrapper_stage: PathBuf,
}
impl Paths {
    fn at(root: &Path) -> Self {
        Self::with_prefix(root, "signal")
    }
    fn with_prefix(root: &Path, prefix: &str) -> Self {
        Self {
            active: root.join(format!("{prefix}.messages")),
            stage: root.join(format!("{prefix}.messages.new")),
            wrapper: root.join(format!("{prefix}.messages-key")),
            wrapper_stage: root.join(format!("{prefix}.messages-key.new")),
        }
    }
}
fn read_wrap(path: &Path) -> Result<Option<[u8; KEY_BYTES]>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Storage),
    };
    let mut data = Vec::new();
    file.take((KEY_BYTES + 1) as u64).read_to_end(&mut data)?;
    Ok(Some(data.try_into().map_err(|_| Error::Vault)?))
}
fn install_wrap(paths: &Paths, wrapper: &[u8; KEY_BYTES]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&paths.wrapper_stage)?;
    f.write_all(wrapper)?;
    f.sync_all()?;
    fs::rename(&paths.wrapper_stage, &paths.wrapper)?;
    File::open(paths.wrapper.parent().ok_or(Error::Storage)?)?.sync_all()?;
    Ok(())
}

/// A single protected, foreground-owned message store. The UI should drop this
/// object and its snapshots immediately on lock/focus loss so the DEK is erased.
/// No method performs network I/O. Mutating calls require exclusive access.
pub struct MessageStore {
    paths: Paths,
    key: Zeroizing<[u8; 32]>,
    account: AccountSeed,
    commit_unresolved: AtomicBool,
}
impl MessageStore {
    #[cfg(feature = "linked-account")]
    pub fn open(account: &signal_live_link::LinkedAccount) -> Result<Self> {
        Self::open_wrapped(
            Path::new("/data"),
            AccountSeed::from_linked(account)?,
            |key| violet::credential_vault::wrap(SLOT, key),
            |wrapper| violet::credential_vault::unwrap(SLOT, wrapper),
        )
    }
    fn open_wrapped(
        root: &Path,
        account: AccountSeed,
        wrap: impl FnOnce(&[u8; 32]) -> io::Result<[u8; KEY_BYTES]>,
        unwrap: impl Fn(&[u8; KEY_BYTES]) -> io::Result<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_wrapped_paths(Paths::at(root), account, wrap, unwrap)
    }
    fn open_wrapped_paths(
        paths: Paths,
        account: AccountSeed,
        wrap: impl FnOnce(&[u8; 32]) -> io::Result<[u8; KEY_BYTES]>,
        unwrap: impl Fn(&[u8; KEY_BYTES]) -> io::Result<[u8; 32]>,
    ) -> Result<Self> {
        let existing = paths.active.try_exists()? || paths.stage.try_exists()?;
        let key = match read_wrap(&paths.wrapper)? {
            Some(wrapper) => Zeroizing::new(unwrap(&wrapper).map_err(|_| Error::Vault)?),
            None => {
                if existing || paths.wrapper_stage.try_exists()? {
                    return Err(Error::Vault);
                }
                let mut key = Zeroizing::new([0u8; 32]);
                rng()?.fill_bytes(&mut *key);
                let wrapper = wrap(&key).map_err(|_| Error::Vault)?;
                let opened = Zeroizing::new(unwrap(&wrapper).map_err(|_| Error::Vault)?);
                if *opened != *key {
                    return Err(Error::Vault);
                }
                install_wrap(&paths, &wrapper)?;
                key
            }
        };
        let store = Self {
            paths,
            key,
            account,
            commit_unresolved: AtomicBool::new(false),
        };
        if let Some((_, state)) = store
            .vault()
            .load::<Journal>()
            .map_err(|_| Error::Storage)?
        {
            if !state.validates(&store.account) {
                return Err(Error::Vault);
            }
            File::open(store.paths.active.parent().ok_or(Error::Storage)?)?.sync_all()?;
            let _ = store.purge_deleted_media(&state);
        } else {
            if store.paths.stage.try_exists()? {
                return Err(Error::Storage);
            }
            store.commit(0, &Journal::new(&store.account)?)?;
        }
        store.recover_outbound_uploads()?;
        Ok(store)
    }
    fn vault(&self) -> Vault<'_> {
        Vault::new(
            self.paths.active.clone(),
            self.paths.stage.clone(),
            DOMAIN,
            &self.key,
        )
    }
    fn load(&self) -> Result<(u64, Journal)> {
        if self.commit_unresolved.load(Ordering::Relaxed) {
            return Err(Error::CommitUncertain);
        }
        let state = self
            .vault()
            .load::<Journal>()
            .map_err(|_| Error::Storage)?
            .ok_or(Error::Storage)?;
        if !state.1.validates(&self.account) {
            return Err(Error::Vault);
        }
        Ok(state)
    }
    fn commit(&self, sequence: u64, state: &Journal) -> Result<()> {
        use bincode::Options as _;
        let size = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialized_size(state)
            .map_err(|_| Error::Storage)?;
        if size > snapshot::MAX_BYTES as u64 - 64 {
            return Err(Error::Capacity);
        }
        if self.vault().commit(sequence, state, &mut rng()?).is_ok() {
            return Ok(());
        }
        // A rename can become visible before directory fsync reports failure.
        // Re-read and compare the full authenticated expected mutation, then
        // explicitly retry directory synchronization before declaring success.
        match self.vault().load::<Journal>() {
            Ok(Some((actual, current))) if actual == sequence.saturating_add(1) => {
                let codec = bincode::DefaultOptions::new().with_fixint_encoding();
                let expected = Zeroizing::new(codec.serialize(state).map_err(|_| Error::Storage)?);
                let observed =
                    Zeroizing::new(codec.serialize(&current).map_err(|_| Error::Storage)?);
                if expected.as_slice() == observed.as_slice()
                    && File::open(self.paths.active.parent().ok_or(Error::Storage)?)
                        .and_then(|dir| dir.sync_all())
                        .is_ok()
                {
                    return Ok(());
                }
            }
            Ok(Some((actual, _))) if actual == sequence => return Err(Error::Storage),
            Ok(None) if sequence == 0 => return Err(Error::Storage),
            _ => {}
        }
        self.commit_unresolved.store(true, Ordering::Relaxed);
        Err(Error::CommitUncertain)
    }
    pub fn own_aci(&self) -> ServiceId {
        self.account.aci
    }
    pub fn own_device_id(&self) -> DeviceId {
        self.account.device
    }
    pub fn sequence(&self) -> Result<u64> {
        Ok(self.load()?.0)
    }
    pub fn messages(&self) -> Result<Vec<Message>> {
        Ok(self.load()?.1.messages)
    }
    pub fn message_page(
        &self,
        peer: Option<ServiceId>,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Message>> {
        let peer = peer.map(|p| p.service_id_string());
        let (_, s) = self.load()?;
        let mut rows = s
            .messages
            .into_iter()
            .rev()
            .filter(|m| {
                before.is_none_or(|b| m.id < b) && peer.as_ref().is_none_or(|p| *p == m.peer)
            })
            .take(limit.min(250))
            .collect::<Vec<_>>();
        rows.reverse();
        Ok(rows)
    }
    pub fn contacts(&self) -> Result<Vec<ContactView>> {
        self.load()?
            .1
            .contacts
            .values()
            .map(ContactView::from_contact)
            .collect()
    }
    pub fn conversations(&self) -> Result<Vec<ConversationView>> {
        let (_, state) = self.load()?;
        conversation_views(&state)
    }
    pub fn ui_snapshot(
        &self,
    ) -> Result<(Vec<ConversationView>, Vec<ContactView>, Vec<OutboxItem>)> {
        let (_, state) = self.load()?;
        let conversations = conversation_views(&state)?;
        let contacts = state
            .contacts
            .values()
            .map(ContactView::from_contact)
            .collect::<Result<_>>()?;
        let queued = state
            .outbox
            .iter()
            .filter(|q| q.state < Delivery::Submitted)
            .map(Queued::view)
            .collect::<Result<_>>()?;
        Ok((conversations, contacts, queued))
    }
    pub fn ui_snapshot_with_attachments(
        &self,
    ) -> Result<(
        Vec<ConversationView>,
        Vec<ContactView>,
        Vec<OutboxItem>,
        Vec<AttachmentView>,
        usize,
    )> {
        let (_, state) = self.load()?;
        let conversations = conversation_views(&state)?;
        let contacts = state
            .contacts
            .values()
            .map(ContactView::from_contact)
            .collect::<Result<_>>()?;
        let queued = state
            .outbox
            .iter()
            .filter(|q| q.state < Delivery::Submitted)
            .map(Queued::view)
            .collect::<Result<_>>()?;
        let attachments = self.attachment_views_for(&state)?;
        Ok((
            conversations,
            contacts,
            queued,
            attachments,
            state
                .deferred
                .iter()
                .filter(|record| record._source == "unsupported-group")
                .count(),
        ))
    }
    pub fn target_for(&self, id: u64) -> Result<Option<ServiceId>> {
        let (_, s) = self.load()?;
        s.contacts
            .values()
            .find(|c| c.id == id)
            .and_then(|c| c.service_id.as_deref())
            .map(service)
            .transpose()
    }
    pub fn ensure_conversation(&mut self, target: ServiceId, label: Option<&str>) -> Result<u64> {
        let (seq, mut s) = self.load()?;
        s.contact_for(target)?;
        let canonical = target.service_id_string();
        let contact = s.contacts.get_mut(&canonical).ok_or(Error::State)?;
        if let Some(label) = label {
            if label.is_empty() || label.len() > 1024 || label.chars().any(char::is_control) {
                return Err(Error::Invalid);
            }
            if contact.name.is_none() {
                contact.name = Some(label.to_owned());
            }
        }
        let id = contact.id;
        s.opened.insert(id);
        self.commit(seq, &s)?;
        Ok(id)
    }
    /// Seed stable conversation identities for the authenticated history import,
    /// without replacing the name already synced from a contact.
    pub fn ensure_history_conversations(
        &mut self,
        entries: &[(ServiceId, Option<&str>)],
    ) -> Result<()> {
        if entries.len() > 128 {
            return Err(Error::Capacity);
        }
        if entries.is_empty() {
            return Ok(());
        }
        let (seq, mut state) = self.load()?;
        for (target, label) in entries {
            let target = *target;
            state.contact_for(target)?;
            let contact = state
                .contacts
                .get_mut(&target.service_id_string())
                .ok_or(Error::State)?;
            if let Some(label) = label {
                if label.is_empty() || label.len() > 1024 || label.chars().any(char::is_control) {
                    return Err(Error::Invalid);
                }
                if contact.name.is_none() {
                    contact.name = Some((*label).to_owned());
                }
            }
            state.opened.insert(contact.id);
        }
        self.commit(seq, &state)
    }
    pub fn next_queued(&self) -> Result<Option<OutboxItem>> {
        self.load()?
            .1
            .outbox
            .iter()
            .find(|q| {
                q.kind != QueueKind::MediaUpload
                    && matches!(q.state, Delivery::Pending | Delivery::Ready)
            })
            .map(Queued::view)
            .transpose()
    }
    /// Select direct-text work without changing a retained experimental job
    /// or blocking later text behind a queued group or attachment.
    pub fn next_direct_queued(&self) -> Result<Option<OutboxItem>> {
        self.load()?.1.outbox.iter()
            .find(|q| matches!(q.state, Delivery::Pending | Delivery::Ready) && q.direct_text_compatible())
            .map(Queued::view)
            .transpose()
    }
    pub fn mark_read(&mut self, conversation_id: u64) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let target = s
            .contacts
            .values()
            .find(|c| c.id == conversation_id)
            .and_then(|c| c.service_id.as_deref())
            .map(service)
            .transpose()?
            .ok_or(Error::State)?;
        let canonical = target.service_id_string();
        let mut stamps = Vec::new();
        for row in s
            .messages
            .iter_mut()
            .filter(|row| row.peer == canonical && !row.outgoing && row.state != Delivery::Read)
        {
            row.state = Delivery::Read;
            stamps.push(row.timestamp);
        }
        if stamps.is_empty() {
            return Ok(());
        }
        if self.account.read_receipts {
            let ts = s.timestamp(now()?)?;
            let _ = s.add_queue(
                target,
                ts,
                QueueKind::Receipt,
                wire::Content {
                    receipt: Some(wire::ReceiptMessage {
                        kind: Some(1),
                        timestamps: stamps.clone(),
                    }),
                    ..Default::default()
                },
                None,
            )?;
        }
        let reads = stamps
            .into_iter()
            .map(|stamp| wire::SyncRead {
                timestamp: Some(stamp),
                sender: Some(canonical.clone()),
                sender_binary: Some(target.service_id_binary()),
            })
            .collect();
        let ts = s.timestamp(now()?)?;
        let _ = s.add_queue(
            self.account.aci,
            ts,
            QueueKind::Sync,
            wire::Content {
                sync: Some(wire::SyncMessage {
                    read: reads,
                    ..Default::default()
                }),
                ..Default::default()
            },
            None,
        )?;
        self.commit(seq, &s)
    }
    pub fn retry_message(&mut self, id: u64) -> Result<()> {
        let (_, state) = self.load()?;
        let id = state
            .outbox
            .iter()
            .find(|q| q.message == Some(id))
            .ok_or(Error::State)?
            .id;
        self.retry(id)
    }
    pub fn queued(&self) -> Result<Vec<OutboxItem>> {
        self.load()?
            .1
            .outbox
            .iter()
            .filter(|q| q.state < Delivery::Submitted)
            .map(Queued::view)
            .collect()
    }
    pub fn outbox_item(&self, id: u64) -> Result<OutboxItem> {
        self.load()?
            .1
            .outbox
            .iter()
            .find(|q| q.id == id)
            .ok_or(Error::State)?
            .view()
    }
    pub fn known_devices(&self, target: ServiceId) -> Result<Vec<DeviceId>> {
        Ok(self
            .load()?
            .1
            .aci
            .sessions
            .devices(&target.service_id_string()))
    }
    pub fn queue_text(
        &mut self,
        target: ServiceId,
        body: &str,
        timestamp: Timestamp,
    ) -> Result<u64> {
        if body.trim().is_empty()
            || body.len() > MAX_INLINE_TEXT_BYTES
            || target.raw_uuid().is_nil()
        {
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
        let timestamp = state.timestamp(timestamp)?;
        let data = wire::DataMessage {
            body: Some(body.to_owned()),
            timestamp: Some(timestamp),
            profile_key: Some(self.account.profile.to_vec()),
            required_protocol_version: Some(0),
            expire_timer: Some(0),
            expire_timer_version: Some(1),
            ..Default::default()
        };
        let message = state.id()?;
        state.contact_for(target)?;
        state.messages.push(Message {
            id: message,
            peer: target.service_id_string(),
            sender: self.account.aci.service_id_string(),
            sender_device: self.account.device.into(),
            outgoing: true,
            timestamp,
            body: body.to_owned(),
            state: Delivery::Pending,
            deleted: false,
        });
        let (kind, content) = if target == self.account.aci {
            (QueueKind::Sync, sent_content(target, timestamp, data))
        } else {
            (
                QueueKind::Text,
                wire::Content {
                    data: Some(data),
                    ..Default::default()
                },
            )
        };
        let id = state.add_queue(target, timestamp, kind, content, Some(message))?;
        self.commit(seq, &state)?;
        Ok(id)
    }
    /// One durable initial contact request. Reconnects do not resubmit an
    /// attempted or completed hidden request automatically.
    pub fn ensure_contact_sync(&mut self, timestamp: Timestamp) -> Result<u64> {
        self.contact_request(timestamp, false)
    }
    /// The user explicitly selected Refresh. A pending/prepared request is
    /// reused; a finished or uncertain request is superseded by a new read
    /// request with a new timestamp. Its previous attempt remains recorded, and
    /// its ciphertext is never automatically replayed by a reconnect.
    pub fn queue_contact_request(&mut self, timestamp: Timestamp) -> Result<u64> {
        self.contact_request(timestamp, true)
    }
    fn contact_request(&mut self, timestamp: Timestamp, refresh: bool) -> Result<u64> {
        let (seq, mut state) = self.load()?;
        if let Some(id) = state.contact_request {
            let previous = state
                .outbox
                .iter()
                .find(|job| job.id == id)
                .ok_or(Error::State)?;
            if !refresh || matches!(previous.state, Delivery::Pending | Delivery::Ready) {
                return Ok(id);
            }
        }
        let t = state.timestamp(timestamp)?;
        let id = state.add_queue(
            self.account.aci,
            t,
            QueueKind::Sync,
            wire::Content {
                sync: Some(wire::SyncMessage {
                    request: Some(wire::SyncRequest { kind: Some(1) }),
                    ..Default::default()
                }),
                ..Default::default()
            },
            None,
        )?;
        state.contact_request = Some(id);
        self.commit(seq, &state)?;
        Ok(id)
    }
    /// Create all per-device ciphertexts and commit the advanced ratchets before
    /// returning any bytes that a transport may send. Retry returns those exact
    /// ciphertexts, preserving the recipient's replay protection.
    pub async fn prepare_queued(
        &mut self,
        id: u64,
        recipients: &[RecipientDevice],
    ) -> Result<Vec<OutgoingDevice>> {
        if recipients.len() > MAX_DEVICES {
            return Err(Error::Invalid);
        }
        let desired: BTreeSet<u32> = recipients.iter().map(|r| u32::from(r.device_id)).collect();
        if desired.len() != recipients.len() {
            return Err(Error::Invalid);
        }
        let (seq, mut state) = self.load()?;
        let idx = state
            .outbox
            .iter()
            .position(|q| q.id == id)
            .ok_or(Error::State)?;
        let q = &state.outbox[idx];
        if q.kind == QueueKind::MediaUpload {
            return Err(Error::State);
        }
        if !matches!(q.state, Delivery::Pending | Delivery::Ready) {
            return Err(Error::State);
        }
        if recipients.is_empty() {
            if q.state == Delivery::Ready && q.prepared_complete && !q.devices.is_empty() {
                return q.devices.iter().map(DeviceWire::decode).collect();
            }
            return Err(Error::Invalid);
        }
        let target = service(&q.target)?;
        if target == self.account.aci && desired.contains(&u32::from(self.account.device)) {
            return Err(Error::Invalid);
        }
        if q.devices.iter().any(|d| !desired.contains(&d.device))
            || !q.repair_required.is_subset(&desired)
        {
            return Err(Error::State);
        }
        if recipients
            .iter()
            .any(|r| q.repair_required.contains(&u32::from(r.device_id)) && r.bundle.is_none())
        {
            return Err(Error::State);
        }
        if q.devices.len() == recipients.len() && q.state == Delivery::Ready && q.prepared_complete
        {
            return q.devices.iter().map(DeviceWire::decode).collect();
        }
        let payload = Zeroizing::new(q.payload.0.clone());
        let mut outputs = q.devices.clone();
        let mut random = rng()?;
        let local_address = address(self.account.aci, self.account.device);
        let local = &mut state.aci;
        for recipient in recipients {
            if outputs
                .iter()
                .any(|d| d.device == u32::from(recipient.device_id))
            {
                continue;
            }
            let remote = address(target, recipient.device_id);
            let existing = local.sessions.load_session(&remote).await?;
            if let Some(bundle) = &recipient.bundle {
                if bundle.device_id()? != recipient.device_id {
                    return Err(Error::Invalid);
                }
                if !local
                    .identities
                    .is_trusted_identity(&remote, bundle.identity_key()?, Direction::Sending)
                    .await?
                {
                    return Err(Error::UntrustedIdentity);
                }
                if existing.as_ref().is_none_or(|record| {
                    record.remote_registration_id().ok() != bundle.registration_id().ok()
                }) {
                    process_prekey_bundle(
                        &remote,
                        &local_address,
                        &mut local.sessions,
                        &mut local.identities,
                        bundle,
                        SystemTime::now(),
                        &mut random,
                    )
                    .await?;
                }
            } else if existing.is_none() {
                return Err(Error::State);
            }
            let session = local
                .sessions
                .load_session(&remote)
                .await?
                .ok_or(Error::State)?;
            let registration_id = session.remote_registration_id()?;
            let ciphertext = message_encrypt(
                &payload,
                &remote,
                &local_address,
                &mut local.sessions,
                &mut local.identities,
                SystemTime::now(),
                &mut random,
            )
            .await?;
            outputs.push(DeviceWire::new(
                recipient.device_id,
                registration_id,
                ciphertext,
            ));
        }
        outputs.sort_by_key(|d| d.device);
        let return_value = outputs
            .iter()
            .map(DeviceWire::decode)
            .collect::<Result<Vec<_>>>()?;
        state.outbox[idx].devices = outputs;
        state.outbox[idx].prepared_complete = true;
        state.outbox[idx].repair_required.clear();
        state.set_state(id, Delivery::Ready)?;
        self.commit(seq, &state)?;
        Ok(return_value)
    }
    /// Invoke only on the server's definitive mismatched-device response. Keep
    /// already encrypted bytes for unchanged devices; archive stale sessions.
    pub fn reconcile_devices(
        &mut self,
        id: u64,
        extra: &[DeviceId],
        stale: &[DeviceId],
    ) -> Result<()> {
        self.reconcile_device_mismatch(id, &[], extra, stale)
    }
    pub fn required_devices(&self, id: u64) -> Result<Vec<DeviceId>> {
        Ok(self.outbox_item(id)?.required_devices)
    }
    pub fn reconcile_device_mismatch(
        &mut self,
        id: u64,
        missing: &[DeviceId],
        extra: &[DeviceId],
        stale: &[DeviceId],
    ) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let q = s
            .outbox
            .iter_mut()
            .find(|q| q.id == id)
            .ok_or(Error::State)?;
        if !matches!(q.state, Delivery::Ready | Delivery::Uncertain) || !q.prepared_complete {
            return Err(Error::State);
        }
        let all = missing
            .iter()
            .chain(extra)
            .chain(stale)
            .map(|id| u32::from(*id))
            .collect::<BTreeSet<_>>();
        if all.len() != missing.len() + extra.len() + stale.len() {
            return Err(Error::Invalid);
        }
        let target = service(&q.target)?;
        if target == self.account.aci && all.contains(&u32::from(self.account.device)) {
            return Err(Error::Invalid);
        }
        q.prepared_complete = false;
        q.repair_required = missing
            .iter()
            .chain(stale)
            .map(|id| u32::from(*id))
            .collect();
        q.devices.retain(|d| !all.contains(&d.device));
        for device in missing.iter().chain(extra).chain(stale) {
            s.aci.sessions.remove(&address(target, *device));
        }
        s.set_state(id, Delivery::Pending)?;
        self.commit(seq, &s)
    }
    pub fn mark_paused(&mut self, id: u64) -> Result<()> {
        self.update_status(id, Delivery::Paused)
    }
    pub fn mark_failed(&mut self, id: u64) -> Result<()> {
        self.update_status(id, Delivery::Failed)
    }
    pub fn mark_uncertain(&mut self, id: u64) -> Result<()> {
        self.mark_attempted(id)
    }
    /// Persist the potentially accepted attempt *before* touching the network.
    /// Only an explicit retry or verified result can make it eligible again.
    pub fn mark_attempted(&mut self, id: u64) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let q = s.outbox.iter().find(|q| q.id == id).ok_or(Error::State)?;
        if q.kind == QueueKind::MediaUpload || q.state != Delivery::Ready || !q.prepared_complete {
            return Err(Error::State);
        }
        s.set_state(id, Delivery::Uncertain)?;
        self.commit(seq, &s)
    }
    pub fn retry(&mut self, id: u64) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let q = s.outbox.iter().find(|q| q.id == id).ok_or(Error::State)?;
        if q.kind == QueueKind::MediaUpload
            && !matches!(q.state, Delivery::Paused | Delivery::Failed)
        {
            return Err(Error::State);
        }
        let retry = if q.prepared_complete {
            Delivery::Ready
        } else {
            Delivery::Pending
        };
        s.set_state(id, retry)?;
        self.commit(seq, &s)
    }
    fn update_status(&mut self, id: u64, delivery: Delivery) -> Result<()> {
        let (seq, mut s) = self.load()?;
        s.set_state(id, delivery)?;
        self.commit(seq, &s)
    }
    pub fn mark_submitted(&mut self, id: u64) -> Result<()> {
        let (seq, mut s) = self.load()?;
        submit_in(&mut s, id, self.account.aci)?;
        self.commit(seq, &s)
    }
    /// Accept a server envelope only after the protocol mutation, message or
    /// retained unsupported content, and deduplication marker are committed.
    /// The transport may ACK only an Ok outcome. A duplicate is durable already.
    pub async fn receive(
        &mut self,
        raw: &[u8],
        delivery_timestamp: Timestamp,
    ) -> Result<ReceiveOutcome> {
        self.receive_inner(raw, delivery_timestamp, None).await
    }
    async fn receive_inner(
        &mut self,
        raw: &[u8],
        delivery_timestamp: Timestamp,
        retry: Option<u64>,
    ) -> Result<ReceiveOutcome> {
        if raw.is_empty() || raw.len() > MAX_WIRE {
            return Err(Error::Invalid);
        }
        let envelope = wire::Envelope::decode(raw).map_err(|_| Error::Invalid)?;
        let (seq, mut s) = self.load()?;
        let seen = seen_key(&envelope, raw)?;
        let hash = hex_sha(raw);
        if let Some(old) = s.seen.get(&seen) {
            if old != &hash {
                return Err(Error::Invalid);
            }
            if let Some(id) = retry {
                let index = s
                    .quarantine
                    .iter()
                    .position(|q| q.id == id && q.key == seen && q.hash == hash)
                    .ok_or(Error::State)?;
                s.quarantine.remove(index);
                s.seen.remove(&seen);
            } else {
                return Ok(ReceiveOutcome::Duplicate);
            }
        } else if retry.is_some() {
            return Err(Error::State);
        }
        if s.seen.len() >= MAX_SEEN {
            return Err(Error::Capacity);
        }
        let destination = if envelope.destination.is_none() && envelope.destination_binary.is_none()
        {
            self.account.aci
        } else {
            wire::service_id(
                envelope.destination.as_deref(),
                envelope.destination_binary.as_deref(),
            )
            .ok_or(Error::Invalid)?
        };
        if destination != self.account.aci && Some(destination) != self.account.pni {
            return Err(Error::Invalid);
        }
        let timestamp = envelope.client_timestamp.ok_or(Error::Invalid)?;
        if timestamp == 0 {
            return Err(Error::Invalid);
        }
        let source = wire::service_id(
            envelope.source.as_deref(),
            envelope.source_binary.as_deref(),
        );
        if source.is_none() && (envelope.source.is_some() || envelope.source_binary.is_some()) {
            return Err(Error::Invalid);
        }
        let outcome = match envelope.kind.unwrap_or_default() {
            wire::SERVER_RECEIPT => {
                let source = source.ok_or(Error::Invalid)?;
                if envelope.content.as_ref().is_some_and(|b| !b.is_empty()) {
                    return Err(Error::Invalid);
                }
                update_receipt(
                    &mut s,
                    self.account.aci,
                    source,
                    &[timestamp],
                    Delivery::Delivered,
                )?;
                ReceiveOutcome::Receipt
            }
            wire::DOUBLE_RATCHET | wire::PREKEY | wire::SEALED_SENDER => {
                let local_address = address(destination, self.account.device);
                let state = s.local_mut(destination.kind())?;
                let mut random = rng()?;
                let ciphertext = envelope.content.as_deref().ok_or(Error::Invalid)?;
                let sealed = envelope.kind == Some(wire::SEALED_SENDER);
                let (remote, plain) = if sealed {
                    let usmc = sealed_sender_decrypt_to_usmc(ciphertext, &state.identities).await?;
                    let certificate = usmc.sender()?;
                    let certificate_time = envelope.server_timestamp.ok_or(Error::Invalid)?;
                    if certificate_time == 0
                        || certificate_time
                            > delivery_timestamp.epoch_millis().saturating_add(300_000)
                        || !certificate.validate_with_trust_roots(
                            &self.account.trust_roots,
                            Timestamp::from_epoch_millis(certificate_time),
                        )?
                    {
                        return Err(Error::Decryption);
                    }
                    let sender = service(certificate.sender_uuid()?)?;
                    let sender_device = certificate.sender_device_id()?;
                    if sender.kind() != ServiceIdKind::Aci
                        || source.is_some_and(|id| id != sender)
                        || envelope
                            .source_device
                            .is_some_and(|id| id != u32::from(sender_device))
                        || (sender == self.account.aci && sender_device == self.account.device)
                    {
                        return Err(Error::Invalid);
                    }
                    let remote = address(sender, sender_device);
                    let expected_identity = IdentityKey::new(certificate.key()?);
                    if !state
                        .identities
                        .is_trusted_identity(&remote, &expected_identity, Direction::Receiving)
                        .await?
                    {
                        return Err(Error::UntrustedIdentity);
                    }
                    let plain = match usmc.msg_type()? {
                        CiphertextMessageType::PreKey | CiphertextMessageType::Whisper => {
                            let kind = if usmc.msg_type()? == CiphertextMessageType::PreKey {
                                wire::PREKEY
                            } else {
                                wire::DOUBLE_RATCHET
                            };
                            let message = parse_cipher(kind, usmc.contents()?)?;
                            message_decrypt(
                                &message,
                                &remote,
                                &local_address,
                                &mut state.sessions,
                                &mut state.identities,
                                &mut state.ec,
                                &state.signed,
                                &mut state.kyber,
                                &mut random,
                            )
                            .await?
                        }
                        CiphertextMessageType::SenderKey => {
                            if state.identities.get_identity(&remote).await?.as_ref()
                                != Some(&expected_identity)
                            {
                                return Err(Error::UntrustedIdentity);
                            }
                            group_decrypt(usmc.contents()?, &mut state.sender_keys, &remote).await?
                        }
                        _ => return self.save_opaque(seq, s, &seen, hash, source, timestamp, raw),
                    };
                    if state.identities.get_identity(&remote).await?.as_ref()
                        != Some(&expected_identity)
                    {
                        return Err(Error::UntrustedIdentity);
                    }
                    (remote, Zeroizing::new(plain))
                } else {
                    let source = source.ok_or(Error::Invalid)?;
                    let remote = address(
                        source,
                        device(envelope.source_device.ok_or(Error::Invalid)?)?,
                    );
                    if source == self.account.aci && remote.device_id() == self.account.device {
                        return Err(Error::Invalid);
                    }
                    let message = parse_cipher(envelope.kind.ok_or(Error::Invalid)?, ciphertext)?;
                    let plain = message_decrypt(
                        &message,
                        &remote,
                        &local_address,
                        &mut state.sessions,
                        &mut state.identities,
                        &mut state.ec,
                        &state.signed,
                        &mut state.kyber,
                        &mut random,
                    )
                    .await?;
                    (remote, Zeroizing::new(plain))
                };
                let sender = service(remote.name())?;
                let Some(padded) = wire::unpad(&plain) else {
                    return self.save_opaque(seq, s, &seen, hash, Some(sender), timestamp, raw);
                };
                let Ok(content) = wire::Content::decode(padded) else {
                    return self.save_opaque(seq, s, &seen, hash, Some(sender), timestamp, raw);
                };
                // Distribution messages accompany pairwise authenticated content.
                if let Some(distribution) = &content.sender_key_distribution {
                    let distribution =
                        SenderKeyDistributionMessage::try_from(distribution.as_slice())?;
                    process_sender_key_distribution_message(
                        &remote,
                        &distribution,
                        &mut state.sender_keys,
                    )
                    .await?;
                }
                self.apply_content(
                    &mut s,
                    destination,
                    sender,
                    remote.device_id(),
                    timestamp,
                    delivery_timestamp,
                    sealed,
                    &content,
                    padded,
                    raw,
                )?
            }
            _ => s.retain_unknown(
                source.map(|id| id.service_id_string()).unwrap_or_default(),
                timestamp,
                raw,
            )?,
        };
        s.seen.insert(seen, hash);
        self.commit(seq, &s)?;
        if matches!(outcome, ReceiveOutcome::Sync) {
            let _ = self.purge_deleted_media(&s);
        }
        Ok(outcome)
    }
    fn save_opaque(
        &self,
        seq: u64,
        mut s: Journal,
        seen: &str,
        hash: [u8; 32],
        source: Option<ServiceId>,
        timestamp: u64,
        raw: &[u8],
    ) -> Result<ReceiveOutcome> {
        let outcome = s.retain_unknown(
            source.map(|id| id.service_id_string()).unwrap_or_default(),
            timestamp,
            raw,
        )?;
        s.seen.insert(seen.to_owned(), hash);
        self.commit(seq, &s)?;
        Ok(outcome)
    }
    /// Explicitly preserve an irrecoverable or unknown envelope without altering
    /// protocol state. Do not use for a transient missing session or identity error.
    pub fn quarantine_envelope(&mut self, raw: &[u8]) -> Result<ReceiveOutcome> {
        self.quarantine_received(raw, now()?)
    }
    pub fn quarantine_received(
        &mut self,
        raw: &[u8],
        delivery_timestamp: Timestamp,
    ) -> Result<ReceiveOutcome> {
        if raw.is_empty() || raw.len() > MAX_WIRE {
            return Err(Error::Invalid);
        }
        let env = wire::Envelope::decode(raw).ok();
        let hash = hex_sha(raw);
        let key = env
            .as_ref()
            .and_then(|e| seen_key(e, raw).ok())
            .unwrap_or_else(|| format!("sha256:{}", STANDARD.encode(hash)));
        let (seq, mut s) = self.load()?;
        if let Some(existing) = s.seen.get(&key) {
            return if existing == &hash {
                Ok(ReceiveOutcome::Duplicate)
            } else {
                Err(Error::Invalid)
            };
        }
        if s.seen.len() >= MAX_SEEN || s.quarantine.len() >= 512 {
            return Err(Error::Capacity);
        }
        let id = s.id()?;
        s.quarantine.push(Quarantined {
            id,
            key: key.clone(),
            hash,
            delivery_timestamp: delivery_timestamp.epoch_millis(),
            raw: SecretBytes(raw.to_vec()),
        });
        s.seen.insert(key, hash);
        self.commit(seq, &s)?;
        Ok(ReceiveOutcome::StoredUnsupported)
    }
    pub fn quarantined_ids(&self) -> Result<Vec<u64>> {
        Ok(self.load()?.1.quarantine.iter().map(|q| q.id).collect())
    }
    pub async fn retry_quarantined(&mut self, id: u64) -> Result<ReceiveOutcome> {
        let (_, state) = self.load()?;
        let q = state
            .quarantine
            .iter()
            .find(|q| q.id == id)
            .ok_or(Error::State)?;
        let bytes = Zeroizing::new(q.raw.0.clone());
        let timestamp = Timestamp::from_epoch_millis(q.delivery_timestamp);
        self.receive_inner(&bytes, timestamp, Some(id)).await
    }
    #[allow(clippy::too_many_arguments)]
    fn apply_content(
        &self,
        s: &mut Journal,
        destination: ServiceId,
        source: ServiceId,
        source_device: DeviceId,
        timestamp: u64,
        delivery_timestamp: Timestamp,
        sealed: bool,
        content: &wire::Content,
        padded: &[u8],
        raw_envelope: &[u8],
    ) -> Result<ReceiveOutcome> {
        if let Some(data) = &content.data {
            if data.timestamp.is_some_and(|t| t != timestamp) {
                return s.retain_unknown(source.service_id_string(), timestamp, raw_envelope);
            }
            if data.group.is_some() {
                return groups::receive_group(s, source, source_device, false, sealed, timestamp,
                    data, raw_envelope);
            }
            if data.view_once == Some(true) || data.expire_timer.unwrap_or_default() != 0 {
                return s.retain_unknown(source.service_id_string(), timestamp, raw_envelope);
            }
            if let Some(delete) = &data.delete {
                if data.group.is_none() && apply_delete(s, source, source, timestamp, delete)? {
                    return Ok(ReceiveOutcome::Sync);
                }
                return s.retain_unknown(source.service_id_string(), timestamp, raw_envelope);
            }
            if let Some(body) = simple_text(data) {
                s.contact_for(source)?;
                let id = insert_message(
                    s,
                    source,
                    source,
                    source_device,
                    false,
                    timestamp,
                    body,
                    Delivery::Delivered,
                )?;
                if !s.messages.iter().any(|row| row.id == id && row.deleted) {
                    s.raw_content
                        .entry(id)
                        .or_insert_with(|| SecretBytes(padded.to_vec()));
                }
                if sealed {
                    let ts = s.timestamp(delivery_timestamp)?;
                    let _ = s.add_queue(
                        source,
                        ts,
                        QueueKind::Receipt,
                        wire::Content {
                            receipt: Some(wire::ReceiptMessage {
                                kind: Some(0),
                                timestamps: vec![timestamp],
                            }),
                            ..Default::default()
                        },
                        None,
                    )?;
                }
                return Ok(ReceiveOutcome::Message(id));
            }
            return s.retain_unknown(source.service_id_string(), timestamp, padded);
        }
        if let Some(receipt) = &content.receipt {
            let state = match receipt.kind {
                Some(0) => Delivery::Delivered,
                Some(1 | 2) => Delivery::Read,
                _ => return s.retain_unknown(source.service_id_string(), timestamp, padded),
            };
            update_receipt(s, self.account.aci, source, &receipt.timestamps, state)?;
            return Ok(ReceiveOutcome::Receipt);
        }
        if let Some(sync) = &content.sync {
            // Sync messages may change local account state only when the sender
            // is another authenticated device of our own pre-pinned ACI identity.
            if source != self.account.aci
                || destination != self.account.aci
                || source_device == self.account.device
            {
                return s.retain_unknown(source.service_id_string(), timestamp, raw_envelope);
            }
            if let Some(sent) = &sync.sent {
                if let Some(data) = &sent.message {
                    if data.group.is_some() {
                        let stamp = sent.timestamp.or(data.timestamp).unwrap_or_default();
                        return groups::receive_group(s, source, source_device, true, false, stamp,
                            data, raw_envelope);
                    }
                    let target = wire::service_id(
                        sent.destination.as_deref(),
                        sent.destination_binary.as_deref(),
                    );
                    let sent_timestamp = sent.timestamp.or(data.timestamp);
                    if let (Some(target), Some(stamp), Some(delete)) =
                        (target, sent_timestamp, data.delete.as_deref())
                    {
                        if data.group.is_none() && apply_delete(s, target, source, stamp, delete)? {
                            return Ok(ReceiveOutcome::Sync);
                        }
                    }
                    if let (Some(target), Some(sent_timestamp), Some(body)) =
                        (target, sent_timestamp, simple_text(data))
                    {
                        if sent_timestamp == 0
                            || data.timestamp.is_some_and(|t| t != sent_timestamp)
                        {
                            return s.retain_unknown(
                                source.service_id_string(),
                                timestamp,
                                raw_envelope,
                            );
                        }
                        s.contact_for(target)?;
                        let id = insert_message(
                            s,
                            target,
                            source,
                            source_device,
                            true,
                            sent_timestamp,
                            body,
                            Delivery::Submitted,
                        )?;
                        if !s.messages.iter().any(|row| row.id == id && row.deleted) {
                            s.raw_content
                                .entry(id)
                                .or_insert_with(|| SecretBytes(padded.to_vec()));
                        }
                        return Ok(ReceiveOutcome::Sync);
                    }
                    if data.view_once == Some(true) || data.expire_timer.unwrap_or_default() > 0 {
                        return s.retain_unknown(
                            source.service_id_string(),
                            timestamp,
                            raw_envelope,
                        );
                    }
                }
            }
            if let Some(contacts) = &sync.contacts {
                let pointer = contacts.blob.as_ref().ok_or(Error::Invalid)?;
                contacts::validate_pointer(pointer)?;
                if s.contact_jobs.len() >= MAX_JOBS {
                    return Err(Error::Capacity);
                }
                let id = s.id()?;
                s.contact_jobs.push(ContactJobRecord {
                    id,
                    pointer: SecretBytes(pointer.encode_to_vec()),
                    complete: contacts.complete.unwrap_or_default(),
                    timestamp,
                });
                return Ok(ReceiveOutcome::ContactSync(id));
            }
            if !sync.read.is_empty() {
                for read in &sync.read {
                    if let (Some(from), Some(stamp)) = (
                        wire::service_id(read.sender.as_deref(), read.sender_binary.as_deref()),
                        read.timestamp,
                    ) {
                        for row in s.messages.iter_mut().filter(|r| {
                            !r.outgoing
                                && r.sender == from.service_id_string()
                                && r.timestamp == stamp
                        }) {
                            row.state = Delivery::Read;
                        }
                    }
                }
                return Ok(ReceiveOutcome::Sync);
            }
        }
        if content.sender_key_distribution.is_some()
            && content.data.is_none()
            && content.sync.is_none()
        {
            return Ok(ReceiveOutcome::Sync);
        }
        s.retain_unknown(source.service_id_string(), timestamp, padded)
    }
    pub fn contact_jobs(&self) -> Result<Vec<ContactJob>> {
        let (_, s) = self.load()?;
        s.contact_jobs
            .iter()
            .map(|job| {
                let pointer = wire::AttachmentPointer::decode(job.pointer.0.as_slice())
                    .map_err(|_| Error::Storage)?;
                contacts::validate_pointer(&pointer)?;
                Ok(ContactJob {
                    id: job.id,
                    cdn_number: pointer.cdn_number.unwrap_or_default(),
                    cdn_key: pointer.cdn_key,
                    cdn_id: pointer.cdn_id,
                })
            })
            .collect()
    }
    /// The encrypted attachment comes from an untrusted CDN. Verify both the
    /// authenticated pointer digest and attachment MAC before decrypting.
    pub fn apply_contact_blob(&mut self, id: u64, encrypted: &[u8]) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let index = s
            .contact_jobs
            .iter()
            .position(|job| job.id == id)
            .ok_or(Error::State)?;
        let pointer = wire::AttachmentPointer::decode(s.contact_jobs[index].pointer.0.as_slice())
            .map_err(|_| Error::Storage)?;
        let records = contacts::decrypt_contacts(&pointer, encrypted)?;
        let synced_at = s.contact_jobs[index].timestamp;
        // Merge updates by stable service ID, preserving local conversations and
        // history even if the primary's complete list omits a previous contact.
        for mut record in records {
            let key = record
                .service_id
                .clone()
                .or_else(|| record.number.as_ref().map(|n| format!("number:{n}")))
                .ok_or(Error::Invalid)?;
            if !s.contacts.contains_key(&key) && s.contacts.len() >= MAX_CONTACTS {
                return Err(Error::Capacity);
            }
            if s.contacts
                .get(&key)
                .is_some_and(|record| record.synced_at > synced_at)
            {
                continue;
            }
            let id = s
                .contacts
                .get(&key)
                .map(|c| c.id)
                .map_or_else(|| s.id(), Ok)?;
            record.id = id;
            record.synced_at = synced_at;
            s.contacts.insert(key, record);
        }
        s.contact_jobs.remove(index);
        s.last_contact_sync = s.last_contact_sync.max(synced_at);
        self.commit(seq, &s)
    }
    /// Persist all new private prekeys before returning uploadable public
    /// counterparts. Pending uncertain batches reuse exactly the stored keys.
    pub fn prepare_prekeys(
        &mut self,
        identity: ServiceIdKind,
        count: usize,
    ) -> Result<PreKeyBatch> {
        if count == 0 || count > 100 {
            return Err(Error::Invalid);
        }
        let (seq, mut s) = self.load()?;
        let local = s.local_mut(identity)?;
        let mut random = rng()?;
        let pair = local.identities.keypair()?;
        let timestamp = now()?;
        if local.ec_upload_ids.is_empty() && !local.uploaded_ec {
            if local.ec.0.len().saturating_add(count) > MAX_PREKEYS {
                return Err(Error::Capacity);
            }
            for _ in 0..count {
                let id = next_prekey_id(&mut local.ec_counter, &local.ec.0)?;
                let record = PreKeyRecord::new(id.into(), &KeyPair::generate(&mut random));
                local.ec.0.insert(id, SecretBytes(record.serialize()?));
                local.ec_upload_ids.insert(id);
            }
        }
        if local.pq_upload_ids.is_empty() && !local.uploaded_pq {
            if local.kyber.records.len().saturating_add(count) > MAX_PREKEYS {
                return Err(Error::Capacity);
            }
            for _ in 0..count {
                let id = next_prekey_id(&mut local.pq_counter, &local.kyber.records)?;
                let key = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut random);
                let signature = pair
                    .private_key()
                    .calculate_signature(&key.public_key.serialize(), &mut random)
                    .map_err(|_| Error::Invalid)?;
                let record = KyberPreKeyRecord::new(id.into(), timestamp, &key, &signature);
                local
                    .kyber
                    .records
                    .insert(id, SecretBytes(record.serialize()?));
                local.pq_upload_ids.insert(id);
            }
        }
        let batch = prekey_batch(local, identity)?;
        self.commit(seq, &s)?;
        Ok(batch)
    }
    /// Only definitive service acceptance clears the pending upload checkpoint.
    pub fn mark_prekeys_uploaded(
        &mut self,
        identity: ServiceIdKind,
        kind: PreKeyKind,
    ) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let local = s.local_mut(identity)?;
        match kind {
            PreKeyKind::Ec => {
                local.ec_upload_ids.clear();
                local.uploaded_ec = true;
                local.ec_attempted = false;
            }
            PreKeyKind::Kyber => {
                local.pq_upload_ids.clear();
                local.uploaded_pq = true;
                local.pq_attempted = false;
            }
        }
        self.commit(seq, &s)
    }
    /// Persist the attempt before calling the transport. A crash or ambiguous
    /// reply never causes an old externally exposed one-time batch to be reused.
    pub fn mark_prekeys_attempted(
        &mut self,
        identity: ServiceIdKind,
        kind: PreKeyKind,
    ) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let local = s.local_mut(identity)?;
        match kind {
            PreKeyKind::Ec => {
                if local.ec_upload_ids.is_empty() || local.ec_attempted {
                    return Err(Error::State);
                }
                local.ec_attempted = true;
            }
            PreKeyKind::Kyber => {
                if local.pq_upload_ids.is_empty() || local.pq_attempted {
                    return Err(Error::State);
                }
                local.pq_attempted = true;
            }
        }
        self.commit(seq, &s)
    }
    pub fn resolve_prekey_upload(
        &mut self,
        identity: ServiceIdKind,
        kind: PreKeyKind,
        confirmed: bool,
    ) -> Result<()> {
        if confirmed {
            return self.mark_prekeys_uploaded(identity, kind);
        }
        let (seq, mut s) = self.load()?;
        let local = s.local_mut(identity)?;
        match kind {
            PreKeyKind::Ec => {
                local.ec_upload_ids.clear();
                local.ec_attempted = false;
                local.uploaded_ec = false;
            }
            PreKeyKind::Kyber => {
                local.pq_upload_ids.clear();
                local.pq_attempted = false;
                local.uploaded_pq = false;
            }
        }
        self.commit(seq, &s)
    }
    /// Call only after a fresh service count says replenishment is necessary.
    /// Keep unused previous private records to decrypt already queued messages.
    pub fn request_prekey_replenishment(
        &mut self,
        identity: ServiceIdKind,
        kind: PreKeyKind,
    ) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let local = s.local_mut(identity)?;
        match kind {
            PreKeyKind::Ec => local.uploaded_ec = false,
            PreKeyKind::Kyber => local.uploaded_pq = false,
        };
        self.commit(seq, &s)
    }
    pub fn prekeys_uploaded(&self, identity: ServiceIdKind) -> Result<(bool, bool)> {
        let (_, s) = self.load()?;
        let local = s.local(identity)?;
        Ok((local.uploaded_ec, local.uploaded_pq))
    }
}

fn conversation_views(s: &Journal) -> Result<Vec<ConversationView>> {
    let mut grouped: BTreeMap<&str, (u32, Vec<MessageView>)> = BTreeMap::new();
    for row in s.messages.iter().rev() {
        let (unread, messages) = grouped.entry(row.peer.as_str()).or_default();
        if !row.outgoing && row.state != Delivery::Read {
            *unread += 1;
        }
        if messages.len() < 250 {
            messages.push(MessageView::from_message(row));
        }
    }
    let mut views = Vec::new();
    for contact in s.contacts.values() {
        let Some(target) = contact.service_id.as_deref().map(service).transpose()? else {
            continue;
        };
        let peer = target.service_id_string();
        let (unread, mut messages) = grouped.remove(peer.as_str()).unwrap_or_default();
        messages.reverse();
        if messages.is_empty() && !s.opened.contains(&contact.id) {
            continue;
        }
        views.push(ConversationView {
            id: contact.id,
            target,
            name: contact
                .name
                .clone()
                .or_else(|| contact.number.clone())
                .unwrap_or(peer),
            unread,
            messages,
        });
    }
    views.sort_by_key(|view| core::cmp::Reverse(view.messages.last().map_or(0, |m| m.timestamp)));
    Ok(views)
}
fn parse_cipher(kind: i32, bytes: &[u8]) -> Result<CiphertextMessage> {
    match kind {
        wire::PREKEY => Ok(CiphertextMessage::PreKeySignalMessage(
            PreKeySignalMessage::try_from(bytes)?,
        )),
        wire::DOUBLE_RATCHET => Ok(CiphertextMessage::SignalMessage(SignalMessage::try_from(
            bytes,
        )?)),
        _ => Err(Error::Unsupported),
    }
}
fn seen_key(e: &wire::Envelope, raw: &[u8]) -> Result<String> {
    if let Some(guid) = wire::guid(e) {
        return Ok(format!("guid:{guid}"));
    }
    if e.server_guid.is_some() || e.server_guid_binary.is_some() {
        return Err(Error::Invalid);
    }
    Ok(format!("sha256:{}", STANDARD.encode(hex_sha(raw))))
}
fn sent_content(target: ServiceId, timestamp: u64, data: wire::DataMessage) -> wire::Content {
    wire::Content {
        sync: Some(wire::SyncMessage {
            sent: Some(wire::SyncSent {
                destination: Some(target.service_id_string()),
                destination_binary: Some(target.service_id_binary()),
                timestamp: Some(timestamp),
                message: Some(data),
                expiration_start: Some(timestamp),
                recipient_update: Some(false),
                unidentified_status: Vec::new(),
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}
fn simple_text(data: &wire::DataMessage) -> Option<&str> {
    if data.group.is_some()
        || data.reaction.is_some()
        || data.delete.is_some()
        || data.view_once == Some(true)
        || data.expire_timer.unwrap_or_default() != 0
        || data.flags.unwrap_or_default() != 0
        || data.required_protocol_version.unwrap_or_default() > 8
    {
        return None;
    }
    if let Some(body) = data
        .body
        .as_deref()
        .filter(|body| !body.is_empty() && body.len() <= MAX_INLINE_TEXT_BYTES)
    {
        return Some(body);
    }
    // A media-only message is a real conversation event. Its authenticated
    // attachment pointers are retained in raw_content, including unsupported
    // formats; the UI can project their download/open state separately.
    if !data.attachments.is_empty() && data.body.as_ref().is_none_or(|body| body.is_empty()) {
        return Some("");
    }
    None
}
fn insert_message(
    s: &mut Journal,
    target: ServiceId,
    source: ServiceId,
    source_device: DeviceId,
    outgoing: bool,
    timestamp: u64,
    body: &str,
    delivery: Delivery,
) -> Result<u64> {
    let peer = target.service_id_string();
    let sender = source.service_id_string();
    if let Some(existing) = s.messages.iter().find(|r| {
        r.peer == peer && r.outgoing == outgoing && r.timestamp == timestamp && r.sender == sender
    }) {
        return if existing.deleted || existing.body == body {
            Ok(existing.id)
        } else {
            Err(Error::Invalid)
        };
    }
    if s.messages.len() >= MAX_RECORDS {
        return Err(Error::Capacity);
    }
    let id = s.id()?;
    let deleted = s
        .tombstones
        .contains(&(peer.clone(), sender.clone(), timestamp));
    s.messages.push(Message {
        id,
        peer,
        sender,
        sender_device: source_device.into(),
        outgoing,
        timestamp,
        body: if deleted {
            "Message deleted".to_owned()
        } else {
            body.to_owned()
        },
        state: delivery,
        deleted,
    });
    Ok(id)
}
fn apply_delete(
    s: &mut Journal,
    peer: ServiceId,
    sender: ServiceId,
    delete_stamp: u64,
    bytes: &[u8],
) -> Result<bool> {
    let Ok(delete) = wire::RemoteDelete::decode(bytes) else {
        return Ok(false);
    };
    let Some(timestamp) = delete.target_timestamp else {
        return Ok(false);
    };
    if timestamp == 0 || timestamp >= delete_stamp {
        return Ok(false);
    }
    let peer = peer.service_id_string();
    let sender = sender.service_id_string();
    if s.tombstones.len() >= MAX_SEEN
        && !s
            .tombstones
            .contains(&(peer.clone(), sender.clone(), timestamp))
    {
        return Err(Error::Capacity);
    }
    s.tombstones
        .insert((peer.clone(), sender.clone(), timestamp));
    for row in s
        .messages
        .iter_mut()
        .filter(|r| r.peer == peer && r.sender == sender && r.timestamp == timestamp)
    {
        row.body.zeroize();
        row.body = "Message deleted".to_owned();
        row.deleted = true;
        s.raw_content.remove(&row.id);
    }
    Ok(true)
}
fn submit_in(s: &mut Journal, id: u64, own: ServiceId) -> Result<()> {
    let q = s.outbox.iter().find(|q| q.id == id).ok_or(Error::State)?;
    if q.kind == QueueKind::MediaUpload {
        return Err(Error::State);
    }
    if q.state >= Delivery::Submitted {
        return Ok(());
    }
    if !matches!(q.state, Delivery::Ready | Delivery::Uncertain) || !q.prepared_complete {
        return Err(Error::State);
    }
    let transcript = if q.kind == QueueKind::Text {
        let content = wire::Content::decode(wire::unpad(&q.payload.0).ok_or(Error::State)?)
            .map_err(|_| Error::State)?;
        Some((
            q.timestamp,
            sent_content(service(&q.target)?, q.timestamp, content.data.ok_or(Error::State)?),
        ))
    } else if q.kind == QueueKind::GroupText
        && s.outbox
            .iter()
            .filter(|other| {
                other.kind == QueueKind::GroupText
                    && other.message == q.message
                    && other.timestamp == q.timestamp
                    && other.id != id
            })
            .all(|other| other.state >= Delivery::Submitted)
    {
        let content = wire::Content::decode(wire::unpad(&q.payload.0).ok_or(Error::State)?)
            .map_err(|_| Error::State)?;
        let recipients = s
            .outbox
            .iter()
            .filter(|other| {
                other.kind == QueueKind::GroupText
                    && other.message == q.message
                    && other.timestamp == q.timestamp
            })
            .map(|other| service(&other.target))
            .collect::<Result<Vec<_>>>()?;
        Some((
            q.timestamp,
            groups::group_sent(q.timestamp, content.data.ok_or(Error::State)?, &recipients),
        ))
    } else {
        None
    };
    s.set_state(id, Delivery::Submitted)?;
    let job = s
        .outbox
        .iter_mut()
        .find(|q| q.id == id)
        .ok_or(Error::State)?;
    job.payload.0.zeroize();
    job.payload.0.clear();
    job.devices.clear();
    job.prepared_complete = false;
    if let Some((timestamp, content)) = transcript {
        let _ = s.add_queue(
            own,
            timestamp,
            QueueKind::Sync,
            content,
            None,
        )?;
    }
    Ok(())
}
fn update_receipt(
    s: &mut Journal,
    own: ServiceId,
    source: ServiceId,
    timestamps: &[u64],
    delivery: Delivery,
) -> Result<()> {
    let source = source.service_id_string();
    let confirmed = s
        .outbox
        .iter()
        .filter(|q| {
            matches!(q.kind, QueueKind::Text | QueueKind::GroupText)
                && q.state == Delivery::Uncertain
                && q.target == source
                && timestamps.contains(&q.timestamp)
        })
        .map(|q| q.id)
        .collect::<Vec<_>>();
    for id in confirmed {
        submit_in(s, id, own)?;
    }
    let group_jobs = s.outbox.iter().filter(|q| q.kind == QueueKind::GroupText
        && q.target == source && timestamps.contains(&q.timestamp)
        && q.state >= Delivery::Submitted).map(|q| (q.id, q.state.max(delivery))).collect::<Vec<_>>();
    for (job, state) in group_jobs {
        s.set_state(job, state)?;
    }
    // An unlocated or newly promoted attachment has not entered the recipient
    // ratchet. A receipt guessing its timestamp cannot confirm a send.
    let unsent_media: BTreeSet<_> = s
        .outbox
        .iter()
        .filter(|job| {
            job.kind == QueueKind::MediaUpload
                || (matches!(job.kind, QueueKind::Text | QueueKind::Sync)
                    && job.state == Delivery::Pending
                    && !job.prepared_complete
                    && job.message.is_some_and(|id| s.raw_content.contains_key(&id)))
        })
        .filter_map(|job| job.message)
        .collect();
    for row in s.messages.iter_mut().filter(|row| {
        row.outgoing
            && row.peer == source
            && timestamps.contains(&row.timestamp)
            && !unsent_media.contains(&row.id)
    }) {
        row.state = row.state.max(delivery);
    }
    Ok(())
}
fn next_prekey_id(counter: &mut u32, existing: &BTreeMap<u32, SecretBytes>) -> Result<u32> {
    while existing.contains_key(counter) {
        *counter = counter.checked_add(1).ok_or(Error::Capacity)?;
    }
    let id = *counter;
    if id > 0x00ff_ffff {
        return Err(Error::Capacity);
    }
    *counter = counter.checked_add(1).ok_or(Error::Capacity)?;
    Ok(id)
}
fn prekey_batch(local: &LocalState, identity: ServiceIdKind) -> Result<PreKeyBatch> {
    let ec_ids = if local.ec_attempted {
        BTreeSet::new()
    } else {
        local.ec_upload_ids.clone()
    };
    let pq_ids = if local.pq_attempted {
        BTreeSet::new()
    } else {
        local.pq_upload_ids.clone()
    };
    let ec = ec_ids
        .iter()
        .filter_map(|id| local.ec.0.get(id))
        .map(|bytes| PreKeyRecord::deserialize(&bytes.0).map_err(Error::from))
        .collect::<Result<_>>()?;
    let kyber = pq_ids
        .iter()
        .filter_map(|id| local.kyber.records.get(id))
        .map(|bytes| KyberPreKeyRecord::deserialize(&bytes.0).map_err(Error::from))
        .collect::<Result<_>>()?;
    Ok(PreKeyBatch {
        identity,
        ec,
        kyber,
        ec_uncertain: local.ec_attempted,
        kyber_uncertain: local.pq_attempted,
    })
}

#[cfg(test)]
mod tests;
