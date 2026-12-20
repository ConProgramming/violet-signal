//! GroupV2 state, pending messages and per-member fanout in the same encrypted
//! journal transaction as ratchet state. Existing v1 journal fields remain
//! byte-compatible; tagged deferred records carry the additional typed state.
use super::*;
use bincode::Options as _;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};
mod creation;
pub use creation::{
    GroupCreationJob, GroupCreationProfile, MAX_CREATE_MEMBERS, MAX_CREATE_TITLE_BYTES,
};

pub type GroupId = [u8; 32];
const STATE: &str = "signal-group-state-v2";
const RECEIVE: &str = "signal-group-receive-v2";
const RECEIVE_MEDIA: &str = "signal-group-receive-media-v1";
const RECEIVE_CREATION: &str = "signal-group-receive-creation-v1";
const SEND: &str = "signal-group-send-v2";
const SEND_MEDIA: &str = "signal-group-send-media-v1";
const REFRESH: &str = "signal-group-refresh-v2";
const MAX_GROUPS: usize = 512;
const MAX_GROUP_MEMBERS: usize = 1000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupMemberState {
    pub service_id: ServiceId,
    pub administrator: bool,
    pub joined_revision: u32,
}

pub struct GroupState {
    pub group_id: GroupId,
    pub title: String,
    pub revision: u32,
    pub members: Vec<GroupMemberState>,
    pub announcements_only: bool,
    pub terminated: bool,
    pub disappearing_seconds: u32,
}

pub struct GroupFetchJob {
    pub group_id: GroupId,
    pub master_key: Zeroizing<[u8; 32]>,
}

pub struct GroupConversationView {
    pub id: u64,
    pub group_id: GroupId,
    pub name: String,
    pub unread: u32,
    pub messages: Vec<MessageView>,
    pub can_send: bool,
    pub can_retry: bool,
}

impl Drop for GroupConversationView {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

struct Context {
    key: Zeroizing<[u8; 32]>,
    group_id: GroupId,
    revision: u32,
    delete_data: bool,
}

fn context(bytes: &[u8]) -> Result<Context> {
    let mut raw = wire::GroupContextV2::decode(bytes).map_err(|_| Error::Invalid)?;
    let key = Zeroizing::new(raw.master_key.take().ok_or(Error::Invalid)?);
    let key: Zeroizing<[u8; 32]> =
        Zeroizing::new(key.as_slice().try_into().map_err(|_| Error::Invalid)?);
    if key.iter().all(|byte| *byte == 0) {
        return Err(Error::Invalid);
    }
    let params = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*key));
    Ok(Context {
        key,
        group_id: params.get_group_identifier(),
        revision: raw.revision.ok_or(Error::Invalid)?,
        delete_data: raw.delete_data.is_some(),
    })
}

#[derive(Serialize, Deserialize)]
struct StoredMember {
    name: String,
    administrator: bool,
    joined_revision: u32,
}

#[derive(Serialize, Deserialize)]
struct GroupRecord {
    key: [u8; 32],
    group_id: GroupId,
    revision: Option<u32>,
    title: String,
    members: Vec<StoredMember>,
    announcements_only: bool,
    terminated: bool,
    disappearing_seconds: u32,
}

impl Drop for GroupRecord {
    fn drop(&mut self) {
        self.key.zeroize();
        self.title.zeroize();
        self.members
            .iter_mut()
            .for_each(|member| member.name.zeroize());
    }
}

impl GroupRecord {
    fn member(&self, name: &str, revision: u32) -> bool {
        self.revision.is_some_and(|known| known >= revision)
            && self
                .members
                .iter()
                .any(|member| member.name == name && member.joined_revision <= revision)
    }
    fn allowed(&self, own: &str) -> bool {
        self.revision.is_some()
            && !self.terminated
            && self.disappearing_seconds == 0
            && self.members.iter().any(|member| {
                member.name == own && (!self.announcements_only || member.administrator)
            })
    }
    fn peer(&self) -> String {
        peer(&self.group_id)
    }
}

#[derive(Serialize, Deserialize)]
struct PendingReceive {
    group_id: GroupId,
    revision: u32,
    sender: String,
    device: u32,
    outgoing: bool,
    sealed: bool,
    timestamp: u64,
    body: Option<String>,
    raw_envelope: SecretBytes,
}

impl Drop for PendingReceive {
    fn drop(&mut self) {
        self.sender.zeroize();
        self.body.zeroize();
    }
}

// A separate deferred tag preserves the existing encrypted text record format.
#[derive(Serialize, Deserialize)]
struct PendingMediaReceive {
    receive: PendingReceive,
    data: SecretBytes,
}

#[derive(Serialize, Deserialize)]
struct PendingSend {
    group_id: GroupId,
    message: u64,
}

fn encode<T: Serialize>(data: &T) -> Result<SecretBytes> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(snapshot::MAX_BYTES as u64)
        .serialize(data)
        .map(SecretBytes)
        .map_err(|_| Error::Storage)
}
fn decode<T: serde::de::DeserializeOwned>(record: &Deferred) -> Result<T> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(snapshot::MAX_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(&record._content.0)
        .map_err(|_| Error::Storage)
}
fn pending_receive(record: &Deferred) -> Result<(PendingReceive, Option<SecretBytes>)> {
    if record._source == RECEIVE_MEDIA {
        let media: PendingMediaReceive = decode(record)?;
        Ok((media.receive, Some(media.data)))
    } else {
        Ok((decode(record)?, None))
    }
}

fn add<T: Serialize>(s: &mut Journal, kind: &str, data: &T) -> Result<u64> {
    if s.deferred.len() >= MAX_RECORDS {
        return Err(Error::Capacity);
    }
    let id = s.id()?;
    s.deferred.push(Deferred {
        _id: id,
        _source: kind.to_owned(),
        _timestamp: 0,
        _content: encode(data)?,
    });
    Ok(id)
}
fn find(s: &Journal, group_id: &GroupId) -> Result<Option<(usize, GroupRecord)>> {
    for (index, item) in s
        .deferred
        .iter()
        .enumerate()
        .filter(|(_, item)| item._source == STATE)
    {
        let group: GroupRecord = decode(item)?;
        if &group.group_id == group_id {
            return Ok(Some((index, group)));
        }
    }
    Ok(None)
}
fn by_conversation(s: &Journal, id: u64) -> Result<GroupRecord> {
    let item = s
        .deferred
        .iter()
        .find(|item| item._source == STATE && item._id == id)
        .ok_or(Error::State)?;
    decode(item)
}
fn peer(id: &GroupId) -> String {
    format!("group-v2:{}", STANDARD.encode(id))
}
fn ensure(s: &mut Journal, context: &Context) -> Result<()> {
    if let Some((_, group)) = find(s, &context.group_id)? {
        return if group.key == *context.key {
            Ok(())
        } else {
            Err(Error::Invalid)
        };
    }
    if s.deferred
        .iter()
        .filter(|record| record._source == STATE)
        .count()
        >= MAX_GROUPS
    {
        return Err(Error::Capacity);
    }
    add(
        s,
        STATE,
        &GroupRecord {
            key: *context.key,
            group_id: context.group_id,
            revision: None,
            title: "Signal group".into(),
            members: Vec::new(),
            announcements_only: false,
            terminated: false,
            disappearing_seconds: 0,
        },
    )?;
    Ok(())
}

/// Called after genuine envelope/session authentication and before the normal
/// journal commit and server ACK. Group text and regular media wait for an
/// authenticated roster before their decrypted content becomes visible.
pub(super) fn receive_group(
    s: &mut Journal,
    source: ServiceId,
    device: DeviceId,
    outgoing: bool,
    sealed: bool,
    timestamp: u64,
    data: &wire::DataMessage,
    raw_envelope: &[u8],
) -> Result<ReceiveOutcome> {
    let Ok(ctx) = context(data.group.as_deref().ok_or(Error::Invalid)?) else {
        return s.retain_unknown("unsupported-group".into(), timestamp, raw_envelope);
    };
    ensure(s, &ctx)?;
    let supported = source.kind() == ServiceIdKind::Aci
        && timestamp != 0
        && data.timestamp.is_none_or(|stamp| stamp == timestamp)
        && data.view_once != Some(true)
        && data.expire_timer.unwrap_or_default() == 0
        && data.reaction.is_none()
        && data.delete.is_none()
        && data.flags.unwrap_or_default() == 0
        && data.required_protocol_version.unwrap_or_default() <= 8
        && !ctx.delete_data;
    let body = if supported {
        match data.body.as_deref() {
            Some(body) if !body.is_empty() && body.len() <= MAX_INLINE_TEXT_BYTES => {
                Some(body.to_owned())
            }
            None | Some("") if !data.attachments.is_empty() => Some(String::new()),
            _ => None,
        }
    } else {
        None
    };
    let creation = supported
        && ctx.revision == 0
        && data.body.is_none()
        && data.attachments.is_empty()
        && data.profile_key.as_ref().is_some_and(|key| key.len() == 32)
        && wire::GroupContextV2::decode(data.group.as_deref().ok_or(Error::Invalid)?)
            .is_ok_and(|group| group.group_change.is_none());
    let receive = PendingReceive {
        group_id: ctx.group_id,
        revision: ctx.revision,
        sender: source.service_id_string(),
        device: device.into(),
        outgoing,
        sealed,
        timestamp,
        body,
        raw_envelope: SecretBytes(raw_envelope.to_vec()),
    };
    if creation {
        add(s, RECEIVE_CREATION, &receive)?;
    } else if receive.body.is_some() && !data.attachments.is_empty() {
        add(
            s,
            RECEIVE_MEDIA,
            &PendingMediaReceive {
                receive,
                data: SecretBytes(data.encode_to_vec()),
            },
        )?;
    } else {
        add(s, RECEIVE, &receive)?;
    }
    Ok(ReceiveOutcome::Sync)
}

fn group_message(
    s: &mut Journal,
    group_id: &GroupId,
    sender: &str,
    device: u32,
    outgoing: bool,
    timestamp: u64,
    body: &str,
    delivery: Delivery,
) -> Result<u64> {
    let peer = peer(group_id);
    if let Some(existing) = s.messages.iter().find(|row| {
        row.peer == peer
            && row.sender == sender
            && row.timestamp == timestamp
            && row.outgoing == outgoing
    }) {
        return if existing.body == body || existing.deleted {
            Ok(existing.id)
        } else {
            Err(Error::Invalid)
        };
    }
    if s.messages.len() >= MAX_RECORDS {
        return Err(Error::Capacity);
    }
    let id = s.id()?;
    s.messages.push(Message {
        id,
        peer,
        sender: sender.to_owned(),
        sender_device: device,
        outgoing,
        timestamp,
        body: body.to_owned(),
        state: delivery,
        deleted: false,
    });
    Ok(id)
}

fn payload(group: &GroupRecord, body: &str, timestamp: u64, profile: &[u8]) -> wire::DataMessage {
    wire::DataMessage {
        body: Some(body.to_owned()),
        timestamp: Some(timestamp),
        profile_key: Some(profile.to_vec()),
        group: Some(
            wire::GroupContextV2 {
                master_key: Some(group.key.to_vec()),
                revision: group.revision,
                group_change: None,
                delete_data: None,
            }
            .encode_to_vec(),
        ),
        required_protocol_version: Some(0),
        expire_timer: Some(0),
        expire_timer_version: Some(1),
        ..Default::default()
    }
}

/// A media pointer is visible only when the durable row and its authenticated
/// group context agree. Previously authorized history remains readable after
/// removal from a group; pending incoming content has no raw_content row.
pub(super) fn attachment_matches_group(
    s: &Journal,
    row: &Message,
    data: &wire::DataMessage,
) -> Result<bool> {
    let Some(raw) = data.group.as_deref() else {
        return Ok(false);
    };
    let ctx = context(raw)?;
    let Some((_, group)) = find(s, &ctx.group_id)? else {
        return Ok(false);
    };
    Ok(row.peer == group.peer()
        && group.key == *ctx.key
        && group
            .revision
            .is_some_and(|revision| revision >= ctx.revision))
}

fn stored_media_data(s: &Journal, message: u64) -> Result<Option<wire::DataMessage>> {
    let Some(raw) = s.raw_content.get(&message) else {
        return Ok(None);
    };
    let content = wire::Content::decode(raw.0.as_slice()).map_err(|_| Error::Storage)?;
    Ok(content
        .data
        .or_else(|| {
            content
                .sync
                .and_then(|sync| sync.sent)
                .and_then(|sent| sent.message)
        })
        .filter(|data| !data.attachments.is_empty()))
}

pub(super) fn queue_media_row(
    s: &mut Journal,
    conversation: u64,
    own: ServiceId,
    device: DeviceId,
    timestamp: u64,
    caption: &str,
    profile: &[u8],
) -> Result<(u64, wire::DataMessage)> {
    let group = by_conversation(s, conversation)?;
    let own = own.service_id_string();
    if !group.allowed(&own) {
        return Err(Error::Unsupported);
    }
    let message = group_message(
        s,
        &group.group_id,
        &own,
        device.into(),
        true,
        timestamp,
        caption,
        Delivery::Pending,
    )?;
    let mut data = payload(&group, caption, timestamp, profile);
    if caption.is_empty() {
        data.body = None;
    }
    Ok((message, data))
}

fn media_job_context(job: &Queued) -> Result<Option<Context>> {
    if job.kind != QueueKind::MediaUpload {
        return Ok(None);
    }
    let content = wire::Content::decode(wire::unpad(&job.payload.0).ok_or(Error::State)?)
        .map_err(|_| Error::Storage)?;
    content
        .data
        .as_ref()
        .ok_or(Error::Storage)?
        .group
        .as_deref()
        .map(context)
        .transpose()
}

pub(super) fn is_group_upload(job: &Queued) -> Result<bool> {
    Ok(media_job_context(job)?.is_some())
}

fn media_upload_group(s: &Journal, job: &Queued) -> Result<Option<GroupRecord>> {
    let Some(ctx) = media_job_context(job)? else {
        return Ok(None);
    };
    let (_, group) = find(s, &ctx.group_id)?.ok_or(Error::State)?;
    let row = s
        .messages
        .iter()
        .find(|row| Some(row.id) == job.message)
        .ok_or(Error::State)?;
    // The own ACI is only an internal placeholder, never a recipient. A
    // media-upload job cannot be mistaken for a direct or group fanout send.
    if job.target != s.aci_name
        || !row.outgoing
        || row.sender != s.aci_name
        || row.peer != group.peer()
        || row.timestamp != job.timestamp
        || group.key != *ctx.key
        || group
            .revision
            .is_none_or(|revision| revision < ctx.revision)
    {
        return Err(Error::Storage);
    }
    Ok(Some(group))
}

pub(super) fn media_upload_fetch(s: &Journal, job: &Queued) -> Result<Option<GroupFetchJob>> {
    Ok(media_upload_group(s, job)?.map(|group| GroupFetchJob {
        group_id: group.group_id,
        master_key: Zeroizing::new(group.key),
    }))
}

/// Persist the verified CDN pointer and existing deferred GroupV2 send in the
/// same journal commit. Fresh roster processing, not the uploader, creates
/// actual per-recipient ratchet jobs.
pub(super) fn stage_uploaded_media(
    s: &mut Journal,
    at: usize,
    data: &wire::DataMessage,
) -> Result<bool> {
    let job = s.outbox.get(at).ok_or(Error::State)?;
    let Some(group) = media_upload_group(s, job)? else {
        return Ok(false);
    };
    let message = job.message.ok_or(Error::State)?;
    let timestamp = job.timestamp;
    let row = s
        .messages
        .iter()
        .find(|row| row.id == message)
        .ok_or(Error::State)?;
    if !attachment_matches_group(s, row, data)? {
        return Err(Error::Storage);
    }
    s.raw_content.insert(
        message,
        SecretBytes(group_sent(timestamp, data.clone(), &[]).encode_to_vec()),
    );
    s.messages
        .iter_mut()
        .find(|row| row.id == message)
        .ok_or(Error::State)?
        .state = Delivery::Pending;
    add(
        s,
        SEND_MEDIA,
        &PendingSend {
            group_id: group.group_id,
            message,
        },
    )?;
    s.outbox.remove(at);
    Ok(true)
}

fn retryable_group_job(job: &Queued, group: &GroupRecord) -> bool {
    if !matches!(
        job.state,
        Delivery::Failed | Delivery::Uncertain | Delivery::Paused
    ) {
        return false;
    }
    match job.kind {
        QueueKind::GroupText => queued_context(job).is_ok_and(|ctx| {
            ctx.group_id == group.group_id
                && *ctx.key == group.key
                && group.revision == Some(ctx.revision)
                && group.member(&job.target, ctx.revision)
        }),
        QueueKind::MediaUpload => {
            job.state != Delivery::Uncertain
                && media_job_context(job).is_ok_and(|ctx| {
                    ctx.is_some_and(|ctx| ctx.group_id == group.group_id && *ctx.key == group.key)
                })
        }
        _ => false,
    }
}

impl MessageStore {
    /// Work is only selected from protected authenticated inbound context or
    /// an explicitly queued outgoing group message.
    pub fn next_group_fetch(&self) -> Result<Option<GroupFetchJob>> {
        let (_, s) = self.load()?;
        for record in &s.deferred {
            let group_id = match record._source.as_str() {
                RECEIVE | RECEIVE_MEDIA | RECEIVE_CREATION => pending_receive(record)?.0.group_id,
                SEND | SEND_MEDIA => decode::<PendingSend>(record)?.group_id,
                REFRESH => decode::<GroupId>(record)?,
                _ => continue,
            };
            let (_, group) = find(&s, &group_id)?.ok_or(Error::State)?;
            return Ok(Some(GroupFetchJob {
                group_id,
                master_key: Zeroizing::new(group.key),
            }));
        }
        Ok(None)
    }

    /// A queued per-recipient group send must refresh membership again before
    /// transport. This avoids sending a delayed/retried ciphertext to a removed
    /// member or silently changing recipients after a partial send.
    pub fn group_send_fetch(&self, job: u64) -> Result<Option<GroupFetchJob>> {
        let (_, s) = self.load()?;
        let q = s.outbox.iter().find(|q| q.id == job).ok_or(Error::State)?;
        if q.kind != QueueKind::GroupText {
            return Ok(None);
        }
        let ctx = queued_context(q)?;
        let (_, group) = find(&s, &ctx.group_id)?.ok_or(Error::State)?;
        Ok(Some(GroupFetchJob {
            group_id: group.group_id,
            master_key: Zeroizing::new(group.key),
        }))
    }

    /// Apply a fresh, cryptographically decoded group-service snapshot. A
    /// stale service response never rolls back membership or sends recipients.
    /// Returns the number of newly visible incoming messages, strictly after
    /// the authenticated membership and journal mutation commit. A network
    /// lease may emit a content-free notification without projecting data.
    pub fn apply_group_state(&mut self, state: GroupState) -> Result<usize> {
        let (seq, mut s) = self.load()?;
        let (index, mut group) = find(&s, &state.group_id)?.ok_or(Error::State)?;
        if group.revision.is_some_and(|known| known > state.revision) {
            return Err(Error::Invalid);
        }
        let mut names = BTreeSet::new();
        if state.members.len() > MAX_GROUP_MEMBERS
            || state.title.len() > 1024
            || state.members.iter().any(|member| {
                member.service_id.kind() != ServiceIdKind::Aci
                    || member.service_id.raw_uuid().is_nil()
                    || member.joined_revision > state.revision
                    || !names.insert(member.service_id.service_id_string())
            })
        {
            return Err(Error::Invalid);
        }
        group.revision = Some(state.revision);
        group.title = state.title;
        group.members = state
            .members
            .into_iter()
            .map(|member| StoredMember {
                name: member.service_id.service_id_string(),
                administrator: member.administrator,
                joined_revision: member.joined_revision,
            })
            .collect();
        group.announcements_only = state.announcements_only;
        group.terminated = state.terminated;
        group.disappearing_seconds = state.disappearing_seconds;
        let encoded = encode(&group)?;
        let mut changed = s.deferred[index]._content.0 != encoded.0;
        s.deferred[index]._content = encoded;
        let own = self.account.aci.service_id_string();
        changed |= refuse_stale_fanout(&mut s, &group, &own)?;
        let mut remove = BTreeSet::new();
        let mut promoted = 0usize;
        for record in s.deferred.iter().filter(|record| record._source == REFRESH) {
            if decode::<GroupId>(record)? == state.group_id {
                remove.insert(record._id);
            }
        }
        let receive_jobs = s
            .deferred
            .iter()
            .filter(|record| {
                matches!(
                    record._source.as_str(),
                    RECEIVE | RECEIVE_MEDIA | RECEIVE_CREATION
                )
            })
            .map(|record| {
                Ok((
                    record._id,
                    record._source == RECEIVE_CREATION,
                    pending_receive(record)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        for (id, creation, (job, media)) in receive_jobs
            .into_iter()
            .filter(|(_, _, (job, _))| job.group_id == state.group_id)
        {
            if let Some(body) = &job.body {
                if !group.terminated
                    && group.disappearing_seconds == 0
                    && group.member(&own, job.revision)
                    && group.member(&job.sender, job.revision)
                {
                    let before = s.messages.len();
                    let message = group_message(
                        &mut s,
                        &job.group_id,
                        &job.sender,
                        job.device,
                        job.outgoing,
                        job.timestamp,
                        body,
                        if job.outgoing {
                            Delivery::Submitted
                        } else {
                            Delivery::Delivered
                        },
                    )?;
                    if let Some(encoded) = media {
                        let data = wire::DataMessage::decode(encoded.0.as_slice())
                            .map_err(|_| Error::Storage)?;
                        let row = s
                            .messages
                            .iter()
                            .find(|row| row.id == message)
                            .ok_or(Error::State)?;
                        if !attachment_matches_group(&s, row, &data)?
                            || data.attachments.is_empty()
                            || data.timestamp.is_some_and(|stamp| stamp != job.timestamp)
                        {
                            return Err(Error::Storage);
                        }
                        if s.messages.len() == before {
                            // A repeated timestamp cannot replace a previously
                            // authenticated message's pointer or turn text into media.
                            let same = stored_media_data(&s, message)?
                                .is_some_and(|previous| previous.attachments == data.attachments);
                            if !same {
                                s.retain_unknown(
                                    "unsupported-group".into(),
                                    job.timestamp,
                                    &job.raw_envelope.0,
                                )?;
                                remove.insert(id);
                                continue;
                            }
                        } else {
                            let content = if job.outgoing {
                                group_sent(job.timestamp, data, &[])
                            } else {
                                wire::Content {
                                    data: Some(data),
                                    ..Default::default()
                                }
                            };
                            s.raw_content
                                .insert(message, SecretBytes(content.encode_to_vec()));
                        }
                    }
                    if !job.outgoing && s.messages.len() > before {
                        promoted += 1;
                    }
                    if job.sealed && !job.outgoing {
                        let stamp = s.timestamp(now()?)?;
                        s.add_queue(
                            service(&job.sender)?,
                            stamp,
                            QueueKind::Receipt,
                            wire::Content {
                                receipt: Some(wire::ReceiptMessage {
                                    kind: Some(0),
                                    timestamps: vec![job.timestamp],
                                }),
                                ..Default::default()
                            },
                            None,
                        )?;
                    }
                } else {
                    // Current snapshot cannot authorize this historical
                    // sender or revision. Retain only the original wire
                    // envelope, with no durable decrypted text or content.
                    s.retain_unknown(
                        "unsupported-group".into(),
                        job.timestamp,
                        &job.raw_envelope.0,
                    )?;
                }
            } else if !(creation
                && !group.terminated
                && group.member(&own, 0)
                && group.members.iter().any(|member| {
                    member.name == job.sender && member.administrator && member.joined_revision == 0
                }))
            {
                s.retain_unknown(
                    "unsupported-group".into(),
                    job.timestamp,
                    &job.raw_envelope.0,
                )?;
            }
            remove.insert(id);
        }
        let send_jobs = s
            .deferred
            .iter()
            .filter(|record| matches!(record._source.as_str(), SEND | SEND_MEDIA))
            .map(|record| {
                Ok((
                    record._id,
                    record._source == SEND_MEDIA,
                    decode::<PendingSend>(record)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        for (id, media, job) in send_jobs
            .into_iter()
            .filter(|(_, _, job)| job.group_id == state.group_id)
        {
            let row = s
                .messages
                .iter()
                .find(|row| row.id == job.message)
                .ok_or(Error::State)?;
            let body = Zeroizing::new(row.body.clone());
            let timestamp = row.timestamp;
            let members = group
                .members
                .iter()
                .filter(|member| member.name != own)
                .map(|member| service(&member.name))
                .collect::<Result<Vec<_>>>()?;
            if !group.allowed(&own)
                || members.len().saturating_add(s.outbox.len() + 1) > MAX_RECORDS
            {
                s.messages
                    .iter_mut()
                    .find(|row| row.id == job.message)
                    .ok_or(Error::State)?
                    .state = Delivery::Failed;
                remove.insert(id);
                continue;
            }
            let mut data = payload(&group, &body, timestamp, &self.account.profile[..]);
            if media {
                // A distinct deferred tag keeps older clients from treating a
                // pending media send as text and fails closed on a missing pointer.
                let previous = stored_media_data(&s, job.message)?.ok_or(Error::Storage)?;
                let row = s
                    .messages
                    .iter()
                    .find(|row| row.id == job.message)
                    .ok_or(Error::State)?;
                if !attachment_matches_group(&s, row, &previous)? || previous.attachments.len() != 1
                {
                    return Err(Error::Storage);
                }
                let pointer = wire::AttachmentPointer::decode(previous.attachments[0].as_slice())
                    .map_err(|_| Error::Storage)?;
                attachments::validate_pointer(&pointer, MAX_OUTBOUND_MEDIA_BYTES)?;
                data.attachments = previous.attachments;
                if body.is_empty() {
                    data.body = None;
                }
                // Store the current group context with the same immutable
                // transit pointer. The accepted roster is recorded by the
                // existing final-fanout sent transcript.
                s.raw_content.insert(
                    job.message,
                    SecretBytes(group_sent(timestamp, data.clone(), &[]).encode_to_vec()),
                );
            }
            if members.is_empty() {
                s.add_queue(
                    self.account.aci,
                    timestamp,
                    QueueKind::Sync,
                    group_sent(timestamp, data, &[]),
                    None,
                )?;
                s.messages
                    .iter_mut()
                    .find(|row| row.id == job.message)
                    .ok_or(Error::State)?
                    .state = Delivery::Submitted;
            } else {
                for member in members {
                    s.add_queue(
                        member,
                        timestamp,
                        QueueKind::GroupText,
                        wire::Content {
                            data: Some(data.clone()),
                            ..Default::default()
                        },
                        Some(job.message),
                    )?;
                }
            }
            remove.insert(id);
        }
        changed |= !remove.is_empty();
        s.deferred.retain(|record| !remove.contains(&record._id));
        if changed {
            self.commit(seq, &s)?;
        }
        Ok(promoted)
    }

    /// A group service refusal invalidates send authority. Existing encrypted
    /// threads remain readable locally, but no pending fanout can proceed.
    pub fn revoke_group_state(&mut self, id: &GroupId) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let (index, mut group) = find(&s, id)?.ok_or(Error::State)?;
        group.terminated = true;
        group.members.clear();
        s.deferred[index]._content = encode(&group)?;
        refuse_stale_fanout(&mut s, &group, &self.account.aci.service_id_string())?;
        let mut remove = BTreeSet::new();
        let mut withheld = Vec::new();
        for record in &s.deferred {
            match record._source.as_str() {
                RECEIVE | RECEIVE_MEDIA | RECEIVE_CREATION => {
                    let (job, _) = pending_receive(record)?;
                    if job.group_id == *id {
                        withheld.push((job.timestamp, SecretBytes(job.raw_envelope.0.clone())));
                        remove.insert(record._id);
                    }
                }
                REFRESH if decode::<GroupId>(record)? == *id => {
                    remove.insert(record._id);
                }
                SEND | SEND_MEDIA => {
                    let job = decode::<PendingSend>(record)?;
                    if job.group_id == *id {
                        if let Some(row) = s.messages.iter_mut().find(|row| row.id == job.message) {
                            row.state = Delivery::Failed;
                        }
                        remove.insert(record._id);
                    }
                }
                _ => {}
            }
        }
        s.deferred.retain(|record| !remove.contains(&record._id));
        for (timestamp, content) in withheld {
            s.retain_unknown("unsupported-group".into(), timestamp, &content.0)?;
        }
        self.commit(seq, &s)
    }

    pub fn request_group_refresh(&mut self) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let wanted = s
            .deferred
            .iter()
            .filter(|record| record._source == STATE)
            .map(|record| Ok(decode::<GroupRecord>(record)?.group_id))
            .collect::<Result<Vec<_>>>()?;
        let pending = s
            .deferred
            .iter()
            .filter(|record| record._source == REFRESH)
            .map(decode::<GroupId>)
            .collect::<Result<BTreeSet<_>>>()?;
        let mut changed = false;
        for id in wanted.into_iter().filter(|id| !pending.contains(id)) {
            add(&mut s, REFRESH, &id)?;
            changed = true;
        }
        if changed {
            self.commit(seq, &s)?;
        }
        Ok(())
    }

    pub fn group_media_upload_authorized(&self, id: u64) -> Result<bool> {
        let (_, s) = self.load()?;
        let job = s
            .outbox
            .iter()
            .find(|job| job.id == id)
            .ok_or(Error::State)?;
        if job.kind != QueueKind::MediaUpload || job.state != Delivery::Ready {
            return Err(Error::State);
        }
        Ok(media_upload_group(&s, job)?
            .is_some_and(|group| group.allowed(&self.account.aci.service_id_string())))
    }

    pub fn group_send_authorized(&self, job: u64) -> Result<bool> {
        let (_, s) = self.load()?;
        let q = s.outbox.iter().find(|q| q.id == job).ok_or(Error::State)?;
        let ctx = queued_context(q)?;
        let (_, group) = find(&s, &ctx.group_id)?.ok_or(Error::State)?;
        Ok(group.revision == Some(ctx.revision)
            && group.allowed(&self.account.aci.service_id_string())
            && group.member(&q.target, ctx.revision)
            && group.key == *ctx.key)
    }

    pub fn queue_group_text(
        &mut self,
        conversation: u64,
        body: &str,
        requested: Timestamp,
    ) -> Result<u64> {
        if body.trim().is_empty() || body.len() > MAX_INLINE_TEXT_BYTES {
            return Err(Error::Invalid);
        }
        let (seq, mut s) = self.load()?;
        let group = by_conversation(&s, conversation)?;
        let own = self.account.aci.service_id_string();
        if !group.allowed(&own) {
            return Err(Error::Unsupported);
        }
        let timestamp = s.timestamp(requested)?;
        let message = group_message(
            &mut s,
            &group.group_id,
            &own,
            self.account.device.into(),
            true,
            timestamp,
            body,
            Delivery::Pending,
        )?;
        add(
            &mut s,
            SEND,
            &PendingSend {
                group_id: group.group_id,
                message,
            },
        )?;
        self.commit(seq, &s)?;
        Ok(message)
    }

    pub fn mark_group_read(&mut self, conversation: u64) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let group = by_conversation(&s, conversation)?;
        let peer = group.peer();
        let mut senders = BTreeMap::<String, Vec<u64>>::new();
        for row in s
            .messages
            .iter_mut()
            .filter(|row| row.peer == peer && !row.outgoing && row.state != Delivery::Read)
        {
            row.state = Delivery::Read;
            senders
                .entry(row.sender.clone())
                .or_default()
                .push(row.timestamp);
        }
        if senders.is_empty() {
            return Ok(());
        }
        let mut reads = Vec::new();
        for (sender, timestamps) in senders {
            let target = service(&sender)?;
            if self.account.read_receipts {
                let stamp = s.timestamp(now()?)?;
                s.add_queue(
                    target,
                    stamp,
                    QueueKind::Receipt,
                    wire::Content {
                        receipt: Some(wire::ReceiptMessage {
                            kind: Some(1),
                            timestamps: timestamps.clone(),
                        }),
                        ..Default::default()
                    },
                    None,
                )?;
            }
            reads.extend(timestamps.into_iter().map(|timestamp| wire::SyncRead {
                timestamp: Some(timestamp),
                sender: Some(sender.clone()),
                sender_binary: Some(target.service_id_binary()),
            }));
        }
        let stamp = s.timestamp(now()?)?;
        s.add_queue(
            self.account.aci,
            stamp,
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

    pub fn retry_group(&mut self, conversation: u64) -> Result<()> {
        let (seq, mut s) = self.load()?;
        let group = by_conversation(&s, conversation)?;
        let own = self.account.aci.service_id_string();
        if !group.allowed(&own) {
            return Err(Error::Unsupported);
        }
        let peer = group.peer();
        let message = s
            .messages
            .iter()
            .rev()
            .find(|row| {
                row.peer == peer
                    && row.outgoing
                    && s.outbox
                        .iter()
                        .any(|job| job.message == Some(row.id) && retryable_group_job(job, &group))
            })
            .map(|row| row.id);
        // Initial group updates are control messages without visible timeline
        // rows. Recover those first when an ordinary message is not waiting.
        let update_stamp = if message.is_none() {
            Some(
                s.outbox
                    .iter()
                    .rev()
                    .find(|job| job.message.is_none() && retryable_group_job(job, &group))
                    .ok_or(Error::State)?
                    .timestamp,
            )
        } else {
            None
        };
        let jobs = s
            .outbox
            .iter()
            .filter(|job| {
                job.message == message
                    && (message.is_some() || update_stamp == Some(job.timestamp))
                    && matches!(job.kind, QueueKind::GroupText | QueueKind::MediaUpload)
                    && matches!(
                        job.state,
                        Delivery::Failed | Delivery::Uncertain | Delivery::Paused
                    )
            })
            .map(|job| {
                // A partially attempted fanout keeps its exact group revision;
                // an unlocated upload has no recipient roster and can be
                // retried before normal fresh GroupV2 authorization.
                if !retryable_group_job(job, &group) {
                    return Err(Error::Unsupported);
                }
                Ok((job.id, job.prepared_complete))
            })
            .collect::<Result<Vec<_>>>()?;
        for (id, ready) in jobs {
            s.set_state(
                id,
                if ready {
                    Delivery::Ready
                } else {
                    Delivery::Pending
                },
            )?;
        }
        self.commit(seq, &s)
    }

    pub fn group_conversations(&self) -> Result<Vec<GroupConversationView>> {
        let (_, s) = self.load()?;
        self.group_conversations_in(&s)
    }

    /// Build both group projections from the same protected journal read.
    pub fn group_conversations_with_creation(
        &self,
    ) -> Result<(Vec<GroupConversationView>, Vec<u64>, bool)> {
        let (_, s) = self.load()?;
        let (candidates, pending) = self.group_creation_info_in(&s)?;
        Ok((self.group_conversations_in(&s)?, candidates, pending))
    }

    fn group_conversations_in(&self, s: &Journal) -> Result<Vec<GroupConversationView>> {
        let own = self.account.aci.service_id_string();
        let mut output = Vec::new();
        for record in s.deferred.iter().filter(|record| record._source == STATE) {
            let group: GroupRecord = decode(record)?;
            let peer = group.peer();
            let rows: Vec<_> = s.messages.iter().filter(|row| row.peer == peer).collect();
            // An unverified group context, or a group in which we have never
            // established membership, is not a conversation.
            if rows.is_empty()
                && (group.revision.is_none()
                    || !group.members.iter().any(|member| member.name == own))
            {
                continue;
            }
            let unread = rows
                .iter()
                .filter(|row| !row.outgoing && row.state != Delivery::Read)
                .count() as u32;
            let messages = rows
                .iter()
                .rev()
                .take(250)
                .rev()
                .map(|row| {
                    let mut view = MessageView::from_message(row);
                    if !row.outgoing {
                        let name = s
                            .contacts
                            .get(&row.sender)
                            .and_then(|contact| contact.name.as_deref())
                            .unwrap_or(row.sender.as_str());
                        view.sender_label = Some(name.to_owned());
                    }
                    view
                })
                .collect();
            let can_retry = group.allowed(&own)
                && s.outbox.iter().any(|job| {
                    (job.message.is_none() || rows.iter().any(|row| job.message == Some(row.id)))
                        && retryable_group_job(job, &group)
                });
            output.push(GroupConversationView {
                id: record._id,
                group_id: group.group_id,
                name: group.title.clone(),
                unread,
                messages,
                can_send: group.allowed(&own),
                can_retry,
            });
        }
        output.sort_by_key(|group| {
            core::cmp::Reverse(group.messages.last().map_or(0, |message| message.timestamp))
        });
        Ok(output)
    }
}

fn queued_context(q: &Queued) -> Result<Context> {
    if q.kind != QueueKind::GroupText {
        return Err(Error::Invalid);
    }
    let content = wire::Content::decode(wire::unpad(&q.payload.0).ok_or(Error::State)?)
        .map_err(|_| Error::State)?;
    context(
        content
            .data
            .as_ref()
            .and_then(|data| data.group.as_deref())
            .ok_or(Error::State)?,
    )
}

fn refuse_stale_fanout(s: &mut Journal, group: &GroupRecord, own: &str) -> Result<bool> {
    let mut refused = Vec::new();
    for job in s.outbox.iter().filter(|job| {
        job.kind == QueueKind::GroupText && matches!(job.state, Delivery::Pending | Delivery::Ready)
    }) {
        let ctx = queued_context(job)?;
        if ctx.group_id == group.group_id
            && (group.revision != Some(ctx.revision)
                || !group.allowed(own)
                || !group.member(&job.target, ctx.revision))
        {
            refused.push(job.id);
        }
    }
    for id in &refused {
        s.set_state(*id, Delivery::Failed)?;
    }
    // Previously attempted (uncertain) jobs retain their exact state and
    // ciphertext; they are never relabeled as a definite failure.
    Ok(!refused.is_empty())
}

pub(super) fn group_sent(
    timestamp: u64,
    data: wire::DataMessage,
    recipients: &[ServiceId],
) -> wire::Content {
    wire::Content {
        sync: Some(wire::SyncMessage {
            sent: Some(wire::SyncSent {
                destination: None,
                destination_binary: None,
                timestamp: Some(timestamp),
                message: Some(data),
                expiration_start: Some(timestamp),
                recipient_update: Some(false),
                unidentified_status: recipients
                    .iter()
                    .map(|target| wire::UnidentifiedDeliveryStatus {
                        destination: None,
                        destination_binary: Some(target.service_id_binary()),
                        // Group fanout uses the authenticated unsealed delivery
                        // fallback. Linked devices need the actual accepted roster.
                        unidentified: Some(false),
                    })
                    .collect(),
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

pub(super) fn update_group_delivery(s: &mut Journal, message: u64) -> Result<()> {
    let states = s
        .outbox
        .iter()
        .filter(|q| q.kind == QueueKind::GroupText && q.message == Some(message))
        .map(|q| q.state)
        .collect::<Vec<_>>();
    let state = if states.contains(&Delivery::Failed) {
        Delivery::Failed
    } else if states.contains(&Delivery::Uncertain) {
        Delivery::Uncertain
    } else if states.contains(&Delivery::Paused) {
        Delivery::Paused
    } else {
        states.iter().copied().min().ok_or(Error::State)?
    };
    s.messages
        .iter_mut()
        .find(|row| row.id == message)
        .ok_or(Error::State)?
        .state = state;
    Ok(())
}
