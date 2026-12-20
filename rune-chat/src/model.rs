//! Rendering-independent conversation model. Production adapters provide only
//! authenticated message/delivery snapshots and handle explicit user intents.
use std::time::{Duration, Instant};
use zeroize::Zeroize;

pub const MAX_TEXT: usize = 256; // Matches the Signal Lab engine's current limit.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Pending,
    Sent,
    Delivered,
    Read,
    Paused,
    Failed,
    Uncertain,
}
impl Delivery {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "Queued",
            Self::Sent => "Sent",
            Self::Delivered => "Delivered",
            Self::Read => "Read",
            Self::Paused => "Paused",
            Self::Failed => "Failed",
            Self::Uncertain => "Send uncertain",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: u64,
    pub mine: bool,
    pub sender: Option<String>,
    pub text: String,
    pub timestamp: String,
    pub delivery: Delivery,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    /// Local opaque ID, never a telephone number or service identifier.
    pub id: u64,
    pub name: String,
    pub group: bool,
    pub messages: Vec<Message>,
    pub unread: u32,
    pub can_send: bool,
    pub can_pause: bool,
    pub can_retry: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// User-visible backend description, e.g. "Local demo" or "Linked device".
    pub source: String,
    pub conversations: Vec<Conversation>,
    pub can_create_conversation: bool,
}
/// Backend availability is independent from an account's linked state.
/// Neither a linked account nor a loaded conversation implies transport readiness.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BackendStatus {
    #[default]
    Ready,
    Connecting,
    Loading,
    Offline,
    Unavailable,
    Error,
}
impl BackendStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ready => "",
            Self::Connecting => "Connecting…",
            Self::Loading => "Loading conversations…",
            Self::Offline => "Offline",
            Self::Unavailable => "Messaging unavailable",
            Self::Error => "Could not load messages",
        }
    }
    pub fn actions_allowed(self) -> bool {
        matches!(self, Self::Ready | Self::Offline)
    }
}
/// A locally identified contact. Address hints are visible to the phone user,
/// never to the semantic/automation API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub id: u64,
    pub name: String,
    pub address_hint: String,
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
pub struct Attachment {
    pub message: u64,
    pub index: u32,
    pub name: String,
    pub detail: String,
    pub state: AttachmentState,
    pub full_text: bool,
}
impl Drop for Attachment {
    fn drop(&mut self) {
        self.name.zeroize();
        self.detail.zeroize();
    }
}
#[derive(Clone)]
pub enum PreviewContent {
    Image(rune_runtime::Pixels),
    Text(String),
    Unavailable(&'static str),
}
#[derive(Clone)]
pub struct AttachmentPreview {
    pub message: u64,
    pub index: u32,
    pub title: String,
    pub detail: String,
    pub content: PreviewContent,
}
impl AttachmentPreview {
    /// Clear shared pixel storage when the user explicitly leaves the viewer.
    pub fn clear(&mut self) {
        if let PreviewContent::Image(pixels) = &self.content {
            pixels.set(0, 0, Vec::new());
        }
    }
}
impl Drop for AttachmentPreview {
    fn drop(&mut self) {
        self.title.zeroize();
        self.detail.zeroize();
        if let PreviewContent::Text(text) = &mut self.content {
            text.zeroize();
        }
    }
}

/// Locally selected file metadata. Rendered privately; never used as a semantic label.
#[derive(Clone, PartialEq, Eq)]
pub struct ComposeAttachment {
    pub conversation: u64,
    pub name: String,
    pub size: u32,
}
impl Drop for ComposeAttachment {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    OpenOrCreate { recipient: String },
    OpenContact { contact: u64 },
    CreateGroup { title: String, contacts: Vec<u64> },
    Refresh,
    MarkRead { conversation: u64 },
    Send { conversation: u64, text: String },
    AttachImported { conversation: u64 },
    RemoveImported { conversation: u64 },
    SendAttachment { conversation: u64, text: String },
    Pause { conversation: u64 },
    Retry { conversation: u64 },
    DownloadAttachment { message: u64, index: u32 },
    DiscardUpload { message: u64, index: u32 },
    OpenAttachment { message: u64, index: u32 },
    CloseAttachment,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Updated,
    Open(u64),
    Pending,
}

pub trait ChatEngine {
    fn snapshot(&self) -> Snapshot;
    fn dispatch(&mut self, intent: &Intent) -> Result<Outcome, String>;
    /// Process completed background work. Return true when the snapshot changed.
    fn poll(&mut self) -> bool;
    fn next_wake(&self) -> Option<Duration> {
        None
    }
    fn status(&self) -> BackendStatus {
        BackendStatus::Ready
    }
    fn contacts(&self) -> Vec<Contact> {
        Vec::new()
    }
    fn supports_group_creation(&self) -> bool {
        false
    }
    fn group_candidates(&self) -> Vec<u64> {
        Vec::new()
    }
    fn group_creation_pending(&self) -> bool {
        false
    }
    fn attachments(&self) -> Vec<Attachment> {
        Vec::new()
    }
    fn attachment_conversations(&self) -> Vec<u64> {
        Vec::new()
    }
    fn compose_attachment(&self) -> Option<ComposeAttachment> {
        None
    }
    fn unsupported_groups(&self) -> usize {
        0
    }
    fn attachment_preview(&self) -> Option<AttachmentPreview> {
        None
    }
    fn can_refresh(&self) -> bool {
        false
    }
    fn max_text_bytes(&self) -> usize {
        MAX_TEXT
    }
    /// Asynchronous contact/recipient resolution. Return a result only once.
    /// A stale completion after cancellation may still update the inbox, but
    /// the controller will not navigate to it unless the original form waits.
    fn take_navigation(&mut self) -> Option<Result<u64, String>> {
        None
    }
    fn take_group_navigation(&mut self) -> Option<Result<u64, String>> {
        None
    }
    fn resolving_recipient(&self) -> bool {
        false
    }
}

#[derive(Clone)]
pub(crate) struct BackendUi {
    pub status: BackendStatus,
    pub contacts: Vec<Contact>,
    pub supports_group_creation: bool,
    pub group_candidates: Vec<u64>,
    pub group_creation_pending: bool,
    pub attachments: Vec<Attachment>,
    pub attachment_conversations: Vec<u64>,
    pub compose_attachment: Option<ComposeAttachment>,
    pub attachment_preview: Option<AttachmentPreview>,
    pub unsupported_groups: usize,
    pub can_refresh: bool,
    pub max_text_bytes: usize,
    pub resolving: bool,
}
impl BackendUi {
    pub fn from_engine(engine: &dyn ChatEngine) -> Self {
        Self {
            status: engine.status(),
            contacts: engine.contacts(),
            supports_group_creation: engine.supports_group_creation(),
            group_candidates: engine.group_candidates(),
            group_creation_pending: engine.group_creation_pending(),
            attachments: engine.attachments(),
            attachment_conversations: engine.attachment_conversations(),
            compose_attachment: engine.compose_attachment(),
            attachment_preview: engine.attachment_preview(),
            unsupported_groups: engine.unsupported_groups(),
            can_refresh: engine.can_refresh(),
            max_text_bytes: engine.max_text_bytes().min(16 * 1024),
            resolving: engine.resolving_recipient(),
        }
    }
}

/// Deterministic, local-only visual fixture. It has no account, network, or
/// crypto credentials and never represents itself as a linked Signal device.
pub struct DemoEngine {
    data: Snapshot,
    next_id: u64,
    pending: Option<(u64, u64, Instant)>,
}
impl DemoEngine {
    pub fn new() -> Self {
        let texts = [
            (
                false,
                "Hey! Are we still on for coffee tomorrow?",
                "10:12",
                Delivery::Delivered,
            ),
            (
                true,
                "Absolutely. How about the place on Elm?",
                "10:14",
                Delivery::Read,
            ),
            (
                false,
                "Perfect. I’ll bring the notes from the meeting.",
                "10:15",
                Delivery::Delivered,
            ),
            (
                true,
                "Great! I’ll be there around 9.",
                "10:16",
                Delivery::Delivered,
            ),
            (
                false,
                "Sounds good. See you then!",
                "10:18",
                Delivery::Delivered,
            ),
        ];
        let messages = texts
            .into_iter()
            .enumerate()
            .map(|(i, (mine, text, timestamp, delivery))| Message {
                id: i as u64 + 1,
                mine,
                sender: None,
                text: text.into(),
                timestamp: timestamp.into(),
                delivery,
            })
            .collect();
        let data = Snapshot {
            source: "Local demo".into(),
            can_create_conversation: true,
            conversations: vec![
                Conversation {
                    id: 1,
                    name: "Mira".into(),
                    group: false,
                    messages,
                    unread: 1,
                    can_send: true,
                    can_pause: false,
                    can_retry: false,
                },
                Conversation {
                    id: 2,
                    name: "Jordan".into(),
                    group: false,
                    messages: vec![Message {
                        id: 6,
                        mine: false,
                        sender: None,
                        text: "Thanks for the update!".into(),
                        timestamp: "Yesterday".into(),
                        delivery: Delivery::Delivered,
                    }],
                    unread: 0,
                    can_send: true,
                    can_pause: false,
                    can_retry: false,
                },
            ],
        };
        Self {
            data,
            next_id: 7,
            pending: None,
        }
    }
    fn conversation(&mut self, id: u64) -> Result<&mut Conversation, String> {
        self.data
            .conversations
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| "Conversation unavailable".into())
    }
}
impl Default for DemoEngine {
    fn default() -> Self {
        Self::new()
    }
}
impl ChatEngine for DemoEngine {
    fn snapshot(&self) -> Snapshot {
        self.data.clone()
    }
    fn dispatch(&mut self, intent: &Intent) -> Result<Outcome, String> {
        match intent {
            Intent::OpenOrCreate { recipient } => {
                let name = recipient.trim();
                if name.is_empty() || name.len() > 80 {
                    return Err("Enter a recipient".into());
                }
                if let Some(c) = self
                    .data
                    .conversations
                    .iter()
                    .find(|c| c.name.eq_ignore_ascii_case(name))
                {
                    return Ok(Outcome::Open(c.id));
                }
                let id = self.next_id;
                self.next_id += 1;
                self.data.conversations.push(Conversation {
                    id,
                    name: name.into(),
                    group: false,
                    messages: Vec::new(),
                    unread: 0,
                    can_send: true,
                    can_pause: false,
                    can_retry: false,
                });
                return Ok(Outcome::Open(id));
            }
            Intent::OpenContact { contact } => {
                self.conversation(*contact)?;
                return Ok(Outcome::Open(*contact));
            }
            Intent::CreateGroup { .. } => return Err("The demo has no group creation".into()),
            Intent::Refresh => {}
            Intent::DownloadAttachment { .. }
            | Intent::DiscardUpload { .. }
            | Intent::OpenAttachment { .. }
            | Intent::CloseAttachment
            | Intent::AttachImported { .. }
            | Intent::RemoveImported { .. }
            | Intent::SendAttachment { .. } => return Err("The demo has no attachments".into()),
            Intent::MarkRead { conversation } => self.conversation(*conversation)?.unread = 0,
            Intent::Send { conversation, text } => {
                let body = text.trim();
                if body.is_empty() || body.len() > MAX_TEXT {
                    return Err("Enter up to 256 bytes of text".into());
                }
                if self.pending.is_some() {
                    return Err("Another local delivery is pending".into());
                }
                let id = self.next_id;
                self.next_id += 1;
                let c = self.conversation(*conversation)?;
                if !c.can_send {
                    return Err("Finish the previous delivery first".into());
                }
                c.messages.push(Message {
                    id,
                    mine: true,
                    sender: None,
                    text: body.into(),
                    timestamp: "Now".into(),
                    delivery: Delivery::Pending,
                });
                c.can_send = false;
                c.can_pause = true;
                self.pending = Some((
                    *conversation,
                    id,
                    Instant::now() + Duration::from_millis(650),
                ));
            }
            Intent::Pause { conversation } => {
                let c = self.conversation(*conversation)?;
                if !c.can_pause {
                    return Err("No delivery can be paused".into());
                }
                let message = c.messages.last_mut().ok_or("Missing pending message")?;
                if !matches!(message.delivery, Delivery::Pending | Delivery::Sent) {
                    return Err("Delivery cannot be paused".into());
                }
                message.delivery = Delivery::Paused;
                c.can_pause = false;
                c.can_retry = true;
                self.pending = None;
            }
            Intent::Retry { conversation } => {
                if self.pending.is_some() {
                    return Err("Another local delivery is pending".into());
                }
                let c = self.conversation(*conversation)?;
                if !c.can_retry {
                    return Err("No delivery to resume".into());
                }
                let m = c.messages.last_mut().ok_or("Missing paused message")?;
                m.delivery = Delivery::Pending;
                let id = m.id;
                c.can_retry = false;
                c.can_pause = true;
                self.pending = Some((
                    *conversation,
                    id,
                    Instant::now() + Duration::from_millis(500),
                ));
            }
        }
        Ok(Outcome::Updated)
    }
    fn poll(&mut self) -> bool {
        let Some((conversation, id, due)) = self.pending else {
            return false;
        };
        if Instant::now() < due {
            return false;
        }
        let Ok(c) = self.conversation(conversation) else {
            self.pending = None;
            return false;
        };
        let Some(m) = c.messages.iter_mut().find(|m| m.id == id) else {
            self.pending = None;
            return false;
        };
        if m.delivery == Delivery::Pending {
            m.delivery = Delivery::Sent;
            self.pending = Some((
                conversation,
                id,
                Instant::now() + Duration::from_millis(750),
            ));
        } else {
            m.delivery = Delivery::Delivered;
            c.can_send = true;
            c.can_pause = false;
            self.pending = None;
        }
        true
    }
    fn contacts(&self) -> Vec<Contact> {
        self.data
            .conversations
            .iter()
            .map(|c| Contact {
                id: c.id,
                name: c.name.clone(),
                address_hint: String::new(),
            })
            .collect()
    }
    fn next_wake(&self) -> Option<Duration> {
        self.pending
            .map(|(_, _, due)| due.saturating_duration_since(Instant::now()))
    }
}
