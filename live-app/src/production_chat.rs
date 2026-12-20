// SPDX-License-Identifier: AGPL-3.0-only
//! Actual linked-account adapter for the reusable Rune chat controller.
//! No demo contacts or messages are synthesized here.
use crate::history_worker::{
    merge_history, open_completed_history, pending, prepare_history_conversations,
};
use crate::media_import::Imported;
use crate::{
    account_store::{AccountStore, Status},
    network_worker::{Command, Event, NetworkWorker, SharedStore, now_ms},
};
use libsignal_protocol::{ServiceId, Timestamp};
use signal_history_transfer::history_store::HistoryStore;
use signal_live_link::LinkedAccount;
use signal_live_messages::{
    AttachmentId, AttachmentKind, AttachmentState as StoredAttachmentState, AttachmentView,
    ContactView, ConversationView, Delivery as StoredDelivery, Error as StoreError, MessageStore,
    GroupConversationView, OutboxItem,
};
use signal_runechat::model::{
    Attachment, AttachmentPreview, AttachmentState, BackendStatus, ChatEngine, ComposeAttachment,
    Contact, Conversation, Delivery, Intent, Message, Outcome, Snapshot,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroize;

const MAX_TEXT_BYTES: usize = signal_live_messages::MAX_INLINE_TEXT_BYTES;
const VISIBLE_HISTORY: usize = 250;
const SELF_CONTACT_ID: u64 = u64::MAX;

fn load_account() -> Result<LinkedAccount, String> {
    let record = AccountStore::open()?
        .load()?
        .filter(|record| record.status() == Status::Linked)
        .ok_or_else(|| "This device does not have a linked account".to_owned())?;
    LinkedAccount::decode(record.bytes())
        .map_err(|_| "The protected account could not be opened".to_owned())
}

fn delivery(state: StoredDelivery) -> Delivery {
    match state {
        StoredDelivery::Pending | StoredDelivery::Ready => Delivery::Pending,
        StoredDelivery::Paused => Delivery::Paused,
        StoredDelivery::Failed => Delivery::Failed,
        StoredDelivery::Uncertain => Delivery::Uncertain,
        StoredDelivery::Submitted => Delivery::Sent,
        StoredDelivery::Delivered => Delivery::Delivered,
        StoredDelivery::Read => Delivery::Read,
    }
}

fn time_label(timestamp: u64, zone: &str) -> String {
    let utc = i64::try_from(timestamp / 1000).unwrap_or(i64::MAX);
    let Some(local) = violet::time::local(zone, utc) else {
        return String::new();
    };
    let today = violet::time::local(zone, violet::time::now_utc());
    if today.is_some_and(|today| {
        (today.year, today.month, today.day) == (local.year, local.month, local.day)
    }) {
        local.time()
    } else if today.is_some_and(|today| today.year == local.year) {
        format!("{}/{}  {}", local.month, local.day, local.time())
    } else {
        format!(
            "{}/{}/{}  {}",
            local.month,
            local.day,
            local.year,
            local.time()
        )
    }
}

fn attachment_detail(view: &AttachmentView) -> String {
    let kind = match view.kind {
        AttachmentKind::LongText => "Full text",
        AttachmentKind::Image => "Image",
        AttachmentKind::Text => "Text file",
        AttachmentKind::Audio => "Audio",
        AttachmentKind::Video => "Video",
        AttachmentKind::Document => "File",
    };
    match view.size {
        Some(size) if size >= 1024 * 1024 => {
            format!("{kind} · {:.1} MB", size as f64 / (1024. * 1024.))
        }
        Some(size) if size >= 1024 => format!("{kind} · {} KB", (size + 512) / 1024),
        Some(size) => format!("{kind} · {size} B"),
        None => kind.to_owned(),
    }
}
fn attachment_projection(view: &AttachmentView) -> Attachment {
    let state = match view.state {
        StoredAttachmentState::Remote => AttachmentState::Remote,
        StoredAttachmentState::Queued => AttachmentState::Queued,
        StoredAttachmentState::Downloaded => AttachmentState::Downloaded,
        StoredAttachmentState::Failed => AttachmentState::Failed,
        StoredAttachmentState::Unavailable => AttachmentState::Unavailable,
        StoredAttachmentState::OutboundQueued => AttachmentState::OutboundQueued,
        StoredAttachmentState::Uploading => AttachmentState::Uploading,
        StoredAttachmentState::UploadFailed => AttachmentState::UploadFailed,
    };
    Attachment {
        message: view.id.message,
        index: view.id.index,
        name: view.name.clone(),
        detail: attachment_detail(view),
        state,
        full_text: view.kind == AttachmentKind::LongText,
    }
}
fn empty_snapshot() -> Snapshot {
    Snapshot {
        source: if crate::EXPERIMENTAL { "Linked Signal device" } else { "Linked Signal · direct text" }.into(),
        conversations: Vec::new(),
        can_create_conversation: false,
    }
}

struct Projection {
    snapshot: Snapshot,
    contacts: Vec<ContactView>,
    attachments: Vec<Attachment>,
    unsupported_groups: usize,
    targets: HashMap<u64, ServiceId>,
    groups: HashSet<u64>,
    retry_jobs: HashMap<u64, u64>,
    group_candidates: Vec<u64>,
    group_creation_pending: bool,
}

impl Projection {
    fn empty() -> Self {
        Self {
            snapshot: empty_snapshot(),
            contacts: Vec::new(),
            attachments: Vec::new(),
            unsupported_groups: 0,
            targets: HashMap::new(),
            groups: HashSet::new(),
            retry_jobs: HashMap::new(),
            group_candidates: Vec::new(),
            group_creation_pending: false,
        }
    }

    fn new(
        conversations: Vec<ConversationView>,
        contacts: Vec<ContactView>,
        queued: Vec<OutboxItem>,
        zone: &str,
    ) -> Self {
        let mut result = Self::empty();
        result.contacts = contacts;
        result.snapshot.can_create_conversation = true;
        for conversation in &conversations {
            result.targets.insert(conversation.id, conversation.target);
            // Only a locally visible failed send may enable Retry. Hidden
            // contact sync, receipts, and sent transcripts remain backend work.
            let retry = queued.iter().find(|job| {
                job.target == conversation.target
                    && !job.group
                    && (crate::EXPERIMENTAL || job.direct_text_compatible)
                    && job.message_id.is_some()
                    && matches!(
                        job.state,
                        StoredDelivery::Paused | StoredDelivery::Failed | StoredDelivery::Uncertain
                    )
            });
            if let Some(job) = retry {
                result.retry_jobs.insert(conversation.id, job.id);
            }
            let messages = conversation
                .messages
                .iter()
                .skip(conversation.messages.len().saturating_sub(VISIBLE_HISTORY))
                .map(|message| Message {
                    id: message.id,
                    mine: message.mine,
                    sender: message.sender_label.clone(),
                    text: message.text.clone(),
                    timestamp: time_label(message.timestamp, zone),
                    delivery: delivery(message.delivery),
                })
                .collect();
            result.snapshot.conversations.push(Conversation {
                id: conversation.id,
                name: conversation.name.clone(),
                group: false,
                messages,
                unread: conversation.unread,
                can_send: true,
                can_pause: false,
                can_retry: retry.is_some(),
            });
        }
        result
    }

    fn merge_groups(&mut self, groups: Vec<GroupConversationView>, zone: &str) {
        for group in groups {
            self.groups.insert(group.id);
            let messages = group.messages.iter()
                .skip(group.messages.len().saturating_sub(VISIBLE_HISTORY))
                .map(|message| Message {
                    id: message.id, mine: message.mine,
                    sender: message.sender_label.clone(),
                    text: message.text.clone(), timestamp: time_label(message.timestamp, zone),
                    delivery: delivery(message.delivery),
                }).collect();
            self.snapshot.conversations.push(Conversation {
                id: group.id, name: group.name.clone(), group: true, messages, unread: group.unread,
                can_send: group.can_send, can_pause: false, can_retry: group.can_retry,
            });
        }
    }
}

impl Drop for Projection {
    fn drop(&mut self) {
        for conversation in &mut self.snapshot.conversations {
            conversation.name.zeroize();
            for message in &mut conversation.messages {
                message.text.zeroize();
                message.sender.zeroize();
            }
        }
    }
}

fn unnamed_aci_suffix(contact: &ContactView) -> Option<&str> {
    let Some(target @ ServiceId::Aci(_)) = contact.target else {
        return None;
    };
    let address = contact.address_hint.as_str();
    if contact.name != address || target.service_id_string() != address {
        return None;
    }
    address.get(address.len().checked_sub(8)?..)
}

fn contact_suffix_counts<'a>(
    contacts: impl Iterator<Item = &'a ContactView>,
) -> HashMap<&'a str, usize> {
    let mut counts = HashMap::new();
    for suffix in contacts.filter_map(unnamed_aci_suffix) {
        *counts.entry(suffix).or_insert(0) += 1;
    }
    counts
}

fn contact_display_name(contact: &ContactView, suffix_counts: &HashMap<&str, usize>) -> String {
    let Some(suffix) = unnamed_aci_suffix(contact) else {
        return contact.name.clone();
    };
    if suffix_counts.get(suffix).copied().unwrap_or(0) > 1 {
        format!("Contact · {suffix} · #{}", contact.id)
    } else {
        format!("Contact · {suffix}")
    }
}

pub struct ProductionEngine {
    store: SharedStore,
    projection: Projection,
    network: Option<NetworkWorker>,
    status: BackendStatus,
    resolving: bool,
    navigation: Option<Result<u64, String>>,
    group_navigation: Option<Result<u64, String>>,
    zone: &'static str,
    own_target: ServiceId,
    preview: Option<AttachmentPreview>,
    imported: Option<Imported>,
    history: Option<HistoryStore>,
    history_focus: Option<u64>,
}

impl ProductionEngine {
    pub fn open(network_allowed: bool) -> Result<Self, String> {
        if pending()? {
            return Err("History restore pending".into());
        }
        let account = load_account()?;
        let own_target = signal_live_messages::parse_recipient(account.aci())
            .map_err(|error| error.to_string())?;
        let history = open_completed_history(&account)?;
        let mut messages = MessageStore::open(&account).map_err(|error| error.to_string())?;
        if let Some(history) = &history {
            prepare_history_conversations(history, &mut messages, None)?;
        }
        let store = Arc::new(Mutex::new(messages));
        let city = violet::sys("get time.city")
            .parse::<usize>()
            .unwrap_or_default();
        let mut engine = Self {
            store,
            projection: Projection::empty(),
            network: None,
            status: BackendStatus::Offline,
            resolving: false,
            navigation: None,
            group_navigation: None,
            zone: violet::time::zone(city),
            own_target,
            preview: None,
            imported: None,
            history,
            history_focus: None,
        };
        engine.refresh_projection()?;
        if network_allowed {
            engine.start_network(account);
        }
        Ok(engine)
    }

    fn refresh_projection(&mut self) -> Result<(), String> {
        let (
            (mut conversations, contacts, queued, attachments, unsupported_groups),
            (groups, group_candidates, group_creation_pending),
        ) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "Protected message storage is unavailable")?;
            (
                store
                    .ui_snapshot_with_attachments()
                    .map_err(|error| error.to_string())?,
                if crate::EXPERIMENTAL {
                    store.group_conversations_with_creation().map_err(|error| error.to_string())?
                } else {
                    (Vec::new(), Vec::new(), false)
                },
            )
        };
        merge_history(
            self.history.as_ref(),
            &mut conversations,
            self.history_focus,
        )?;
        let order = conversations.iter().map(|conversation| (
            conversation.id, conversation.messages.last().map_or(0, |message| message.timestamp)
        )).chain(groups.iter().map(|group| (
            group.id, group.messages.last().map_or(0, |message| message.timestamp)
        ))).collect::<HashMap<_, _>>();
        self.projection = Projection::new(conversations, contacts, queued, self.zone);
        self.projection.merge_groups(groups, self.zone);
        self.projection.group_candidates = group_candidates;
        self.projection.group_creation_pending = group_creation_pending;
        self.projection
            .snapshot
            .conversations
            .sort_by_key(|conversation| {
                core::cmp::Reverse(order.get(&conversation.id).copied().unwrap_or_default())
            });
        if self.history.is_some() {
            self.projection.snapshot.source = "Linked Signal · recent restored history".into();
        }
        self.projection.attachments = attachments.iter().map(|view| {
            let mut item = attachment_projection(view);
            if !crate::EXPERIMENTAL { item.state = AttachmentState::Unavailable; }
            item
        }).collect();
        self.projection.unsupported_groups = unsupported_groups;
        if self.preview.as_ref().is_some_and(|preview| {
            !self.projection.attachments.iter().any(|a| {
                a.message == preview.message
                    && a.index == preview.index
                    && a.state == AttachmentState::Downloaded
            })
        }) {
            self.clear_preview();
        }
        for conversation in &mut self.projection.snapshot.conversations {
            if self.projection.targets.get(&conversation.id) == Some(&self.own_target) {
                conversation.name = "Note to Self".into();
            }
        }
        Ok(())
    }

    /// Preserve only the authorized message store and transport. Restored
    /// history, contact names, drafts and UI projections are not needed while
    /// the app is behind another app.
    pub fn hide_for_background(&mut self) {
        self.clear_preview();
        // A selected but unsent import is foreground UI state. Drop its
        // zeroizing buffer while retaining the app-owned staged file.
        self.imported = None;
        self.projection = Projection::empty();
        self.history = None;
        self.history_focus = None;
        self.navigation = None;
        self.group_navigation = None;
        self.resolving = false;
    }

    pub fn restore_foreground(&mut self) -> Result<(), String> {
        let account = load_account()?;
        let target = signal_live_messages::parse_recipient(account.aci())
            .map_err(|error| error.to_string())?;
        if target != self.own_target {
            return Err("Linked account changed".into());
        }
        self.history = open_completed_history(&account)?;
        self.refresh_projection()
    }

    pub fn network_available_for_background(&self) -> bool {
        self.network
            .as_ref()
            .is_some_and(|network| !network.is_finished())
            && !matches!(
                self.status,
                BackendStatus::Unavailable | BackendStatus::Error
            )
    }

    /// Service only backend status while hidden. Inbound confirmations and
    /// the durable outbox are handled by the same network worker and store
    /// as foreground. Do not instantiate a contact/message UI snapshot.
    pub fn poll_background(&mut self) -> bool {
        let Some(network) = &self.network else {
            return false;
        };
        let mut received = false;
        while let Ok(event) = network.events.try_recv() {
            match event {
                Event::Status(status) => self.status = status,
                Event::Received => received = true,
                Event::Changed | Event::Navigation(_) | Event::GroupNavigation(_) => {}
            }
        }
        if received {
            // Native Violet notification. No sender, body, group name,
            // attachment, or account identifier leaves Signal.
            let _ = violet::sys("notify Signal has new activity");
        }
        self.network_available_for_background()
    }

    fn clear_preview(&mut self) {
        if let Some(mut old) = self.preview.take() {
            old.clear();
        }
    }
    fn stop_on_storage_error(&mut self) {
        self.clear_preview();
        self.imported = None;
        drop(self.network.take());
        self.status = BackendStatus::Error;
        self.resolving = false;
    }

    fn store_action<T>(
        &mut self,
        operation: impl FnOnce(&mut MessageStore) -> Result<T, StoreError>,
    ) -> Result<T, String> {
        let result = match self.store.lock() {
            Ok(mut store) => operation(&mut store),
            Err(_) => Err(StoreError::Storage),
        };
        if matches!(
            result,
            Err(StoreError::Storage | StoreError::Vault | StoreError::CommitUncertain)
        ) {
            self.stop_on_storage_error();
        }
        result.map_err(|error| error.to_string())
    }

    fn recover(&mut self) -> Result<(), String> {
        self.stop_on_storage_error();
        if pending()? {
            return Err("History restore pending".into());
        }
        let account = load_account()?;
        self.own_target = signal_live_messages::parse_recipient(account.aci())
            .map_err(|error| error.to_string())?;
        self.history = open_completed_history(&account)?;
        let mut messages = MessageStore::open(&account).map_err(|error| error.to_string())?;
        if let Some(history) = &self.history {
            prepare_history_conversations(history, &mut messages, None)?;
        }
        self.store = Arc::new(Mutex::new(messages));
        self.refresh_projection()?;
        self.status = BackendStatus::Offline;
        if violet::sys("consent net") == "allow" {
            self.start_network(account);
        }
        Ok(())
    }

    fn start_network(&mut self, account: LinkedAccount) {
        if self.network.is_none() {
            self.status = BackendStatus::Connecting;
            self.network = Some(NetworkWorker::start(account, Arc::clone(&self.store)));
        }
    }

    fn wake(&self) {
        // The durable outbox is scanned upon connection, so a full or closed
        // transient wake channel can never lose a user's committed message.
        if let Some(network) = &self.network {
            let _ = network.command(Command::Wake);
        }
    }

    fn target(&self, id: u64) -> Result<ServiceId, String> {
        self.projection
            .targets
            .get(&id)
            .copied()
            .ok_or_else(|| "Conversation unavailable".into())
    }

    fn open_target(&mut self, target: ServiceId, label: Option<&str>) -> Result<Outcome, String> {
        let id = self.store_action(|store| store.ensure_conversation(target, label))?;
        self.refresh_projection()?;
        Ok(Outcome::Open(id))
    }

    fn resolve(&mut self, input: &str) -> Result<Outcome, String> {
        let input = input.trim();
        if input.is_empty() || input.len() > 256 {
            return Err("Enter a Signal contact".into());
        }
        if input.eq_ignore_ascii_case("Note to Self") {
            return self.open_target(self.own_target, Some("Note to Self"));
        }
        if let Ok(target) = signal_live_messages::parse_recipient(input) {
            return self.open_target(target, None);
        }
        if self.resolving {
            return Err("A recipient lookup is already in progress".into());
        }
        let network = self.network.as_ref().ok_or("Signal is offline")?;
        if !network.command(Command::Resolve(input.to_owned())) {
            return Err("Signal is busy. Try again.".into());
        }
        self.navigation = None;
        self.group_navigation = None;
        self.resolving = true;
        Ok(Outcome::Pending)
    }
}

impl ChatEngine for ProductionEngine {
    fn snapshot(&self) -> Snapshot {
        self.projection.snapshot.clone()
    }
    fn status(&self) -> BackendStatus {
        self.status
    }
    fn contacts(&self) -> Vec<Contact> {
        let recipients = self
            .projection
            .contacts
            .iter()
            .filter(|contact| contact.target != Some(self.own_target));
        let suffix_counts = contact_suffix_counts(recipients.clone());
        let contacts = recipients.map(|contact| Contact {
            id: contact.id,
            name: contact_display_name(contact, &suffix_counts),
            address_hint: contact.address_hint.clone(),
        });
        std::iter::once(Contact {
            id: SELF_CONTACT_ID,
            name: "Note to Self".into(),
            address_hint: "Your linked devices".into(),
        })
        .chain(contacts)
        .collect()
    }
    fn supports_group_creation(&self) -> bool {
        crate::EXPERIMENTAL
    }
    fn group_candidates(&self) -> Vec<u64> {
        self.projection.group_candidates.clone()
    }
    fn group_creation_pending(&self) -> bool {
        self.projection.group_creation_pending
    }
    fn unsupported_groups(&self) -> usize {
        self.projection.unsupported_groups
    }
    fn attachments(&self) -> Vec<Attachment> {
        self.projection.attachments.clone()
    }
    fn attachment_conversations(&self) -> Vec<u64> {
        if !crate::EXPERIMENTAL {
            return Vec::new();
        }
        self.projection
            .snapshot
            .conversations
            .iter()
            .filter(|thread| {
                thread.can_send
                    && (self.projection.targets.contains_key(&thread.id)
                        || self.projection.groups.contains(&thread.id))
            })
            .map(|thread| thread.id)
            .collect()
    }
    fn compose_attachment(&self) -> Option<ComposeAttachment> {
        self.imported.as_ref().map(|file| ComposeAttachment {
            conversation: file.conversation,
            name: file.name().to_owned(),
            size: file.size(),
        })
    }
    fn attachment_preview(&self) -> Option<AttachmentPreview> {
        self.preview.clone()
    }
    fn can_refresh(&self) -> bool {
        true
    }
    fn max_text_bytes(&self) -> usize {
        MAX_TEXT_BYTES
    }
    fn resolving_recipient(&self) -> bool {
        self.resolving
    }
    fn take_navigation(&mut self) -> Option<Result<u64, String>> {
        self.navigation.take()
    }
    fn take_group_navigation(&mut self) -> Option<Result<u64, String>> {
        self.group_navigation.take()
    }

    fn dispatch(&mut self, intent: &Intent) -> Result<Outcome, String> {
        match intent {
            Intent::OpenOrCreate { recipient } => return self.resolve(recipient),
            Intent::OpenContact { contact } => {
                if *contact == SELF_CONTACT_ID {
                    return self.open_target(self.own_target, Some("Note to Self"));
                }
                let chosen = self
                    .projection
                    .contacts
                    .iter()
                    .find(|entry| entry.id == *contact)
                    .ok_or("Contact unavailable")?;
                if let Some(target) = chosen.target {
                    return self.open_target(target, None);
                }
                let address = zeroize::Zeroizing::new(chosen.address_hint.clone());
                return self.resolve(&address);
            }
            Intent::CreateGroup { title, contacts } => {
                if !crate::EXPERIMENTAL {
                    return Err("Group creation is unavailable in the direct text release.".into());
                }
                if self.status != BackendStatus::Ready || self.projection.group_creation_pending {
                    return Err("Messaging must be connected before creating a group.".into());
                }
                if contacts
                    .iter()
                    .any(|contact| !self.projection.group_candidates.contains(contact))
                {
                    return Err("A selected contact is unavailable.".into());
                }
                self.store_action(|store| {
                    store.queue_group_creation(
                        title,
                        contacts,
                        Timestamp::from_epoch_millis(now_ms()),
                    )
                })?;
                self.refresh_projection()?;
                self.wake();
                return Ok(Outcome::Pending);
            }
            Intent::Refresh => {
                if self.status == BackendStatus::Error {
                    self.recover()?;
                }
                // Only explicit user refresh creates a new contact request.
                // Reconnects call ensure_contact_sync and never repeat an
                // uncertain hidden send automatically.
                self.store_action(|store| {
                    store.queue_contact_request(Timestamp::from_epoch_millis(now_ms()))
                })?;
                self.store_action(|store| store.request_group_refresh())?;
                if crate::EXPERIMENTAL {
                    self.store_action(|store| store.retry_group_creation_verification())?;
                }
                if let Some(network) = &self.network {
                    if !network.command(Command::Refresh) {
                        return Err("Signal is busy. Try again.".into());
                    }
                } else if violet::sys("consent net") == "allow" {
                    self.start_network(load_account()?);
                }
                self.refresh_projection()?;
            }
            Intent::MarkRead { conversation } => {
                if self.projection.groups.contains(conversation) {
                    self.history_focus = None;
                    self.store_action(|store| store.mark_group_read(*conversation))?;
                } else {
                    self.history_focus = Some(*conversation);
                    self.store_action(|store| store.mark_read(*conversation))?;
                }
                self.refresh_projection()?;
                self.wake();
            }
            Intent::AttachImported { conversation } => {
                if !crate::EXPERIMENTAL {
                    return Err("File sending is unavailable in the direct text release.".into());
                }
                if !self.attachment_conversations().contains(conversation) {
                    return Err("Conversation cannot send attachments".into());
                }
                if self.imported.is_some() {
                    return Err("Remove the previous file selection first".into());
                }
                self.imported = Some(Imported::load(
                    *conversation,
                    std::path::Path::new("/data"),
                )?);
            }
            Intent::RemoveImported { conversation } => {
                if self
                    .imported
                    .as_ref()
                    .is_none_or(|file| file.conversation != *conversation)
                {
                    return Err("No selected file in that chat".into());
                }
                if let Some(file) = self.imported.take() {
                    file.consume_if_current();
                }
            }
            Intent::SendAttachment { conversation, text } => {
                if !crate::EXPERIMENTAL {
                    return Err("File sending is unavailable in the direct text release.".into());
                }
                if text.len() > MAX_TEXT_BYTES {
                    return Err("Caption is too large".into());
                }
                let target = if self.projection.groups.contains(conversation) {
                    None
                } else {
                    Some(self.target(*conversation)?)
                };
                if self
                    .imported
                    .as_ref()
                    .is_none_or(|file| file.conversation != *conversation)
                {
                    return Err("No selected file in that chat".into());
                }
                let file = self.imported.take().ok_or("Missing selected file")?;
                let result = self.store_action(|store| {
                    let timestamp = Timestamp::from_epoch_millis(now_ms());
                    if let Some(target) = target {
                        store.queue_attachment(
                            target,
                            text,
                            file.name(),
                            file.mime(),
                            &file.bytes,
                            timestamp,
                        )
                    } else {
                        store.queue_group_attachment(
                            *conversation,
                            text,
                            file.name(),
                            file.mime(),
                            &file.bytes,
                            timestamp,
                        )
                    }
                });
                if let Err(error) = result {
                    if self.status != BackendStatus::Error {
                        self.imported = Some(file);
                    }
                    return Err(error);
                }
                // From here the outbox owns the encrypted file even across
                // restart. A staging cleanup failure cannot cause a duplicate.
                file.consume_if_current();
                self.wake();
                if self.refresh_projection().is_err() {
                    self.stop_on_storage_error();
                }
            }
            Intent::Send { conversation, text } => {
                if text.trim().is_empty() || text.len() > MAX_TEXT_BYTES {
                    return Err("Message is empty or too large".into());
                }
                if self.projection.groups.contains(conversation) {
                    self.store_action(|store| store.queue_group_text(*conversation, text, Timestamp::from_epoch_millis(now_ms())))?;
                } else {
                    let target = self.target(*conversation)?;
                    self.store_action(|store| {
                        store.queue_text(target, text, Timestamp::from_epoch_millis(now_ms()))
                    })?;
                }
                // A successful action means durable queue acceptance, even if
                // the transport is currently offline. The controller may now
                // clear its draft without risking lost messages.
                self.wake();
                if self.refresh_projection().is_err() {
                    self.stop_on_storage_error();
                }
            }
            Intent::Retry { conversation } => {
                if self.projection.groups.contains(conversation) {
                    self.store_action(|store| store.retry_group(*conversation))?;
                } else {
                    let job = *self
                        .projection
                        .retry_jobs
                        .get(conversation)
                        .ok_or("There is no interrupted send to retry")?;
                    self.store_action(|store| store.retry(job))?;
                }
                self.wake();
                if self.refresh_projection().is_err() {
                    self.stop_on_storage_error();
                }
            }
            Intent::DiscardUpload { message, index } => {
                if !crate::EXPERIMENTAL {
                    return Err("File sending is unavailable in the direct text release.".into());
                }
                self.store_action(|store| {
                    store.discard_media_upload(AttachmentId {
                        message: *message,
                        index: *index,
                    })
                })?;
                self.refresh_projection()?;
                self.wake();
            }
            Intent::DownloadAttachment { message, index } => {
                if !crate::EXPERIMENTAL {
                    return Err("Attachment downloads are unavailable in the direct text release.".into());
                }
                self.store_action(|store| {
                    store.request_attachment(AttachmentId {
                        message: *message,
                        index: *index,
                    })
                })?;
                self.wake();
                self.refresh_projection()?;
            }
            Intent::OpenAttachment { message, index } => {
                if !crate::EXPERIMENTAL {
                    return Err("Attachments are unavailable in the direct text release.".into());
                }
                let data = self.store_action(|store| {
                    store.read_attachment(AttachmentId {
                        message: *message,
                        index: *index,
                    })
                })?;
                self.clear_preview();
                self.preview = Some(signal_runechat::media::preview(
                    *message,
                    *index,
                    &data.view.name,
                    &data.view.mime,
                    &attachment_detail(&data.view),
                    &data.bytes,
                ));
            }
            Intent::CloseAttachment => self.clear_preview(),
            Intent::Pause { .. } => {
                return Err("An attempted network delivery cannot be paused safely".into());
            }
        }
        Ok(Outcome::Updated)
    }

    fn poll(&mut self) -> bool {
        let mut changed = false;
        let mut update_projection = false;
        if let Some(network) = &self.network {
            while let Ok(event) = network.events.try_recv() {
                match event {
                    Event::Status(status) => {
                        self.status = status;
                        changed = true;
                    }
                    Event::Changed | Event::Received => update_projection = true,
                    Event::GroupNavigation(result) => {
                        self.group_navigation = Some(result);
                        update_projection = true;
                    }
                    Event::Navigation(result) => {
                        self.resolving = false;
                        self.navigation = Some(result);
                        update_projection = true;
                    }
                }
            }
            if network.is_finished() {
                self.network = None;
                if matches!(
                    self.status,
                    BackendStatus::Ready | BackendStatus::Connecting | BackendStatus::Loading
                ) {
                    self.status = BackendStatus::Offline;
                }
                if self.resolving {
                    self.resolving = false;
                    self.navigation =
                        Some(Err("Signal disconnected during recipient lookup".into()));
                }
                changed = true;
            }
        }
        if update_projection {
            if self.refresh_projection().is_err() {
                self.stop_on_storage_error();
            }
            changed = true;
        }
        changed
    }

    fn next_wake(&self) -> Option<Duration> {
        self.network.is_some().then(|| Duration::from_millis(100))
    }
}

impl Drop for ProductionEngine {
    fn drop(&mut self) {
        self.clear_preview();
        drop(self.network.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use signal_live_messages::{
        MessageView, QueueKind,
        fixture::{self, Peer},
    };
    use signal_runechat::controller::{ChatController, Input};

    fn capture_fixture(pixels: &[u32], name: &str) {
        let Some(directory) = std::env::var_os("VIOLET_CHAT_PROOF_DIR") else {
            return;
        };
        let directory = std::path::PathBuf::from(directory);
        let mut ppm = format!("P6\n{} {}\n255\n", violet::W, violet::H).into_bytes();
        for pixel in pixels {
            ppm.extend_from_slice(&[(pixel >> 16) as u8, (pixel >> 8) as u8, *pixel as u8]);
        }
        std::fs::write(directory.join(name), ppm).unwrap();
    }

    #[test]
    fn real_delivery_projection_never_claims_unconfirmed_send() {
        let target =
            signal_live_messages::parse_recipient("11111111-2222-3333-4444-555555555555").unwrap();
        let messages = vec![MessageView {
            id: 1,
            mine: true,
            sender_label: None,
            text: "test only".into(),
            timestamp: 1,
            delivery: StoredDelivery::Uncertain,
            deleted: false,
        }];
        let conversations = vec![ConversationView {
            id: 7,
            target,
            name: "Fixture".into(),
            unread: 0,
            messages,
        }];
        let queue = vec![
            // A group upload uses our own ACI internally, nevertheless it
            // must never enable Retry or route through this direct chat.
            OutboxItem {
                id: 11,
                message_id: Some(2),
                target,
                timestamp: Timestamp::from_epoch_millis(1),
                kind: QueueKind::MediaUpload,
                group: true,
                direct_text_compatible: false,
                state: StoredDelivery::Paused,
                device_ids: Vec::new(),
                required_devices: Vec::new(),
                urgent: false,
            },
            OutboxItem {
                id: 12,
                message_id: Some(1),
                target,
                timestamp: Timestamp::from_epoch_millis(1),
                kind: QueueKind::Text,
                group: false,
                direct_text_compatible: true,
                state: StoredDelivery::Uncertain,
                device_ids: Vec::new(),
                required_devices: Vec::new(),
                urgent: true,
            },
        ];
        let projection = Projection::new(conversations, Vec::new(), queue, "UTC0");
        assert_eq!(
            projection.snapshot.conversations[0].messages[0].delivery,
            Delivery::Uncertain
        );
        assert!(projection.snapshot.conversations[0].can_retry);
        assert_eq!(projection.retry_jobs.get(&7), Some(&12));
    }

    #[test]
    fn hidden_backend_receives_and_preserves_outbox_without_rebuilding_private_ui() {
        use signal_live_messages::ReceiveOutcome;
        let root = std::env::temp_dir().join(format!(
            "violet-signal-background-{}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        let key = [0x42; 32];
        let alice = fixture::open_host(&root, Peer::Alice, &key).unwrap();
        let mut bob = fixture::open_host(&root, Peer::Bob, &key).unwrap();
        let target = bob.own_aci();
        let mut engine = ProductionEngine {
            own_target: alice.own_aci(),
            store: Arc::new(Mutex::new(alice)),
            projection: Projection::empty(),
            network: None,
            status: BackendStatus::Offline,
            resolving: false,
            navigation: None,
            group_navigation: None,
            zone: "UTC0",
            preview: None,
            imported: None,
            history: None,
            history_focus: None,
        };
        engine.refresh_projection().unwrap();
        let Outcome::Open(id) = engine.open_target(target, Some("Synthetic peer")).unwrap() else {
            panic!("Expected an opened conversation");
        };
        engine
            .dispatch(&Intent::Send {
                conversation: id,
                text: "Synthetic pending outbox".into(),
            })
            .unwrap();
        let stage = root.join("import");
        std::fs::create_dir(&stage).unwrap();
        let payload = b"synthetic selected but unsent file";
        let hash: String = ring::digest::digest(&ring::digest::SHA256, payload)
            .as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
        std::fs::write(stage.join("signal.attach-in"), payload).unwrap();
        std::fs::write(stage.join("signal.attach"), serde_json::json!({
            "schema": 1, "name": "synthetic.txt", "mime": "text/plain",
            "size": payload.len(), "sha256": hash,
        }).to_string()).unwrap();
        engine.imported = Some(Imported::load(id, &stage).unwrap());
        let chat = ChatController::new(engine, "sigchatproof", Some(id));
        let mut engine = chat.into_background_engine();
        engine.hide_for_background();
        assert!(engine.imported.is_none());
        assert_eq!(std::fs::read(stage.join("signal.attach-in")).unwrap(), payload);
        assert!(engine.snapshot().conversations.is_empty());
        assert!(engine.projection.contacts.is_empty());
        // Note to Self is a constant action in the public contact interface;
        // it contains no account identity or retained contact projection.
        let contacts = engine.contacts();
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].id, SELF_CONTACT_ID);
        // A transport must actually be present to remain in the hidden loop.
        assert!(!engine.poll_background());

        // Drive the real protocol/store independently just as the retained
        // network worker does. No production account or service is accessed.
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut store = engine.store.lock().unwrap();
        let own = store.own_aci();
        let ts = Timestamp::from_epoch_millis(1734300000000);
        bob.queue_text(own, "Synthetic incoming while hidden", ts)
            .unwrap();
        let job = bob.next_queued().unwrap().unwrap();
        let outgoing = rt
            .block_on(bob.prepare_queued(job.id, &[fixture::bundle(&store).unwrap()]))
            .unwrap();
        let raw = fixture::envelope(&bob, &store, &job, &outgoing[0], 0x38);
        assert!(matches!(
            rt.block_on(store.receive(&raw, ts)).unwrap(),
            ReceiveOutcome::Message(_)
        ));
        assert_eq!(
            rt.block_on(store.receive(&raw, ts)).unwrap(),
            ReceiveOutcome::Duplicate
        );
        assert!(
            store
                .queued()
                .unwrap()
                .iter()
                .any(|item| item.kind == QueueKind::Text && item.target == target)
        );
        drop(store);
        assert!(engine.snapshot().conversations.is_empty());
        engine.refresh_projection().unwrap();
        let snapshot = engine.snapshot();
        assert!(
            snapshot
                .conversations
                .iter()
                .flat_map(|thread| &thread.messages)
                .any(|message| message.text == "Synthetic incoming while hidden")
        );
        drop(engine);
        let reopened = fixture::open_host(&root, Peer::Alice, &key).unwrap();
        assert!(
            reopened
                .messages()
                .unwrap()
                .iter()
                .any(|message| message.body == "Synthetic incoming while hidden")
        );
        assert!(
            reopened
                .queued()
                .unwrap()
                .iter()
                .any(|item| item.kind == QueueKind::Text)
        );
        drop(reopened);
        drop(bob);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unnamed_contact_labels_are_short_and_remain_distinct() {
        let first = "11111111-2222-3333-4444-555555555555";
        let second = "aaaaaaaa-2222-3333-4444-555555555555";
        let mut contacts = vec![
            ContactView {
                id: 10,
                target: Some(signal_live_messages::parse_recipient(first).unwrap()),
                name: first.into(),
                address_hint: first.into(),
            },
            ContactView {
                id: 11,
                target: Some(signal_live_messages::parse_recipient(second).unwrap()),
                name: second.into(),
                address_hint: second.into(),
            },
        ];
        let single = contact_suffix_counts(contacts[..1].iter());
        assert_eq!(
            contact_display_name(&contacts[0], &single),
            "Contact · 55555555"
        );
        let collisions = contact_suffix_counts(contacts.iter());
        assert_eq!(
            contact_display_name(&contacts[0], &collisions),
            "Contact · 55555555 · #10"
        );
        assert_eq!(
            contact_display_name(&contacts[1], &collisions),
            "Contact · 55555555 · #11"
        );
        contacts[1].name = "Demo contact".into();
        let counts = contact_suffix_counts(contacts.iter());
        assert_eq!(
            contact_display_name(&contacts[0], &counts),
            "Contact · 55555555"
        );
        assert_eq!(
            contact_display_name(&contacts[1], &counts),
            "Demo contact"
        );
    }

    #[cfg(feature = "experimental")]
    #[test]
    fn rune_new_group_requires_explicit_confirmation_and_authenticated_contacts() {
        let root =
            std::env::temp_dir().join(format!("violet-group-create-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let key = [0x42; 32];
        let mut alice = fixture::open_host(&root, Peer::Alice, &key).unwrap();
        let mut bob = fixture::open_host(&root, Peer::Bob, &key).unwrap();
        let own = alice.own_aci();
        let ts = Timestamp::from_epoch_millis(1734300000000);
        bob.queue_text(own, "Synthetic profile offer", ts).unwrap();
        let job = bob.next_queued().unwrap().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let encrypted = rt
            .block_on(bob.prepare_queued(job.id, &[fixture::bundle(&alice).unwrap()]))
            .unwrap();
        let raw = fixture::envelope(&bob, &alice, &job, &encrypted[0], 0x48);
        rt.block_on(alice.receive(&raw, ts)).unwrap();
        alice
            .ensure_conversation(bob.own_aci(), Some("Alex (demo)"))
            .unwrap();
        let mut engine = ProductionEngine {
            own_target: own,
            store: Arc::new(Mutex::new(alice)),
            projection: Projection::empty(),
            network: None,
            status: BackendStatus::Ready,
            resolving: false,
            navigation: None,
            group_navigation: None,
            zone: "UTC0",
            preview: None,
            imported: None,
            history: None,
            history_focus: None,
        };
        engine.refresh_projection().unwrap();
        let candidates = engine.group_candidates();
        assert_eq!(candidates.len(), 1);
        assert!(engine.contacts().iter().any(|contact| {
            contact.id == candidates[0] && contact.name == "Alex (demo)"
        }));
        assert!(
            engine
                .dispatch(&Intent::CreateGroup {
                    title: "Synthetic rejection".into(),
                    contacts: vec![SELF_CONTACT_ID]
                })
                .is_err()
        );
        let mut chat = ChatController::new(engine, "sigchatproof", None);
        let mut pixels = vec![0; violet::W * violet::H];
        let mut tap = |chat: &mut ChatController<ProductionEngine>, id: &str, t: u64| {
            chat.render_pixels(&mut pixels).unwrap();
            if id == "signal.control.create-group"
                && std::env::var_os("VIOLET_CHAT_PROOF_DIR").is_some()
            {
                // Capture after Rune's navigation and selection animations settle.
                for _ in 0..3 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    chat.tick();
                    chat.render_pixels(&mut pixels).unwrap();
                }
                capture_fixture(&pixels, "rune-group-create.ppm");
            }
            let tree: serde_json::Value = serde_json::from_str(&chat.semantic_json()).unwrap();
            let item = tree["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["id"] == id)
                .unwrap();
            let rect = item["rect"].as_array().unwrap();
            let x = (rect[0].as_i64().unwrap() + rect[2].as_i64().unwrap() / 2) as i32;
            let y = (rect[1].as_i64().unwrap() + rect[3].as_i64().unwrap() / 2) as i32;
            chat.input(Input::Down { x, y, t_us: t });
            chat.input(Input::Up {
                x,
                y,
                t_us: t + 30_000,
            });
            chat.tick();
        };
        tap(&mut chat, "signal.control.new", 100_000);
        tap(&mut chat, "signal.control.new-group", 200_000);
        for ch in "Weekend plans (demo)".chars() {
            chat.input(Input::Text(ch));
        }
        chat.input(Input::Submit);
        chat.tick();
        assert!(
            !chat
                .engine()
                .store
                .lock()
                .unwrap()
                .group_creation_info()
                .unwrap()
                .1
        );
        let member = format!("signal.control.group-member.{}", candidates[0]);
        tap(&mut chat, &member, 300_000);
        tap(&mut chat, "signal.control.create-group", 400_000);
        assert!(
            chat.engine()
                .store
                .lock()
                .unwrap()
                .group_creation_info()
                .unwrap()
                .1
        );
        assert!(
            chat.engine()
                .store
                .lock()
                .unwrap()
                .group_conversations()
                .unwrap()
                .is_empty()
        );
        assert!(!chat.semantic_json().contains("Weekend plans (demo)"));
        assert!(!chat.semantic_json().contains("Alex (demo)"));
        drop(chat);
        drop(bob);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rune_composer_commits_to_the_encrypted_signal_outbox() {
        let root =
            std::env::temp_dir().join(format!("violet-signal-rune-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let key = [0x42; 32];
        let alice = fixture::open_host(&root, Peer::Alice, &key).unwrap();
        let bob = fixture::open_host(&root, Peer::Bob, &key).unwrap();
        let target = bob.own_aci();
        let mut engine = ProductionEngine {
            own_target: alice.own_aci(),
            store: Arc::new(Mutex::new(alice)),
            projection: Projection::empty(),
            network: None,
            status: BackendStatus::Offline,
            resolving: false,
            navigation: None,
            group_navigation: None,
            zone: "UTC0",
            preview: None,
            imported: None,
            history: None,
            history_focus: None,
        };
        engine.refresh_projection().unwrap();
        assert_eq!(engine.contacts()[0].name, "Note to Self");
        let Outcome::Open(id) = engine.open_target(target, Some("Synthetic peer")).unwrap() else {
            panic!("Expected an opened conversation");
        };
        assert_eq!(engine.max_text_bytes(), 2048);
        if !crate::EXPERIMENTAL {
            assert!(!engine.supports_group_creation());
            assert!(engine.attachment_conversations().is_empty());
            assert!(engine.dispatch(&Intent::AttachImported { conversation: id }).is_err());
            assert!(engine.dispatch(&Intent::SendAttachment { conversation: id, text: String::new() }).is_err());
            assert!(engine.dispatch(&Intent::CreateGroup { title: "Synthetic group".into(), contacts: vec![] }).is_err());
        }
        assert!(
            engine
                .dispatch(&Intent::Send {
                    conversation: id,
                    text: "é".repeat(1025)
                })
                .is_err()
        );
        assert!(engine.store.lock().unwrap().queued().unwrap().is_empty());
        let mut chat = ChatController::new(engine, "sigchatproof", Some(id));
        let mut pixels = vec![0; violet::W * violet::H];
        chat.render_pixels(&mut pixels).unwrap();
        let tree: serde_json::Value = serde_json::from_str(&chat.semantic_json()).unwrap();
        if !crate::EXPERIMENTAL {
            assert!(!tree["elements"].as_array().unwrap().iter().any(|element| element["id"] == "signal.control.attachfile"));
        }
        let composer = tree["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|element| element["id"] == "signal.control.composer")
            .unwrap();
        let rect = composer["rect"].as_array().unwrap();
        let x = (rect[0].as_i64().unwrap() + rect[2].as_i64().unwrap() / 2) as i32;
        let y = (rect[1].as_i64().unwrap() + rect[3].as_i64().unwrap() / 2) as i32;
        chat.input(Input::Down {
            x,
            y,
            t_us: 100_000,
        });
        chat.input(Input::Up {
            x,
            y,
            t_us: 130_000,
        });
        chat.tick();
        assert!(chat.editing());
        let body = "Synthetic Rune message é";
        for ch in body.chars() {
            chat.input(Input::Text(ch));
        }
        chat.render_pixels(&mut pixels).unwrap();
        capture_fixture(&pixels, "rune-live-composer.ppm");
        chat.input(Input::Submit);
        chat.tick();
        chat.render_pixels(&mut pixels).unwrap();
        capture_fixture(&pixels, "rune-live-queued.ppm");
        assert!(!chat.semantic_json().contains(body));
        let mut store = chat.engine().store.lock().unwrap();
        let queued = store.next_queued().unwrap().unwrap();
        assert_eq!(queued.target, target);
        assert_eq!(queued.kind, QueueKind::Text);
        assert_eq!(store.messages().unwrap()[0].body, body);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let encrypted = runtime
            .block_on(store.prepare_queued(queued.id, &[fixture::bundle(&bob).unwrap()]))
            .unwrap();
        assert_eq!(encrypted.len(), 1);
        drop(store);
        drop(chat);
        let reopened = fixture::open_host(&root, Peer::Alice, &key).unwrap();
        assert_eq!(reopened.messages().unwrap()[0].body, body);
        assert_eq!(
            reopened.next_queued().unwrap().unwrap().state,
            StoredDelivery::Ready
        );
        drop(reopened);
        drop(bob);
        for entry in std::fs::read_dir(&root).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(
                !bytes
                    .windows(body.len())
                    .any(|window| window == body.as_bytes())
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(feature = "experimental")]
    #[test]
    fn rune_file_selection_requires_explicit_send_and_keeps_semantics_private() {
        check_rune_file_selection(false);
    }

    #[cfg(feature = "experimental")]
    #[test]
    fn rune_group_file_selection_queues_only_group_upload_and_keeps_semantics_private() {
        check_rune_file_selection(true);
    }

    #[cfg(feature = "experimental")]
    fn check_rune_file_selection(group: bool) {
        let root = std::env::temp_dir().join(format!(
            "synthetic-signal-rune-file-{}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        let stage = root.join("import");
        std::fs::create_dir(&stage).unwrap();
        let key = [0x42; 32];
        let mut alice = fixture::open_host(&root, Peer::Alice, &key).unwrap();
        let group_id = group.then(|| fixture::known_group(&mut alice).unwrap());
        let mut engine = ProductionEngine {
            own_target: alice.own_aci(),
            store: Arc::new(Mutex::new(alice)),
            projection: Projection::empty(),
            network: None,
            status: BackendStatus::Offline,
            resolving: false,
            navigation: None,
            group_navigation: None,
            zone: "UTC0",
            preview: None,
            imported: None,
            history: None,
            history_focus: None,
        };
        engine.refresh_projection().unwrap();
        let id = if let Some(id) = group_id {
            assert!(engine.projection.groups.contains(&id));
            assert!(!engine.projection.targets.contains_key(&id));
            id
        } else {
            let Outcome::Open(id) = engine.open_target(engine.own_target, Some("Note to Self")).unwrap() else {
                panic!("expected Note to Self");
            };
            id
        };
        assert!(engine.attachment_conversations().contains(&id));
        let payload = b"synthetic attachment body";
        let filename = "synthetic-private-filename.txt";
        let hash: String = ring::digest::digest(&ring::digest::SHA256, payload)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        std::fs::write(stage.join("signal.attach-in"), payload).unwrap();
        std::fs::write(stage.join("signal.attach"), serde_json::json!({"schema":1,"name":filename,"mime":"text/plain","size":payload.len(),"sha256":hash}).to_string()).unwrap();
        engine.imported = Some(Imported::load(id, &stage).unwrap());
        assert!(engine.store.lock().unwrap().queued().unwrap().is_empty());
        let mut chat = ChatController::new(engine, "sigchatproof", Some(id));
        let mut pixels = vec![0; violet::W * violet::H];
        chat.render_pixels(&mut pixels).unwrap();
        capture_fixture(&pixels, if group { "rune-selected-group-file.ppm" } else { "rune-selected-file.ppm" });
        assert!(!chat.semantic_json().contains(filename));
        assert!(
            !chat
                .semantic_json()
                .contains(&String::from_utf8_lossy(payload).into_owned())
        );
        let tap = |chat: &mut ChatController<ProductionEngine>, id: &str, t: u64| {
            let tree: serde_json::Value = serde_json::from_str(&chat.semantic_json()).unwrap();
            let element = tree["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["id"] == id)
                .unwrap();
            let rect = element["rect"].as_array().unwrap();
            // Violet serializes rectangles as origin plus width and height.
            let x = (rect[0].as_i64().unwrap() + rect[2].as_i64().unwrap() / 2) as i32;
            let y = (rect[1].as_i64().unwrap() + rect[3].as_i64().unwrap() / 2) as i32;
            chat.input(Input::Down { x, y, t_us: t });
            chat.input(Input::Up {
                x,
                y,
                t_us: t + 30_000,
            });
            chat.tick();
        };
        tap(&mut chat, "signal.control.composer", 100_000);
        chat.input(Input::Text('x'));
        chat.input(Input::Submit);
        chat.tick();
        assert!(
            chat.engine()
                .store
                .lock()
                .unwrap()
                .queued()
                .unwrap()
                .is_empty()
        );
        chat.render_pixels(&mut pixels).unwrap();
        tap(&mut chat, "signal.control.send", 200_000);
        chat.render_pixels(&mut pixels).unwrap();
        capture_fixture(&pixels, if group { "rune-queued-group-file.ppm" } else { "rune-queued-file.ppm" });
        assert!(!chat.semantic_json().contains(filename));
        let store = chat.engine().store.lock().unwrap();
        let queue = store.queued().unwrap();
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].kind, QueueKind::MediaUpload);
        assert_eq!(queue[0].group, group);
        if group {
            let message = queue[0].message_id.unwrap();
            assert!(store.group_conversations().unwrap()[0].messages.iter().any(|row| row.id == message));
        }
        assert!(store.next_queued().unwrap().is_none());
        assert_eq!(
            store.attachment_views().unwrap()[0].state,
            StoredAttachmentState::OutboundQueued
        );
        assert!(!stage.join("signal.attach-in").exists());
        drop(store);
        drop(chat);
        std::fs::remove_dir_all(root).unwrap();
    }
}
