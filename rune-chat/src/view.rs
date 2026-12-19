//! A mobile adaptation of OpenCode's timeline and composer layout contracts.
//! Stable IDs and generic labels are the sole data exposed to Violet automation.
use crate::{
    follow::{self, Follow},
    model::*,
};
use rune_core::{color::Color, tok::TextStyle};
use rune_runtime::{Cx, El, ScrollSpec, Tx, col, el, row, text};
use std::collections::HashMap;
use zeroize::Zeroize;

pub const W: u32 = 720;
pub const H: u32 = 1600;
pub const BG: u32 = 0xFFFFFF;
const INK: u32 = 0x0D0D0D;
const SOFT: u32 = 0x626262;
const LINE: u32 = 0xE6E6E8;
const TILE: u32 = 0xF0F0F0;
const BLUE: u32 = 0x293E9F;
const BLUE_LIGHT: u32 = 0xEEF0FC;
const WHITE: u32 = 0xFFFFFF;
const RED: u32 = 0xA12D2D;
const TOP: f32 = 224.0;
const KEYS_H: f32 = 432.0;
const HOME_H: f32 = 30.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Inbox,
    Thread(u64),
    New,
}
#[derive(Clone, Copy)]
enum Tap {
    Home,
    Background,
    Back,
    Open(u64),
    Contact(u64),
    Refresh,
    New,
    Edit,
    HideKeys,
    Key(char),
    Backspace,
    CursorLeft,
    CursorRight,
    Shift,
    Symbols,
    Send,
    Pause,
    Retry,
    Start,
    Cancel,
    Latest,
    MarkRead,
    DownloadAttachment(u64, u32),
    DiscardUpload(u64, u32),
    OpenAttachment(u64, u32),
    CloseAttachment,
    AttachImported,
    RemoveImported,
}

pub struct ChatState {
    pub snapshot: Snapshot,
    page: Page,
    pub draft: String,
    draft_cursor: usize,
    recipient_cursor: usize,
    pub(crate) backend: BackendUi,
    awaiting_navigation: bool,
    drafts: HashMap<u64, String>,
    recipient: String,
    keyboard: bool,
    shift: bool,
    symbols: bool,
    follow: Follow,
    pub intents: Vec<Intent>,
    pub error: Option<&'static str>,
    pub exit_requested: bool,
    pub background_available: bool,
    pub background_active: bool,
    pub background_requested: bool,
    pub background_notice: Option<&'static str>,
}
impl ChatState {
    pub fn new(snapshot: Snapshot, initial: Option<u64>) -> Self {
        let page = initial
            .filter(|id| snapshot.conversations.iter().any(|c| c.id == *id))
            .map_or(Page::Inbox, Page::Thread);
        Self {
            snapshot,
            page,
            draft: String::new(),
            draft_cursor: 0,
            recipient_cursor: 0,
            backend: BackendUi {
                status: BackendStatus::Ready,
                contacts: Vec::new(),
                attachments: Vec::new(),
                attachment_conversations: Vec::new(),
                compose_attachment: None,
                attachment_preview: None,
                unsupported_groups: 0,
                can_refresh: false,
                max_text_bytes: MAX_TEXT,
                resolving: false,
            },
            awaiting_navigation: false,
            drafts: HashMap::new(),
            recipient: String::new(),
            keyboard: false,
            shift: false,
            symbols: false,
            follow: Follow::Following,
            intents: Vec::new(),
            error: None,
            exit_requested: false,
            background_available: false,
            background_active: false,
            background_requested: false,
            background_notice: None,
        }
    }
    pub fn editing(&self) -> bool {
        self.keyboard
    }
    pub fn backend_status(&self) -> BackendStatus {
        self.backend.status
    }
    pub fn resolving_recipient(&self) -> bool {
        self.awaiting_navigation || self.backend.resolving
    }
    pub(crate) fn update_backend(&mut self, snapshot: Snapshot, info: BackendUi) {
        self.snapshot = snapshot;
        self.backend = info;
        if let Some(id) = self.active_id() {
            if self
                .snapshot
                .conversations
                .iter()
                .all(|thread| thread.id != id)
            {
                self.save_draft();
                self.page = Page::Inbox;
                self.keyboard = false;
            }
        }
    }
    fn can_create(&self) -> bool {
        self.snapshot.can_create_conversation && self.backend.status.actions_allowed()
    }
    fn can_resolve(&self) -> bool {
        self.can_create() && !self.resolving_recipient() && self.intents.is_empty()
    }
    pub fn active_id(&self) -> Option<u64> {
        if let Page::Thread(id) = self.page {
            Some(id)
        } else {
            None
        }
    }
    fn thread(&self) -> Option<&Conversation> {
        self.active_id()
            .and_then(|id| self.snapshot.conversations.iter().find(|c| c.id == id))
    }
    fn selected_file(&self) -> Option<&crate::model::ComposeAttachment> {
        self.backend
            .compose_attachment
            .as_ref()
            .filter(|file| Some(file.conversation) == self.active_id())
    }
    fn supports_import(&self) -> bool {
        self.active_id()
            .is_some_and(|id| self.backend.attachment_conversations.contains(&id))
    }
    fn can_attach(&self) -> bool {
        self.supports_import()
            && self.backend.status.actions_allowed()
            && self.intents.is_empty()
            && self.backend.compose_attachment.is_none()
    }
    fn can_send(&self) -> bool {
        self.backend.status.actions_allowed()
            && self.thread().is_some_and(|t| t.can_send)
            && (!self.draft.trim().is_empty() || self.selected_file().is_some())
            && self.draft.len() <= self.backend.max_text_bytes
            && self.intents.is_empty()
    }
    fn save_draft(&mut self) {
        if let Some(id) = self.active_id() {
            self.drafts.insert(id, std::mem::take(&mut self.draft));
        }
    }
    pub fn open(&mut self, id: u64, tx: &mut Tx) {
        tx.instant();
        self.save_draft();
        self.page = Page::Thread(id);
        self.draft = self.drafts.remove(&id).unwrap_or_default();
        self.draft_cursor = self.draft.len();
        self.awaiting_navigation = false;
        self.follow = Follow::Following;
        self.keyboard = false;
        self.error = None;
        self.intents.push(Intent::MarkRead { conversation: id });
        tx.scroll_to_bottom_instant("signal.timeline");
    }
    pub fn blur(&mut self) {
        self.keyboard = false;
        self.awaiting_navigation = false;
    }
    /// The controller is being detached; clear user input and the owned
    /// snapshot before dropping Rune's retained view.
    pub fn purge_private_view(&mut self) {
        self.blur();
        self.draft.zeroize();
        self.recipient.zeroize();
        for draft in self.drafts.values_mut() {
            draft.zeroize();
        }
        self.drafts.clear();
        for conversation in &mut self.snapshot.conversations {
            conversation.name.zeroize();
            for message in &mut conversation.messages {
                message.text.zeroize();
                message.timestamp.zeroize();
            }
        }
        self.snapshot.conversations.clear();
        for contact in &mut self.backend.contacts {
            contact.name.zeroize();
            contact.address_hint.zeroize();
        }
        self.backend.contacts.clear();
        if let Some(mut preview) = self.backend.attachment_preview.take() {
            preview.clear();
        }
        self.backend.attachments.clear();
        self.backend.compose_attachment = None;
        for intent in &mut self.intents {
            match intent {
                Intent::OpenOrCreate { recipient } => recipient.zeroize(),
                Intent::Send { text, .. } | Intent::SendAttachment { text, .. } => text.zeroize(),
                _ => {}
            }
        }
        self.intents.clear();
    }
    fn editor(&mut self) -> (&mut String, &mut usize, usize) {
        let (field, cursor, max) = if self.page == Page::New {
            (&mut self.recipient, &mut self.recipient_cursor, 160)
        } else {
            (
                &mut self.draft,
                &mut self.draft_cursor,
                self.backend.max_text_bytes,
            )
        };
        *cursor = (*cursor).min(field.len());
        while !field.is_char_boundary(*cursor) {
            *cursor -= 1;
        }
        (field, cursor, max)
    }
    pub fn typed(&mut self, ch: char) {
        if !self.keyboard
            || (ch.is_control() && (ch != '\n' || self.page == Page::New))
            || self.page == Page::New && self.awaiting_navigation
        {
            return;
        }
        let (field, cursor, max) = self.editor();
        if field.len() + ch.len_utf8() <= max {
            field.insert(*cursor, ch);
            *cursor += ch.len_utf8();
        }
    }
    pub fn backspace(&mut self) {
        if !self.keyboard || self.page == Page::New && self.awaiting_navigation {
            return;
        }
        let (field, cursor, _) = self.editor();
        if *cursor > 0 {
            let previous = field[..*cursor]
                .char_indices()
                .next_back()
                .map_or(0, |(at, _)| at);
            field.drain(previous..*cursor);
            *cursor = previous;
        }
    }
    pub fn delete_forward(&mut self) {
        if !self.keyboard || self.page == Page::New && self.awaiting_navigation {
            return;
        }
        let (field, cursor, _) = self.editor();
        if let Some(ch) = field[*cursor..].chars().next() {
            field.drain(*cursor..*cursor + ch.len_utf8());
        }
    }
    pub fn move_cursor(&mut self, forward: bool) {
        if !self.keyboard || self.page == Page::New && self.awaiting_navigation {
            return;
        }
        let (field, cursor, _) = self.editor();
        if forward {
            if let Some(ch) = field[*cursor..].chars().next() {
                *cursor += ch.len_utf8();
            }
        } else if *cursor > 0 {
            *cursor = field[..*cursor]
                .char_indices()
                .next_back()
                .map_or(0, |(at, _)| at);
        }
    }
    pub fn submit(&mut self, tx: &mut Tx) {
        if !self.keyboard {
            return;
        }
        if self.page == Page::New {
            self.press(Tap::Start, tx);
        } else if self.selected_file().is_none() {
            self.press(Tap::Send, tx);
        }
    }
    pub(crate) fn apply(
        &mut self,
        intent: &Intent,
        result: Result<Outcome, String>,
        snapshot: Snapshot,
        info: BackendUi,
        tx: &mut Tx,
    ) {
        tx.instant();
        self.update_backend(snapshot, info);
        match result {
            Ok(outcome) => {
                self.error = None;
                if let Intent::Send { conversation, .. }
                | Intent::SendAttachment { conversation, .. } = intent
                {
                    if self.active_id() == Some(*conversation) {
                        self.draft.clear();
                        self.draft_cursor = 0;
                        self.follow = Follow::Following;
                        tx.scroll_to_bottom_instant("signal.timeline");
                    } else {
                        self.drafts.remove(conversation);
                    }
                }
                if let Outcome::Open(id) = outcome {
                    if self.page == Page::New
                        && self
                            .snapshot
                            .conversations
                            .iter()
                            .any(|thread| thread.id == id)
                    {
                        self.recipient.clear();
                        self.recipient_cursor = 0;
                        self.open(id, tx);
                    } else if self.page == Page::New {
                        self.error = Some("Conversation unavailable. Please try again.");
                    }
                } else if matches!(
                    intent,
                    Intent::OpenOrCreate { .. } | Intent::OpenContact { .. }
                ) {
                    // Updated/Pending means a queued recipient lookup. Its result
                    // may already be waiting in take_navigation on this same tick.
                    self.awaiting_navigation = true;
                }
            }
            Err(_) => {
                self.awaiting_navigation = false;
                self.error = Some(match intent {
                    Intent::AttachImported { .. } => {
                        "Import a file first, or remove the other chat’s selection."
                    }
                    Intent::SendAttachment { .. } => "Could not queue the file. Try again.",
                    _ => "Action could not finish. Please try again.",
                });
            }
        }
    }
    pub(crate) fn apply_navigation(&mut self, result: Result<u64, String>, tx: &mut Tx) {
        // A Back, Cancel or focus loss clears this request independently of the backend.
        // Late results may update the inbox through the engine snapshot but never navigate.
        if self.page != Page::New || !std::mem::take(&mut self.awaiting_navigation) {
            return;
        }
        tx.instant();
        match result {
            Ok(id)
                if self
                    .snapshot
                    .conversations
                    .iter()
                    .any(|thread| thread.id == id) =>
            {
                self.recipient.clear();
                self.recipient_cursor = 0;
                self.open(id, tx);
            }
            _ => self.error = Some("Could not find that recipient. Please try again."),
        }
    }
    fn press(&mut self, tap: Tap, tx: &mut Tx) {
        if matches!(
            tap,
            Tap::Back | Tap::Open(_) | Tap::New | Tap::Edit | Tap::HideKeys | Tap::Cancel
        ) {
            tx.instant();
        }
        match tap {
            Tap::Home => self.exit_requested = true,
            Tap::Background if self.background_available => self.background_requested = true,
            Tap::DownloadAttachment(message, index) => self
                .intents
                .push(Intent::DownloadAttachment { message, index }),
            Tap::DiscardUpload(message, index) => {
                self.intents.push(Intent::DiscardUpload { message, index })
            }
            Tap::OpenAttachment(message, index) => {
                self.keyboard = false;
                self.intents.push(Intent::OpenAttachment { message, index });
            }
            Tap::CloseAttachment => self.intents.push(Intent::CloseAttachment),
            Tap::Back | Tap::Cancel => {
                self.save_draft();
                self.page = Page::Inbox;
                self.keyboard = false;
                self.recipient.clear();
                self.recipient_cursor = 0;
                self.awaiting_navigation = false;
                self.error = None;
            }
            Tap::Open(id) => self.open(id, tx),
            Tap::New if self.can_create() => {
                self.save_draft();
                self.page = Page::New;
                self.recipient.clear();
                self.recipient_cursor = 0;
                self.awaiting_navigation = false;
                self.keyboard = true;
                self.symbols = false;
                self.error = None;
            }
            Tap::Contact(contact) if self.page == Page::New && self.can_resolve() => {
                self.intents.push(Intent::OpenContact { contact })
            }
            Tap::Refresh if self.backend.can_refresh && self.intents.is_empty() => {
                self.intents.push(Intent::Refresh)
            }
            Tap::Edit => {
                self.keyboard = true;
                self.shift = false;
                self.symbols = false;
                if self.follow.following() {
                    tx.scroll_to_bottom_instant("signal.timeline");
                }
            }
            Tap::HideKeys => {
                self.keyboard = false;
                if self.follow.following() {
                    tx.scroll_to_bottom_instant("signal.timeline");
                }
            }
            Tap::Key(ch) => {
                self.typed(ch);
                if self.shift && !self.symbols {
                    self.shift = false;
                }
            }
            Tap::Backspace => self.backspace(),
            Tap::CursorLeft => self.move_cursor(false),
            Tap::CursorRight => self.move_cursor(true),
            Tap::Shift => self.shift = !self.shift,
            Tap::Symbols => {
                self.symbols = !self.symbols;
                self.shift = false;
            }
            Tap::AttachImported if self.can_attach() => self.intents.push(Intent::AttachImported {
                conversation: self.active_id().unwrap(),
            }),
            Tap::RemoveImported if self.selected_file().is_some() => {
                self.intents.push(Intent::RemoveImported {
                    conversation: self.active_id().unwrap(),
                })
            }
            Tap::Send if self.can_send() => {
                let conversation = self.active_id().unwrap();
                let text = self.draft.trim().into();
                self.intents.push(if self.selected_file().is_some() {
                    Intent::SendAttachment { conversation, text }
                } else {
                    Intent::Send { conversation, text }
                });
            }
            Tap::Pause
                if self.backend.status.actions_allowed()
                    && self.thread().is_some_and(|t| t.can_pause) =>
            {
                self.intents.push(Intent::Pause {
                    conversation: self.active_id().unwrap(),
                })
            }
            Tap::Retry
                if self.backend.status.actions_allowed()
                    && self.thread().is_some_and(|t| t.can_retry) =>
            {
                self.intents.push(Intent::Retry {
                    conversation: self.active_id().unwrap(),
                })
            }
            Tap::MarkRead if self.active_id().is_some() => self.intents.push(Intent::MarkRead {
                conversation: self.active_id().unwrap(),
            }),
            Tap::Start
                if self.page == Page::New
                    && self.can_resolve()
                    && !self.recipient.trim().is_empty() =>
            {
                self.intents.push(Intent::OpenOrCreate {
                    recipient: self.recipient.trim().into(),
                });
            }
            Tap::Latest => {
                self.follow = Follow::Following;
                tx.scroll_to_bottom("signal.timeline");
            }
            _ => {}
        }
    }
}

fn label(s: &str, size: f32, weight: f32, color: u32) -> El {
    text(s)
        .font(TextStyle::new(size, weight))
        .color(Color::srgb(color))
}
fn cut(s: &str, max: usize) -> String {
    let mut chars = s.chars();
    let mut output: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() {
        output.push('…');
    }
    output
}
fn control(
    id: &str,
    visible: &str,
    accessible: &str,
    w: f32,
    h: f32,
    primary: bool,
    enabled: bool,
    tap: Tap,
) -> El {
    let bg = if primary && enabled { BLUE } else { TILE };
    let ink = if primary && enabled {
        WHITE
    } else if enabled {
        INK
    } else {
        SOFT
    };
    let mut b = col()
        .key(id)
        .role("button")
        .label(accessible)
        .focusable(true)
        .size(w, h)
        .center()
        .radius(24.0)
        .fill(Color::srgb(bg))
        .disabled(!enabled)
        .child(label(visible, 29.0, 600.0, ink));
    if enabled {
        b = b.on_press(move |s: &mut ChatState, tx: &mut Tx| s.press(tap, tx));
    }
    b
}
fn initials(s: &str) -> String {
    s.split_whitespace()
        .filter_map(|part| part.chars().next())
        .take(2)
        .collect::<String>()
        .to_uppercase()
}
fn avatar(name: &str, size: f32) -> El {
    col()
        .size(size, size)
        .radius(size / 2.0)
        .fill(Color::srgb(BLUE_LIGHT))
        .center()
        .child(label(&initials(name), size * 0.38, 650.0, BLUE))
}
fn header(s: &ChatState) -> El {
    let (title, subtitle, back, right) = match s.page {
        Page::Inbox => (
            "Signal".to_owned(),
            s.snapshot.source.clone(),
            Tap::Home,
            control(
                "signal.control.new",
                "New",
                "New conversation",
                118.0,
                74.0,
                true,
                s.can_create(),
                Tap::New,
            ),
        ),
        Page::New => (
            "New message".to_owned(),
            s.snapshot.source.clone(),
            Tap::Cancel,
            control(
                "signal.control.cancel",
                "Cancel",
                "Cancel new conversation",
                132.0,
                74.0,
                false,
                true,
                Tap::Cancel,
            ),
        ),
        Page::Thread(_) => (
            s.thread()
                .map_or("Conversation".into(), |t| cut(&t.name, 20)),
            s.snapshot.source.clone(),
            Tap::Back,
            control(
                "signal.control.new",
                "New",
                "New conversation",
                118.0,
                74.0,
                false,
                s.can_create(),
                Tap::New,
            ),
        ),
    };
    let subtitle = if s.backend.status == BackendStatus::Ready {
        subtitle
    } else {
        s.backend.status.label().into()
    };
    let go_back = if s.page == Page::Inbox {
        "Home"
    } else {
        "Back"
    };
    let mut content = row().w_full().h(104.0).gap(18.0).center_y().child(control(
        "signal.control.back",
        "‹",
        go_back,
        82.0,
        78.0,
        false,
        true,
        back,
    ));
    if matches!(s.page, Page::Thread(_)) {
        content = content.child(avatar(&title, 80.0));
    }
    content = content
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(label(&title, 44.0, 650.0, INK))
                .child(label(&subtitle, 25.0, 450.0, SOFT)),
        )
        .child(right);
    col()
        .absolute(0.0, 72.0)
        .w_full()
        .h(152.0)
        .fill(Color::srgb(BG))
        .padding(26.0)
        .gap(14.0)
        .child(content)
        .child(el().w_full().h(2.0).fill(Color::srgb(LINE)))
}
fn message_row(m: &Message, same_sender: bool, attachments: &[Attachment], enabled: bool) -> El {
    let status = if m.mine && m.timestamp.is_empty() {
        m.delivery.label().into()
    } else if m.mine {
        format!("{} · {}", m.timestamp, m.delivery.label())
    } else {
        m.timestamp.clone()
    };
    let bubble_w = if attachments.is_empty() {
        (m.text.chars().count() as f32 * 17.4 + 55.0)
            .max(status.chars().count() as f32 * 12.3 + 55.0)
            .clamp(190.0, 550.0)
    } else {
        550.0
    };
    let (bg, ink) = if m.mine { (BLUE, WHITE) } else { (TILE, INK) };
    let mut content = col()
        .w(bubble_w)
        .radius(28.0)
        .fill(Color::srgb(bg))
        .padding(22.0)
        .gap(8.0);
    if !m.text.is_empty() {
        content = content.child(
            label(&m.text, 33.0, 430.0, ink)
                .w_full()
                .wrap()
                .wrap_anywhere(),
        );
    }
    for attachment in attachments {
        let (action, accessible, tap, active) = match attachment.state {
            AttachmentState::Remote => (
                "Download",
                "Download attachment",
                Tap::DownloadAttachment(attachment.message, attachment.index),
                enabled,
            ),
            AttachmentState::Queued => (
                "Queued",
                "Attachment queued",
                Tap::DownloadAttachment(attachment.message, attachment.index),
                false,
            ),
            AttachmentState::Downloaded => (
                "Open",
                "Open attachment",
                Tap::OpenAttachment(attachment.message, attachment.index),
                enabled,
            ),
            AttachmentState::Failed => (
                "Retry",
                "Retry attachment",
                Tap::DownloadAttachment(attachment.message, attachment.index),
                enabled,
            ),
            AttachmentState::OutboundQueued => (
                "Cancel queued upload",
                "Cancel queued upload",
                Tap::DiscardUpload(attachment.message, attachment.index),
                enabled,
            ),
            AttachmentState::Uploading => (
                "Uploading",
                "Uploading attachment",
                Tap::CloseAttachment,
                false,
            ),
            AttachmentState::UploadFailed => (
                "Discard failed upload",
                "Discard failed upload",
                Tap::DiscardUpload(attachment.message, attachment.index),
                enabled,
            ),
            AttachmentState::Unavailable => (
                "Unavailable",
                "Attachment unavailable",
                Tap::OpenAttachment(attachment.message, attachment.index),
                false,
            ),
        };
        let card = col()
            .w_full()
            .radius(18.0)
            .fill(Color::srgb(WHITE))
            .padding(18.0)
            .gap(8.0)
            .child(
                label(&cut(&attachment.name, 32), 27.0, 600.0, INK)
                    .w_full()
                    .wrap(),
            )
            .child(label(&attachment.detail, 23.0, 430.0, SOFT).w_full().wrap())
            .child(control(
                &format!(
                    "signal.control.attachment.{}.{}",
                    attachment.message, attachment.index
                ),
                action,
                accessible,
                bubble_w - 80.0,
                68.0,
                active,
                active,
                tap,
            ));
        content = content.child(card);
    }
    if !status.is_empty() {
        content = content.child(label(
            &status,
            22.0,
            450.0,
            if m.mine { 0xDDE4FF } else { SOFT },
        ));
    }
    let mut r = row().key(format!("internal-message-{}", m.id)).w_full();
    if m.mine {
        r = r.child(el().grow(1.0));
    }
    r = r.child(content);
    if !m.mine {
        r = r.child(el().grow(1.0));
    }
    r.pt(if same_sender { 2.0 } else { 12.0 })
}
fn timeline(s: &ChatState, bottom: f32) -> El {
    let mut content = col().w_full().padding(28.0).gap(12.0);
    if let Some(t) = s.thread() {
        if t.messages.is_empty() {
            content = content.child(
                col()
                    .w_full()
                    .center()
                    .padding(44.0)
                    .gap(12.0)
                    .child(avatar(&t.name, 118.0))
                    .child(label("Start a conversation", 37.0, 650.0, INK))
                    .child(label("Write your first message below.", 29.0, 400.0, SOFT)),
            );
        }
        let mut previous = None;
        for message in &t.messages {
            let attachments = s
                .backend
                .attachments
                .iter()
                .filter(|item| item.message == message.id)
                .cloned()
                .collect::<Vec<_>>();
            content = content.child(message_row(
                message,
                previous == Some(message.mine),
                &attachments,
                s.backend.status.actions_allowed(),
            ));
            previous = Some(message.mine);
        }
    }
    col()
        .absolute(0.0, TOP)
        .key("signal.timeline")
        .size(W as f32, bottom - TOP)
        .scroll(ScrollSpec::stick_bottom())
        .on_at_bottom_if(|s: &mut ChatState, at| {
            let prev = s.follow;
            s.follow = follow::step(prev, follow::Event::AtEnd(at));
            prev != s.follow
        })
        .on_scroll_tail_gap_if(96.0, |s: &mut ChatState, far| {
            let prev = s.follow;
            s.follow = follow::step(prev, follow::Event::Far(far));
            prev != s.follow
        })
        .child(content)
}
fn thread_footer(s: &ChatState, top: f32, h: f32) -> El {
    let t = s.thread();
    let mut actions = row().w_full().h(56.0).gap(16.0).center_y();
    let text_status = if let Some(error) = s.error {
        error
    } else if s.backend.status != BackendStatus::Ready {
        s.backend.status.label()
    } else if t.is_some_and(|t| t.can_pause) {
        "Delivery in progress"
    } else if t.is_some_and(|t| t.can_retry) {
        "Delivery paused"
    } else {
        ""
    };
    if !text_status.is_empty() {
        actions = actions.child(label(
            text_status,
            25.0,
            450.0,
            if s.error.is_some() { RED } else { SOFT },
        ));
    }
    actions = actions.child(el().grow(1.0));
    if t.is_some_and(|t| t.can_pause) {
        actions = actions.child(control(
            "signal.control.pause",
            "Pause",
            "Pause delivery",
            115.0,
            54.0,
            false,
            s.backend.status.actions_allowed(),
            Tap::Pause,
        ));
    } else if t.is_some_and(|t| t.can_retry) {
        actions = actions.child(control(
            "signal.control.retry",
            "Retry",
            "Retry delivery",
            115.0,
            54.0,
            false,
            s.backend.status.actions_allowed(),
            Tap::Retry,
        ));
    } else if t.is_some_and(|t| t.unread > 0) {
        actions = actions.child(control(
            "signal.control.read",
            "Mark read",
            "Mark conversation read",
            166.0,
            54.0,
            false,
            true,
            Tap::MarkRead,
        ));
    }
    if s.keyboard {
        actions = actions.child(control(
            "signal.control.hidekeyboard",
            "⌄",
            "Hide keyboard",
            82.0,
            54.0,
            false,
            true,
            Tap::HideKeys,
        ));
    }
    let draft_text = editor_display(&s.draft, s.draft_cursor, s.keyboard, 70, "Message");
    let file = s.selected_file();
    let text_width = if s.supports_import() { 402.0 } else { 492.0 };
    let input = col()
        .key("signal.control.composer")
        .role("textbox")
        .label("Message composer")
        .size(
            text_width,
            h - 118.0 - if file.is_some() { 78.0 } else { 0.0 },
        )
        .radius(28.0)
        .fill(Color::srgb(TILE))
        .padding(22.0)
        .clip_soft(0.0)
        .child(
            label(
                &draft_text,
                33.0,
                430.0,
                if s.draft.is_empty() { SOFT } else { INK },
            )
            .w_full()
            .wrap()
            .wrap_anywhere(),
        )
        .on_press(|s: &mut ChatState, tx: &mut Tx| s.press(Tap::Edit, tx));
    let mut footer = col()
        .absolute(0.0, top)
        .size(W as f32, h)
        .fill(Color::srgb(BG))
        .padding(20.0)
        .gap(9.0)
        .child(el().w_full().h(2.0).fill(Color::srgb(LINE)))
        .child(actions);
    if let Some(file) = file {
        let detail = format!("{} · {} KB", cut(&file.name, 27), file.size.div_ceil(1024));
        footer = footer.child(
            row()
                .w_full()
                .h(68.0)
                .gap(8.0)
                .center_y()
                .child(label(&detail, 25.0, 440.0, INK).grow(1.0))
                .child(control(
                    "signal.control.removefile",
                    "Remove",
                    "Remove selected attachment",
                    132.0,
                    60.0,
                    false,
                    true,
                    Tap::RemoveImported,
                )),
        );
    }
    let mut compose = row().w_full().gap(14.0).center_y();
    if s.supports_import() {
        compose = compose.child(control(
            "signal.control.attachfile",
            "+",
            "Attach imported file",
            76.0,
            94.0,
            false,
            s.can_attach(),
            Tap::AttachImported,
        ));
    }
    footer.child(compose.child(input).child(control(
        "signal.control.send",
        if file.is_some() { "Send file" } else { "Send" },
        if file.is_some() {
            "Send attachment"
        } else {
            "Send message"
        },
        164.0,
        94.0,
        true,
        s.can_send(),
        Tap::Send,
    )))
}
fn key(id: &str, word: &str, w: f32, tap: Tap, active: bool) -> El {
    let color = if active { BLUE_LIGHT } else { WHITE };
    col()
        .key(format!("signal.key.{id}"))
        .role("button")
        .label(word)
        .size(w, 88.0)
        .radius(15.0)
        .fill(Color::srgb(color))
        .center()
        .child(label(word, 31.0, 600.0, if active { BLUE } else { INK }))
        .on_press(move |s: &mut ChatState, tx: &mut Tx| s.press(tap, tx))
}
fn keyboard(s: &ChatState) -> El {
    let rows: [&str; 3] = if s.symbols {
        ["1234567890", "@#$%&-+()", ",.?!'\"/:;"]
    } else {
        ["qwertyuiop", "asdfghjkl", "zxcvbnm"]
    };
    let mut kb = col()
        .absolute(0.0, H as f32 - KEYS_H)
        .size(W as f32, KEYS_H)
        .fill(Color::srgb(LINE))
        .padding(12.0)
        .gap(8.0);
    for (line, letters) in rows.iter().enumerate() {
        let mut r = row().w_full().center().gap(6.0);
        if line == 2 && !s.symbols {
            r = r.child(key("shift", "⇧", 82.0, Tap::Shift, s.shift));
        }
        for ch in letters.chars() {
            let c = if s.shift { ch.to_ascii_uppercase() } else { ch };
            r = r.child(key(
                &format!("char-{:x}", ch as u32),
                &c.to_string(),
                62.0,
                Tap::Key(c),
                false,
            ));
        }
        if line == 2 {
            r = r.child(key("backspace", "⌫", 82.0, Tap::Backspace, false));
        }
        kb = kb.child(r);
    }
    kb.child(
        row()
            .w_full()
            .gap(8.0)
            .center()
            .child(key(
                "symbols",
                if s.symbols { "ABC" } else { "123" },
                90.0,
                Tap::Symbols,
                s.symbols,
            ))
            .child(key("period", ".", 60.0, Tap::Key('.'), false))
            .child(key("cursor-left", "‹", 70.0, Tap::CursorLeft, false))
            .child(key("space", "space", 218.0, Tap::Key(' '), false))
            .child(key("cursor-right", "›", 70.0, Tap::CursorRight, false))
            .child(key("done", "Done", 138.0, Tap::HideKeys, true)),
    )
}
fn inbox(s: &ChatState) -> El {
    let mut list = col().w_full().padding(28.0).gap(10.0);
    if s.background_available {
        let words = if s.background_active {
            "Stop background sync"
        } else {
            "Background sync"
        };
        let mut panel = col()
            .w_full()
            .padding(20.0)
            .gap(14.0)
            .radius(26.0)
            .fill(Color::srgb(TILE))
            .child(control(
                "signal.control.background",
                words,
                words,
                460.0,
                74.0,
                false,
                true,
                Tap::Background,
            ));
        if let Some(notice) = s.background_notice {
            panel = panel.child(label(notice, 25.0, 400.0, SOFT).w_full().wrap());
        }
        list = list.child(panel);
    }
    if s.backend.status != BackendStatus::Ready
        || s.snapshot.conversations.is_empty()
        || s.error.is_some()
    {
        let status = s
            .error
            .unwrap_or(if s.backend.status == BackendStatus::Ready {
                "No conversations yet"
            } else {
                s.backend.status.label()
            });
        let mut panel = col()
            .w_full()
            .padding(30.0)
            .radius(26.0)
            .gap(20.0)
            .fill(Color::srgb(TILE))
            .child(
                label(status, 36.0, 600.0, INK)
                    .key("signal.status.backend")
                    .role("status")
                    .label("Messaging status"),
            );
        if s.backend.can_refresh
            && !matches!(
                s.backend.status,
                BackendStatus::Loading | BackendStatus::Connecting
            )
        {
            panel = panel.child(control(
                "signal.control.refresh",
                "Refresh",
                "Refresh conversations",
                250.0,
                80.0,
                false,
                true,
                Tap::Refresh,
            ));
        }
        if s.snapshot.conversations.is_empty() && s.can_create() {
            panel = panel.child(
                label(
                    "Start a message using a contact or address.",
                    29.0,
                    400.0,
                    SOFT,
                )
                .w_full()
                .wrap(),
            );
        }
        list = list.child(panel);
    }
    if s.backend.unsupported_groups > 0 {
        list = list.child(col().w_full().padding(24.0).radius(24.0).fill(Color::srgb(TILE))
            .child(label(&format!("{} unsupported group events are retained in protected storage.", s.backend.unsupported_groups), 29.0, 500.0, SOFT).w_full().wrap()));
    }
    for t in &s.snapshot.conversations {
        let preview = t
            .messages
            .last()
            .map_or("Start a conversation".into(), |m| {
                if m.text.is_empty() && s.backend.attachments.iter().any(|a| a.message == m.id) {
                    "Attachment".into()
                } else {
                    cut(&m.text.replace('\n', " "), 36)
                }
            });
        let mut tr = row()
            .key(format!("signal.control.conversation.{}", t.id))
            .role("button")
            .label("Open conversation")
            .w_full()
            .h(138.0)
            .padding(18.0)
            .gap(20.0)
            .radius(24.0)
            .fill(Color::srgb(TILE))
            .center_y()
            .child(avatar(&t.name, 90.0))
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(9.0)
                    .child(label(&cut(&t.name, 23), 37.0, 650.0, INK))
                    .child(label(&preview, 27.0, 430.0, SOFT)),
            );
        if t.unread > 0 {
            tr = tr.child(
                col()
                    .size(46.0, 46.0)
                    .radius(23.0)
                    .fill(Color::srgb(BLUE))
                    .center()
                    .child(label(&t.unread.to_string(), 24.0, 650.0, WHITE)),
            );
        }
        let id = t.id;
        tr = tr.on_press(move |s: &mut ChatState, tx: &mut Tx| s.press(Tap::Open(id), tx));
        list = list.child(tr);
    }
    col()
        .absolute(0.0, TOP)
        .size(W as f32, H as f32 - TOP - HOME_H)
        .scroll(ScrollSpec::default())
        .child(list)
}
fn editor_display(
    field: &str,
    cursor: usize,
    focused: bool,
    max_chars: usize,
    placeholder: &str,
) -> String {
    if field.is_empty() {
        return if focused {
            format!("|{placeholder}")
        } else {
            placeholder.into()
        };
    }
    let mut cursor = cursor.min(field.len());
    while !field.is_char_boundary(cursor) {
        cursor -= 1;
    }
    let before = &field[..cursor];
    let after = &field[cursor..];
    let prior_count = before.chars().count();
    let keep_before = prior_count.min(max_chars.saturating_sub(16));
    let start = before
        .char_indices()
        .rev()
        .nth(keep_before.saturating_sub(1))
        .map_or(cursor, |(i, _)| i);
    let mut out = String::new();
    if prior_count > keep_before {
        out.push('…');
    }
    out.push_str(&field[start..cursor]);
    if focused {
        out.push('|');
    }
    let mut tail = after.chars();
    out.extend(tail.by_ref().take(max_chars.saturating_sub(keep_before)));
    if tail.next().is_some() {
        out.push('…');
    }
    out
}
fn new_conversation(s: &ChatState) -> El {
    let recipient = editor_display(
        &s.recipient,
        s.recipient_cursor,
        s.keyboard,
        37,
        "Name, phone or username",
    );
    let pending = s.resolving_recipient();
    let submit_text = if pending {
        "Resolving…"
    } else {
        "Start conversation"
    };
    let mut form = col()
        .w_full()
        .gap(16.0)
        .child(label("To", 28.0, 600.0, SOFT))
        .child(
            col()
                .key("signal.control.recipient")
                .role("textbox")
                .label("Recipient")
                .w_full()
                .h(108.0)
                .radius(26.0)
                .fill(Color::srgb(TILE))
                .padding(22.0)
                .clip_soft(0.0)
                .child(label(
                    &recipient,
                    36.0,
                    450.0,
                    if s.recipient.is_empty() { SOFT } else { INK },
                ))
                .on_press(|s: &mut ChatState, tx: &mut Tx| s.press(Tap::Edit, tx)),
        )
        .child(control(
            "signal.control.start",
            submit_text,
            if pending {
                "Resolving recipient"
            } else {
                "Start conversation"
            },
            664.0,
            96.0,
            true,
            s.can_resolve() && !s.recipient.trim().is_empty(),
            Tap::Start,
        ));
    if let Some(error) = s.error {
        form = form.child(label(error, 27.0, 450.0, RED).w_full().wrap());
    }
    let query = s.recipient.trim().to_lowercase();
    let mut contacts = col().w_full().gap(12.0);
    let mut count = 0;
    for contact in &s.backend.contacts {
        if !query.is_empty()
            && !contact.name.to_lowercase().contains(&query)
            && !contact.address_hint.to_lowercase().contains(&query)
        {
            continue;
        }
        count += 1;
        let id = contact.id;
        let mut item = row()
            .key(format!("signal.control.contact.{id}"))
            .role("button")
            .label("Open contact")
            .w_full()
            .h(112.0)
            .radius(24.0)
            .fill(Color::srgb(TILE))
            .padding(14.0)
            .gap(18.0)
            .center_y()
            .disabled(!s.can_resolve())
            .child(avatar(&contact.name, 72.0))
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(4.0)
                    .child(label(&cut(&contact.name, 27), 34.0, 600.0, INK))
                    .child(label(&cut(&contact.address_hint, 33), 25.0, 400.0, SOFT)),
            );
        if s.can_resolve() {
            item =
                item.on_press(move |s: &mut ChatState, tx: &mut Tx| s.press(Tap::Contact(id), tx));
        }
        contacts = contacts.child(item);
    }
    if count > 0 {
        form = form
            .child(label("Contacts", 30.0, 600.0, SOFT))
            .child(contacts);
    }
    let bottom = H as f32 - if s.keyboard { KEYS_H } else { HOME_H };
    col()
        .absolute(28.0, TOP + 26.0)
        .size(664.0, bottom - TOP - 48.0)
        .scroll(ScrollSpec::default())
        .child(form)
}
fn media_view(preview: &AttachmentPreview) -> El {
    let heading = row()
        .w_full()
        .h(120.0)
        .center_y()
        .padding(24.0)
        .gap(18.0)
        .child(control(
            "signal.control.attachment.close",
            "‹",
            "Close attachment",
            92.0,
            76.0,
            false,
            true,
            Tap::CloseAttachment,
        ))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(label(&cut(&preview.title, 36), 34.0, 650.0, INK))
                .child(label(&preview.detail, 24.0, 430.0, SOFT)),
        );
    let content = match &preview.content {
        PreviewContent::Image(pixels) => col()
            .absolute(20.0, 218.0)
            .size(680.0, H as f32 - 260.0)
            .fill(Color::srgb(TILE))
            .radius(22.0)
            .pixels_fit(pixels, rune_runtime::SurfaceFit::Fit),
        PreviewContent::Text(text) => {
            let mut lines = col().w_full().padding(24.0).gap(10.0);
            // Bound each layout paragraph, but keep the entire verified text
            // inside the independently scrollable viewer.
            let mut start = 0;
            for (at, _) in text.char_indices() {
                if at - start >= 1024 {
                    lines = lines.child(
                        label(&text[start..at], 31.0, 430.0, INK)
                            .w_full()
                            .wrap()
                            .wrap_anywhere(),
                    );
                    start = at;
                }
            }
            if start < text.len() {
                lines = lines.child(
                    label(&text[start..], 31.0, 430.0, INK)
                        .w_full()
                        .wrap()
                        .wrap_anywhere(),
                );
            }
            col()
                .absolute(18.0, 218.0)
                .size(684.0, H as f32 - 260.0)
                .scroll(ScrollSpec::default())
                .child(lines)
        }
        PreviewContent::Unavailable(reason) => col()
            .absolute(28.0, 252.0)
            .size(664.0, 180.0)
            .radius(24.0)
            .padding(28.0)
            .fill(Color::srgb(TILE))
            .child(label(reason, 32.0, 450.0, INK).w_full().wrap()),
    };
    col()
        .w_full()
        .h_full()
        .fill(Color::srgb(BG))
        .child(heading.absolute(0.0, 72.0))
        .child(content)
        .child(
            el().size(114.0, 5.0)
                .radius(2.5)
                .fill(Color::srgb(0xB1B1B1))
                .absolute(303.0, 1584.0),
        )
}
pub fn view(s: &ChatState, _: &mut Cx<ChatState>) -> El {
    if let Some(preview) = &s.backend.attachment_preview {
        return media_view(preview);
    }
    let mut root = col()
        .w_full()
        .h_full()
        .fill(Color::srgb(BG))
        .child(header(s));
    match s.page {
        Page::Inbox => root = root.child(inbox(s)),
        Page::New => root = root.child(new_conversation(s)),
        Page::Thread(_) => {
            // Grow the composer from one line up to a compact mobile cap; the
            // thread always retains its own scroll viewport above it.
            let composer_h = (216.0 + ((s.draft.chars().count() / 24).min(2) as f32 * 40.0))
                .min(296.0)
                + if s.selected_file().is_some() {
                    78.0
                } else {
                    0.0
                };
            let composer_top = H as f32 - if s.keyboard { KEYS_H } else { HOME_H } - composer_h;
            root = root.child(timeline(s, composer_top)).child(thread_footer(
                s,
                composer_top,
                composer_h,
            ));
            if !s.follow.following() && s.follow.far() {
                root = root.child(
                    control(
                        "signal.control.latest",
                        "Latest ↓",
                        "Jump to latest message",
                        200.0,
                        70.0,
                        true,
                        true,
                        Tap::Latest,
                    )
                    .absolute(490.0, composer_top - 94.0),
                );
            }
        }
    }
    if s.keyboard {
        root = root.child(keyboard(s));
    }
    root.child(
        el().size(114.0, 5.0)
            .radius(2.5)
            .fill(Color::srgb(0xB1B1B1))
            .absolute(303.0, 1584.0),
    )
}
