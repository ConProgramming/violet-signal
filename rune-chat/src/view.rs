//! A mobile adaptation of OpenCode's timeline and composer layout contracts.
//! Stable IDs and generic labels are the sole data exposed to Violet automation.
use crate::{
    follow::{self, Follow},
    model::*,
};
use rune_core::{color::Color, tok::TextStyle};
use rune_runtime::{Cx, El, ScrollSpec, Tx, col, el, row, text};
use std::collections::HashMap;
use violet::faceplate::{self as fp, studio as st};
use zeroize::Zeroize;

pub const W: u32 = 720;
pub const H: u32 = 1600;
#[derive(Clone, Copy)]
struct Colors {
    ground: u32,
    ink: u32,
    quiet: u32,
    line: u32,
    tile: u32,
    key: u32,
    well: u32,
    on_key: u32,
    fault: u32,
}

fn opaque_over(color: u32, base: u32) -> u32 {
    let alpha = color >> 24;
    (violet::canvas::mix_w(
        base | 0xff000000,
        color | 0xff000000,
        (alpha * 256 + 127) / 255,
    )) & 0xffffff
}

fn colors() -> Colors {
    if st::on() {
        Colors {
            ground: st::GROUND & 0xffffff,
            ink: st::INK & 0xffffff,
            quiet: st::TILE_INK & 0xffffff,
            line: st::FIELD & 0xffffff,
            tile: st::TILE & 0xffffff,
            key: st::KEY & 0xffffff,
            well: st::CHOSEN & 0xffffff,
            on_key: st::ON_KEY & 0xffffff,
            fault: st::PROBLEM & 0xffffff,
        }
    } else {
        let g = fp::g();
        let bg = g.chassis;
        Colors {
            ground: bg & 0xffffff,
            ink: opaque_over(g.ink_1, bg),
            quiet: opaque_over(g.ink_2, bg),
            line: opaque_over(g.line, bg),
            tile: g.key & 0xffffff,
            key: g.strong & 0xffffff,
            well: g.recess & 0xffffff,
            on_key: g.on_strong & 0xffffff,
            fault: opaque_over(g.fault, bg),
        }
    }
}
pub fn background_color() -> u32 {
    colors().ground
}
const TOP: f32 = 184.0;
const KEYS_H: f32 = 432.0;
const HOME_H: f32 = 30.0;
const MAX_GROUP_TITLE: usize = 64;
const MAX_GROUP_SELECTION: usize = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Inbox,
    Thread(u64),
    New,
    Group,
}
#[derive(Clone, Copy)]
enum Tap {
    Home,
    Background,
    Back,
    Open(u64),
    Contact(u64),
    NewGroup,
    GroupContact(u64),
    CreateGroup,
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
    group_selection: Vec<u64>,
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
                supports_group_creation: false,
                group_candidates: Vec::new(),
                group_creation_pending: false,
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
            group_selection: Vec::new(),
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
    fn group_form(&self) -> bool {
        self.page == Page::Group
    }
    fn recipient_form(&self) -> bool {
        matches!(self.page, Page::New | Page::Group)
    }
    fn can_open_group_form(&self) -> bool {
        self.backend.supports_group_creation
            && self.backend.status == BackendStatus::Ready
            && !self.backend.group_creation_pending
            && !self.backend.group_candidates.is_empty()
    }
    fn can_submit_group(&self) -> bool {
        self.group_form()
            && self.can_open_group_form()
            && !self.awaiting_navigation
            && self.intents.is_empty()
            && !self.recipient.trim().is_empty()
            && !self.group_selection.is_empty()
            && self
                .group_selection
                .iter()
                .all(|id| self.backend.group_candidates.contains(id))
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
        self.group_selection.clear();
        for draft in self.drafts.values_mut() {
            draft.zeroize();
        }
        self.drafts.clear();
        for conversation in &mut self.snapshot.conversations {
            conversation.name.zeroize();
            for message in &mut conversation.messages {
                message.text.zeroize();
                message.sender.zeroize();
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
                Intent::CreateGroup { title, contacts } => {
                    title.zeroize();
                    contacts.clear();
                }
                Intent::Send { text, .. } | Intent::SendAttachment { text, .. } => text.zeroize(),
                _ => {}
            }
        }
        self.intents.clear();
    }
    fn editor(&mut self) -> (&mut String, &mut usize, usize) {
        let (field, cursor, max) = if self.recipient_form() {
            let limit = if self.group_form() {
                MAX_GROUP_TITLE
            } else {
                160
            };
            (&mut self.recipient, &mut self.recipient_cursor, limit)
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
            || (ch.is_control() && (ch != '\n' || self.recipient_form()))
            || self.recipient_form() && self.awaiting_navigation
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
        if !self.keyboard || self.recipient_form() && self.awaiting_navigation {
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
        if !self.keyboard || self.recipient_form() && self.awaiting_navigation {
            return;
        }
        let (field, cursor, _) = self.editor();
        if let Some(ch) = field[*cursor..].chars().next() {
            field.drain(*cursor..*cursor + ch.len_utf8());
        }
    }
    pub fn move_cursor(&mut self, forward: bool) {
        if !self.keyboard || self.recipient_form() && self.awaiting_navigation {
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
        if self.group_form() {
            // Creating a group requires tapping its explicit confirmation.
            self.keyboard = false;
        } else if self.page == Page::New {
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
                    Intent::OpenOrCreate { .. }
                        | Intent::OpenContact { .. }
                        | Intent::CreateGroup { .. }
                ) {
                    // Updated/Pending means a queued recipient lookup. Its result
                    // may already be waiting in take_navigation on this same tick.
                    self.awaiting_navigation = true;
                    if self.group_form() {
                        self.keyboard = false;
                    }
                }
            }
            Err(_) => {
                self.awaiting_navigation = false;
                self.error = Some(match intent {
                    Intent::AttachImported { .. } => {
                        "Import a file first, or remove the other chat’s selection."
                    }
                    Intent::SendAttachment { .. } => "Could not queue the file. Try again.",
                    Intent::CreateGroup { .. } => {
                        "Could not start group creation. Check selected contacts."
                    }
                    _ => "Action could not finish. Please try again.",
                });
            }
        }
    }
    pub(crate) fn apply_navigation(
        &mut self,
        result: Result<u64, String>,
        group: bool,
        tx: &mut Tx,
    ) {
        // A Back, Cancel or focus loss clears this request independently of the backend.
        // Late results may update the inbox through the engine snapshot but never navigate.
        if self.page != if group { Page::Group } else { Page::New }
            || !std::mem::take(&mut self.awaiting_navigation)
        {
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
                self.recipient.zeroize();
                self.recipient_cursor = 0;
                self.group_selection.clear();
                self.open(id, tx);
            }
            _ => {
                self.error = Some(if self.group_form() {
                    if self.backend.group_creation_pending {
                        "Group creation needs verification. Refresh from the inbox."
                    } else {
                        "Group creation failed. Check selected contacts and try again."
                    }
                } else {
                    "Could not find that recipient. Please try again."
                })
            }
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
                self.recipient.zeroize();
                self.recipient_cursor = 0;
                self.group_selection.clear();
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
            Tap::NewGroup
                if self.page == Page::New
                    && self.can_open_group_form()
                    && !self.awaiting_navigation =>
            {
                self.page = Page::Group;
                self.recipient.zeroize();
                self.recipient_cursor = 0;
                self.group_selection.clear();
                self.keyboard = true;
                self.error = None;
            }
            Tap::GroupContact(id)
                if self.group_form()
                    && !self.awaiting_navigation
                    && self.backend.group_candidates.contains(&id) =>
            {
                if let Some(index) = self
                    .group_selection
                    .iter()
                    .position(|selected| *selected == id)
                {
                    self.group_selection.remove(index);
                } else if self.group_selection.len() < MAX_GROUP_SELECTION {
                    self.group_selection.push(id);
                }
            }
            Tap::CreateGroup if self.can_submit_group() => self.intents.push(Intent::CreateGroup {
                title: self.recipient.trim().to_owned(),
                contacts: self.group_selection.clone(),
            }),
            Tap::Contact(contact) if self.page == Page::New && self.can_resolve() => {
                self.intents.push(Intent::OpenContact { contact })
            }
            Tap::Refresh if self.backend.can_refresh && self.intents.is_empty() => {
                self.intents.push(Intent::Refresh)
            }
            Tap::Edit => {
                if !self.keyboard {
                    self.keyboard = true;
                    self.shift = false;
                    self.symbols = false;
                    if self.follow.following() {
                        tx.scroll_to_bottom_instant("signal.timeline");
                    }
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
            Tap::MarkRead if self.thread().is_some_and(|t| t.unread > 0) => {
                self.intents.push(Intent::MarkRead {
                    conversation: self.active_id().unwrap(),
                });
            }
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
    let bg = if primary && enabled {
        colors().key
    } else {
        colors().tile
    };
    let ink = if primary && enabled {
        colors().on_key
    } else if enabled {
        colors().ink
    } else {
        colors().quiet
    };
    let mut b = col()
        .key(id)
        .role("button")
        .label(accessible)
        .focusable(true)
        .size(w, h)
        .center()
        .radius(if st::on() {
            (h / 2.0).min(st::KEY_RADIUS * 2.0)
        } else {
            fp::look().corner.key * 2.0
        })
        .fill(Color::srgb(bg))
        .disabled(!enabled)
        .child(label(visible, 26.0, 500.0, ink));
    if enabled {
        b = b.on_press(move |s: &mut ChatState, tx: &mut Tx| s.press(tap, tx));
    }
    b
}
fn initials(s: &str) -> String {
    let initials = s
        .split_whitespace()
        .filter_map(|part| part.chars().find(|ch| ch.is_alphanumeric()))
        .take(2)
        .collect::<String>()
        .to_uppercase()
        .chars()
        .take(2)
        .collect::<String>();
    if initials.is_empty() {
        s.chars()
            .find(|ch| !ch.is_whitespace())
            .into_iter()
            .collect()
    } else {
        initials
    }
}
fn avatar(name: &str, size: f32) -> El {
    col()
        .size(size, size)
        .radius(size / 2.0)
        .fill(Color::srgb(colors().well))
        .center()
        .child(label(&initials(name), size * 0.36, 550.0, colors().ink))
}
fn header(s: &ChatState) -> El {
    let (title, subtitle, back, right) = match s.page {
        Page::Inbox => (
            "Signal".to_owned(),
            s.snapshot.source.clone(),
            Tap::Home,
            Some(control(
                "signal.control.new",
                "New",
                "New conversation",
                108.0,
                88.0,
                true,
                s.can_create(),
                Tap::New,
            )),
        ),
        Page::New => (
            "New message".to_owned(),
            String::new(),
            Tap::Cancel,
            Some(control(
                "signal.control.cancel",
                "Cancel",
                "Cancel new conversation",
                128.0,
                88.0,
                false,
                true,
                Tap::Cancel,
            )),
        ),
        Page::Group => (
            "New group".to_owned(),
            String::new(),
            Tap::Cancel,
            Some(control(
                "signal.control.cancel",
                if s.awaiting_navigation {
                    "Back"
                } else {
                    "Cancel"
                },
                "Leave group form",
                128.0,
                88.0,
                false,
                true,
                Tap::Cancel,
            )),
        ),
        Page::Thread(_) => (
            s.thread().map_or("Conversation".into(), |t| t.name.clone()),
            if s.thread().is_some_and(|t| t.group) {
                "Group".into()
            } else {
                String::new()
            },
            Tap::Back,
            s.thread().filter(|t| t.unread > 0).map(|_| {
                control(
                    "signal.control.read",
                    "Mark read",
                    "Mark conversation read",
                    166.0,
                    88.0,
                    false,
                    true,
                    Tap::MarkRead,
                )
            }),
        ),
    };
    let subtitle = if s.page == Page::Inbox || s.backend.status == BackendStatus::Ready {
        subtitle
    } else if s.thread().is_some_and(|t| t.group) {
        format!("Group · {}", s.backend.status.label())
    } else {
        s.backend.status.label().into()
    };
    let go_back = if s.page == Page::Inbox {
        "Home"
    } else {
        "Back"
    };
    let mut content = row().w_full().h(88.0).gap(12.0).center_y().child(control(
        "signal.control.back",
        "‹",
        go_back,
        88.0,
        88.0,
        false,
        true,
        back,
    ));
    let mut heading = col().grow(1.0).min_w(0.0).gap(2.0).child(
        label(&title, 32.0, 550.0, colors().ink)
            .key("internal-thread-title")
            .w_full()
            .max_lines(1),
    );
    if !subtitle.is_empty() {
        heading = heading.child(
            label(&subtitle, 22.0, 400.0, colors().quiet)
                .w_full()
                .max_lines(1),
        );
    }
    content = content.child(heading);
    if let Some(right) = right {
        content = content.child(right);
    }
    col()
        .absolute(0.0, 72.0)
        .w_full()
        .h(TOP - 72.0)
        .fill(Color::srgb(colors().ground))
        .padding(0.0)
        .pl(24.0)
        .pr(24.0)
        .pt(8.0)
        .pb(4.0)
        .gap(8.0)
        .child(content)
        .child(el().w_full().h(2.0).fill(Color::srgb(colors().line)))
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
        let longest = m
            .text
            .lines()
            .map(|line| line.chars().count())
            .max()
            .unwrap_or(0);
        let sender_width = m
            .sender
            .as_ref()
            .map_or(0.0, |name| name.chars().count() as f32 * 13.0 + 42.0);
        (longest as f32 * 16.5 + 42.0)
            .max(status.chars().count() as f32 * 12.0 + 42.0)
            .max(sender_width)
            .clamp(128.0, 548.0)
    } else {
        550.0
    };
    let bg = if m.mine { colors().well } else { colors().tile };
    let ink = colors().ink;
    let mut content = col()
        .w(bubble_w)
        .radius(20.0)
        .fill(Color::srgb(bg))
        .padding(18.0)
        .gap(5.0);
    if !m.mine && !same_sender {
        if let Some(sender) = &m.sender {
            content = content.child(
                label(sender, 24.0, 550.0, colors().quiet)
                    .w_full()
                    .max_lines(1),
            );
        }
    }
    if !m.text.is_empty() {
        content = content.child(
            label(&m.text, 29.0, 400.0, ink)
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
                "Cancel upload",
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
                "Discard upload",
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
        let id = format!(
            "signal.control.attachment.{}.{}",
            attachment.message, attachment.index
        );
        let metadata = col()
            .gap(6.0)
            .child(
                label(&attachment.name, 27.0, 500.0, colors().ink)
                    .w_full()
                    .max_lines(2)
                    .elide_middle(),
            )
            .child(
                label(&attachment.detail, 23.0, 400.0, colors().quiet)
                    .w_full()
                    .max_lines(1),
            );
        let card = if matches!(
            attachment.state,
            AttachmentState::Remote | AttachmentState::Downloaded | AttachmentState::Failed
        ) {
            // The file row is the action. This keeps the private filename
            // inside the view while exposing the same generic control ID and
            // a full-size touch surface to the user.
            let mut card = row()
                .key(id)
                .role("button")
                .label(accessible)
                .focusable(true)
                .w_full()
                .min_h(104.0)
                .radius(18.0)
                .fill(Color::srgb(colors().tile))
                .padding(18.0)
                .gap(16.0)
                .center_y()
                .disabled(!active)
                .child(metadata.grow(1.0).min_w(0.0))
                .child(label(
                    &format!("{action} ›"),
                    26.0,
                    500.0,
                    if active { colors().ink } else { colors().quiet },
                ));
            if active {
                card = card.on_press(move |s: &mut ChatState, tx: &mut Tx| s.press(tap, tx));
            }
            card
        } else {
            col()
                .w_full()
                .radius(18.0)
                .fill(Color::srgb(colors().tile))
                .padding(18.0)
                .gap(8.0)
                .child(metadata.w_full())
                .child(control(
                    &id,
                    action,
                    accessible,
                    bubble_w - 80.0,
                    68.0,
                    false,
                    active,
                    tap,
                ))
        };
        content = content.child(card);
    }
    if !status.is_empty() {
        content = content.child(label(&status, 22.0, 400.0, colors().quiet));
    }
    let mut r = row().key(format!("internal-message-{}", m.id)).w_full();
    if m.mine {
        r = r.child(el().grow(1.0));
    }
    r = r.child(content);
    if !m.mine {
        r = r.child(el().grow(1.0));
    }
    r.pt(if same_sender { 0.0 } else { 8.0 })
}
fn timeline(s: &ChatState, bottom: f32) -> El {
    let height = bottom - TOP;
    let mut content = col().w_full().min_h(height).padding(24.0).gap(8.0);
    if let Some(t) = s.thread() {
        if t.messages.is_empty() {
            content = content.child(
                col()
                    .w_full()
                    .center()
                    .padding(54.0)
                    .gap(12.0)
                    .child(label("No messages yet", 34.0, 500.0, colors().ink))
                    .child(label(
                        if t.can_send {
                            "Write a message below."
                        } else {
                            "New messages will appear here."
                        },
                        28.0,
                        400.0,
                        colors().quiet,
                    )),
            );
        } else {
            content = content.child(el().grow(1.0));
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
                previous == Some(message.mine) && message.sender.is_none(),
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
fn footer_status(s: &ChatState) -> &str {
    let t = s.thread();
    if let Some(error) = s.error {
        error
    } else if t.is_some_and(|t| t.can_pause) {
        "Delivery in progress"
    } else if t.is_some_and(|t| t.can_retry) {
        "Delivery needs attention"
    } else if t.is_some_and(|t| !t.can_send) {
        "Sending unavailable in this conversation"
    } else {
        ""
    }
}
fn footer_has_actions(s: &ChatState) -> bool {
    !footer_status(s).is_empty() || s.thread().is_some_and(|t| t.can_pause || t.can_retry)
}
fn draft_display(s: &ChatState) -> String {
    editor_display(
        &s.draft,
        s.draft_cursor,
        s.keyboard,
        if s.supports_import() { 40 } else { 48 },
        "Message",
    )
}
fn composer_field_height(s: &ChatState) -> f32 {
    let columns = if s.supports_import() { 20 } else { 25 };
    let lines = draft_display(s)
        .split('\n')
        .map(|line| {
            line.chars()
                .map(display_units)
                .sum::<usize>()
                .div_ceil(columns)
                .max(1)
        })
        .sum::<usize>()
        .clamp(1, 3);
    96.0 + (lines - 1) as f32 * 38.0
}
fn footer_height(s: &ChatState) -> f32 {
    50.0 + composer_field_height(s)
        + if footer_has_actions(s) { 80.0 } else { 0.0 }
        + if s.selected_file().is_some() {
            78.0
        } else {
            0.0
        }
}
fn file_size(bytes: u32) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{} KB", bytes.div_ceil(1024))
    } else {
        format!("{:.1} MB", bytes as f32 / (1024.0 * 1024.0))
    }
}
fn thread_footer(s: &ChatState, top: f32, h: f32) -> El {
    let t = s.thread();
    let mut actions = row().w_full().h(72.0).gap(12.0).center_y();
    let text_status = footer_status(s);
    if !text_status.is_empty() {
        actions = actions.child(
            label(
                text_status,
                24.0,
                400.0,
                if s.error.is_some() {
                    colors().fault
                } else {
                    colors().quiet
                },
            )
            .grow(1.0)
            .min_w(0.0)
            .max_lines(2),
        );
    } else {
        actions = actions.child(el().grow(1.0));
    }
    if t.is_some_and(|t| t.can_pause) {
        actions = actions.child(control(
            "signal.control.pause",
            "Pause",
            "Pause delivery",
            115.0,
            72.0,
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
            72.0,
            false,
            s.backend.status.actions_allowed(),
            Tap::Retry,
        ));
    }
    let draft_text = draft_display(s);
    let file = s.selected_file();
    let text_width = if s.supports_import() { 402.0 } else { 492.0 };
    let input = col()
        .key("signal.control.composer")
        .role("textbox")
        .label("Message composer")
        .size(text_width, composer_field_height(s))
        .radius(if st::on() {
            28.0
        } else {
            fp::look().corner.key * 2.0
        })
        .fill(Color::srgb(colors().tile))
        .padding(20.0)
        .clip_soft(0.0)
        .child(
            label(
                &draft_text,
                30.0,
                400.0,
                if s.draft.is_empty() {
                    colors().quiet
                } else {
                    colors().ink
                },
            )
            .w_full()
            .wrap()
            .wrap_anywhere(),
        )
        .on_press(|s: &mut ChatState, tx: &mut Tx| s.press(Tap::Edit, tx));
    let mut footer = col()
        .absolute(0.0, top)
        .size(W as f32, h)
        .fill(Color::srgb(colors().ground))
        .padding(20.0)
        .gap(8.0)
        .child(el().w_full().h(2.0).fill(Color::srgb(colors().line)));
    if footer_has_actions(s) {
        footer = footer.child(actions);
    }
    if let Some(file) = file {
        let detail = format!("{} · {}", file.name, file_size(file.size));
        footer = footer.child(
            row()
                .w_full()
                .h(68.0)
                .gap(8.0)
                .center_y()
                .child(
                    label(&detail, 26.0, 400.0, colors().ink)
                        .grow(1.0)
                        .min_w(0.0)
                        .max_lines(1)
                        .elide_middle(),
                )
                .child(control(
                    "signal.control.removefile",
                    "Remove",
                    "Remove selected attachment",
                    132.0,
                    68.0,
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
            96.0,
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
        96.0,
        true,
        s.can_send(),
        Tap::Send,
    )))
}
fn key(id: &str, word: &str, w: f32, tap: Tap, active: bool) -> El {
    let color = if active { colors().well } else { colors().tile };
    col()
        .key(if id == "done" {
            "signal.control.hidekeyboard".to_owned()
        } else {
            format!("signal.key.{id}")
        })
        .role("button")
        .label(if id == "done" {
            "Hide keyboard"
        } else if id == "newline" {
            "New line"
        } else {
            word
        })
        .size(w, 88.0)
        .radius(15.0)
        .fill(Color::srgb(color))
        .center()
        .child(label(word, 30.0, 500.0, colors().ink))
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
        .fill(Color::srgb(colors().line))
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
    let mut bottom = row()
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
        .child(key(
            "space",
            "space",
            if s.recipient_form() { 218.0 } else { 146.0 },
            Tap::Key(' '),
            false,
        ))
        .child(key("cursor-right", "›", 70.0, Tap::CursorRight, false));
    if !s.recipient_form() {
        bottom = bottom.child(key("newline", "↵", 64.0, Tap::Key('\n'), false));
    }
    kb.child(bottom.child(key("done", "Done", 138.0, Tap::HideKeys, true)))
}
fn inbox(s: &ChatState) -> El {
    let mut list = col().w_full().padding(24.0).gap(8.0);
    if s.background_available {
        let words = if s.background_active {
            "Stop background sync"
        } else {
            "Background sync"
        };
        let mut panel = col().w_full().gap(10.0).child(control(
            "signal.control.background",
            words,
            words,
            420.0,
            76.0,
            false,
            true,
            Tap::Background,
        ));
        if let Some(notice) = s.background_notice {
            panel = panel.child(label(notice, 25.0, 400.0, colors().quiet).w_full().wrap());
        }
        list = list.child(panel);
    }
    if s.backend.status != BackendStatus::Ready
        || s.snapshot.conversations.is_empty()
        || s.backend.group_creation_pending
        || s.error.is_some()
    {
        let status = s.error.unwrap_or(
            if s.backend.status == BackendStatus::Ready && s.backend.group_creation_pending {
                "Group creation pending verification"
            } else if s.backend.status == BackendStatus::Ready {
                "No conversations yet"
            } else {
                s.backend.status.label()
            },
        );
        let mut status_line = row().w_full().center_y().gap(12.0).child(
            label(status, 31.0, 500.0, colors().ink)
                .grow(1.0)
                .min_w(0.0)
                .wrap()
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
            status_line = status_line.child(control(
                "signal.control.refresh",
                "Refresh",
                "Refresh conversations",
                172.0,
                76.0,
                false,
                true,
                Tap::Refresh,
            ));
        }
        let mut panel = col()
            .w_full()
            .padding(24.0)
            .radius(st::ROW_RADIUS * 2.0)
            .gap(12.0)
            .fill(Color::srgb(colors().tile))
            .child(status_line);
        if s.snapshot.conversations.is_empty() && s.can_create() {
            panel = panel.child(
                label(
                    "Start a message using a contact or address.",
                    28.0,
                    400.0,
                    colors().quiet,
                )
                .w_full()
                .wrap(),
            );
        }
        list = list.child(panel);
    }
    if s.backend.unsupported_groups > 0 {
        list = list.child(
            col()
                .w_full()
                .padding(24.0)
                .radius(24.0)
                .fill(Color::srgb(colors().tile))
                .child(
                    label(
                        &format!(
                            "{} unsupported group events are retained in protected storage.",
                            s.backend.unsupported_groups
                        ),
                        29.0,
                        500.0,
                        colors().quiet,
                    )
                    .w_full()
                    .wrap(),
                ),
        );
    }
    for t in &s.snapshot.conversations {
        let last = t.messages.last();
        let preview = t
            .messages
            .last()
            .map_or("Start a conversation".into(), |m| {
                if m.text.is_empty() && s.backend.attachments.iter().any(|a| a.message == m.id) {
                    "Attachment".into()
                } else {
                    m.text.replace('\n', " ")
                }
            });
        let preview = match last {
            Some(m) if m.mine => format!("You: {preview}"),
            Some(m) if m.sender.is_some() => format!("{}: {preview}", m.sender.as_deref().unwrap()),
            _ => preview,
        };
        let unread = if t.unread > 99 {
            "99+".to_owned()
        } else {
            t.unread.to_string()
        };
        let timestamp = last
            .map(|message| {
                message
                    .timestamp
                    .split_once("  ")
                    .map_or(message.timestamp.as_str(), |(date, _)| date)
            })
            .unwrap_or("");
        let mut trailing = col()
            .w(124.0)
            .h(76.0)
            .gap(6.0)
            .items_end()
            .child(label(timestamp, 22.0, 400.0, colors().quiet).max_lines(1));
        if t.unread > 0 {
            trailing = trailing.child(
                col()
                    .size(42.0, 38.0)
                    .radius(19.0)
                    .fill(Color::srgb(colors().key))
                    .center()
                    .child(label(&unread, 22.0, 500.0, colors().on_key)),
            );
        }
        let mut tr = row()
            .key(format!("signal.control.conversation.{}", t.id))
            .role("button")
            .label("Open conversation")
            .w_full()
            .h(116.0)
            .padding(14.0)
            .gap(14.0)
            .radius(if st::on() {
                st::ROW_RADIUS * 2.0
            } else {
                fp::look().corner.tile * 2.0
            })
            .fill(Color::srgb(colors().tile))
            .center_y()
            .child(avatar(&t.name, 64.0))
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(5.0)
                    .child(
                        label(
                            &t.name,
                            30.0,
                            if t.unread > 0 { 600.0 } else { 450.0 },
                            colors().ink,
                        )
                        .w_full()
                        .max_lines(1),
                    )
                    .child(
                        label(&preview, 26.0, 400.0, colors().quiet)
                            .w_full()
                            .max_lines(1),
                    ),
            )
            .child(trailing);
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
fn display_units(ch: char) -> usize {
    if ch.is_ascii() { 1 } else { 2 }
}

fn editor_display(
    field: &str,
    cursor: usize,
    focused: bool,
    max_units: usize,
    placeholder: &str,
) -> String {
    if field.is_empty() {
        return placeholder.into();
    }
    let mut cursor = cursor.min(field.len());
    while !field.is_char_boundary(cursor) {
        cursor -= 1;
    }
    let before = &field[..cursor];
    let after = &field[cursor..];
    let reserve_after = after.chars().map(display_units).sum::<usize>().min(12);
    let before_budget = max_units.saturating_sub(reserve_after);
    let mut kept = 0;
    let mut by_chars = cursor;
    for (at, ch) in before.char_indices().rev() {
        let next = kept + display_units(ch);
        if next > before_budget {
            break;
        }
        kept = next;
        by_chars = at;
    }
    let by_lines = before
        .match_indices('\n')
        .rev()
        .nth(1)
        .map_or(0, |(i, _)| i + 1);
    let start = by_chars.max(by_lines);
    let mut out = String::new();
    if start > 0 {
        out.push('…');
    }
    out.push_str(&field[start..cursor]);
    if focused {
        out.push('|');
    }
    let mut tail = after.chars();
    let mut remaining = max_units.saturating_sub(before[start..].chars().map(display_units).sum());
    let mut lines = before[start..].matches('\n').count();
    while remaining > 0 {
        let Some(ch) = tail.next() else { break };
        let width = display_units(ch);
        if width > remaining || ch == '\n' && lines >= 2 {
            out.push('…');
            return out;
        }
        lines += usize::from(ch == '\n');
        out.push(ch);
        remaining -= width;
    }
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
        .child(label("To", 28.0, 600.0, colors().quiet))
        .child(
            col()
                .key("signal.control.recipient")
                .role("textbox")
                .label("Recipient")
                .w_full()
                .h(108.0)
                .radius(26.0)
                .fill(Color::srgb(colors().tile))
                .padding(22.0)
                .clip_soft(0.0)
                .child(
                    label(
                        &recipient,
                        32.0,
                        400.0,
                        if s.recipient.is_empty() {
                            colors().quiet
                        } else {
                            colors().ink
                        },
                    )
                    .w_full()
                    .max_lines(1),
                )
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
    if s.backend.supports_group_creation {
        form = form.child(control(
            "signal.control.new-group",
            "New group",
            "New group",
            664.0,
            88.0,
            false,
            s.can_open_group_form() && !pending,
            Tap::NewGroup,
        ));
        if s.backend.group_creation_pending {
            form = form.child(
                label(
                    "Group creation pending. Refresh from the inbox to verify.",
                    26.0,
                    400.0,
                    colors().quiet,
                )
                .w_full()
                .wrap(),
            );
        } else if s.backend.group_candidates.is_empty() {
            form = form.child(
                label(
                    "You can add contacts who have messaged you.",
                    26.0,
                    400.0,
                    colors().quiet,
                )
                .w_full()
                .wrap(),
            );
        }
    }
    if let Some(error) = s.error {
        form = form.child(label(error, 27.0, 450.0, colors().fault).w_full().wrap());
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
            .fill(Color::srgb(colors().tile))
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
                    .child(
                        label(&contact.name, 32.0, 500.0, colors().ink)
                            .w_full()
                            .max_lines(1),
                    )
                    .child(
                        label(&contact.address_hint, 25.0, 400.0, colors().quiet)
                            .w_full()
                            .max_lines(1),
                    ),
            );
        if s.can_resolve() {
            item =
                item.on_press(move |s: &mut ChatState, tx: &mut Tx| s.press(Tap::Contact(id), tx));
        }
        contacts = contacts.child(item);
    }
    if count > 0 {
        form = form
            .child(label("Contacts", 30.0, 600.0, colors().quiet))
            .child(contacts);
    } else if !query.is_empty() && !pending {
        form = form.child(
            label(
                "No saved contacts match. Use an address to continue.",
                27.0,
                400.0,
                colors().quiet,
            )
            .w_full()
            .wrap(),
        );
    }
    let bottom = H as f32 - if s.keyboard { KEYS_H } else { HOME_H };
    col()
        .absolute(28.0, TOP + 26.0)
        .size(664.0, bottom - TOP - 48.0)
        .scroll(ScrollSpec::default())
        .child(form)
}
fn new_group(s: &ChatState) -> El {
    let title = editor_display(
        &s.recipient,
        s.recipient_cursor,
        s.keyboard,
        37,
        "Group name",
    );
    let count = format!(
        "{} of {} selected",
        s.group_selection.len(),
        MAX_GROUP_SELECTION
    );
    let mut form = col()
        .w_full()
        .gap(16.0)
        .child(label("Group name", 28.0, 600.0, colors().quiet))
        .child(
            col()
                .key("signal.control.group-title")
                .role("textbox")
                .label("Group name")
                .w_full()
                .h(100.0)
                .radius(26.0)
                .fill(Color::srgb(colors().tile))
                .padding(22.0)
                .child(
                    label(
                        &title,
                        32.0,
                        400.0,
                        if s.recipient.is_empty() {
                            colors().quiet
                        } else {
                            colors().ink
                        },
                    )
                    .w_full()
                    .max_lines(1),
                )
                .disabled(s.awaiting_navigation)
                .on_press(|s: &mut ChatState, tx: &mut Tx| {
                    if !s.awaiting_navigation {
                        s.press(Tap::Edit, tx);
                    }
                }),
        )
        .child(control(
            "signal.control.create-group",
            if s.awaiting_navigation {
                "Creating…"
            } else {
                "Create group"
            },
            "Create group",
            664.0,
            96.0,
            true,
            s.can_submit_group(),
            Tap::CreateGroup,
        ))
        .child(label(&count, 26.0, 500.0, colors().quiet));
    if let Some(error) = s.error {
        form = form.child(label(error, 27.0, 450.0, colors().fault).w_full().wrap());
    }
    for contact in s.backend.contacts.iter().filter(|contact| {
        s.backend.group_candidates.contains(&contact.id) || s.group_selection.contains(&contact.id)
    }) {
        let id = contact.id;
        let selected = s.group_selection.contains(&id);
        let enabled =
            !s.awaiting_navigation && (selected || s.group_selection.len() < MAX_GROUP_SELECTION);
        let mut item = row()
            .key(format!("signal.control.group-member.{id}"))
            .role("button")
            .label(if selected {
                "Remove selected member"
            } else {
                "Select group member"
            })
            .w_full()
            .h(98.0)
            .radius(24.0)
            .fill(Color::srgb(if selected {
                colors().well
            } else {
                colors().tile
            }))
            .padding(14.0)
            .gap(18.0)
            .center_y()
            .disabled(!enabled)
            .child(avatar(&contact.name, 66.0))
            .child(
                label(&contact.name, 30.0, 500.0, colors().ink)
                    .grow(1.0)
                    .min_w(0.0)
                    .max_lines(1),
            )
            .child(label(
                if selected { "✓" } else { "+" },
                35.0,
                500.0,
                colors().quiet,
            ));
        if enabled {
            item = item
                .on_press(move |s: &mut ChatState, tx: &mut Tx| s.press(Tap::GroupContact(id), tx));
        }
        form = form.child(item);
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
                .child(
                    label(&preview.title, 34.0, 500.0, colors().ink)
                        .w_full()
                        .max_lines(1)
                        .elide_middle(),
                )
                .child(
                    label(&preview.detail, 24.0, 400.0, colors().quiet)
                        .w_full()
                        .max_lines(1),
                ),
        );
    let content = match &preview.content {
        PreviewContent::Image(pixels) => col()
            .absolute(20.0, 218.0)
            .size(680.0, H as f32 - 260.0)
            .fill(Color::srgb(colors().tile))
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
                        label(&text[start..at], 30.0, 400.0, colors().ink)
                            .w_full()
                            .wrap()
                            .wrap_anywhere(),
                    );
                    start = at;
                }
            }
            if start < text.len() {
                lines = lines.child(
                    label(&text[start..], 30.0, 400.0, colors().ink)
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
            .fill(Color::srgb(colors().tile))
            .child(label(reason, 32.0, 450.0, colors().ink).w_full().wrap()),
    };
    col()
        .w_full()
        .h_full()
        .fill(Color::srgb(colors().ground))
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
        .fill(Color::srgb(colors().ground))
        .child(header(s));
    match s.page {
        Page::Inbox => root = root.child(inbox(s)),
        Page::New => root = root.child(new_conversation(s)),
        Page::Group => root = root.child(new_group(s)),
        Page::Thread(_) => {
            // Grow the composer from one line up to a compact mobile cap; the
            // thread always retains its own scroll viewport above it.
            let composer_h = footer_height(s);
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

#[cfg(test)]
#[path = "view_tests.rs"]
mod tests;
