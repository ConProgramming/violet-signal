use super::*;
use rune_runtime::{Runtime, TouchPhase};

#[test]
fn contact_initials_skip_label_separators_and_punctuation() {
    assert_eq!(initials("Alex (demo)"), "AD");
    assert_eq!(initials("Contact · 32323232"), "C3");
    assert_eq!(initials("Привет мир"), "ПМ");
    assert_eq!(initials("☆"), "☆");
}

struct Fixture {
    opened: bool,
    sent: Vec<String>,
    long_history: bool,
    unread: u32,
    marked_read: usize,
}

impl ChatEngine for Fixture {
    fn snapshot(&self) -> Snapshot {
        let mut messages = vec![
            Message {
                id: 1,
                mine: false,
                sender: Some("Project teammate".into()),
                text: "We can review the draft tomorrow.".into(),
                timestamp: "10:05".into(),
                delivery: Delivery::Delivered,
            },
            Message {
                id: 2,
                mine: true,
                sender: None,
                text: "I can take a look.".into(),
                timestamp: "10:07".into(),
                delivery: Delivery::Read,
            },
        ];
        if self.long_history {
            for id in 3..30 {
                messages.push(Message {
                    id,
                    mine: id % 2 == 0,
                    sender: (id % 2 != 0).then(|| "Project teammate".into()),
                    text: format!(
                        "Synthetic history message {id}. The design should scroll smoothly."
                    ),
                    timestamp: "10:08".into(),
                    delivery: Delivery::Delivered,
                });
            }
        }
        Snapshot {
            source: "Synthetic linked device".into(),
            can_create_conversation: true,
            conversations: vec![Conversation {
                id: 7,
                name: "Illustration and editorial project discussion for next week".into(),
                group: true,
                unread: self.unread,
                can_send: true,
                can_pause: false,
                can_retry: false,
                messages,
            }],
        }
    }

    fn dispatch(&mut self, intent: &Intent) -> Result<Outcome, String> {
        match intent {
            Intent::Send { text, .. } => self.sent.push(text.clone()),
            Intent::OpenAttachment { .. } => self.opened = true,
            Intent::CloseAttachment => self.opened = false,
            Intent::MarkRead { conversation: 7 } => {
                self.unread = 0;
                self.marked_read += 1;
            }
            _ => {}
        }
        Ok(Outcome::Updated)
    }

    fn poll(&mut self) -> bool {
        false
    }

    fn attachments(&self) -> Vec<Attachment> {
        vec![Attachment {
            message: 1,
            index: 0,
            name: "Meeting-notes.txt".into(),
            detail: "Text file · 64 B".into(),
            state: AttachmentState::Downloaded,
            full_text: false,
        }]
    }

    fn attachment_preview(&self) -> Option<AttachmentPreview> {
        self.opened.then(|| AttachmentPreview {
            message: 1,
            index: 0,
            title: "Meeting-notes.txt".into(),
            detail: "Text file · 64 B".into(),
            content: PreviewContent::Text("Draft notes for the synthetic review meeting.".into()),
        })
    }
}

fn capture(rt: &mut Runtime<ChatState>, bytes: &mut [u8], name: &str) {
    rt.settle_all();
    crate::render(rt, bytes, 0.016).unwrap();
    if let Some(directory) = std::env::var_os("VIOLET_CHAT_PROOF_DIR") {
        let mut ppm = format!("P6\n{W} {H}\n255\n").into_bytes();
        for px in bytes.chunks_exact(4) {
            ppm.extend_from_slice(&[px[2], px[1], px[0]]);
        }
        std::fs::write(std::path::PathBuf::from(directory).join(name), ppm).unwrap();
    }
}

fn tap(rt: &mut Runtime<ChatState>, engine: &mut Fixture, id: &str, time: f64) {
    let (x, y) = rt.find(id).unwrap_or_else(|| panic!("Missing {id}"));
    rt.touch(1, TouchPhase::Started, x, y, time);
    rt.touch(1, TouchPhase::Ended, x, y, time + 0.03);
    rt.frame(0.0);
    crate::pump(rt, engine);
}

#[test]
fn group_title_and_timeline_fit_and_multiline_controls_work() {
    let mut engine = Fixture {
        opened: false,
        sent: Vec::new(),
        long_history: false,
        unread: 1,
        marked_read: 0,
    };
    let mut rt = crate::runtime(&engine, Some(7));
    let mut bytes = vec![0; W as usize * H as usize * 4];
    capture(&mut rt, &mut bytes, "rune-group-unread.ppm");
    let elements = rt.elements();
    let title = elements
        .iter()
        .find(|item| item.key.as_deref() == Some("internal-thread-title"))
        .unwrap();
    let mark_read = elements
        .iter()
        .find(|item| item.key.as_deref() == Some("signal.control.read"))
        .unwrap();
    assert!(title.visible[0] + title.visible[2] <= mark_read.visible[0]);
    assert!(mark_read.visible[1] + mark_read.visible[3] <= TOP);
    assert!(rt.find("signal.control.new").is_none());
    assert_eq!(engine.marked_read, 0);
    tap(&mut rt, &mut engine, "signal.control.read", 0.07);
    assert_eq!(engine.marked_read, 1);
    capture(&mut rt, &mut bytes, "rune-group-incoming.ppm");
    assert!(rt.find("signal.control.read").is_none());
    let tree = crate::snapshot(&rt, "signal");
    let message = tree
        .elements
        .iter()
        .find(|item| item.id == "signal.message.7.2")
        .unwrap();
    let composer = tree
        .elements
        .iter()
        .find(|item| item.id == "signal.control.composer")
        .unwrap();
    let attachment = tree
        .elements
        .iter()
        .find(|item| item.id == "signal.control.attachment.1.0")
        .unwrap();
    assert_eq!(attachment.label, "Open attachment");
    assert!(attachment.rect[2] >= 300 && attachment.rect[3] >= 88);
    let message_bottom = message.rect[1] + message.rect[3];
    assert!(message_bottom <= composer.rect[1]);
    assert!(composer.rect[1] - message_bottom < 120);
    let serialized = violet::faceplate::semantics::to_json(&tree);
    for secret in [
        "Project teammate",
        "We can review",
        "Meeting-notes",
        "Illustration and editorial",
    ] {
        assert!(!serialized.contains(secret));
    }

    tap(&mut rt, &mut engine, "signal.control.composer", 0.1);
    capture(&mut rt, &mut bytes, "rune-group-keyboard.ppm");
    tap(&mut rt, &mut engine, "signal.key.char-68", 0.2);
    tap(&mut rt, &mut engine, "signal.key.newline", 0.3);
    tap(&mut rt, &mut engine, "signal.key.char-69", 0.4);
    assert_eq!(rt.state.draft, "h\ni");
    capture(&mut rt, &mut bytes, "rune-compose-multiline.ppm");
    assert!(engine.sent.is_empty());
    tap(&mut rt, &mut engine, "signal.control.hidekeyboard", 0.5);
    assert!(!rt.state.editing());
    assert_eq!(rt.state.draft, "h\ni");
    capture(&mut rt, &mut bytes, "rune-multiline-hidden.ppm");
    tap(&mut rt, &mut engine, "signal.control.send", 0.6);
    assert_eq!(engine.sent, ["h\ni"]);
    capture(&mut rt, &mut bytes, "rune-group-after-send.ppm");
    tap(&mut rt, &mut engine, "signal.control.attachment.1.0", 0.7);
    capture(&mut rt, &mut bytes, "rune-group-media-view.ppm");
    assert!(engine.opened);
    let media = violet::faceplate::semantics::to_json(&crate::snapshot(&rt, "signal"));
    assert!(!media.contains("Meeting-notes") && !media.contains("synthetic review meeting"));
    tap(&mut rt, &mut engine, "signal.control.attachment.close", 0.8);
    assert!(!engine.opened);
    capture(&mut rt, &mut bytes, "rune-group-file-row.ppm");
    tap(&mut rt, &mut engine, "signal.control.back", 0.9);
    capture(&mut rt, &mut bytes, "rune-group-inbox.ppm");
    assert!(rt.find("signal.control.new").is_some());
    tap(&mut rt, &mut engine, "signal.control.new", 1.0);
    capture(&mut rt, &mut bytes, "rune-group-new.ppm");
    assert!(rt.find("signal.control.recipient").is_some());
}

#[test]
fn a_long_timeline_follows_latest_without_stealing_an_older_scroll() {
    let mut engine = Fixture {
        opened: false,
        sent: Vec::new(),
        long_history: true,
        unread: 0,
        marked_read: 0,
    };
    let mut rt = crate::runtime(&engine, Some(7));
    let mut bytes = vec![0; W as usize * H as usize * 4];
    capture(&mut rt, &mut bytes, "rune-group-long-history.ppm");
    assert!(rt.state.follow.following());
    assert!(
        crate::snapshot(&rt, "signal")
            .elements
            .iter()
            .any(|e| e.id == "signal.message.7.29")
    );
    rt.touch(2, TouchPhase::Started, 350.0, 380.0, 0.1);
    rt.touch(2, TouchPhase::Moved, 350.0, 800.0, 0.25);
    rt.touch(2, TouchPhase::Moved, 350.0, 1200.0, 0.4);
    rt.touch(2, TouchPhase::Ended, 350.0, 1200.0, 0.5);
    capture(&mut rt, &mut bytes, "rune-group-history-scrolled.ppm");
    assert!(!rt.state.follow.following());
    assert!(rt.find("signal.control.latest").is_some());
    tap(&mut rt, &mut engine, "signal.control.latest", 0.7);
    capture(&mut rt, &mut bytes, "rune-group-history-latest.ppm");
    assert!(rt.state.follow.following());
    assert!(
        crate::snapshot(&rt, "signal")
            .elements
            .iter()
            .any(|e| e.id == "signal.message.7.29")
    );
}

#[test]
fn long_unicode_draft_keeps_the_caret_in_a_bounded_visible_window() {
    let field = "日本語の文章\n".repeat(12);
    let cursor = field.len() - 4;
    let displayed = editor_display(&field, cursor, true, 40, "Message");
    assert!(displayed.starts_with('…'));
    assert_eq!(displayed.matches('|').count(), 1);
    assert!(displayed.matches('\n').count() <= 2);
    assert!(displayed.chars().map(display_units).sum::<usize>() <= 45);
    assert_eq!(editor_display("", 0, true, 40, "Message"), "Message");
}
