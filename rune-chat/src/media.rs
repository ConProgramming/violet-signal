//! Bounded, in-memory native previews of already authenticated attachments.
use crate::model::{AttachmentPreview, PreviewContent};
use rune_runtime::Pixels;
const MAX_SIDE: u32 = 4096;
const MAX_PIXELS: u64 = 8_000_000;
const MAX_DECODE_BYTES: usize = 40 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 128 * 1024;

pub fn preview(
    message: u64,
    index: u32,
    name: &str,
    mime: &str,
    detail: &str,
    bytes: &[u8],
) -> AttachmentPreview {
    let content = match mime {
        "image/png" => rune_codecs::png::decode_rgba8(
            bytes,
            rune_codecs::DecodeLimits::new(MAX_SIDE, MAX_SIDE, MAX_PIXELS, MAX_DECODE_BYTES),
        )
        .ok()
        .map(|image| {
            PreviewContent::Image(Pixels::from_rgba(
                image.info.width,
                image.info.height,
                image.pixels,
            ))
        })
        .unwrap_or(PreviewContent::Unavailable(
            "This image cannot be displayed.",
        )),
        "image/jpeg" | "image/jpg" => rune_jpeg::decode_rgba8(
            bytes,
            rune_jpeg::DecodeLimits::new(MAX_SIDE, MAX_SIDE, MAX_PIXELS, MAX_DECODE_BYTES)
                .with_max_scans(128),
        )
        .ok()
        .map(|image| {
            PreviewContent::Image(Pixels::from_rgba(
                image.info.width,
                image.info.height,
                image.pixels,
            ))
        })
        .unwrap_or(PreviewContent::Unavailable(
            "This image cannot be displayed.",
        )),
        "image/webp" => rune_webp::decode_rgba8(
            bytes,
            rune_webp::DecodeLimits::new(MAX_SIDE, MAX_SIDE, MAX_PIXELS, MAX_DECODE_BYTES)
                .with_max_chunks(1024),
        )
        .ok()
        .map(|image| {
            PreviewContent::Image(Pixels::from_rgba(
                image.info.width,
                image.info.height,
                image.pixels,
            ))
        })
        .unwrap_or(PreviewContent::Unavailable(
            "This image cannot be displayed.",
        )),
        "image/gif" => rune_codecs::gif::decode_first_frame_rgba8(
            bytes,
            rune_codecs::DecodeLimits::new(MAX_SIDE, MAX_SIDE, MAX_PIXELS, MAX_DECODE_BYTES),
        )
        .ok()
        .map(|(_, frame)| {
            PreviewContent::Image(Pixels::from_rgba(
                frame.info.width as u32,
                frame.info.height as u32,
                frame.pixels,
            ))
        })
        .unwrap_or(PreviewContent::Unavailable(
            "This image cannot be displayed.",
        )),
        mime if mime.starts_with("text/") => {
            if bytes.len() > MAX_TEXT_BYTES {
                PreviewContent::Unavailable("This text file exceeds the viewer limit.")
            } else {
                match std::str::from_utf8(bytes) {
                    Ok(text) => PreviewContent::Text(text.to_owned()),
                    Err(_) => {
                        PreviewContent::Unavailable("This text file uses an unsupported encoding.")
                    }
                }
            }
        }
        _ => PreviewContent::Unavailable("Downloaded securely. This file type has no viewer yet."),
    };
    AttachmentPreview {
        message,
        index,
        title: name.to_owned(),
        detail: detail.to_owned(),
        content,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_media_preview_decodes_bounded_png_and_text() {
        let png = rune_codecs::png::encode_rgba8(2, 1, &[255, 0, 0, 255, 0, 255, 0, 255]).unwrap();
        let image = preview(1, 0, "fixture.png", "image/png", "2 pixels", &png);
        assert!(matches!(&image.content, PreviewContent::Image(_)));
        let text = preview(
            1,
            1,
            "Full message",
            "text/x-signal-plain",
            "16 bytes",
            b"synthetic text",
        );
        assert!(matches!(&text.content,PreviewContent::Text(value) if value=="synthetic text"));
        assert!(matches!(
            &preview(1, 2, "invalid", "image/png", "2 bytes", b"xx").content,
            PreviewContent::Unavailable(_)
        ));
    }

    #[test]
    fn media_cards_and_viewer_omit_private_labels_from_semantics() {
        use crate::{
            controller::ChatController,
            model::{
                Attachment, AttachmentState, ChatEngine, Conversation, Delivery, Intent, Message,
                Outcome, Snapshot,
            },
            view::{H, W},
        };
        struct Fixture {
            opened: bool,
        }
        impl ChatEngine for Fixture {
            fn snapshot(&self) -> Snapshot {
                Snapshot {
                    source: "Synthetic account".into(),
                    can_create_conversation: false,
                    conversations: vec![Conversation {
                        id: 99,
                        name: "Synthetic peer".into(),
                        group: false,
                        unread: 0,
                        can_send: true,
                        can_pause: false,
                        can_retry: false,
                        messages: vec![Message {
                            id: 7,
                            mine: false,
                            sender: None,
                            text: String::new(),
                            timestamp: "11:00".into(),
                            delivery: Delivery::Delivered,
                        }],
                    }],
                }
            }
            fn dispatch(&mut self, _: &Intent) -> Result<Outcome, String> {
                Ok(Outcome::Updated)
            }
            fn poll(&mut self) -> bool {
                false
            }
            fn attachments(&self) -> Vec<Attachment> {
                vec![Attachment {
                    message: 7,
                    index: 0,
                    name: "private-fixture.txt".into(),
                    detail: "Text file".into(),
                    state: AttachmentState::Downloaded,
                    full_text: false,
                }]
            }
            fn attachment_preview(&self) -> Option<AttachmentPreview> {
                self.opened.then(|| {
                    preview(
                        7,
                        0,
                        "private-fixture.txt",
                        "text/plain",
                        "Text file",
                        b"private-fixture-body",
                    )
                })
            }
        }
        let mut controller =
            ChatController::new(Fixture { opened: false }, "sigmediatest", Some(99));
        let mut pixels = vec![0u32; W as usize * H as usize];
        controller.render_pixels(&mut pixels).unwrap();
        let tree = controller.semantic_json();
        assert!(tree.contains("signal.control.attachment.7.0"));
        assert!(!tree.contains("private-fixture.txt"));
        controller.engine_mut().opened = true;
        controller.refresh_from_engine();
        controller.render_pixels(&mut pixels).unwrap();
        let tree = controller.semantic_json();
        assert!(tree.contains("signal.control.attachment.close"));
        assert!(!tree.contains("private-fixture.txt"));
        assert!(!tree.contains("private-fixture-body"));
    }
}
