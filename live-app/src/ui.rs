// SPDX-License-Identifier: AGPL-3.0-only
use qrcodegen::QrCode;
use signal_history_transfer::restore::RestoreProgress;
use std::time::Instant;
use violet::{
    Canvas, Rect,
    faceplate::{
        self as fp, Typography,
        semantics::{UiElement, UiTreeSnapshot},
        studio as st,
    },
};

pub enum View {
    Checking,
    Ready,
    Connecting,
    Scan {
        qr: QrCode,
        deadline: Instant,
        history: bool,
    },
    Confirm {
        history: bool,
    },
    Linking,
    Linked {
        verified: bool,
    },
    ChatUnavailable,
    HistoryReady,
    HistoryProgress(RestoreProgress),
    HistoryError {
        message: &'static str,
        restart: bool,
    },
    HistoryRestored {
        rows: u64,
        partial: bool,
    },
    Pending,
    ConfirmReset,
    VaultUnavailable,
    ProtectedAccountUnavailable,
    Error(&'static str),
    Hidden,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Start,
    StartHistory,
    Cancel,
    Confirm,
    Check,
    Reset,
    OpenChat,
    RestoreHistory,
    RestartHistory,
    SkipHistory,
}

struct Button {
    action: Action,
    id: &'static str,
    label: &'static str,
    rect: Rect,
    dark: bool,
}

fn buttons(view: &View) -> Vec<Button> {
    let button = |action, id, label, y, dark| Button {
        action,
        id,
        label,
        rect: st::rect(12.0, y, 336.0, 63.0),
        dark,
    };
    match view {
        View::Ready | View::Error(_) if !crate::EXPERIMENTAL => vec![button(
            Action::Start,
            "signal.link.start",
            "Link this device",
            668.0,
            true,
        )],
        View::Ready | View::Error(_) => vec![
            button(
                Action::StartHistory,
                "signal.link.history",
                "Link with text history",
                594.0,
                false,
            ),
            button(
                Action::Start,
                "signal.link.start",
                "Link this device",
                668.0,
                true,
            ),
        ],
        View::Connecting | View::Scan { .. } => vec![button(
            Action::Cancel,
            "signal.link.cancel",
            "Cancel",
            668.0,
            false,
        )],
        View::Confirm { .. } => vec![
            button(
                Action::Confirm,
                "signal.link.confirm",
                "Link Violet",
                594.0,
                true,
            ),
            button(Action::Cancel, "signal.link.cancel", "Cancel", 668.0, false),
        ],
        View::VaultUnavailable | View::ProtectedAccountUnavailable => vec![button(
            Action::Check,
            "signal.vault.retry",
            "Check secure storage",
            668.0,
            true,
        )],
        View::Linked { .. } | View::ChatUnavailable => vec![button(
            Action::OpenChat,
            "signal.chat.open",
            "Open conversations",
            668.0,
            true,
        )],
        View::HistoryReady | View::HistoryError { .. } if !crate::EXPERIMENTAL => vec![button(
            Action::SkipHistory,
            "signal.history.skip",
            "Continue without history",
            668.0,
            true,
        )],
        View::HistoryReady => vec![
            button(
                Action::RestoreHistory,
                "signal.history.restore",
                "Restore text history",
                594.0,
                true,
            ),
            button(
                Action::SkipHistory,
                "signal.history.skip",
                "Continue without history",
                668.0,
                false,
            ),
        ],
        View::HistoryProgress(_) => vec![button(
            Action::Cancel,
            "signal.history.pause",
            "Pause restore",
            668.0,
            false,
        )],
        View::HistoryError { restart, .. } => vec![
            if *restart {
                button(
                    Action::RestartHistory,
                    "signal.history.restart",
                    "Restart download",
                    594.0,
                    true,
                )
            } else {
                button(
                    Action::RestoreHistory,
                    "signal.history.retry",
                    "Retry restore",
                    594.0,
                    true,
                )
            },
            button(
                Action::SkipHistory,
                "signal.history.skip",
                "Continue without history",
                668.0,
                false,
            ),
        ],
        View::HistoryRestored { .. } => vec![button(
            Action::OpenChat,
            "signal.chat.open",
            "Open conversations",
            668.0,
            true,
        )],
        View::Pending => vec![button(
            Action::Reset,
            "signal.link.reset.review",
            "Reset after unlinking",
            668.0,
            false,
        )],
        View::ConfirmReset => vec![
            button(
                Action::Reset,
                "signal.link.reset.confirm",
                "I removed the device",
                594.0,
                true,
            ),
            button(Action::Cancel, "signal.link.cancel", "Cancel", 668.0, false),
        ],
        _ => vec![],
    }
}

pub fn hit(view: &View, x: i32, y: i32) -> Option<Action> {
    buttons(view)
        .into_iter()
        .find(|button| button.rect.contains(x, y))
        .map(|button| button.action)
}

fn words(canvas: &mut Canvas, fonts: &Typography, text: &str, x: f32, y: f32, color: u32) {
    st::words(canvas, fonts, text, x, y, 360.0 - 2.0 * x, color);
}

fn centered(canvas: &mut Canvas, fonts: &Typography, text: &str, y: f32, color: u32) {
    let fit = fonts.fit(st::text_style(), text, 312.0);
    st::words_centred(canvas, fonts, &fit, 180.0, y, color);
}

fn status(canvas: &mut Canvas, fonts: &Typography, title: &str, subtitle: &str) {
    st::tile(canvas, 12.0, 91.0, 336.0, 86.0, st::TILE);
    words(canvas, fonts, title, 28.0, 108.0, st::INK);
    words(canvas, fonts, subtitle, 28.0, 139.0, st::SOFT);
}

const QR: (f32, f32, f32, f32) = (40.0, 209.0, 280.0, 280.0);

fn draw_qr(canvas: &mut Canvas, qr: &QrCode) {
    let rect = st::rect(QR.0, QR.1, QR.2, QR.3);
    let full = qr.size() + 8;
    let scale = rect.width().min(rect.height()) / full;
    let x0 = rect.x0 + (rect.width() - full * scale) / 2;
    let y0 = rect.y0 + (rect.height() - full * scale) / 2;
    canvas.fill(rect, st::GROUND);
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                let left = x0 + (x + 4) * scale;
                let top = y0 + (y + 4) * scale;
                canvas.fill(Rect::new(left, top, left + scale, top + scale), st::INK);
            }
        }
    }
}

pub fn draw(
    canvas: &mut Canvas,
    fonts: &Typography,
    view: &View,
    pressed: Option<Action>,
) -> UiTreeSnapshot {
    st::page(canvas);
    st::name(canvas, fonts, "Signal", st::NAME_TOP);
    let mut tree = UiTreeSnapshot {
        app: "signal".into(),
        ..Default::default()
    };
    match view {
        View::Checking => {
            status(
                canvas,
                fonts,
                "Checking link status",
                "Connecting securely to Signal",
            );
            centered(
                canvas,
                fonts,
                "Verifying this linked device…",
                336.0,
                st::INK,
            );
        }
        View::Ready => {
            status(
                canvas,
                fonts,
                "Link a device",
                if crate::EXPERIMENTAL {
                    "Connect to your existing Signal account"
                } else {
                    "Connect for foreground direct text messaging"
                },
            );
            st::figure(canvas, fonts, "Violet", "", 242.0);
            centered(
                canvas,
                fonts,
                "Your phone stays your primary device.",
                340.0,
                st::SOFT,
            );
            st::tile(canvas, 12.0, 407.0, 336.0, 132.0, st::TILE);
            words(
                canvas,
                fonts,
                "1. Open Signal on your phone",
                28.0,
                426.0,
                st::INK,
            );
            words(
                canvas,
                fonts,
                "2. Settings > Linked devices",
                28.0,
                465.0,
                st::INK,
            );
            words(
                canvas,
                fonts,
                "3. Add a device and scan",
                28.0,
                504.0,
                st::INK,
            );
            centered(
                canvas,
                fonts,
                "Credentials are stored on this device.",
                566.0,
                st::SOFT,
            );
        }
        View::Connecting => {
            status(
                canvas,
                fonts,
                "Connecting to Signal",
                "Requesting a one-time link code",
            );
            centered(
                canvas,
                fonts,
                "Allow network access if Violet asks.",
                336.0,
                st::INK,
            );
        }
        View::Scan {
            qr,
            deadline,
            history,
        } => {
            status(
                canvas,
                fonts,
                "Scan with your phone",
                "Settings > Linked devices > Add device",
            );
            draw_qr(canvas, qr);
            centered(
                canvas,
                fonts,
                if *history {
                    "Choose Transfer Message History on your phone."
                } else {
                    "Approve the new device on your phone."
                },
                515.0,
                st::INK,
            );
            let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
            centered(
                canvas,
                fonts,
                &format!("Code expires in {remaining}s"),
                552.0,
                st::SOFT,
            );
            // The actual code and provisioning URL never appear in the semantic tree.
            let mut image = UiElement::from_rect(
                "signal.link.qr",
                "image",
                "One-time Signal link code",
                st::rect(QR.0, QR.1, QR.2, QR.3),
            );
            image.enabled = false;
            tree.elements.push(image);
        }
        View::Confirm { history } => {
            status(
                canvas,
                fonts,
                "Phone authorized",
                "Ready to finish linked-device registration",
            );
            st::figure(
                canvas,
                fonts,
                if *history { "Violet History" } else { "Violet" },
                "",
                256.0,
            );
            centered(
                canvas,
                fonts,
                "This name appears in Linked devices.",
                354.0,
                st::SOFT,
            );
            centered(
                canvas,
                fonts,
                "Complete linking to your Signal account.",
                449.0,
                st::INK,
            );
        }
        View::Linking => {
            status(
                canvas,
                fonts,
                "Completing the link",
                "Saving protected account credentials",
            );
            centered(
                canvas,
                fonts,
                "Keep Violet open until this finishes.",
                336.0,
                st::INK,
            );
        }
        View::Linked { verified } => {
            status(
                canvas,
                fonts,
                "Device linked",
                if *verified {
                    "Confirmed by Signal"
                } else {
                    "Saved on this device"
                },
            );
            st::figure(canvas, fonts, "Violet", "", 262.0);
            centered(
                canvas,
                fonts,
                "You can manage this device from Signal",
                355.0,
                st::INK,
            );
            centered(canvas, fonts, "on your primary phone.", 383.0, st::INK);
            centered(
                canvas,
                fonts,
                "Opening your private conversations…",
                492.0,
                st::SOFT,
            );
        }
        View::ChatUnavailable => {
            status(
                canvas,
                fonts,
                "Messaging unavailable",
                "Your linked account is still saved",
            );
            centered(
                canvas,
                fonts,
                "Could not open protected message storage.",
                326.0,
                st::INK,
            );
            centered(
                canvas,
                fonts,
                "Unlock Violet or retry when ready.",
                372.0,
                st::SOFT,
            );
        }
        View::HistoryReady | View::HistoryError { .. } if !crate::EXPERIMENTAL => {
            status(canvas, fonts, "History import pending", "Unavailable in the direct text release");
            centered(canvas, fonts, "Continue with your existing linked account.", 320.0, st::INK);
        }
        View::HistoryReady => {
            status(
                canvas,
                fonts,
                "Restore your text history",
                "The primary phone is preparing the archive",
            );
            centered(
                canvas,
                fonts,
                "Restore previous one-to-one text chats.",
                308.0,
                st::INK,
            );
            centered(
                canvas,
                fonts,
                "Group history and old media are pending.",
                351.0,
                st::SOFT,
            );
            centered(
                canvas,
                fonts,
                "Your encrypted transfer resumes after a pause.",
                450.0,
                st::SOFT,
            );
        }
        View::HistoryProgress(progress) => {
            let (title, detail) = match *progress {
                RestoreProgress::Waiting => (
                    "Waiting for your phone",
                    "Keep Signal open on the primary phone.".to_owned(),
                ),
                RestoreProgress::Downloading { received, total } => (
                    "Downloading encrypted history",
                    match total {
                        Some(amount) => format!("{} / {} KiB", received / 1024, amount / 1024),
                        None => format!("{} KiB downloaded", received / 1024),
                    },
                ),
                RestoreProgress::Validating => (
                    "Authenticating archive",
                    "Checking the encrypted archive before import.".to_owned(),
                ),
                RestoreProgress::Importing { done, total } => (
                    "Importing text messages",
                    format!("{done} / {total} messages"),
                ),
            };
            status(canvas, fonts, title, "Your linked account is protected");
            centered(canvas, fonts, &detail, 326.0, st::INK);
            centered(canvas, fonts, "You can pause and resume.", 395.0, st::SOFT);
            tree.elements.push(UiElement::from_rect(
                "signal.history.progress",
                "status",
                &detail,
                st::rect(12.0, 292.0, 336.0, 76.0),
            ));
        }
        View::HistoryError { message, .. } => {
            status(
                canvas,
                fonts,
                "History restore paused",
                "Your linked account remains saved",
            );
            words(canvas, fonts, message, 28.0, 316.0, st::INK);
            centered(
                canvas,
                fonts,
                "Continue without history if you prefer.",
                447.0,
                st::SOFT,
            );
        }
        View::HistoryRestored { rows, partial } => {
            status(
                canvas,
                fonts,
                "Text history restored",
                "The imported history is protected",
            );
            st::figure(canvas, fonts, &rows.to_string(), "messages", 254.0);
            centered(
                canvas,
                fonts,
                "Recent restored text is available in conversations.",
                360.0,
                st::INK,
            );
            if *partial {
                centered(
                    canvas,
                    fonts,
                    "Group details and old media are pending.",
                    430.0,
                    st::SOFT,
                );
                centered(
                    canvas,
                    fonts,
                    "The encrypted original archive is retained.",
                    470.0,
                    st::SOFT,
                );
            }
        }
        View::Pending => {
            status(
                canvas,
                fonts,
                "Confirm link status",
                "Registration was interrupted",
            );
            centered(
                canvas,
                fonts,
                "Your credentials are protected.",
                296.0,
                st::INK,
            );
            centered(
                canvas,
                fonts,
                "Check Linked devices on your phone",
                342.0,
                st::INK,
            );
            centered(
                canvas,
                fonts,
                "to see if Violet was registered.",
                370.0,
                st::INK,
            );
            centered(
                canvas,
                fonts,
                "Remove Violet on your phone before resetting.",
                468.0,
                st::SOFT,
            );
        }
        View::ConfirmReset => {
            status(
                canvas,
                fonts,
                "Reset interrupted link",
                "Check your primary phone first",
            );
            centered(
                canvas,
                fonts,
                "Open Signal's Linked devices.",
                282.0,
                st::INK,
            );
            centered(
                canvas,
                fonts,
                "Remove Violet if it appears there.",
                330.0,
                st::INK,
            );
            centered(
                canvas,
                fonts,
                "Reset then clears local pending credentials.",
                425.0,
                st::SOFT,
            );
        }
        View::ProtectedAccountUnavailable => {
            status(
                canvas,
                fonts,
                "Protected data unavailable",
                "Existing protected data is preserved",
            );
            centered(canvas, fonts, "Unlock Violet and check secure storage.", 306.0, st::INK);
            centered(canvas, fonts, "If you recently updated Signal,", 365.0, st::SOFT);
            centered(canvas, fonts, "reopen the original app version.", 394.0, st::SOFT);
            centered(canvas, fonts, "This app cannot authorize key migration.", 436.0, st::SOFT);
        }
        View::VaultUnavailable => {
            status(
                canvas,
                fonts,
                "Secure storage unavailable",
                "Violet could not open the account vault",
            );
            centered(
                canvas,
                fonts,
                "Unlock Violet and try again.",
                326.0,
                st::INK,
            );
            centered(
                canvas,
                fonts,
                "Account data will stay encrypted.",
                372.0,
                st::SOFT,
            );
        }
        View::Error(message) => {
            status(
                canvas,
                fonts,
                "Link could not finish",
                "Try again when you are ready",
            );
            centered(canvas, fonts, message, 330.0, st::INK);
        }
        View::Hidden => {
            status(canvas, fonts, "Signal", "Account data is protected");
        }
    }
    for button in buttons(view) {
        let dims = (
            button.rect.x0 as f32 / fp::SCALE,
            button.rect.y0 as f32 / fp::SCALE,
            button.rect.width() as f32 / fp::SCALE,
            button.rect.height() as f32 / fp::SCALE,
        );
        st::key(
            canvas,
            fonts,
            dims.0,
            dims.1,
            dims.2,
            dims.3,
            button.label,
            button.dark,
            if pressed == Some(button.action) {
                1.0_f32
            } else {
                0.0_f32
            },
            0.0,
            |_, _, _, _, _| {},
        );
        tree.elements.push(UiElement::from_rect(
            button.id,
            "button",
            button.label,
            button.rect,
        ));
    }
    fp::home_indicator(canvas);
    tree
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrcodegen::QrCodeEcc;
    use std::time::Duration;

    #[test]
    fn protected_account_only_offers_non_destructive_retry() {
        let actions = buttons(&View::ProtectedAccountUnavailable);
        assert_eq!(actions.len(), 1);
        assert!(actions[0].action == Action::Check);
        assert_eq!(actions[0].id, "signal.vault.retry");
    }

    #[test]
    fn pairing_ui_exposes_actions_but_never_the_code() {
        let fonts = Typography::load();
        let mut canvas = Canvas::new(violet::W, violet::H);
        let url = "sgnl://linkdevice?uuid=synthetic-test-only";
        let screen = View::Scan {
            qr: QrCode::encode_text(url, QrCodeEcc::Medium).unwrap(),
            deadline: Instant::now() + Duration::from_secs(120),
            history: false,
        };
        let tree = draw(&mut canvas, &fonts, &screen, None);
        assert!(
            tree.elements
                .iter()
                .any(|element| element.id == "signal.link.qr" && !element.enabled)
        );
        assert!(!fp::semantics::to_json(&tree).contains(url));
        assert!(hit(&screen, 360, 1390) == Some(Action::Cancel));
        assert!(hit(&screen, 360, 600).is_none());
        let tree = draw(&mut canvas, &fonts, &View::Confirm { history: false }, None);
        assert!(
            tree.elements
                .iter()
                .any(|element| element.id == "signal.link.confirm")
        );
        assert!(hit(&View::Confirm { history: false }, 360, 1250) == Some(Action::Confirm));
        if crate::EXPERIMENTAL {
            assert!(hit(&View::Ready, 360, 1250) == Some(Action::StartHistory));
        } else {
            assert!(hit(&View::Ready, 360, 1250).is_none());
            assert!(hit(&View::Ready, 360, 1390) == Some(Action::Start));
            let pending = buttons(&View::HistoryReady);
            assert_eq!(pending.len(), 1);
            assert!(pending[0].action == Action::SkipHistory);
        }
        assert!(buttons(&View::Linking).is_empty());
        assert!(buttons(&View::Hidden).is_empty());
    }
}
