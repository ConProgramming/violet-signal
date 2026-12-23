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
    let height = if st::on() { st::KEY_H } else { fp::look().key };
    let side = if st::on() {
        st::FOOT_SIDE
    } else {
        fp::tokens::layout::MARGIN
    };
    let bottom = 800.0 - st::FOOT_BOTTOM;
    let gap = fp::look().settings.spacing("seam");
    let button = |action, id, label, upper, dark| Button {
        action,
        id,
        label,
        rect: fp::bounds(
            side,
            bottom - height - if upper { height + gap } else { 0.0 },
            360.0 - 2.0 * side,
            height,
        ),
        dark,
    };
    match view {
        View::Ready | View::Error(_) if !crate::EXPERIMENTAL => vec![button(
            Action::Start,
            "signal.link.start",
            "Link this device",
            false,
            true,
        )],
        View::Ready | View::Error(_) => vec![
            button(
                Action::StartHistory,
                "signal.link.history",
                "Link with text history",
                true,
                false,
            ),
            button(
                Action::Start,
                "signal.link.start",
                "Link this device",
                false,
                true,
            ),
        ],
        View::Connecting | View::Scan { .. } => vec![button(
            Action::Cancel,
            "signal.link.cancel",
            "Cancel",
            false,
            false,
        )],
        View::Confirm { .. } => vec![
            button(
                Action::Confirm,
                "signal.link.confirm",
                "Link Violet",
                true,
                true,
            ),
            button(Action::Cancel, "signal.link.cancel", "Cancel", false, false),
        ],
        View::VaultUnavailable | View::ProtectedAccountUnavailable => vec![button(
            Action::Check,
            "signal.vault.retry",
            "Check secure storage",
            false,
            true,
        )],
        View::Linked { .. } | View::ChatUnavailable => vec![button(
            Action::OpenChat,
            "signal.chat.open",
            "Open conversations",
            false,
            true,
        )],
        View::HistoryReady | View::HistoryError { .. } if !crate::EXPERIMENTAL => vec![button(
            Action::SkipHistory,
            "signal.history.skip",
            "Continue without history",
            false,
            true,
        )],
        View::HistoryReady => vec![
            button(
                Action::RestoreHistory,
                "signal.history.restore",
                "Restore text history",
                true,
                true,
            ),
            button(
                Action::SkipHistory,
                "signal.history.skip",
                "Continue without history",
                false,
                false,
            ),
        ],
        View::HistoryProgress(_) => vec![button(
            Action::Cancel,
            "signal.history.pause",
            "Pause restore",
            false,
            false,
        )],
        View::HistoryError { restart, .. } => vec![
            if *restart {
                button(
                    Action::RestartHistory,
                    "signal.history.restart",
                    "Restart download",
                    true,
                    true,
                )
            } else {
                button(
                    Action::RestoreHistory,
                    "signal.history.retry",
                    "Retry restore",
                    true,
                    true,
                )
            },
            button(
                Action::SkipHistory,
                "signal.history.skip",
                "Continue without history",
                false,
                false,
            ),
        ],
        View::HistoryRestored { .. } => vec![button(
            Action::OpenChat,
            "signal.chat.open",
            "Open conversations",
            false,
            true,
        )],
        View::Pending => vec![button(
            Action::Reset,
            "signal.link.reset.review",
            "Reset after unlinking",
            false,
            false,
        )],
        View::ConfirmReset => vec![
            button(
                Action::Reset,
                "signal.link.reset.confirm",
                "I removed the device",
                true,
                true,
            ),
            button(Action::Cancel, "signal.link.cancel", "Cancel", false, false),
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

fn ink() -> u32 {
    if st::on() { st::INK } else { fp::g().ink_1 }
}
fn quiet() -> u32 {
    if st::on() {
        st::TILE_INK
    } else {
        fp::g().ink_2
    }
}

fn tile(canvas: &mut Canvas, x: f32, y: f32, w: f32, h: f32) {
    if st::on() {
        st::tile(canvas, x, y, w, h, st::TILE);
    } else {
        canvas.round_rect(
            fp::bounds(x, y, w, h),
            fp::look().corner.tile * fp::SCALE,
            fp::g().key,
        );
    }
}
fn words(canvas: &mut Canvas, fonts: &Typography, text: &str, x: f32, y: f32, color: u32) {
    let style = if st::on() {
        st::text_style()
    } else {
        fp::t().body
    };
    let fit = fonts.fit(style, text, 360.0 - 2.0 * x);
    fonts.label(canvas, style, &fit, x, y, color);
}
fn centered(canvas: &mut Canvas, fonts: &Typography, text: &str, y: f32, color: u32) {
    let style = if st::on() {
        st::text_style()
    } else {
        fp::t().body
    };
    let fit = fonts.fit(style, text, 312.0);
    fonts.label_mid(canvas, style, &fit, 24.0, 336.0, y, color);
}
fn figure(canvas: &mut Canvas, fonts: &Typography, value: &str, unit: &str, top: f32) {
    if st::on() {
        st::figure(canvas, fonts, value, unit, top);
    } else {
        let style = fp::t().readout_md;
        let fit = fonts.fit(style, value, 312.0);
        fonts.label_mid(canvas, style, &fit, 24.0, 336.0, top, ink());
        if !unit.is_empty() {
            centered(canvas, fonts, unit, top + style.line + 4.0, quiet());
        }
    }
}
fn status(canvas: &mut Canvas, fonts: &Typography, title: &str, subtitle: &str) {
    tile(canvas, 12.0, 91.0, 336.0, 86.0);
    words(canvas, fonts, title, 28.0, 108.0, ink());
    words(canvas, fonts, subtitle, 28.0, 139.0, quiet());
}

const QR: (f32, f32, f32, f32) = (40.0, 209.0, 280.0, 280.0);

fn draw_qr(canvas: &mut Canvas, qr: &QrCode) {
    let rect = st::rect(QR.0, QR.1, QR.2, QR.3);
    let full = qr.size() + 8;
    let scale = rect.width().min(rect.height()) / full;
    let x0 = rect.x0 + (rect.width() - full * scale) / 2;
    let y0 = rect.y0 + (rect.height() - full * scale) / 2;
    canvas.fill(rect, 0xffffffff);
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                let left = x0 + (x + 4) * scale;
                let top = y0 + (y + 4) * scale;
                canvas.fill(Rect::new(left, top, left + scale, top + scale), 0xff000000);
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
    if st::on() {
        st::page(canvas);
        st::name(canvas, fonts, "Signal", st::NAME_TOP);
    } else {
        canvas.fill(
            Rect::new(
                0,
                fp::px(fp::parts::TOP),
                violet::W as i32,
                violet::H as i32,
            ),
            fp::g().chassis,
        );
        fonts.label(
            canvas,
            fp::t().title,
            "Signal",
            fp::tokens::layout::MARGIN,
            46.0,
            ink(),
        );
    }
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
            centered(canvas, fonts, "Verifying this linked device…", 336.0, ink());
        }
        View::Ready => {
            status(
                canvas,
                fonts,
                "Link a device",
                if crate::EXPERIMENTAL {
                    "Connect to your existing Signal account"
                } else {
                    "Foreground direct text only"
                },
            );
            centered(
                canvas,
                fonts,
                "Your phone stays your primary device.",
                214.0,
                quiet(),
            );
            tile(canvas, 12.0, 264.0, 336.0, 144.0);
            words(
                canvas,
                fonts,
                "1. Open Signal on your phone",
                28.0,
                282.0,
                ink(),
            );
            words(
                canvas,
                fonts,
                "2. Settings > Linked devices",
                28.0,
                325.0,
                ink(),
            );
            words(
                canvas,
                fonts,
                "3. Add a device and scan",
                28.0,
                368.0,
                ink(),
            );
            centered(
                canvas,
                fonts,
                "Credentials are stored on this device.",
                448.0,
                quiet(),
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
                ink(),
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
                ink(),
            );
            let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
            centered(
                canvas,
                fonts,
                &format!("Code expires in {remaining}s"),
                552.0,
                quiet(),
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
            figure(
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
                quiet(),
            );
            centered(
                canvas,
                fonts,
                "Complete linking to your Signal account.",
                449.0,
                ink(),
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
                ink(),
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
            figure(canvas, fonts, "Violet", "", 262.0);
            centered(
                canvas,
                fonts,
                "You can manage this device from Signal",
                355.0,
                ink(),
            );
            centered(canvas, fonts, "on your primary phone.", 383.0, ink());
            centered(
                canvas,
                fonts,
                "Opening your private conversations…",
                492.0,
                quiet(),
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
                ink(),
            );
            centered(
                canvas,
                fonts,
                "Unlock Violet or retry when ready.",
                372.0,
                quiet(),
            );
        }
        View::HistoryReady | View::HistoryError { .. } if !crate::EXPERIMENTAL => {
            status(
                canvas,
                fonts,
                "History import pending",
                "Unavailable in the direct text release",
            );
            centered(
                canvas,
                fonts,
                "Continue with your existing linked account.",
                320.0,
                ink(),
            );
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
                ink(),
            );
            centered(
                canvas,
                fonts,
                "Group history and old media are pending.",
                351.0,
                quiet(),
            );
            centered(
                canvas,
                fonts,
                "Your encrypted transfer resumes after a pause.",
                450.0,
                quiet(),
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
            centered(canvas, fonts, &detail, 326.0, ink());
            centered(canvas, fonts, "You can pause and resume.", 395.0, quiet());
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
            words(canvas, fonts, message, 28.0, 316.0, ink());
            centered(
                canvas,
                fonts,
                "Continue without history if you prefer.",
                447.0,
                quiet(),
            );
        }
        View::HistoryRestored { rows, partial } => {
            status(
                canvas,
                fonts,
                "Text history restored",
                "The imported history is protected",
            );
            figure(canvas, fonts, &rows.to_string(), "messages", 254.0);
            centered(
                canvas,
                fonts,
                "Recent restored text is available in conversations.",
                360.0,
                ink(),
            );
            if *partial {
                centered(
                    canvas,
                    fonts,
                    "Group details and old media are pending.",
                    430.0,
                    quiet(),
                );
                centered(
                    canvas,
                    fonts,
                    "The encrypted original archive is retained.",
                    470.0,
                    quiet(),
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
                ink(),
            );
            centered(
                canvas,
                fonts,
                "Check Linked devices on your phone",
                342.0,
                ink(),
            );
            centered(
                canvas,
                fonts,
                "to see if Violet was registered.",
                370.0,
                ink(),
            );
            centered(
                canvas,
                fonts,
                "Remove Violet on your phone before resetting.",
                468.0,
                quiet(),
            );
        }
        View::ConfirmReset => {
            status(
                canvas,
                fonts,
                "Reset interrupted link",
                "Check your primary phone first",
            );
            centered(canvas, fonts, "Open Signal's Linked devices.", 282.0, ink());
            centered(
                canvas,
                fonts,
                "Remove Violet if it appears there.",
                330.0,
                ink(),
            );
            centered(
                canvas,
                fonts,
                "Reset then clears local pending credentials.",
                425.0,
                quiet(),
            );
        }
        View::ProtectedAccountUnavailable => {
            status(
                canvas,
                fonts,
                "Protected data unavailable",
                "Existing protected data is preserved",
            );
            centered(
                canvas,
                fonts,
                "Unlock Violet and check secure storage.",
                306.0,
                ink(),
            );
            centered(
                canvas,
                fonts,
                "If you recently updated Signal,",
                365.0,
                quiet(),
            );
            centered(
                canvas,
                fonts,
                "reopen the original app version.",
                394.0,
                quiet(),
            );
            centered(
                canvas,
                fonts,
                "This app cannot authorize key migration.",
                436.0,
                quiet(),
            );
        }
        View::VaultUnavailable => {
            status(
                canvas,
                fonts,
                "Secure storage unavailable",
                "Violet could not open the account vault",
            );
            centered(canvas, fonts, "Unlock Violet and try again.", 326.0, ink());
            centered(
                canvas,
                fonts,
                "Account data will stay encrypted.",
                372.0,
                quiet(),
            );
        }
        View::Error(message) => {
            status(
                canvas,
                fonts,
                "Link could not finish",
                "Try again when you are ready",
            );
            centered(canvas, fonts, message, 330.0, ink());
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
        let down = pressed == Some(button.action);
        if st::on() {
            st::key(
                canvas,
                fonts,
                dims.0,
                dims.1,
                dims.2,
                dims.3,
                button.label,
                button.dark,
                down,
                0.0,
                |_, _, _, _, _| {},
            );
        } else {
            fp::parts::key(
                canvas,
                fonts,
                dims.0,
                dims.1,
                dims.2,
                dims.3,
                button.label,
                None,
                if button.dark {
                    fp::parts::Tone::Strong
                } else {
                    fp::parts::Tone::Key
                },
                down,
            );
        }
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
    fn pairing_code_and_footer_keep_their_geometry_in_both_appearances() {
        let _look = fp::look::hold_worn();
        let previous = fp::look().settings.clone();
        let fonts = Typography::load();
        let qr = QrCode::encode_text(
            "sgnl://linkdevice?uuid=synthetic-layout-only",
            QrCodeEcc::Medium,
        )
        .unwrap();
        let n = qr.size() + 8;
        let rect = st::rect(QR.0, QR.1, QR.2, QR.3);
        let scale = rect.width().min(rect.height()) / n;
        let quiet_x = rect.x0 + (rect.width() - n * scale) / 2;
        let quiet_y = rect.y0 + (rect.height() - n * scale) / 2;
        for settings in [
            vec![("form", "faceplate"), ("appearance", "light")],
            vec![
                ("form", "faceplate"),
                ("appearance", "dark"),
                ("typeScale", "large"),
            ],
            vec![("form", "studio"), ("appearance", "light")],
        ] {
            fp::look::wear(fp::look::settings_from(&settings));
            let mut canvas = Canvas::new(violet::W, violet::H);
            let view = View::Scan {
                qr: qr.clone(),
                deadline: Instant::now() + Duration::from_secs(90),
                history: false,
            };
            let tree = draw(&mut canvas, &fonts, &view, None);
            let pixel = |x: i32, y: i32| canvas.px[y as usize * violet::W + x as usize];
            assert_eq!(pixel(quiet_x + 1, quiet_y + 1), 0xffffffff);
            assert_eq!(
                pixel(
                    quiet_x + 4 * scale + scale / 2,
                    quiet_y + 4 * scale + scale / 2
                ),
                0xff000000
            );
            assert!(!fp::semantics::to_json(&tree).contains("synthetic-layout-only"));
            let cancel = buttons(&view)[0].rect;
            assert!(cancel.y0 > rect.y1 && cancel.y1 == fp::px(800.0 - st::FOOT_BOTTOM));
            let confirm = buttons(&View::Confirm { history: false });
            assert!(confirm[0].rect.y1 < confirm[1].rect.y0);
            assert!(confirm.iter().all(|b| b.rect.height() >= fp::px(44.0)));
        }
        fp::look::wear(previous);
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
        let cancel = buttons(&screen)[0].rect;
        assert!(
            hit(
                &screen,
                (cancel.x0 + cancel.x1) / 2,
                (cancel.y0 + cancel.y1) / 2
            ) == Some(Action::Cancel)
        );
        assert!(hit(&screen, 360, 600).is_none());
        let tree = draw(&mut canvas, &fonts, &View::Confirm { history: false }, None);
        assert!(
            tree.elements
                .iter()
                .any(|element| element.id == "signal.link.confirm")
        );
        let confirm = buttons(&View::Confirm { history: false })[0].rect;
        assert!(
            hit(
                &View::Confirm { history: false },
                (confirm.x0 + confirm.x1) / 2,
                (confirm.y0 + confirm.y1) / 2
            ) == Some(Action::Confirm)
        );
        let ready = buttons(&View::Ready);
        if crate::EXPERIMENTAL {
            assert!(ready[0].action == Action::StartHistory);
        } else {
            assert_eq!(ready.len(), 1);
            assert!(ready[0].action == Action::Start);
            let pending = buttons(&View::HistoryReady);
            assert_eq!(pending.len(), 1);
            assert!(pending[0].action == Action::SkipHistory);
        }
        assert!(buttons(&View::Linking).is_empty());
        assert!(buttons(&View::Hidden).is_empty());
    }
}
