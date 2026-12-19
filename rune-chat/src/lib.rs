//! Rune chat UI for Violet. Engine adapters supply snapshots and handle intents;
//! rendering has no access to account credentials, ciphertext or networking.
#[cfg(feature = "encrypted-lab")]
#[path = "../../src/chat.rs"]
mod chat;
pub mod controller;
#[cfg(feature = "encrypted-lab")]
#[path = "../../store-lab/src/device.rs"]
mod device_store;
#[cfg(feature = "encrypted-lab")]
pub mod encrypted_lab;
pub mod follow;
pub mod media;
pub mod model;
#[cfg(feature = "encrypted-lab")]
#[path = "../../store-lab/src/vault.rs"]
mod vault;
pub mod view;
use model::{BackendUi, ChatEngine};
use rune_core::color::Color;
use rune_cpu_boot::{Scene, Target, attach_text, fill_masks, paint};
use rune_runtime::{Env, Runtime};
use rune_text::{FontConfig, FontSmoothing, TextSystem};
use std::error::Error;
use view::{BG, ChatState, H, W};
use violet::{
    Rect,
    faceplate::semantics::{UiElement, UiTreeSnapshot},
};

pub fn runtime(engine: &dyn ChatEngine, initial: Option<u64>) -> Runtime<ChatState> {
    rune_runtime_paint::register_paint_hooks();
    let mut text = TextSystem::with_config(FontConfig::new().system_fonts(false));
    text.set_font_smoothing(FontSmoothing::Windfoil);
    attach_text(&mut text.atlas);
    let initial_snapshot = engine.snapshot();
    let mut state = ChatState::new(initial_snapshot.clone(), initial);
    state.update_backend(initial_snapshot, BackendUi::from_engine(engine));
    Runtime::with_text(
        state,
        view::view,
        (W as f32, H as f32),
        Env::new(false, 1.0),
        text,
    )
}
/// Refresh the visible view after the caller changes the engine independently.
pub fn refresh(rt: &mut Runtime<ChatState>, engine: &dyn ChatEngine) {
    let snapshot = engine.snapshot();
    let info = BackendUi::from_engine(engine);
    rt.update(|s, tx| {
        tx.instant();
        s.update_backend(snapshot, info);
    });
}
fn dispatch_pending(rt: &mut Runtime<ChatState>, engine: &mut dyn ChatEngine) -> bool {
    let mut changed = false;
    while !rt.state.intents.is_empty() {
        changed = true;
        let intents = std::mem::take(&mut rt.state.intents);
        for intent in intents {
            let result = engine.dispatch(&intent);
            let snapshot = engine.snapshot();
            let info = BackendUi::from_engine(engine);
            if result.is_err() {
                eprintln!("Signal chat backend action failed");
            }
            rt.update(|s, tx| s.apply(&intent, result, snapshot, info, tx));
        }
    }
    changed
}
pub fn pump(rt: &mut Runtime<ChatState>, engine: &mut dyn ChatEngine) -> bool {
    let mut changed = dispatch_pending(rt, engine);
    if engine.poll() {
        refresh(rt, engine);
        changed = true;
    }
    while let Some(result) = engine.take_navigation() {
        refresh(rt, engine);
        rt.update(|s, tx| s.apply_navigation(result, tx));
        changed = true;
    }
    changed | dispatch_pending(rt, engine)
}
pub fn render(
    rt: &mut Runtime<ChatState>,
    target: &mut [u8],
    dt: f64,
) -> Result<(), Box<dyn Error>> {
    rt.frame(dt);
    let core = rt.core_mut();
    fill_masks(&mut core.text.atlas, 1);
    let scene = Scene::new(
        &core.instances,
        &core.text.atlas,
        &core.images,
        (W, H),
        Color::srgb(BG).premul_srgb(1.0),
    );
    paint(&scene, &mut Target::new(target, W, H), 1)
        .map(|_| ())
        .map_err(|why| format!("Rune CPU rejected frame: {why:?}").into())
}
/// Allowlist authored controls and local opaque message rows. Message bodies,
/// names, recipient fields, draft values and account metadata never leave the UI.
pub fn snapshot(rt: &Runtime<ChatState>, app: &str) -> UiTreeSnapshot {
    let mut output = Vec::new();
    for element in rt.elements() {
        let Some(key) = element.test_id.as_ref().or(element.key.as_ref()) else {
            continue;
        };
        let status = key == "signal.status.backend";
        let control =
            key.starts_with("signal.control.") || key.starts_with("signal.key.") || status;
        let message = key
            .strip_prefix("internal-message-")
            .and_then(|id| id.parse::<u64>().ok())
            .and_then(|id| {
                rt.state.active_id().and_then(|conversation| {
                    rt.state
                        .snapshot
                        .conversations
                        .iter()
                        .find(|thread| thread.id == conversation)
                        .and_then(|thread| {
                            thread
                                .messages
                                .iter()
                                .find(|message| message.id == id)
                                .map(|message| (thread.id, message))
                        })
                })
            });
        if !control && message.is_none() {
            continue;
        }
        if element.exiting
            || (control && element.inert && !status)
            || element.opacity <= 0.0
            || !element.visible.iter().all(|v| v.is_finite())
        {
            continue;
        }
        let [x, y, w, h] = element.visible;
        if w <= 0.0 || h <= 0.0 {
            continue;
        }
        let rect = Rect::new(
            x.floor().clamp(0.0, W as f32) as i32,
            y.floor().clamp(0.0, H as f32) as i32,
            (x + w).ceil().clamp(0.0, W as f32) as i32,
            (y + h).ceil().clamp(0.0, H as f32) as i32,
        );
        if rect.width() <= 0 || rect.height() <= 0 {
            continue;
        }
        if let Some((conversation, message)) = message {
            let id = format!("signal.message.{conversation}.{}", message.id);
            let mut ui = UiElement::from_rect(
                id,
                "status",
                if message.mine {
                    "Outgoing message"
                } else {
                    "Incoming message"
                },
                rect,
            );
            ui.enabled = false;
            ui.value = Some(message.delivery.label().into());
            output.push(ui);
        } else {
            let label = element
                .label
                .or(element.accessible_name)
                .unwrap_or_default();
            let mut ui = UiElement::from_rect(key, element.role, label, rect);
            ui.enabled = !element.disabled && !status;
            if status {
                ui.value = element.text;
            }
            output.push(ui);
        }
    }
    UiTreeSnapshot {
        app: app.into(),
        editing: rt.state.editing(),
        elements: output,
        ..Default::default()
    }
}
