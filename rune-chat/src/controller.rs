//! Embeddable hardware-facing controller for linking the Rune conversation view
//! to Violet's existing application event loop. The caller owns the screen,
//! login/account lifecycle, and concrete message engine.
use crate::{
    model::ChatEngine,
    pump, render, runtime, snapshot,
    view::{ChatState, H, W},
};
use rune_runtime::{Runtime, TouchPhase};
use std::{
    io,
    time::{Duration, Instant},
};
use violet::faceplate::semantics::{self, UiTreeSnapshot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    Down { x: i32, y: i32, t_us: u64 },
    Move { x: i32, y: i32, t_us: u64 },
    Up { x: i32, y: i32, t_us: u64 },
    Text(char),
    Backspace,
    Delete,
    CursorLeft,
    CursorRight,
    Newline,
    Submit,
    Focus(bool),
    Cancel,
}

pub struct ChatController<E: ChatEngine> {
    engine: E,
    rt: Runtime<ChatState>,
    owner: String,
    focused: bool,
    dirty: bool,
    last_frame: Instant,
    touch_id: u64,
    active_touch: Option<(f32, f32, f64)>,
    last_tree: Option<UiTreeSnapshot>,
}
impl<E: ChatEngine> ChatController<E> {
    pub fn new(engine: E, owner: &str, initial: Option<u64>) -> Self {
        let rt = runtime(&engine, initial);
        Self {
            engine,
            rt,
            owner: owner.into(),
            focused: true,
            dirty: true,
            last_frame: Instant::now(),
            touch_id: 0,
            active_touch: None,
            last_tree: None,
        }
    }
    pub fn engine(&self) -> &E {
        &self.engine
    }
    pub fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
    }
    pub fn configure_background(
        &mut self,
        available: bool,
        active: bool,
        notice: Option<&'static str>,
    ) {
        self.rt.update(|state, tx| {
            tx.instant();
            state.background_available = available;
            state.background_active = active;
            state.background_notice = notice;
        });
        self.dirty = true;
    }
    pub fn take_background_requested(&mut self) -> bool {
        std::mem::take(&mut self.rt.state.background_requested)
    }
    /// Return just the engine to the app. Rune's private retained view and
    /// drafts are discarded, so the hidden loop has no UI or semantic view.
    pub fn into_background_engine(mut self) -> E {
        self.cancel_touch();
        self.rt.state.purge_private_view();
        self.engine
    }

    pub fn refresh_from_engine(&mut self) {
        crate::refresh(&mut self.rt, &self.engine);
        self.dirty = true;
    }
    pub fn exit_requested(&self) -> bool {
        self.rt.state.exit_requested
    }
    pub fn take_exit_requested(&mut self) -> bool {
        std::mem::take(&mut self.rt.state.exit_requested)
    }
    pub fn editing(&self) -> bool {
        self.rt.state.editing()
    }
    pub fn active_conversation(&self) -> Option<u64> {
        self.rt.state.active_id()
    }
    pub fn focused(&self) -> bool {
        self.focused
    }

    fn cancel_touch(&mut self) {
        if let Some((x, y, time)) = self.active_touch.take() {
            self.rt
                .touch(self.touch_id, TouchPhase::Cancelled, x, y, time);
        }
        self.rt.cancel_pointer();
    }
    pub fn input(&mut self, input: Input) -> bool {
        match input {
            Input::Focus(focused) => {
                if !focused {
                    self.cancel_touch();
                    self.rt.update(|state, tx| {
                        tx.instant();
                        state.blur();
                    });
                } else {
                    self.last_tree = None;
                }
                self.focused = focused;
                self.dirty = true;
                return true;
            }
            Input::Cancel => {
                self.cancel_touch();
                self.dirty = true;
                return true;
            }
            _ if !self.focused => return false,
            Input::Down { x, y, t_us } => {
                self.cancel_touch();
                self.touch_id = self.touch_id.wrapping_add(1);
                let touch = (x as f32, y as f32, t_us as f64 / 1_000_000.0);
                self.active_touch = Some(touch);
                self.rt.touch(
                    self.touch_id,
                    TouchPhase::Started,
                    touch.0,
                    touch.1,
                    touch.2,
                );
            }
            Input::Move { x, y, t_us } if self.active_touch.is_some() => {
                let touch = (x as f32, y as f32, t_us as f64 / 1_000_000.0);
                self.active_touch = Some(touch);
                self.rt
                    .touch(self.touch_id, TouchPhase::Moved, touch.0, touch.1, touch.2);
            }
            Input::Up { x, y, t_us } if self.active_touch.take().is_some() => {
                self.rt.touch(
                    self.touch_id,
                    TouchPhase::Ended,
                    x as f32,
                    y as f32,
                    t_us as f64 / 1_000_000.0,
                );
            }
            Input::Move { .. } | Input::Up { .. } => return false,
            Input::Text(ch) => self.rt.update(|s, tx| {
                tx.instant();
                s.typed(ch);
            }),
            Input::Backspace => self.rt.update(|s, tx| {
                tx.instant();
                s.backspace();
            }),
            Input::Delete => self.rt.update(|s, tx| {
                tx.instant();
                s.delete_forward();
            }),
            Input::CursorLeft => self.rt.update(|s, tx| {
                tx.instant();
                s.move_cursor(false);
            }),
            Input::CursorRight => self.rt.update(|s, tx| {
                tx.instant();
                s.move_cursor(true);
            }),
            Input::Newline => self.rt.update(|s, tx| {
                tx.instant();
                s.typed('\n');
            }),
            Input::Submit => self.rt.update(|s, tx| s.submit(tx)),
        }
        // Rune commits synthesized touches on a frame boundary. Resolve that
        // before the caller's next backend pump so Send cannot lag a tap.
        self.rt.frame(0.0);
        self.dirty = true;
        true
    }
    /// Drive nonblocking backend progress and return whether a new frame is due.
    pub fn tick(&mut self) -> bool {
        self.dirty |= pump(&mut self.rt, &mut self.engine);
        self.focused
            && (self.dirty
                || self.rt.animating()
                || self.rt.next_wake().is_some_and(|d| d.is_zero()))
    }
    pub fn next_wake(&self) -> Option<Duration> {
        let engine = self.engine.next_wake();
        if !self.focused {
            return engine;
        }
        if self.dirty {
            return Some(Duration::ZERO);
        }
        let animation = self.rt.animating().then(|| Duration::from_millis(16));
        animation
            .into_iter()
            .chain(self.rt.next_wake())
            .chain(engine)
            .min()
    }
    /// Rasterize directly into the caller's Violet 0xAARRGGBB canvas.
    /// All supported Violet targets are little-endian; each u32's byte order
    /// is the BGRA layout consumed by the CPU renderer.
    pub fn render_pixels(&mut self, pixels: &mut [u32]) -> Result<(), String> {
        if pixels.len() != W as usize * H as usize || !cfg!(target_endian = "little") {
            return Err("Rune chat needs a 720x1600 little-endian BGRA canvas".into());
        }
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(pixels.as_mut_ptr().cast::<u8>(), pixels.len() * 4)
        };
        let now = Instant::now();
        let dt = now
            .saturating_duration_since(self.last_frame)
            .as_secs_f64()
            .min(0.25);
        self.last_frame = now;
        render(&mut self.rt, bytes, dt).map_err(|e| e.to_string())?;
        self.dirty = false;
        Ok(())
    }
    /// Return the privacy-filtered semantic document for host checks.
    pub fn semantic_json(&self) -> String {
        semantics::to_json(&snapshot(&self.rt, &self.owner))
    }
    /// Publish changed, settled metadata for the active owner process.
    pub fn publish_semantics(&mut self) -> io::Result<bool> {
        if !self.focused || (self.last_tree.is_some() && self.rt.animating()) {
            return Ok(false);
        }
        let tree = snapshot(&self.rt, &self.owner);
        if self.last_tree.as_ref() == Some(&tree) {
            return Ok(false);
        }
        semantics::publish(&tree)?;
        self.last_tree = Some(tree);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BackendStatus, Contact, Conversation, Intent, Outcome, Snapshot};

    struct AsyncEngine {
        status: BackendStatus,
        data: Snapshot,
        resolving: bool,
        result: Option<Result<u64, String>>,
        changed: bool,
        opened: u32,
    }
    impl AsyncEngine {
        fn new() -> Self {
            Self {
                status: BackendStatus::Loading,
                data: Snapshot {
                    source: "Linked device".into(),
                    conversations: Vec::new(),
                    can_create_conversation: true,
                },
                resolving: false,
                result: None,
                changed: false,
                opened: 0,
            }
        }
        fn complete(&mut self, id: u64) {
            self.data.conversations.push(Conversation {
                id,
                name: "Private contact".into(),
                group: false,
                messages: Vec::new(),
                unread: 2,
                can_send: true,
                can_pause: false,
                can_retry: false,
            });
            self.resolving = false;
            self.result = Some(Ok(id));
            self.changed = true;
        }
    }
    impl ChatEngine for AsyncEngine {
        fn snapshot(&self) -> Snapshot {
            self.data.clone()
        }
        fn status(&self) -> BackendStatus {
            self.status
        }
        fn contacts(&self) -> Vec<Contact> {
            vec![Contact {
                id: 7,
                name: "Private contact".into(),
                address_hint: "+15550001234".into(),
            }]
        }
        fn can_refresh(&self) -> bool {
            true
        }
        fn max_text_bytes(&self) -> usize {
            1024
        }
        fn resolving_recipient(&self) -> bool {
            self.resolving
        }
        fn take_navigation(&mut self) -> Option<Result<u64, String>> {
            self.result.take()
        }
        fn poll(&mut self) -> bool {
            std::mem::take(&mut self.changed)
        }
        fn dispatch(&mut self, intent: &Intent) -> Result<Outcome, String> {
            match intent {
                Intent::OpenOrCreate { recipient } => {
                    assert_eq!(recipient, "ax");
                    self.resolving = true;
                    self.opened += 1;
                    Ok(Outcome::Updated)
                }
                Intent::OpenContact { contact } => {
                    assert_eq!(*contact, 7);
                    self.resolving = true;
                    self.opened += 1;
                    Ok(Outcome::Pending)
                }
                Intent::MarkRead { conversation } => {
                    if let Some(thread) = self
                        .data
                        .conversations
                        .iter_mut()
                        .find(|thread| thread.id == *conversation)
                    {
                        thread.unread = 0;
                    }
                    Ok(Outcome::Updated)
                }
                _ => Ok(Outcome::Updated),
            }
        }
    }
    fn draw(controller: &mut ChatController<AsyncEngine>, pixels: &mut [u32]) {
        controller.tick();
        controller.rt.settle_all();
        controller.render_pixels(pixels).unwrap();
    }
    fn tap(
        controller: &mut ChatController<AsyncEngine>,
        pixels: &mut [u32],
        key: &str,
        ts: &mut u64,
    ) {
        draw(controller, pixels);
        let (x, y) = controller
            .rt
            .find(key)
            .unwrap_or_else(|| panic!("Missing control {key}"));
        *ts += 100_000;
        controller.input(Input::Down {
            x: x as i32,
            y: y as i32,
            t_us: *ts,
        });
        *ts += 25_000;
        controller.input(Input::Up {
            x: x as i32,
            y: y as i32,
            t_us: *ts,
        });
        draw(controller, pixels);
    }
    #[test]
    fn background_control_requires_runtime_support_and_does_not_expose_messages() {
        let mut engine = AsyncEngine::new();
        engine.status = BackendStatus::Ready;
        engine.complete(7);
        let mut controller = ChatController::new(engine, "signal", None);
        let mut pixels = vec![0; W as usize * H as usize];
        let mut ts = 0;
        draw(&mut controller, &mut pixels);
        assert!(controller.rt.find("signal.control.background").is_none());
        controller.configure_background(true, false, None);
        tap(
            &mut controller,
            &mut pixels,
            "signal.control.background",
            &mut ts,
        );
        assert!(controller.take_background_requested());
        assert!(!controller.take_background_requested());
        controller.configure_background(
            true,
            true,
            Some("Background sync stays active while unlocked"),
        );
        draw(&mut controller, &mut pixels);
        let semantics = controller.semantic_json();
        assert!(semantics.contains("Stop background sync"));
        assert!(!semantics.contains("Private contact"));
        let retained = controller.into_background_engine();
        assert_eq!(retained.data.conversations[0].id, 7);
    }
    #[test]
    fn controller_resolves_only_active_request_and_protects_private_fields() {
        let mut controller = ChatController::new(AsyncEngine::new(), "signal", None);
        let mut pixels = vec![0; W as usize * H as usize];
        let mut ts = 0;
        draw(&mut controller, &mut pixels);
        assert_eq!(controller.rt.state.backend_status(), BackendStatus::Loading);
        let tree = snapshot(&controller.rt, "signal");
        assert!(
            !tree
                .elements
                .iter()
                .find(|e| e.id == "signal.control.new")
                .unwrap()
                .enabled
        );
        assert_eq!(
            tree.elements
                .iter()
                .find(|e| e.id == "signal.status.backend")
                .unwrap()
                .value
                .as_deref(),
            Some("Loading conversations…")
        );
        controller.engine_mut().status = BackendStatus::Ready;
        controller.refresh_from_engine();
        tap(&mut controller, &mut pixels, "signal.control.new", &mut ts);
        let tree = controller.semantic_json();
        assert!(tree.contains("signal.control.contact.7"));
        assert!(!tree.contains("Private contact") && !tree.contains("15550001234"));
        controller.input(Input::Text('x'));
        controller.input(Input::CursorLeft);
        controller.input(Input::Text('a'));
        controller.input(Input::Submit);
        draw(&mut controller, &mut pixels);
        assert!(controller.rt.state.resolving_recipient());
        assert_eq!(controller.engine().opened, 1);
        let tree = snapshot(&controller.rt, "signal");
        assert!(
            !tree
                .elements
                .iter()
                .find(|e| e.id == "signal.control.start")
                .unwrap()
                .enabled
        );
        tap(
            &mut controller,
            &mut pixels,
            "signal.control.cancel",
            &mut ts,
        );
        controller.engine_mut().complete(11);
        draw(&mut controller, &mut pixels);
        assert_eq!(controller.active_conversation(), None);
        tap(&mut controller, &mut pixels, "signal.control.new", &mut ts);
        tap(
            &mut controller,
            &mut pixels,
            "signal.control.contact.7",
            &mut ts,
        );
        controller.engine_mut().complete(12);
        draw(&mut controller, &mut pixels);
        assert_eq!(controller.active_conversation(), Some(12));
        assert_eq!(controller.engine().data.conversations[1].unread, 0);
        tap(
            &mut controller,
            &mut pixels,
            "signal.control.composer",
            &mut ts,
        );
        controller.input(Input::Text('é'));
        controller.input(Input::Text('🙂'));
        controller.input(Input::CursorLeft);
        controller.input(Input::Text('z'));
        controller.input(Input::Delete);
        assert_eq!(controller.rt.state.draft, "éz");
        assert!(!controller.semantic_json().contains("éz"));
        tap(&mut controller, &mut pixels, "signal.control.back", &mut ts);
        tap(&mut controller, &mut pixels, "signal.control.new", &mut ts);
        tap(
            &mut controller,
            &mut pixels,
            "signal.control.contact.7",
            &mut ts,
        );
        controller.input(Input::Focus(false));
        controller.engine_mut().complete(13);
        assert!(!controller.tick());
        controller.input(Input::Focus(true));
        draw(&mut controller, &mut pixels);
        assert_eq!(controller.active_conversation(), None);
        assert!(controller.rt.find("signal.control.start").is_some());
        tap(
            &mut controller,
            &mut pixels,
            "signal.control.contact.7",
            &mut ts,
        );
        controller.engine_mut().resolving = false;
        controller.engine_mut().result = Some(Err("private backend address".into()));
        controller.engine_mut().changed = true;
        draw(&mut controller, &mut pixels);
        assert_eq!(
            controller.rt.state.error,
            Some("Could not find that recipient. Please try again.")
        );
        assert!(
            !controller
                .semantic_json()
                .contains("private backend address")
        );
    }
}
