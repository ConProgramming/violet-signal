// SPDX-License-Identifier: AGPL-3.0-only
mod account_store;
mod background_session;
mod history_worker;
mod network_worker;
mod media_import;
mod production_chat;
mod ui;
#[path = "../../store-lab/src/vault.rs"]
mod vault;

pub(crate) const EXPERIMENTAL: bool = cfg!(feature = "experimental");

use account_store::{AccountStore, Status};
use background_session::Status as BackgroundStatus;
use production_chat::ProductionEngine;
use qrcodegen::{QrCode, QrCodeEcc};
use signal_history_transfer::restore::{RestoreOutcome, RestoreProgress};
use signal_live_link::{Environment, LinkError, LinkErrorKind, LinkSession, LinkedAccount};
use signal_runechat::controller::{ChatController, Input as ChatInput};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;
use ui::{Action, View};
use violet::{
    Canvas, Screen, device,
    faceplate::{Typography, semantics},
};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(35);
const SCAN_TIMEOUT: Duration = Duration::from_secs(120);
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
const REGISTER_TIMEOUT: Duration = Duration::from_secs(60);
// Renew before the OS ten-minute watchdog ends, only while this exact
// already authorized app still has a healthy transport and trusted lease.
const BACKGROUND_RENEWAL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy)]
enum Intent {
    Link,
    LinkHistory,
    Verify,
    Restore { restart: bool },
}

impl Intent {
    fn progress(self) -> View {
        match self {
            Intent::Link | Intent::LinkHistory => View::Connecting,
            Intent::Verify => View::Checking,
            Intent::Restore { .. } => View::HistoryProgress(RestoreProgress::Waiting),
        }
    }
}

enum Update {
    Progress(View),
    Finished(View),
}

struct Worker {
    cancel: Option<oneshot::Sender<()>>,
    confirm: Option<oneshot::Sender<()>>,
    updates: mpsc::Receiver<Update>,
    thread: std::thread::JoinHandle<()>,
    paused: Arc<AtomicBool>,
}

impl Worker {
    fn start(intent: Intent) -> Self {
        let (cancel, mut cancelled) = oneshot::channel();
        let (confirm, confirmed) = oneshot::channel();
        let (updates, receiver) = mpsc::channel();
        let paused = Arc::new(AtomicBool::new(false));
        let thread_pause = paused.clone();
        let thread = std::thread::spawn(move || {
            let result = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime.block_on(async {
                    match intent {
                        Intent::Link => link(&updates, &mut cancelled, confirmed,false).await,
                        Intent::LinkHistory => link(&updates,&mut cancelled,confirmed,true).await,
                        Intent::Verify => verify_saved(&mut cancelled).await,
                        Intent::Restore {restart} => {
                            let result=tokio::select! {
                                biased;
                                _=&mut cancelled=>return View::HistoryReady,
                                result=history_worker::run(restart,&thread_pause,|progress|{let _=updates.send(Update::Progress(View::HistoryProgress(progress)));})=>result,
                            };
                            match result {
                                Ok(RestoreOutcome::Restored {rows,partial})=>View::HistoryRestored {rows,partial},
                                Ok(RestoreOutcome::NoKey|RestoreOutcome::Skipped)=>View::Linked {verified:true},
                                Ok(RestoreOutcome::RelinkRequested)=>View::HistoryError {message:"Your primary phone requested relinking. Check Linked devices or continue without history.",restart:false},
                                Err(error)=>View::HistoryError {message:error.message,restart:error.restart},
                            }
                        }
                    }
                }),
                Err(_) => View::Error("Signal could not start its network runtime."),
            };
            let _ = updates.send(Update::Finished(result));
        });
        Self {
            cancel: Some(cancel),
            confirm: Some(confirm),
            updates: receiver,
            thread,
            paused,
        }
    }

    fn confirm(&mut self) -> bool {
        self.confirm
            .take()
            .is_some_and(|sender| sender.send(()).is_ok())
    }

    fn stop(&mut self) {
        self.paused.store(true, Ordering::Relaxed);
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
    }
}

fn local_status() -> View {
    match AccountStore::open().and_then(|store| store.status()) {
        Ok(Status::Empty) => View::Ready,
        Ok(Status::Pending) => View::Pending,
        Ok(Status::Linked) => match history_worker::pending() {
            Ok(true) => View::HistoryReady,
            Ok(false) => View::Linked { verified: false },
            Err(_) => View::VaultUnavailable,
        },
        Err(_) if AccountStore::protected_data_exists().unwrap_or(false) => {
            View::ProtectedAccountUnavailable
        }
        Err(_) => View::VaultUnavailable,
    }
}

fn error_view(error: LinkError) -> View {
    let message = match error.kind() {
        LinkErrorKind::Timeout => "The link code expired. Try again.",
        LinkErrorKind::Cancelled => "The request was canceled.",
        LinkErrorKind::Network => "Could not reach Signal securely.",
        LinkErrorKind::InvalidProvisioning => "The phone's response was invalid.",
        LinkErrorKind::InvalidInput => "The link parameters were invalid.",
        LinkErrorKind::Storage => "The saved account was invalid.",
        LinkErrorKind::Rejected => "Signal declined this link request.",
        LinkErrorKind::Uncertain => return View::Pending,
    };
    View::Error(message)
}

async fn link(
    updates: &mpsc::Sender<Update>,
    cancelled: &mut oneshot::Receiver<()>,
    confirmed: oneshot::Receiver<()>,
    request_history: bool,
) -> View {
    let connect = async {
        if request_history {
            LinkSession::start_with_history(Environment::Production).await
        } else {
            LinkSession::start(Environment::Production).await
        }
    };
    let session = tokio::select! {
        biased;
        _ = &mut *cancelled => return View::Ready,
        result = tokio::time::timeout(CONNECTION_TIMEOUT, connect) => match result {
            Ok(Ok(session)) => session,
            Ok(Err(error)) => return error_view(error),
            Err(_) => return View::Error("Signal did not respond in time."),
        },
    };
    let qr = match QrCode::encode_text(session.qr_url(), QrCodeEcc::Medium) {
        Ok(qr) => qr,
        Err(_) => return View::Error("Could not create the Signal QR code."),
    };
    let deadline = Instant::now() + SCAN_TIMEOUT;
    // The QR is transferred as pixels/modules only. A provisioning URI never
    // enters the UI semantics, the runtime logs, or account storage.
    if updates
        .send(Update::Progress(View::Scan {
            qr,
            deadline,
            history: request_history,
        }))
        .is_err()
    {
        return View::Ready;
    }
    let prepared = tokio::select! {
        biased;
        _ = &mut *cancelled => return View::Ready,
        result = tokio::time::timeout(SCAN_TIMEOUT, session.receive()) => match result {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(error)) => return error_view(error),
            Err(_) => return View::Error("The link code expired. Try again."),
        },
    };
    if updates
        .send(Update::Progress(View::Confirm {
            history: request_history,
        }))
        .is_err()
    {
        return View::Ready;
    }
    tokio::select! {
        biased;
        _ = &mut *cancelled => return View::Ready,
        result = tokio::time::timeout(CONFIRM_TIMEOUT, confirmed) => {
            if !matches!(result, Ok(Ok(()))) { return View::Error("The link confirmation expired."); }
        }
    }
    let registration = match prepared.prepare_registration(if request_history {
        "Violet History"
    } else {
        "Violet"
    }) {
        Ok(registration) => registration,
        Err(error) => return error_view(error),
    };
    if cancelled.try_recv().is_ok() {
        return View::Ready;
    }
    let pending = match registration.encode() {
        Ok(pending) => pending,
        Err(error) => return error_view(error),
    };
    // Both the OS-wrapped key and this pending credential snapshot have been
    // synchronized before the network request can create a secondary device.
    if AccountStore::open()
        .and_then(|store| store.save_pending(&pending))
        .is_err()
    {
        return local_status();
    }
    drop(pending);
    let account = tokio::select! {
        biased;
        _ = &mut *cancelled => return View::Pending,
        result = tokio::time::timeout(REGISTER_TIMEOUT, registration.confirm()) => match result {
            Ok(Ok(account)) => account,
            Ok(Err(error)) => {
                if matches!(error.kind(), LinkErrorKind::Rejected | LinkErrorKind::Network) {
                    // These result categories explicitly mean the request was rejected
                    // or connection failed before submission. Any uncertain outcome
                    // retains the pending record and requires phone-side reconciliation.
                    if AccountStore::open().and_then(|store| store.discard_pending()).is_ok() { return error_view(error); }
                }
                return View::Pending;
            }
            Err(_) => return View::Pending,
        },
    };
    let encoded = match account.encode() {
        Ok(encoded) => encoded,
        Err(_) => return View::Pending,
    };
    if AccountStore::open()
        .and_then(|store| store.save_linked(&encoded))
        .is_err()
    {
        return local_status();
    }
    drop(encoded);
    let verified = tokio::select! {
        biased;
        _ = &mut *cancelled => false,
        result = tokio::time::timeout(CONNECTION_TIMEOUT, account.verify()) => matches!(result, Ok(Ok(_))),
    };
    if account.ephemeral_backup_key().is_some() {
        View::HistoryReady
    } else {
        View::Linked { verified }
    }
}

async fn verify_saved(cancelled: &mut oneshot::Receiver<()>) -> View {
    let record = match AccountStore::open().and_then(|store| store.load()) {
        Ok(Some(record)) if record.status() == Status::Linked => record,
        _ => return local_status(),
    };
    let account = match LinkedAccount::decode(record.bytes()) {
        Ok(account) => account,
        Err(_) => return View::VaultUnavailable,
    };
    drop(record);
    let verified = tokio::select! {
        biased;
        _ = &mut *cancelled => false,
        result = tokio::time::timeout(CONNECTION_TIMEOUT, account.verify()) => matches!(result, Ok(Ok(_))),
    };
    View::Linked { verified }
}

struct App {
    view: View,
    worker: Option<Worker>,
    // A network permission sheet causes a legitimate FOCUS_LOST before a
    // provisioning session exists. Resume only after the permission decision.
    permission: Option<Intent>,
    pressed: Option<Action>,
    foreground: bool,
    retiring: Option<Worker>,
    chat: Option<ChatController<ProductionEngine>>,
    chat_attempted: bool,
    chat_permission: bool,
    // A warm engine exists only after an explicit trusted OS grant. The
    // foreground Rune controller is destroyed on every focus loss.
    background: Option<ProductionEngine>,
    background_pending: bool,
    background_status: BackgroundStatus,
    background_checked: Instant,
    background_renewed: Instant,
    dirty: bool,
}

impl App {
    fn new() -> Self {
        Self {
            view: local_status(),
            worker: None,
            permission: None,
            pressed: None,
            foreground: true,
            retiring: None,
            chat: None,
            chat_attempted: false,
            chat_permission: false,
            background: None,
            background_pending: false,
            background_status: BackgroundStatus::Unsupported,
            background_checked: Instant::now(),
            background_renewed: Instant::now(),
            dirty: true,
        }
    }

    fn set_view(&mut self, view: View) {
        if matches!(view, View::Linked { .. }) {
            self.chat_attempted = false;
        }
        self.view = view;
        self.pressed = None;
        self.dirty = true;
    }

    fn stop_worker(&mut self) {
        if let Some(mut worker) = self.worker.take() {
            worker.stop();
            self.retiring = Some(worker);
        }
    }

    fn start(&mut self, intent: Intent) {
        if self.retiring.is_some() || self.worker.is_some() || !self.foreground {
            return;
        }
        let eligible = matches!(
            (intent, local_status()),
            (Intent::Link | Intent::LinkHistory, View::Ready)
                | (Intent::Verify, View::Linked { .. })
                | (Intent::Restore { .. }, View::HistoryReady)
        );
        if !eligible {
            self.set_view(local_status());
            return;
        }
        self.permission = Some(intent);
        self.set_view(intent.progress());
        self.check_permission();
    }

    fn check_permission(&mut self) {
        let Some(intent) = self.permission else {
            return;
        };
        match device::sys("consent net").as_str() {
            "allow" => {
                self.permission = None;
                self.worker = Some(Worker::start(intent));
                self.set_view(intent.progress());
            }
            "pending" => {}
            _ => {
                self.permission = None;
                self.set_view(if matches!(intent,Intent::Restore {..}){View::HistoryError {message:"Network access was not granted. Retry or continue without history.",restart:false}}else{View::Error("Network access was not granted.")});
            }
        }
    }

    fn tick(&mut self) -> bool {
        if !self.foreground && self.background.is_some() {
            if !self
                .background
                .as_ref()
                .is_some_and(ProductionEngine::network_available_for_background)
                || !self.check_background_lease().permits_background()
                || !self
                    .background
                    .as_mut()
                    .is_some_and(ProductionEngine::poll_background)
            {
                // No hidden vault reopen or private UI restoration. Exit
                // entirely on an expired/revoked/failed warm session.
                drop(self.background.take());
                return false;
            }
        }
        if self.foreground && self.background_pending {
            self.finish_background_prompt();
        }
        if self.foreground
            && self.chat.is_some()
            && self.background_status.permits_background()
            && self.background_checked.elapsed() >= Duration::from_secs(1)
        {
            let status = if self
                .chat
                .as_ref()
                .is_some_and(|chat| chat.engine().network_available_for_background())
            {
                self.check_background_lease()
            } else {
                background_session::stop()
            };
            self.background_checked = Instant::now();
            if status != self.background_status {
                self.set_background_status(status);
            }
        }
        if self
            .retiring
            .as_ref()
            .is_some_and(|worker| worker.thread.is_finished())
        {
            self.retiring = None;
            if self.foreground {
                self.set_view(local_status());
            }
        }
        if let Some(worker) = &self.worker {
            match worker.updates.try_recv() {
                Ok(Update::Progress(view)) => self.set_view(view),
                Ok(Update::Finished(view)) => {
                    self.worker = None;
                    self.set_view(view);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.worker = None;
                    self.set_view(local_status());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if matches!(self.view, View::Scan { .. }) {
            self.dirty = true;
        }
        if self.foreground
            && self.chat.is_none()
            && !self.chat_attempted
            && self.worker.is_none()
            && self.retiring.is_none()
            && !self.chat_permission
            && !self.background_pending
            && matches!(self.view, View::Linked { .. })
        {
            self.open_chat();
        }
        true
    }

    fn check_background_lease(&mut self) -> BackgroundStatus {
        let status = background_session::status();
        if status.permits_background() && self.background_renewed.elapsed() >= BACKGROUND_RENEWAL {
            let renewed = background_session::renew();
            if renewed.permits_background() {
                self.background_renewed = Instant::now();
            }
            renewed
        } else {
            status
        }
    }

    fn set_background_status(&mut self, status: BackgroundStatus) {
        if status.permits_background() && !self.background_status.permits_background() {
            self.background_renewed = Instant::now();
        }
        self.background_status = status;
        self.background_checked = Instant::now();
        if let Some(chat) = &mut self.chat {
            chat.configure_background(
                status.available(),
                status.permits_background(),
                status.notice(),
            );
            self.dirty = true;
        }
    }

    fn attach_chat(&mut self, engine: ProductionEngine) {
        self.chat = Some(ChatController::new(engine, "signal", None));
        self.set_background_status(self.background_status);
        self.pressed = None;
        self.dirty = true;
    }

    fn request_background(&mut self) {
        if !self.foreground || self.background_pending {
            return;
        }
        let status = background_session::status();
        if status.permits_background() {
            self.set_background_status(background_session::stop());
            return;
        }
        if !status.available() {
            self.set_background_status(status);
            return;
        }
        if !self
            .chat
            .as_ref()
            .is_some_and(|chat| chat.engine().network_available_for_background())
        {
            if let Some(chat) = &mut self.chat {
                chat.configure_background(
                    true,
                    false,
                    Some("Reconnect Signal before enabling background sync."),
                );
            }
            return;
        }
        match background_session::request() {
            BackgroundStatus::Pending => {
                // The trusted permission sheet must never cover an app that
                // retains a cleartext UI or an unapproved warm transport.
                if let Some(chat) = self.chat.take() {
                    drop(chat.into_background_engine());
                }
                self.background_pending = true;
                self.set_view(View::Checking);
            }
            status => self.set_background_status(status),
        }
    }

    fn finish_background_prompt(&mut self) {
        if !self.background_pending || !self.foreground {
            return;
        }
        let status = match background_session::status() {
            BackgroundStatus::Pending => return,
            BackgroundStatus::Approved | BackgroundStatus::Denied => background_session::request(),
            status => status,
        };
        if status == BackgroundStatus::Pending {
            return;
        }
        self.background_pending = false;
        self.set_background_status(status);
        self.set_view(local_status());
    }

    fn move_hidden(&mut self) -> bool {
        self.foreground = false;
        self.pressed = None;
        self.stop_worker();
        if let Some(chat) = self.chat.take() {
            let status = background_session::status();
            let mut engine = chat.into_background_engine();
            if status.permits_background() {
                engine.hide_for_background();
                if !engine.poll_background() {
                    return false;
                }
                self.background = Some(engine);
            } else {
                drop(engine);
            }
            self.set_background_status(status);
        }
        self.set_view(View::Hidden);
        true
    }

    fn restore_chat(&mut self) -> bool {
        let Some(mut engine) = self.background.take() else {
            return false;
        };
        let status = background_session::status();
        if status.permits_background() && engine.restore_foreground().is_ok() {
            self.set_background_status(status);
            self.attach_chat(engine);
            return true;
        }
        drop(engine);
        if status.permits_background() {
            self.set_background_status(background_session::stop());
        } else {
            self.set_background_status(status);
        }
        false
    }

    fn open_chat(&mut self) {
        if !self.foreground || self.chat.is_some() {
            return;
        }
        match history_worker::pending() {
            Ok(true) => {
                self.set_view(View::HistoryReady);
                return;
            }
            Err(_) => {
                self.set_view(View::VaultUnavailable);
                return;
            }
            Ok(false) => {}
        }
        self.chat_attempted = true;
        let allowed = match device::sys("consent net").as_str() {
            "allow" => true,
            "pending" => {
                // No credentials or chat contents are opened while a trusted
                // network permission sheet owns the screen.
                self.chat_permission = true;
                self.set_view(View::Checking);
                return;
            }
            _ => false,
        };
        match ProductionEngine::open(allowed) {
            Ok(engine) => {
                let status = background_session::status();
                // Preserve a denial/busy explanation through the foreground
                // credential reopen after the trusted permission sheet.
                if !matches!(
                    self.background_status,
                    BackgroundStatus::Denied | BackgroundStatus::Busy
                ) || status.permits_background()
                    || !status.available()
                {
                    self.set_background_status(status);
                }
                if self.background_status.permits_background()
                    && !engine.network_available_for_background()
                {
                    self.set_background_status(background_session::stop());
                }
                self.attach_chat(engine);
            }
            Err(_) => {
                if background_session::status().permits_background() {
                    self.set_background_status(background_session::stop());
                }
                self.set_view(View::ChatUnavailable);
            }
        }
    }

    fn action(&mut self, action: Action) {
        match action {
            Action::Start => self.start(Intent::Link),
            Action::StartHistory if EXPERIMENTAL => self.start(Intent::LinkHistory),
            Action::RestoreHistory if EXPERIMENTAL => self.start(Intent::Restore { restart: false }),
            Action::RestartHistory if EXPERIMENTAL => self.start(Intent::Restore { restart: true }),
            Action::StartHistory | Action::RestoreHistory | Action::RestartHistory => {},
            Action::SkipHistory => {
                if self.worker.is_none() && self.retiring.is_none() && self.foreground {
                    match history_worker::skip() {
                        Ok(()) => self.set_view(View::Linked { verified: false }),
                        Err(error) => self.set_view(View::HistoryError {
                            message: error.message,
                            restart: error.restart,
                        }),
                    }
                }
            }
            Action::Check if matches!(self.view, View::Linked { .. }) => self.start(Intent::Verify),
            Action::Check => self.set_view(local_status()),
            Action::OpenChat => self.open_chat(),
            Action::Confirm => {
                if self.worker.as_mut().is_some_and(Worker::confirm) {
                    self.set_view(View::Linking);
                } else {
                    self.set_view(local_status());
                }
            }
            Action::Cancel if matches!(self.view, View::ConfirmReset) => {
                self.set_view(View::Pending)
            }
            Action::Cancel => {
                self.permission = None;
                self.stop_worker();
                self.set_view(local_status());
            }
            Action::Reset if matches!(self.view, View::ConfirmReset) => {
                let _ = AccountStore::open().and_then(|store| store.discard_pending());
                self.set_view(local_status());
            }
            Action::Reset => self.set_view(View::ConfirmReset),
        }
    }

    fn handle(&mut self, event: violet::Event) -> bool {
        match (event.kind, event.value) {
            (device::LIFECYCLE, device::QUIT) => return false,
            (device::LIFECYCLE, device::FOCUS_LOST) => {
                if !self.move_hidden() {
                    return false;
                }
            }
            (device::LIFECYCLE, device::FOCUS_GAINED) => {
                violet::faceplate::refresh();
                let previously_hidden = !self.foreground;
                self.foreground = true;
                if previously_hidden {
                    if self.restore_chat() {
                        return true;
                    }
                    if self.background_pending {
                        self.finish_background_prompt();
                    } else if self.chat_permission {
                        self.chat_permission = false;
                        self.set_view(local_status());
                    } else if let Some(intent) = self.permission {
                        self.set_view(intent.progress());
                        self.check_permission();
                    } else {
                        self.set_view(local_status());
                    }
                }
            }
            _ if self.chat.is_some() && self.foreground => {
                let chat = self.chat.as_mut().expect("active conversation controller");
                let touch = match event.kind {
                    device::TOUCH_DOWN => Some(ChatInput::Down {
                        x: event.x as _,
                        y: event.y as _,
                        t_us: event.t_us,
                    }),
                    device::TOUCH_MOVE => Some(ChatInput::Move {
                        x: event.x as _,
                        y: event.y as _,
                        t_us: event.t_us,
                    }),
                    device::TOUCH_UP => Some(ChatInput::Up {
                        x: event.x as _,
                        y: event.y as _,
                        t_us: event.t_us,
                    }),
                    _ => None,
                };
                if let Some(input) = touch {
                    chat.input(input);
                    self.dirty = true;
                } else if event.kind == device::KEY_DOWN
                    && matches!(event.code, 0x150 | 0x14f | 0x14c)
                {
                    let input = match event.code & !device::KEY_HID {
                        0x50 => ChatInput::CursorLeft,
                        0x4f => ChatInput::CursorRight,
                        _ => ChatInput::Delete,
                    };
                    chat.input(input);
                    self.dirty = true;
                } else if let Some(key) = violet::keyboard::from_event(&event) {
                    match key {
                        violet::keyboard::Key::Typed(ch) => {
                            chat.input(ChatInput::Text(ch));
                            self.dirty = true;
                        }
                        violet::keyboard::Key::Back => {
                            chat.input(ChatInput::Backspace);
                            self.dirty = true;
                        }
                        violet::keyboard::Key::Go => {
                            chat.input(ChatInput::Submit);
                            self.dirty = true;
                        }
                        _ => {}
                    }
                }
            }
            (device::TOUCH_DOWN, _) if self.foreground => {
                self.pressed = ui::hit(&self.view, event.x, event.y);
                self.dirty = true;
            }
            (device::TOUCH_MOVE, _) if self.pressed != ui::hit(&self.view, event.x, event.y) => {
                self.pressed = None;
                self.dirty = true;
            }
            (device::TOUCH_UP, _) => {
                let pressed = self.pressed.take();
                if self.foreground
                    && let Some(action) = pressed
                    && pressed == ui::hit(&self.view, event.x, event.y)
                {
                    self.action(action);
                }
                self.dirty = true;
            }
            _ => {}
        }
        true
    }
}

fn main() -> std::io::Result<()> {
    let mut screen = Screen::open()?;
    let mut canvas = Canvas::new(violet::W, violet::H);
    let fonts = Typography::load();
    let events = device::events()?;
    let mut app = App::new();
    loop {
        if !app.tick() {
            break;
        }
        if !app.foreground || app.background_pending {
            if app.dirty {
                canvas.px.fill(0);
                app.dirty = false;
            }
        } else if let Some(chat) = app.chat.as_mut() {
            let updated = chat.tick();
            if chat.take_background_requested() {
                app.request_background();
                continue;
            }
            if app.dirty || updated {
                if chat.render_pixels(&mut canvas.px[..]).is_err() {
                    if let Some(chat) = app.chat.take() {
                        drop(chat.into_background_engine());
                    }
                    if app.background_status.permits_background() {
                        app.set_background_status(background_session::stop());
                    }
                    app.set_view(View::ChatUnavailable);
                    continue;
                }
                let _ = chat.publish_semantics();
                screen.show_all(&canvas);
                app.dirty = false;
            }
            if chat.exit_requested() {
                if !app.move_hidden() {
                    break;
                }
                device::home();
            }
        } else if app.dirty {
            let tree = ui::draw(&mut canvas, &fonts, &app.view, app.pressed);
            let _ = semantics::publish(&tree);
            screen.show_all(&canvas);
            app.dirty = false;
        }
        let delay = if let Some(chat) = &app.chat {
            chat.next_wake()
                .unwrap_or(Duration::from_millis(150))
                .min(Duration::from_millis(150))
        } else if app.worker.is_some()
            || app.retiring.is_some()
            || app.background.is_some()
            || app.background_pending
        {
            Duration::from_millis(150)
        } else {
            Duration::from_secs(3600)
        };
        match events.recv_timeout(delay) {
            Ok(event) => {
                if !app.handle(event) {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}
