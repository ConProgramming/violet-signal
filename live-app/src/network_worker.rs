// SPDX-License-Identifier: AGPL-3.0-only
//! Foreground-only Signal network session. The encrypted store is the single
//! source of truth for queued operations, sessions and received messages.
use libsignal_protocol::{DeviceId, ServiceId, ServiceIdKind, Timestamp};
use signal_live_link::{
    DeviceMessage, GroupCreateMember, LinkedAccount, MessagingConnection, MessagingError,
    MessagingEvent,
};
use signal_live_messages::{
    Error as StoreError, GroupFetchJob, GroupMemberState, GroupState, MessageStore, OutboxItem,
    PreKeyKind, QueueKind, ReceiveOutcome, RecipientDevice,
};
use signal_runechat::model::BackendStatus;
use std::{
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc as async_mpsc, oneshot};

pub type SharedStore = Arc<Mutex<MessageStore>>;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(40);
const RETRY_MIN: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(30);
const PREKEY_THRESHOLD: u32 = 20;
const PREKEY_BATCH: usize = 50;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

pub enum Command {
    Wake,
    Refresh,
    Resolve(String),
}

pub enum Event {
    Status(BackendStatus),
    Changed,
    // Emitted after committed incoming direct text or authenticated group promotion.
    Received,
    Navigation(Result<u64, String>),
    GroupNavigation(Result<u64, String>),
}

pub struct NetworkWorker {
    commands: async_mpsc::Sender<Command>,
    cancel: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    pub events: mpsc::Receiver<Event>,
}

impl NetworkWorker {
    pub fn start(account: LinkedAccount, store: SharedStore) -> Self {
        let (commands, receiver) = async_mpsc::channel(32);
        let (cancel, cancelled) = oneshot::channel();
        let (events, updates) = mpsc::channel();
        let thread = thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(_) => {
                    let _ = events.send(Event::Status(BackendStatus::Error));
                    return;
                }
            };
            runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = cancelled => {},
                    _ = run(account, Arc::clone(&store), receiver, &events) => {},
                }
            });
            // The network future is gone. A cancelled upload must be retried
            // explicitly even if a suspended engine keeps this same store open.
            match store
                .lock()
                .ok()
                .and_then(|store| store.pause_interrupted_media_uploads().ok())
            {
                Some(true) => changed(&events),
                Some(false) => {}
                None => status(&events, BackendStatus::Error),
            }
        });
        Self {
            commands,
            cancel: Some(cancel),
            thread: Some(thread),
            events: updates,
        }
    }

    pub fn command(&self, command: Command) -> bool {
        self.commands.try_send(command).is_ok()
    }
    pub fn is_finished(&self) -> bool {
        self.thread
            .as_ref()
            .is_none_or(|thread| thread.is_finished())
    }
}

impl Drop for NetworkWorker {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
        // Dropping the worker cancels all pending socket requests, releases the
        // linked-account credentials and ends its access to the cleartext store.
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn status(events: &mpsc::Sender<Event>, value: BackendStatus) {
    let _ = events.send(Event::Status(value));
}
fn changed(events: &mpsc::Sender<Event>) {
    let _ = events.send(Event::Changed);
}
enum WorkError {
    Network(MessagingError),
    Store,
}
impl From<MessagingError> for WorkError {
    fn from(error: MessagingError) -> Self {
        Self::Network(error)
    }
}
impl From<signal_live_messages::Error> for WorkError {
    fn from(_: signal_live_messages::Error) -> Self {
        Self::Store
    }
}
type WorkResult<T> = Result<T, WorkError>;

async fn run(
    account: LinkedAccount,
    store: SharedStore,
    mut commands: async_mpsc::Receiver<Command>,
    events: &mpsc::Sender<Event>,
) {
    let mut backoff = RETRY_MIN;
    loop {
        status(events, BackendStatus::Connecting);
        let connected =
            tokio::time::timeout(CONNECT_TIMEOUT, MessagingConnection::connect(&account)).await;
        let connection = match connected {
            Ok(Ok(connection)) => connection,
            Ok(Err(MessagingError::Rejected)) => {
                status(events, BackendStatus::Unavailable);
                // A revoked/invalid device must not loop against the service.
                if !wait_offline(&mut commands, events, None).await {
                    break;
                }
                continue;
            }
            _ => {
                status(events, BackendStatus::Offline);
                if !wait_offline(&mut commands, events, Some(backoff)).await {
                    break;
                }
                backoff = (backoff * 2).min(RETRY_MAX);
                continue;
            }
        };

        status(events, BackendStatus::Loading);
        if let Err(error) = initialize(&connection, &account, &store, events).await {
            connection.disconnect().await;
            if matches!(error, WorkError::Store) {
                status(events, BackendStatus::Error);
                break;
            }
            status(events, BackendStatus::Offline);
            if !wait_offline(&mut commands, events, Some(backoff)).await {
                break;
            }
            backoff = (backoff * 2).min(RETRY_MAX);
            continue;
        }
        backoff = RETRY_MIN;
        status(events, BackendStatus::Ready);
        let keep_running = online(&connection, &account, &store, &mut commands, events).await;
        connection.disconnect().await;
        if !keep_running {
            break;
        }
        status(events, BackendStatus::Offline);
        if !wait_offline(&mut commands, events, Some(backoff)).await {
            break;
        }
        backoff = (backoff * 2).min(RETRY_MAX);
    }
}

async fn wait_offline(
    commands: &mut async_mpsc::Receiver<Command>,
    events: &mpsc::Sender<Event>,
    interval: Option<Duration>,
) -> bool {
    let recheck = async {
        if let Some(interval) = interval {
            tokio::time::sleep(interval).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(recheck);
    loop {
        tokio::select! {
            _ = &mut recheck => return true,
            command = commands.recv() => match command {
                None => return false,
                Some(Command::Refresh) => return true,
                Some(Command::Wake) => {},
                Some(Command::Resolve(_)) => {
                    let _ = events.send(Event::Navigation(Err("Signal is offline. Try again when connected.".into())));
                }
            }
        }
    }
}

async fn online(
    connection: &MessagingConnection,
    account: &LinkedAccount,
    store: &SharedStore,
    commands: &mut async_mpsc::Receiver<Command>,
    events: &mpsc::Sender<Event>,
) -> bool {
    let mut has_work = true;
    loop {
        tokio::select! {
            received = connection.receive() => match received {
                Ok(MessagingEvent::Envelope(envelope)) => {
                    let outcome = {
                        let Ok(mut store) = store.lock() else { return false; };
                        let result = store.receive(envelope.bytes(), envelope.server_delivery_timestamp()).await;
                        match result {
                            Err(StoreError::Invalid | StoreError::Unsupported | StoreError::Decryption | StoreError::UntrustedIdentity) => {
                                // Retain the exact encrypted envelope for later retry.
                                // Untrusted identities never advance the ratchet.
                                store.quarantine_received(envelope.bytes(), envelope.server_delivery_timestamp())
                            }
                            other => other,
                        }
                    };
                    match outcome {
                        Ok(outcome) => {
                            // receive commits protocol state, deduplication and
                            // the encrypted history before the server is ACKed.
                            if envelope.ack().is_err() { return true; }
                            if matches!(outcome, ReceiveOutcome::Message(_)) {
                                let _ = events.send(Event::Received);
                            } else {
                                changed(events);
                            }
                            if matches!(outcome, ReceiveOutcome::ContactSync(_)) {
                                match download_contacts(connection, store).await {
                                    Ok(()) => changed(events),
                                    Err(WorkError::Store) => { status(events, BackendStatus::Error); return false; },
                                    Err(WorkError::Network(_)) => return true,
                                }
                            }
                            has_work = true;
                        }
                        Err(StoreError::Storage | StoreError::Vault | StoreError::Capacity | StoreError::CommitUncertain) => {
                            envelope.reject();
                            status(events, BackendStatus::Error);
                            return false;
                        }
                        Err(_) => {
                            // An undecryptable item remains on the server. Do
                            // not spin on a permanently blocked queue.
                            envelope.reject();
                            status(events, BackendStatus::Unavailable);
                            return false;
                        }
                    }
                }
                Ok(MessagingEvent::QueueEmpty) => {
                    let recovered_contacts = match retry_quarantined(store).await {
                        Ok(recovered) => recovered,
                        Err(_) => { status(events, BackendStatus::Error); return false; },
                    };
                    // A recovered envelope can create a new contact attachment
                    // job after the first download pass. Fetch it before idle;
                    // ordinary queue-empty signals needn't retry old CDN jobs.
                    if recovered_contacts {
                        match download_contacts(connection, store).await {
                            Ok(()) => {},
                            Err(WorkError::Store) => { status(events, BackendStatus::Error); return false; },
                            Err(WorkError::Network(_)) => return true,
                        }
                    }
                    changed(events);
                    has_work = true;
                },
                Ok(MessagingEvent::ServerTimestamp(_)) => {},
                Ok(MessagingEvent::Disconnected) | Err(_) => return true,
            },
            command = commands.recv() => match command {
                None => return false,
                Some(Command::Refresh) => {
                    match initialize(connection, account, store, events).await {
                        Ok(()) => {},
                        Err(WorkError::Store) => { status(events, BackendStatus::Error); return false; },
                        Err(WorkError::Network(_)) => return true,
                    }
                    status(events, BackendStatus::Ready);
                    has_work = true;
                }
                Some(Command::Wake) => has_work = true,
                Some(Command::Resolve(input)) => {
                    let resolved = connection.resolve_recipient(&input).await
                        .map_err(|error| error.user_message().to_owned())
                        .and_then(|target| {
                            if let Ok(mut store) = store.lock() { store.ensure_conversation(target, Some(&input)).map_err(|error| error.to_string()) }
                            else { Err("Protected message storage is unavailable".into()) }
                        });
                    let _ = events.send(Event::Navigation(resolved));
                    changed(events);
                }
            },
            _ = std::future::ready(()), if has_work => {
                match process_next_work(connection, account, store, events).await {
                    Ok(true) => changed(events),
                    Ok(false) => has_work = false,
                    Err(WorkError::Network(_)) => return true,
                    Err(WorkError::Store) => { status(events, BackendStatus::Error); return false; },
                }
            }
        }
    }
}

/// Drive one durable work item at a time, keeping direct/group sends, authenticated
/// outbound attachment upload, inbound downloads and group refresh on one engine.
async fn process_next_work(
    connection: &MessagingConnection,
    account: &LinkedAccount,
    store: &SharedStore,
    events: &mpsc::Sender<Event>,
) -> WorkResult<bool> {
    if send_next(connection, account, store, events).await? {
        return Ok(true);
    }
    if !crate::EXPERIMENTAL {
        return Ok(false);
    }
    if upload_next_attachment(connection, account, store, events).await? {
        return Ok(true);
    }
    if download_next_attachment(connection, store).await? {
        return Ok(true);
    }
    if create_next_group(connection, account, store, events).await? {
        return Ok(true);
    }
    refresh_next_group(connection, account, store, events).await
}

async fn initialize(
    connection: &MessagingConnection,
    account: &LinkedAccount,
    store: &SharedStore,
    events: &mpsc::Sender<Event>,
) -> WorkResult<()> {
    let counts = connection.pre_key_counts().await?;
    replenish_keys(
        connection,
        store,
        ServiceIdKind::Aci,
        counts.aci_ec_pre_key_count,
        counts.aci_kem_pre_key_count,
    )
    .await?;
    if account.pni().is_some() {
        replenish_keys(
            connection,
            store,
            ServiceIdKind::Pni,
            counts.pni_ec_pre_key_count,
            counts.pni_kem_pre_key_count,
        )
        .await?;
    }
    {
        let mut store = store.lock().map_err(|_| WorkError::Store)?;
        store.ensure_contact_sync(Timestamp::from_epoch_millis(now_ms()))?;
    }
    let _ = retry_quarantined(store).await?;
    download_contacts(connection, store).await?;
    changed(events);
    Ok(())
}

async fn retry_quarantined(store: &SharedStore) -> WorkResult<bool> {
    let mut store = store.lock().map_err(|_| WorkError::Store)?;
    let mut recovered_contacts = false;
    for id in store.quarantined_ids()? {
        match store.retry_quarantined(id).await {
            Ok(ReceiveOutcome::ContactSync(_)) => recovered_contacts = true,
            Ok(_)
            | Err(
                StoreError::Invalid
                | StoreError::Unsupported
                | StoreError::Decryption
                | StoreError::UntrustedIdentity,
            ) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(recovered_contacts)
}

async fn replenish_keys(
    connection: &MessagingConnection,
    store: &SharedStore,
    identity: ServiceIdKind,
    ec: u32,
    kem: u32,
) -> WorkResult<()> {
    if ec >= PREKEY_THRESHOLD && kem >= PREKEY_THRESHOLD {
        return Ok(());
    }
    let batch = {
        let mut store = store.lock().map_err(|_| WorkError::Store)?;
        let (ec_uploaded, kem_uploaded) = store.prekeys_uploaded(identity)?;
        if ec < PREKEY_THRESHOLD && ec_uploaded {
            store.request_prekey_replenishment(identity, PreKeyKind::Ec)?;
        }
        if kem < PREKEY_THRESHOLD && kem_uploaded {
            store.request_prekey_replenishment(identity, PreKeyKind::Kyber)?;
        }
        let mut batch = store.prepare_prekeys(identity, PREKEY_BATCH)?;
        if batch.ec_uncertain || batch.kyber_uncertain {
            // A previous request could have reached the service. Never
            // advertise the same one-time private key twice. Retain its local
            // decryption record and rotate only the deficient server key set.
            if batch.ec_uncertain {
                store.resolve_prekey_upload(identity, PreKeyKind::Ec, ec >= PREKEY_THRESHOLD)?;
            }
            if batch.kyber_uncertain {
                store.resolve_prekey_upload(
                    identity,
                    PreKeyKind::Kyber,
                    kem >= PREKEY_THRESHOLD,
                )?;
            }
            batch = store.prepare_prekeys(identity, PREKEY_BATCH)?;
        }
        batch
    };
    if ec < PREKEY_THRESHOLD && !batch.ec.is_empty() {
        store
            .lock()
            .map_err(|_| WorkError::Store)?
            .mark_prekeys_attempted(identity, PreKeyKind::Ec)?;
        connection.upload_one_time_ec(identity, &batch.ec).await?;
        store
            .lock()
            .map_err(|_| WorkError::Store)?
            .mark_prekeys_uploaded(identity, PreKeyKind::Ec)?;
    }
    if kem < PREKEY_THRESHOLD && !batch.kyber.is_empty() {
        store
            .lock()
            .map_err(|_| WorkError::Store)?
            .mark_prekeys_attempted(identity, PreKeyKind::Kyber)?;
        connection
            .upload_one_time_kyber(identity, &batch.kyber)
            .await?;
        store
            .lock()
            .map_err(|_| WorkError::Store)?
            .mark_prekeys_uploaded(identity, PreKeyKind::Kyber)?;
    }
    Ok(())
}

async fn download_contacts(
    connection: &MessagingConnection,
    store: &SharedStore,
) -> WorkResult<()> {
    let jobs = store.lock().map_err(|_| WorkError::Store)?.contact_jobs()?;
    for job in jobs {
        // Contact attachment delivery is independent of the chat socket. An
        // expired reference or unavailable CDN keeps this durable job pending
        // for Refresh without blocking incoming or outgoing text messages.
        if let Ok(encrypted) = connection
            .download_attachment(job.cdn_number, job.cdn_key.as_deref(), job.cdn_id)
            .await
        {
            let result = store
                .lock()
                .map_err(|_| WorkError::Store)?
                .apply_contact_blob(job.id, &encrypted);
            if matches!(
                result,
                Err(StoreError::Storage
                    | StoreError::Vault
                    | StoreError::Capacity
                    | StoreError::CommitUncertain)
            ) {
                return Err(WorkError::Store);
            }
        }
    }
    Ok(())
}

async fn upload_next_attachment(
    connection: &MessagingConnection,
    account: &LinkedAccount,
    store: &SharedStore,
    events: &mpsc::Sender<Event>,
) -> WorkResult<bool> {
    // The in-progress state is durable and is published before the network await.
    let Some(job) = store
        .lock()
        .map_err(|_| WorkError::Store)?
        .begin_media_upload()?
    else {
        return Ok(false);
    };
    changed(events);
    if let Some(group) = &job.group {
        // Refresh membership before allocating a CDN object. After upload ACK,
        // the same group service is used again by the normal deferred fanout.
        if let Err(error) = refresh_group(connection, account, store, group, events).await {
            store
                .lock()
                .map_err(|_| WorkError::Store)?
                .fail_media_upload(job.id)?;
            changed(events);
            return Err(error);
        }
        let mut protected = store.lock().map_err(|_| WorkError::Store)?;
        if !protected.group_media_upload_authorized(job.id)? {
            protected.fail_media_upload(job.id)?;
            return Ok(true);
        }
    }
    match connection.upload_attachment(&job.ciphertext).await {
        Ok(uploaded) => {
            store
                .lock()
                .map_err(|_| WorkError::Store)?
                .finish_media_upload(
                    job.id,
                    uploaded.cdn_number,
                    &uploaded.cdn_key,
                    Timestamp::from_epoch_millis(now_ms()),
                )?;
        }
        Err(_) => {
            // A CDN failure is not a recipient-send failure: no message was
            // submitted. Retain the protected ciphertext for explicit Retry.
            store
                .lock()
                .map_err(|_| WorkError::Store)?
                .fail_media_upload(job.id)?;
        }
    }
    Ok(true)
}

async fn download_next_attachment(
    connection: &MessagingConnection,
    store: &SharedStore,
) -> WorkResult<bool> {
    let job = store
        .lock()
        .map_err(|_| WorkError::Store)?
        .pending_attachment_jobs()?
        .into_iter()
        .next();
    let Some(job) = job else { return Ok(false) };
    // No protected store lock is held over CDN I/O. An explicit download or
    // automatic long-text job is already durable in the app's local state.
    let encrypted = connection
        .download_attachment(job.cdn_number, job.cdn_key.as_deref(), job.cdn_id)
        .await;
    let mut protected = store.lock().map_err(|_| WorkError::Store)?;
    match encrypted {
        Ok(bytes) => match protected.apply_attachment_blob(job.id, &bytes) {
            Ok(()) | Err(StoreError::State) => {}
            Err(
                StoreError::Invalid
                | StoreError::Decryption
                | StoreError::Unsupported
                | StoreError::Capacity,
            ) => protected.mark_attachment_failed(job.id)?,
            Err(error) => return Err(error.into()),
        },
        // A CDN error must not disconnect the live chat transport. The user
        // can retry this exact retained signed pointer from the message row.
        Err(_) => protected.mark_attachment_failed(job.id)?,
    }
    Ok(true)
}

async fn prekey_devices(
    connection: &MessagingConnection,
    target: ServiceId,
    specific: Option<DeviceId>,
    own_device: Option<DeviceId>,
) -> WorkResult<Vec<RecipientDevice>> {
    let response = connection.fetch_pre_keys(target, specific).await?;
    let recipients = response
        .pre_key_bundles
        .into_iter()
        .map(RecipientDevice::from_bundle)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(recipients
        .into_iter()
        .filter(|device| Some(device.device_id) != own_device)
        .collect())
}

async fn recipients_for(
    connection: &MessagingConnection,
    store: &SharedStore,
    job: &OutboxItem,
    account: &LinkedAccount,
) -> WorkResult<Vec<RecipientDevice>> {
    let own_device =
        if job.kind == QueueKind::Sync || job.target.service_id_string() == account.aci() {
            Some(DeviceId::try_from(account.device_id()).map_err(|_| WorkError::Store)?)
        } else {
            None
        };
    let devices = if job.device_ids.is_empty() && job.required_devices.is_empty() {
        store
            .lock()
            .map_err(|_| WorkError::Store)?
            .known_devices(job.target)?
    } else {
        job.device_ids.clone()
    };
    let mut known: Vec<RecipientDevice> = devices
        .into_iter()
        .filter(|device_id| Some(*device_id) != own_device)
        .map(|device_id| RecipientDevice {
            device_id,
            bundle: None,
        })
        .collect();
    for device in &job.required_devices {
        let fetched = prekey_devices(connection, job.target, Some(*device), own_device).await?;
        if fetched.len() != 1 || fetched[0].device_id != *device {
            return Err(MessagingError::InvalidPreKeys.into());
        }
        known.push(
            fetched
                .into_iter()
                .next()
                .expect("one validated prekey bundle"),
        );
    }
    if known.is_empty() {
        prekey_devices(connection, job.target, None, own_device).await
    } else {
        Ok(known)
    }
}

async fn send_next(
    connection: &MessagingConnection,
    account: &LinkedAccount,
    store: &SharedStore,
    events: &mpsc::Sender<Event>,
) -> WorkResult<bool> {
    let next = {
        let store = store.lock().map_err(|_| WorkError::Store)?;
        if crate::EXPERIMENTAL { store.next_queued()? } else { store.next_direct_queued()? }
    };
    let Some(job) = next else {
        return Ok(false);
    };
    if !authorize_group_send(connection, account, store, job.id, events).await? {
        store.lock().map_err(|_| WorkError::Store)?.mark_failed(job.id)?;
        return Ok(true);
    }
    let prepared = recipients_for(connection, store, &job, account).await;
    let mut recipients = match prepared {
        Ok(recipients) if !recipients.is_empty() => recipients,
        Ok(_)
        | Err(WorkError::Network(
            MessagingError::NotFound
            | MessagingError::InvalidInput
            | MessagingError::InvalidPreKeys,
        )) => {
            store
                .lock()
                .map_err(|_| WorkError::Store)?
                .mark_failed(job.id)?;
            return Ok(true);
        }
        Err(error) => return Err(error),
    };
    for _ in 0..3 {
        let encrypted = {
            let mut store = store.lock().map_err(|_| WorkError::Store)?;
            store.prepare_queued(job.id, &recipients).await
        };
        let encrypted = match encrypted {
            Ok(encrypted) => encrypted,
            Err(
                signal_live_messages::Error::UntrustedIdentity
                | signal_live_messages::Error::Invalid
                | signal_live_messages::Error::Decryption,
            ) => {
                store
                    .lock()
                    .map_err(|_| WorkError::Store)?
                    .mark_failed(job.id)?;
                return Ok(true);
            }
            Err(error) => return Err(error.into()),
        };
        let messages: Vec<DeviceMessage> = encrypted
            .into_iter()
            .map(|message| DeviceMessage {
                device_id: message.device_id,
                registration_id: message.registration_id,
                ciphertext: message.ciphertext,
            })
            .collect();
        // This transition must precede the first network await. A lock, focus
        // loss, cancellation or process exit can otherwise interrupt the send
        // after service acceptance and cause an automatic duplicate attempt.
        if !authorize_group_send(connection, account, store, job.id, events).await? {
            store.lock().map_err(|_| WorkError::Store)?.mark_failed(job.id)?;
            return Ok(true);
        }
        store
            .lock()
            .map_err(|_| WorkError::Store)?
            .mark_attempted(job.id)?;
        let result = if job.kind == QueueKind::Sync {
            connection
                .send_sync(job.timestamp, &messages, job.urgent)
                .await
        } else {
            connection
                .send_message(job.target, job.timestamp, &messages, job.urgent)
                .await
        };
        match result {
            Ok(()) => {
                // Commit the acknowledged send before processing the next job.
                store
                    .lock()
                    .map_err(|_| WorkError::Store)?
                    .mark_submitted(job.id)?;
                return Ok(true);
            }
            Err(MessagingError::MismatchedDevices {
                missing,
                extra,
                stale,
            }) => {
                // An explicit rejection permits adjusting the device list.
                // Preserve ciphertext addressed to unchanged devices.
                let item = {
                    let mut store = store.lock().map_err(|_| WorkError::Store)?;
                    store.reconcile_device_mismatch(job.id, &missing, &extra, &stale)?;
                    store.outbox_item(job.id)?
                };
                recipients = match recipients_for(connection, store, &item, account).await {
                    Ok(recipients) if !recipients.is_empty() => recipients,
                    Ok(_)
                    | Err(WorkError::Network(
                        MessagingError::NotFound
                        | MessagingError::InvalidInput
                        | MessagingError::InvalidPreKeys,
                    )) => break,
                    Err(error) => return Err(error),
                };
            }
            Err(
                MessagingError::Uncertain
                | MessagingError::Disconnected
                | MessagingError::Timeout
                | MessagingError::Network,
            ) => {
                // Once submission starts an absent response may mean the server
                // accepted the message. Keep the exact encrypted attempt and
                // wait for explicit retry or an authenticated receipt.
                return Ok(true);
            }
            Err(_) => break,
        }
    }
    store
        .lock()
        .map_err(|_| WorkError::Store)?
        .mark_failed(job.id)?;
    Ok(true)
}

/// One owner-selected durable group creation. A missing PUT response is never
/// permission to create another group; only verify the exact reserved group key.
async fn create_next_group(
    connection: &MessagingConnection,
    account: &LinkedAccount,
    store: &SharedStore,
    events: &mpsc::Sender<Event>,
) -> WorkResult<bool> {
    let next = store
        .lock()
        .map_err(|_| WorkError::Store)?
        .next_group_creation();
    let Some(mut job) = (match next {
        Ok(job) => job,
        Err(StoreError::Invalid) => {
            store
                .lock()
                .map_err(|_| WorkError::Store)?
                .discard_unattempted_group_creation()?;
            let _ = events.send(Event::GroupNavigation(Err(
                "A selected contact's profile key is no longer available.".into(),
            )));
            return Ok(true);
        }
        Err(error) => return Err(error.into()),
    }) else {
        return Ok(false);
    };
    if let Some(profiles) = job.profiles.take() {
        let members = profiles
            .into_iter()
            .map(|profile| GroupCreateMember {
                service_id: profile.service_id,
                profile_key: profile.profile_key,
            })
            .collect::<Vec<_>>();
        let prepared = match connection
            .prepare_group_creation(&job.master_key, account.pni(), &job.title, &members)
            .await
        {
            Ok(prepared) => prepared,
            Err(
                MessagingError::InvalidInput
                | MessagingError::Rejected
                | MessagingError::NotFound
                | MessagingError::Unsupported,
            ) => {
                store
                    .lock()
                    .map_err(|_| WorkError::Store)?
                    .discard_unattempted_group_creation()?;
                let _ = events.send(Event::GroupNavigation(Err(
                    "Group profile credentials could not be verified.".into(),
                )));
                return Ok(true);
            }
            Err(error) => return Err(error.into()),
        };
        store
            .lock()
            .map_err(|_| WorkError::Store)?
            .mark_group_creation_attempted(job.id)?;
        // Regardless of the PUT response, only the authenticated state GET
        // can commit the local group. The journal survives a cancellation here.
        let _ = connection.submit_group_creation(prepared).await;
    }
    let verified = match connection
        .fetch_group_state(&job.master_key, account.pni())
        .await
    {
        Ok(snapshot) if snapshot.creation_policy_matches && snapshot.group_id == job.id => {
            let state = GroupState {
                group_id: snapshot.group_id,
                title: snapshot.title.clone(),
                revision: snapshot.revision,
                members: snapshot
                    .members
                    .iter()
                    .map(|member| GroupMemberState {
                        service_id: member.service_id,
                        administrator: member.administrator,
                        joined_revision: member.joined_revision,
                    })
                    .collect(),
                announcements_only: snapshot.announcements_only,
                terminated: snapshot.terminated,
                disappearing_seconds: snapshot.disappearing_seconds,
            };
            store
                .lock()
                .map_err(|_| WorkError::Store)?
                .finish_group_creation(job.id, state)
        }
        Ok(_)
        | Err(MessagingError::NotFound | MessagingError::Unsupported | MessagingError::Rejected) => {
            Err(StoreError::Invalid)
        }
        Err(error) => return Err(error.into()),
    };
    match verified {
        Ok(conversation) => {
            let _ = events.send(Event::GroupNavigation(Ok(conversation)));
        }
        Err(StoreError::Invalid) => {
            store
                .lock()
                .map_err(|_| WorkError::Store)?
                .defer_group_creation_verification(job.id)?;
            let _ = events.send(Event::GroupNavigation(Err(
                "Group creation needs verification. Refresh to check it again.".into(),
            )));
        }
        Err(error) => return Err(error.into()),
    }
    Ok(true)
}

async fn refresh_group(
    connection: &MessagingConnection,
    account: &LinkedAccount,
    store: &SharedStore,
    job: &GroupFetchJob,
    events: &mpsc::Sender<Event>,
) -> WorkResult<()> {
    match connection.fetch_group_state(&job.master_key, account.pni()).await {
        Ok(snapshot) => {
            if snapshot.group_id != job.group_id {
                return Err(WorkError::Network(MessagingError::Rejected));
            }
            let state = GroupState {
                group_id: snapshot.group_id, title: snapshot.title.clone(), revision: snapshot.revision,
                members: snapshot.members.iter().map(|member| GroupMemberState {
                    service_id: member.service_id, administrator: member.administrator,
                    joined_revision: member.joined_revision,
                }).collect(),
                announcements_only: snapshot.announcements_only, terminated: snapshot.terminated,
                disappearing_seconds: snapshot.disappearing_seconds,
            };
            let incoming = store.lock().map_err(|_| WorkError::Store)?.apply_group_state(state)?;
            if incoming > 0 {
                let _ = events.send(Event::Received);
            }
        }
        Err(MessagingError::NotFound | MessagingError::Unsupported | MessagingError::Rejected) => {
            // No authenticated current membership means no send authority.
            store.lock().map_err(|_| WorkError::Store)?.revoke_group_state(&job.group_id)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

async fn refresh_next_group(
    connection: &MessagingConnection, account: &LinkedAccount, store: &SharedStore,
    events: &mpsc::Sender<Event>,
) -> WorkResult<bool> {
    let job = store.lock().map_err(|_| WorkError::Store)?.next_group_fetch()?;
    let Some(job) = job else { return Ok(false); };
    refresh_group(connection, account, store, &job, events).await?;
    Ok(true)
}

async fn authorize_group_send(
    connection: &MessagingConnection, account: &LinkedAccount, store: &SharedStore, id: u64,
    events: &mpsc::Sender<Event>,
) -> WorkResult<bool> {
    let job = store.lock().map_err(|_| WorkError::Store)?.group_send_fetch(id)?;
    let Some(job) = job else { return Ok(true); };
    refresh_group(connection, account, store, &job, events).await?;
    Ok(store.lock().map_err(|_| WorkError::Store)?.group_send_authorized(id)?)
}
