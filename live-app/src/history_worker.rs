// SPDX-License-Identifier: AGPL-3.0-only
//! Foreground history setup, isolated from the live Signal protocol worker.
use crate::account_store::{AccountStore, Record, Status};
use libsignal_protocol::{Aci, ServiceId};
use signal_history_transfer::{
    Error as RestoreError,
    history_store::{HistoryStore, MAX_QUERY_ROWS},
    restore::{RestoreOutcome, RestoreProgress, restore_linked},
    spool::ArchiveSpool,
};
use signal_live_link::LinkedAccount;
use signal_live_messages::{ConversationView, Delivery, MessageStore, MessageView};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

const DIRECTORY: &str = "/data";
const PREFIX: &str = "signal.restored";
const MAX_LABELS: usize = 20_000;
const VISIBLE_ROWS: usize = 250;
pub(crate) type Labels = HashMap<ServiceId, Zeroizing<String>>;

pub struct HistoryFailure {
    pub message: &'static str,
    pub restart: bool,
}
impl From<RestoreError> for HistoryFailure {
    fn from(error: RestoreError) -> Self {
        let (message, restart) = match error {
            RestoreError::Authentication => (
                "History authentication failed. Restart the download to retry.",
                true,
            ),
            RestoreError::RangeMismatch => (
                "The archive download could not resume. Restart the download.",
                true,
            ),
            RestoreError::Capacity => (
                "The history archive exceeds this device's current restore limits.",
                false,
            ),
            RestoreError::RateLimited => {
                ("Signal requested a waiting period. Try again later.", false)
            }
            RestoreError::Cancelled => {
                ("History restore paused. Your progress is protected.", false)
            }
            RestoreError::Unsupported => {
                ("This history archive version is not supported yet.", false)
            }
            RestoreError::InvalidArchive => (
                "Signal returned an invalid or unsupported history archive.",
                false,
            ),
            RestoreError::Storage => (
                "Could not commit protected history. Unlock and retry.",
                false,
            ),
            RestoreError::Incomplete | RestoreError::Network => (
                "Could not finish history transfer. Your download can resume.",
                false,
            ),
        };
        Self { message, restart }
    }
}
fn local_failure() -> HistoryFailure {
    HistoryFailure {
        message: "Could not open protected history storage.",
        restart: false,
    }
}

fn load() -> Result<(AccountStore, Record, LinkedAccount), String> {
    let store = AccountStore::open()?;
    let record = store
        .load()?
        .filter(|record| record.status() == Status::Linked)
        .ok_or("Missing linked account")?;
    let account = LinkedAccount::decode(record.bytes()).map_err(|_| "Invalid linked account")?;
    Ok((store, record, account))
}
fn aci(account: &LinkedAccount) -> Result<Aci, String> {
    Aci::parse_from_service_id_string(account.aci()).ok_or_else(|| "Invalid linked account".into())
}
fn spool_exists() -> Result<bool, String> {
    Path::new(DIRECTORY)
        .join(format!("{PREFIX}.archive.index"))
        .try_exists()
        .map_err(|_| "History storage unavailable".into())
}
fn history_exists() -> Result<bool, String> {
    Path::new(DIRECTORY)
        .join(format!("{PREFIX}.history.index"))
        .try_exists()
        .map_err(|_| "History storage unavailable".into())
}

/// Gate the live connection until initial restore has a completed/explicitly
/// skipped checkpoint. Older linked devices did not negotiate a history key.
pub fn pending() -> Result<bool, String> {
    let (store, _, account) = load()?;
    if account.ephemeral_backup_key().is_none() {
        return Ok(false);
    }
    if !spool_exists()? {
        return Ok(true);
    }
    let key = store.history_storage_key()?;
    let spool = ArchiveSpool::open(Path::new(DIRECTORY), PREFIX, aci(&account)?, &key)
        .map_err(|_| "History storage unavailable")?;
    let progress = spool.progress();
    Ok(!progress.imported && !progress.skipped)
}

/// Reopen only a completed history. An interrupted/abandoned partial index is
/// never exposed as if its contents were a finished restore.
pub fn open_completed_history(account: &LinkedAccount) -> Result<Option<HistoryStore>, String> {
    if !spool_exists()? {
        return Ok(None);
    }
    let store = AccountStore::open()?;
    let key = store.history_storage_key()?;
    let owner = aci(account)?;
    let spool = ArchiveSpool::open(Path::new(DIRECTORY), PREFIX, owner, &key)
        .map_err(|_| "Could not open history checkpoint")?;
    if !spool.progress().imported {
        return Ok(None);
    }
    let history = HistoryStore::open(Path::new(DIRECTORY), PREFIX, owner, &key)
        .map_err(|_| "Could not open restored history")?;
    if !history
        .import_progress()
        .is_some_and(|value| value.finished)
    {
        return Err("Restored history checkpoint is incomplete".into());
    }
    Ok(Some(history))
}

pub fn prepare_history_conversations(
    history: &HistoryStore,
    messages: &mut MessageStore,
    labels: Option<&Labels>,
) -> Result<(), String> {
    let mut existing: HashSet<ServiceId> = messages
        .conversations()
        .map_err(|error| error.to_string())?
        .into_iter()
        .map(|value| value.target)
        .collect();
    let mut after = None;
    loop {
        let peers = history
            .peer_page(after, MAX_QUERY_ROWS)
            .map_err(|error| error.to_string())?;
        if peers.is_empty() {
            break;
        }
        let entries: Vec<_> = peers
            .iter()
            .filter(|peer| existing.insert(peer.peer))
            .map(|peer| {
                (
                    peer.peer,
                    labels
                        .and_then(|labels| labels.get(&peer.peer))
                        .map(|label| label.as_str()),
                )
            })
            .collect();
        if !entries.is_empty() {
            messages
                .ensure_history_conversations(&entries)
                .map_err(|error| error.to_string())?;
        }
        after = peers.last().map(|peer| peer.peer);
    }
    Ok(())
}

fn historical_id(peer: ServiceId, author: ServiceId, timestamp: u64) -> u64 {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(b"violet signal historical message id v1");
    context.update(&peer.service_id_fixed_width_binary());
    context.update(&author.service_id_fixed_width_binary());
    context.update(&timestamp.to_le_bytes());
    u64::from_le_bytes(context.finish().as_ref()[..8].try_into().unwrap()) | (1 << 63)
}

/// Merge bounded read-only historical rows alongside the live projection.
/// The authoritative live message (including a deletion/edit) wins an overlap.
pub fn merge_history(
    history: Option<&HistoryStore>,
    conversations: &mut Vec<ConversationView>,
    focused: Option<u64>,
) -> Result<(), String> {
    let Some(history) = history else {
        return Ok(());
    };
    let previews: HashSet<ServiceId> = history
        .recent_peers(MAX_QUERY_ROWS)
        .map_err(|error| error.to_string())?
        .into_iter()
        .map(|peer| peer.peer)
        .collect();
    let mut bytes_left = 2 * 1024 * 1024usize;
    // Allocate the bounded focused window first. Inbox previews consume only
    // the remaining shared history budget.
    let mut order: Vec<usize> = (0..conversations.len()).collect();
    order.sort_by_key(|index| conversations[*index].id != focused.unwrap_or(u64::MAX));
    for index in order {
        let conversation = &mut conversations[index];
        let active = Some(conversation.id) == focused;
        if bytes_left == 0 || (!active && !previews.contains(&conversation.target)) {
            continue;
        }
        // Existing live messages may have been edited or deleted. Do not
        // resurrect the older archive body at the same sent-time identity.
        let mut identities: HashSet<(u64, bool)> = conversation
            .messages
            .iter()
            .map(|row| (row.timestamp, row.mine))
            .collect();
        let mut ids: HashSet<u64> = conversation.messages.iter().map(|row| row.id).collect();
        let mut rows = history
            .recent(
                conversation.target,
                None,
                if active { MAX_QUERY_ROWS } else { 1 },
            )
            .map_err(|error| error.to_string())?;
        if active && let Some(cursor) = rows.last().map(|row| row.cursor()) {
            let remaining = (VISIBLE_ROWS - rows.len()).min(MAX_QUERY_ROWS);
            if remaining > 0 {
                rows.extend(
                    history
                        .recent(conversation.target, Some(cursor), remaining)
                        .map_err(|error| error.to_string())?,
                );
            }
        }
        for row in rows {
            if !identities.insert((row.timestamp_ms(), row.outgoing())) {
                continue;
            }
            if row.body().len() > bytes_left {
                continue;
            }
            bytes_left -= row.body().len();
            let id = historical_id(row.peer(), row.author(), row.timestamp_ms());
            if !ids.insert(id) {
                return Err("Historical message ID collision".into());
            }
            conversation.messages.push(MessageView {
                id,
                mine: row.outgoing(),
                sender_label: None,
                text: row.body().to_owned(),
                timestamp: row.timestamp_ms(),
                delivery: if row.read() {
                    Delivery::Read
                } else if row.outgoing() {
                    Delivery::Submitted
                } else {
                    Delivery::Delivered
                },
                deleted: false,
            });
        }
        conversation
            .messages
            .sort_by_key(|row| (row.timestamp, row.id));
        if conversation.messages.len() > VISIBLE_ROWS {
            conversation
                .messages
                .drain(..conversation.messages.len() - VISIBLE_ROWS);
        }
    }
    conversations.sort_by_key(|conversation| {
        std::cmp::Reverse(conversation.messages.last().map_or(0, |row| row.timestamp))
    });
    Ok(())
}

pub async fn run(
    restart: bool,
    cancelled: &AtomicBool,
    progress: impl FnMut(RestoreProgress),
) -> Result<RestoreOutcome, HistoryFailure> {
    let (account_store, record, mut account) = load().map_err(|_| local_failure())?;
    let owner = aci(&account).map_err(|_| local_failure())?;
    if account.ephemeral_backup_key().is_none() {
        return Ok(RestoreOutcome::NoKey);
    }
    let key = account_store
        .history_storage_key()
        .map_err(|_| local_failure())?;
    let mut spool = ArchiveSpool::open(Path::new(DIRECTORY), PREFIX, owner, &key)?;
    if restart && spool.has_pointer() {
        spool.restart_download()?;
    }
    let mut history = if history_exists().map_err(|_| local_failure())? {
        HistoryStore::open(Path::new(DIRECTORY), PREFIX, owner, &key)
    } else {
        HistoryStore::create(Path::new(DIRECTORY), PREFIX, owner, &key)
    }
    .map_err(|_| local_failure())?;
    let mut names = Labels::new();
    let outcome = restore_linked(
        &account,
        &mut spool,
        &mut history,
        &|| cancelled.load(Ordering::Relaxed),
        progress,
        |contact| {
            if cancelled.load(Ordering::Relaxed) {
                return Err(RestoreError::Cancelled);
            }
            let label = contact.name.as_str();
            if !contact.blocked
                && !label.is_empty()
                && label.len() <= 1024
                && !label.chars().any(char::is_control)
                && names.len() < MAX_LABELS
            {
                names.insert(contact.service_id, contact.name);
            }
            Ok(())
        },
    )
    .await?;
    match outcome {
        RestoreOutcome::Restored { .. } => {
            let mut messages = MessageStore::open(&account).map_err(|_| local_failure())?;
            prepare_history_conversations(&history, &mut messages, Some(&names))
                .map_err(|_| local_failure())?;
        }
        RestoreOutcome::Skipped => {
            // Primary explicitly declined to upload. Clear the now-unneeded
            // ephemeral key only after the skipped checkpoint is durable.
            account.clear_ephemeral_backup_key();
            let updated = account.encode().map_err(|_| local_failure())?;
            account_store
                .replace_linked(record.bytes(), &updated)
                .map_err(|_| local_failure())?;
        }
        _ => {}
    }
    Ok(outcome)
}

/// Owner elects to continue without restoring now. Retain the encrypted key
/// and already downloaded ciphertext; no historical message files are erased.
pub fn skip() -> Result<(), HistoryFailure> {
    let (store, _, account) = load().map_err(|_| local_failure())?;
    let key = store.history_storage_key().map_err(|_| local_failure())?;
    let mut spool = ArchiveSpool::open(
        Path::new(DIRECTORY),
        PREFIX,
        aci(&account).map_err(|_| local_failure())?,
        &key,
    )?;
    spool.mark_skipped()?;
    Ok(())
}
