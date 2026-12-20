//! Adapter for the existing official-libsignal local encrypted ChatStore.
//! Own app directory keeps this demo separate from Signal Lab and real accounts.
use crate::{chat, model::*};
use std::{
    path::Path,
    time::{Duration, Instant},
};

pub struct EncryptedLabEngine {
    store: chat::ChatStore,
    current: chat::View,
    due: Option<Instant>,
}
const STEP: Duration = Duration::from_millis(180);
impl EncryptedLabEngine {
    pub fn open(root: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
        let store = if chat::ChatStore::exists(root) {
            chat::ChatStore::open(root)?
        } else {
            chat::ChatStore::create(root)?
        };
        let current = store.view()?;
        let mut result = Self {
            store,
            current,
            due: None,
        };
        result.schedule();
        Ok(result)
    }
    fn schedule(&mut self) {
        self.due =
            (self.current.unfinished && !self.current.blocked).then(|| Instant::now() + STEP);
    }
    fn check(&self, id: u64) -> Result<(), String> {
        if id == 1 {
            Ok(())
        } else {
            Err("Conversation unavailable".into())
        }
    }
}
impl ChatEngine for EncryptedLabEngine {
    fn snapshot(&self) -> Snapshot {
        let messages = self
            .current
            .messages
            .iter()
            .map(|m| {
                let delivery = if m.mine
                    && self.current.blocked
                    && matches!(m.state, chat::Delivery::Pending | chat::Delivery::Sent)
                {
                    Delivery::Paused
                } else {
                    match m.state {
                        chat::Delivery::Pending => Delivery::Pending,
                        chat::Delivery::Sent => Delivery::Sent,
                        chat::Delivery::Delivered => Delivery::Delivered,
                    }
                };
                Message {
                    id: m.id,
                    mine: m.mine,
                    sender: None,
                    text: m.text.clone(),
                    timestamp: String::new(),
                    delivery,
                }
            })
            .collect();
        Snapshot {
            source: "Encrypted local lab".into(),
            can_create_conversation: false,
            conversations: vec![Conversation {
                id: 1,
                name: "Bob".into(),
                group: false,
                messages,
                unread: 0,
                can_send: !self.current.unfinished && !self.current.blocked,
                can_pause: self.current.unfinished && !self.current.blocked,
                can_retry: self.current.unfinished && self.current.blocked,
            }],
        }
    }
    fn dispatch(&mut self, intent: &Intent) -> Result<Outcome, String> {
        let next = match intent {
            Intent::OpenOrCreate { .. }
            | Intent::OpenContact { .. }
            | Intent::CreateGroup { .. } => {
                return Err("The encrypted local lab has one peer".into());
            }
            Intent::Refresh => self.store.view(),
            Intent::DownloadAttachment { .. }
            | Intent::DiscardUpload { .. }
            | Intent::OpenAttachment { .. }
            | Intent::CloseAttachment
            | Intent::AttachImported { .. }
            | Intent::RemoveImported { .. }
            | Intent::SendAttachment { .. } => {
                return Err("The local lab has no attachments".into());
            }
            Intent::MarkRead { conversation } => {
                self.check(*conversation)?;
                return Ok(Outcome::Updated);
            }
            Intent::Send { conversation, text } => {
                self.check(*conversation)?;
                self.store.queue(text)
            }
            Intent::Pause { conversation } => {
                self.check(*conversation)?;
                self.store.mark_error()
            }
            Intent::Retry { conversation } => {
                self.check(*conversation)?;
                self.store.retry()
            }
        };
        match next {
            Ok(view) => {
                self.current = view;
                self.schedule();
                Ok(Outcome::Updated)
            }
            Err(error) => {
                // A committed rename followed by a sync failure is possible.
                // Reopen the authenticated journal and only accept confirmed
                // newly queued messages as a successful send.
                if let Ok(recovered) = self.store.view() {
                    let queued = matches!(intent, Intent::Send { .. })
                        && recovered.sequence != self.current.sequence;
                    self.current = recovered;
                    self.schedule();
                    if queued {
                        return Ok(Outcome::Updated);
                    }
                }
                Err(error)
            }
        }
    }
    fn poll(&mut self) -> bool {
        if !self.due.is_some_and(|at| Instant::now() >= at) {
            return false;
        }
        self.due = None;
        match self.store.advance() {
            Ok(view) => {
                self.current = view;
                self.schedule();
            }
            Err(_) => {
                if let Ok(view) = self.store.mark_error() {
                    self.current = view;
                }
            }
        }
        true
    }
    fn next_wake(&self) -> Option<Duration> {
        self.due
            .map(|at| at.saturating_duration_since(Instant::now()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_chat_reopens_and_delivers() {
        let root = std::env::temp_dir().join(format!(
            "signal-runechat-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut engine = EncryptedLabEngine::open(&root).unwrap();
        let message = "Rune adapter roundtrip";
        engine
            .dispatch(&Intent::Send {
                conversation: 1,
                text: message.into(),
            })
            .unwrap();
        engine.dispatch(&Intent::Pause { conversation: 1 }).unwrap();
        drop(engine);
        let mut engine = EncryptedLabEngine::open(&root).unwrap();
        assert!(engine.snapshot().conversations[0].can_retry);
        engine.dispatch(&Intent::Retry { conversation: 1 }).unwrap();
        for _ in 0..10 {
            let Some(wait) = engine.next_wake() else {
                break;
            };
            std::thread::sleep(wait + Duration::from_millis(4));
            engine.poll();
        }
        let snapshot = engine.snapshot();
        let records = &snapshot.conversations[0].messages;
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].text, message);
        assert_eq!(records[0].delivery, Delivery::Delivered);
        assert_eq!(records[1].delivery, Delivery::Delivered);
        assert!(snapshot.conversations[0].can_send);
        drop(engine);
        let restored = EncryptedLabEngine::open(&root).unwrap().snapshot();
        assert_eq!(restored, snapshot);
        std::fs::remove_dir_all(root).unwrap();
    }
    use std::time::{SystemTime, UNIX_EPOCH};
}
