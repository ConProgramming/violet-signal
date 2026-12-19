// SPDX-License-Identifier: AGPL-3.0-only
//! Single-writer synthetic conversation. Each mutation commits both official
//! ratchet snapshots and the local message journal together.
use crate::device_store::{Device, Snapshot, parse_prekey, parse_ratchet};
use crate::vault::{LabResult, Vault};
use futures_executor::block_on;
use libsignal_protocol::{CiphertextMessage, CiphertextMessageType, DeviceId, ProtocolAddress};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_TEXT: usize = 256;
const MAX_MESSAGES: usize = 64;
const DOMAIN: &str = "signal-lab-local-chat-v1";
const ACTIVE: &str = "signal-lab.chat";
const STAGING: &str = "signal-lab.new";
const KEY: &str = "signal-lab.key";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Delivery {
    Pending,
    Sent,
    Delivered,
}
impl Delivery {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Sent => "Sent",
            Self::Delivered => "Delivered",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    id: u64,
    mine: bool,
    text: String,
    state: Delivery,
    reply_to: Option<u64>,
    prekey: bool,
    wire: Vec<u8>,
}
impl Drop for Record {
    fn drop(&mut self) {
        self.text.zeroize();
        self.wire.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct Journal {
    alice: Snapshot,
    bob: Snapshot,
    records: Vec<Record>,
    next_id: u64,
    blocked: bool,
}
#[derive(Clone, Debug)]
pub struct Message {
    pub id: u64,
    pub mine: bool,
    pub text: String,
    pub state: Delivery,
}
#[derive(Clone, Default, Debug)]
pub struct View {
    pub messages: Vec<Message>,
    pub sequence: u64,
    pub replay_verified: bool,
    pub unfinished: bool,
    pub blocked: bool,
}
impl View {
    fn from(journal: &Journal, sequence: u64, replay_verified: bool) -> Self {
        Self {
            messages: journal
                .records
                .iter()
                .map(|r| Message {
                    id: r.id,
                    mine: r.mine,
                    text: r.text.clone(),
                    state: r.state,
                })
                .collect(),
            sequence,
            replay_verified,
            blocked: journal.blocked,
            unfinished: journal
                .records
                .last()
                .is_some_and(|last| last.state != Delivery::Delivered || last.mine),
        }
    }
}

pub struct ChatStore {
    root: PathBuf,
    key: Zeroizing<[u8; 32]>,
}
fn io<T>(result: std::io::Result<T>) -> LabResult<T> {
    result.map_err(|e| e.to_string())
}
fn rng() -> LabResult<StdRng> {
    StdRng::try_from_os_rng().map_err(|e| e.to_string())
}
fn addresses() -> (ProtocolAddress, ProtocolAddress) {
    let device = DeviceId::new(1).expect("valid device");
    (
        ProtocolAddress::new("11111111-1111-4111-8111-111111111111".into(), device),
        ProtocolAddress::new("22222222-2222-4222-8222-222222222222".into(), device),
    )
}
fn decode(record: &Record) -> LabResult<CiphertextMessage> {
    if record.prekey {
        parse_prekey(&record.wire)
    } else {
        parse_ratchet(&record.wire)
    }
}
fn check_file(path: &Path) -> LabResult<()> {
    let meta = io(fs::symlink_metadata(path))?;
    let mode = meta.permissions().mode() & 0o777;
    if !meta.is_file()
        || (mode != 0o600
            && !(cfg!(target_os = "linux") && path.starts_with("/data") && mode == 0o644))
    {
        return Err("Unsafe synthetic chat file mode or type".into());
    }
    Ok(())
}
fn record(id: u64, mine: bool, text: String, reply_to: Option<u64>) -> Record {
    Record {
        id,
        mine,
        text,
        state: Delivery::Pending,
        reply_to,
        prekey: false,
        wire: Vec::new(),
    }
}

impl ChatStore {
    fn vault(&self) -> Vault<'_> {
        Vault::new(
            self.root.join(ACTIVE),
            self.root.join(STAGING),
            DOMAIN,
            &self.key,
        )
    }
    pub fn exists(root: &Path) -> bool {
        [KEY, ACTIVE, STAGING]
            .iter()
            .any(|name| root.join(name).exists())
    }
    pub fn create(root: &Path) -> LabResult<Self> {
        if Self::exists(root) {
            return Err("Existing synthetic chat is not overwritten".into());
        }
        let mut rng = rng()?;
        let mut key = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *key);
        let key_path = root.join(KEY);
        let mut file = io(OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path))?;
        io(file.write_all(&*key))?;
        io(file.sync_all())?;
        check_file(&key_path)?;
        io(File::open(root).and_then(|file| file.sync_all()))?;
        let store = Self {
            root: root.to_path_buf(),
            key,
        };
        let initial = block_on(async {
            let (a, b) = addresses();
            let mut alice = Device::new(a.clone(), b.clone(), 1, &mut rng)?;
            let mut bob = Device::new(b, a, 2, &mut rng)?;
            let bundle = bob.issue_prekeys(&mut rng).await?;
            alice.start(&bundle, &mut rng).await?;
            Ok::<_, String>(Journal {
                alice: alice.snapshot().await?,
                bob: bob.snapshot().await?,
                records: Vec::new(),
                next_id: 1,
                blocked: false,
            })
        })?;
        store.commit(0, &initial, &mut rng)?;
        Ok(store)
    }
    pub fn open(root: &Path) -> LabResult<Self> {
        let path = root.join(KEY);
        check_file(&path)?;
        let file = io(File::open(path))?;
        let mut bytes = Zeroizing::new(Vec::new());
        io(file.take(33).read_to_end(&mut *bytes))?;
        let key = Zeroizing::new(
            <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "Invalid synthetic chat key")?,
        );
        let store = Self {
            root: root.to_path_buf(),
            key,
        };
        store.load()?;
        Ok(store)
    }
    fn load(&self) -> LabResult<(u64, Journal)> {
        let vault = self.vault();
        check_file(&vault.active)?;
        vault
            .load()?
            .ok_or_else(|| "Missing committed synthetic chat".into())
    }
    fn commit(&self, sequence: u64, journal: &Journal, rng: &mut StdRng) -> LabResult<u64> {
        let vault = self.vault();
        for path in [&vault.active, &vault.staging] {
            if path.exists() {
                check_file(path)?;
            }
        }
        let next = vault.commit(sequence, journal, rng)?;
        check_file(&vault.active)?;
        Ok(next)
    }
    pub fn view(&self) -> LabResult<View> {
        let (seq, journal) = self.load()?;
        let replay = block_on(verify_replay(&journal))?;
        Ok(View::from(&journal, seq, replay))
    }
    pub fn queue(&self, text: &str) -> LabResult<View> {
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_TEXT {
            return Err("Enter up to 256 bytes of text".into());
        }
        let (seq, mut journal) = self.load()?;
        if journal.blocked || View::from(&journal, seq, false).unfinished {
            return Err("Previous exchange is still pending".into());
        }
        if journal.records.len() + 2 > MAX_MESSAGES {
            return Err("Local history is full (64 messages)".into());
        }
        journal
            .records
            .push(record(journal.next_id, true, text.to_string(), None));
        journal.next_id += 1;
        let next = self.commit(seq, &journal, &mut rng()?)?;
        Ok(View::from(
            &journal,
            next,
            journal
                .records
                .iter()
                .any(|r| r.state == Delivery::Delivered),
        ))
    }
    /// Advance exactly one durable boundary. Retries of Sent records reuse the
    /// exact recorded ciphertext and never advance the sender a second time.
    pub fn advance(&self) -> LabResult<View> {
        let (seq, mut journal) = self.load()?;
        if journal.blocked {
            return Err("Delivery is paused for retry".into());
        }
        let Some(last) = journal.records.last() else {
            return Ok(View::from(&journal, seq, false));
        };
        let mut rng = rng()?;
        if last.state == Delivery::Delivered {
            if !last.mine {
                return Ok(View::from(
                    &journal,
                    seq,
                    block_on(verify_replay(&journal))?,
                ));
            }
            let reply = last.id;
            journal.records.push(record(
                journal.next_id,
                false,
                "Received and verified locally.".into(),
                Some(reply),
            ));
            journal.next_id += 1;
        } else {
            journal = block_on(advance_crypto(journal, &mut rng))?;
        }
        let replay = block_on(verify_replay(&journal))?;
        let next = self.commit(seq, &journal, &mut rng)?;
        Ok(View::from(&journal, next, replay))
    }
    /// Retain the exact pending or sent phase while recording a user-visible
    /// error. If storage itself is unavailable the caller reports that in RAM.
    pub fn mark_error(&self) -> LabResult<View> {
        self.set_blocked(true)
    }
    pub fn retry(&self) -> LabResult<View> {
        self.set_blocked(false)
    }
    fn set_blocked(&self, blocked: bool) -> LabResult<View> {
        let (sequence, mut journal) = self.load()?;
        let current = View::from(&journal, sequence, false);
        if !current.unfinished || journal.blocked == blocked {
            return self.view();
        }
        journal.blocked = blocked;
        let replay = block_on(verify_replay(&journal))?;
        let next = self.commit(sequence, &journal, &mut rng()?)?;
        Ok(View::from(&journal, next, replay))
    }
    /// Discard only this fixture's data. Key goes first so partial removal
    /// cannot expose an old journal with its key through a new local link.
    pub fn clear(root: &Path) -> LabResult<()> {
        for name in [KEY, STAGING, ACTIVE] {
            match fs::remove_file(root.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        io(File::open(root).and_then(|file| file.sync_all()))
    }
}

async fn advance_crypto(journal: Journal, rng: &mut StdRng) -> LabResult<Journal> {
    let Journal {
        alice,
        bob,
        mut records,
        next_id,
        blocked,
    } = journal;
    let (a, b) = addresses();
    let mut alice = Device::reopen(a.clone(), b.clone(), alice).await?;
    let mut bob = Device::reopen(b, a, bob).await?;
    let last = records.last_mut().ok_or("Missing message")?;
    let (sender, recipient) = if last.mine {
        (&mut alice, &mut bob)
    } else {
        (&mut bob, &mut alice)
    };
    match last.state {
        Delivery::Pending => {
            let cipher = sender.encrypt(last.text.as_bytes(), rng).await?;
            last.prekey = cipher.message_type() == CiphertextMessageType::PreKey;
            last.wire = cipher.serialize().to_vec();
            last.state = Delivery::Sent;
        }
        Delivery::Sent => {
            let decoded = recipient.decrypt(&decode(last)?, rng).await?;
            if decoded != last.text.as_bytes()
                || sender.version().await? != 4
                || recipient.version().await? != 4
            {
                return Err("Local decrypted message or v4 session mismatch".into());
            }
            if last.prekey && !recipient.one_time_keys_consumed().await {
                return Err("One-time prekeys not consumed".into());
            }
            last.state = Delivery::Delivered;
            // Retain one delivered wire per direction for independent replay checks.
            let latest_id = last.id;
            let latest_mine = last.mine;
            for r in &mut records {
                if r.id != latest_id && r.mine == latest_mine && r.state == Delivery::Delivered {
                    r.wire.zeroize();
                    r.wire.clear();
                }
            }
        }
        Delivery::Delivered => return Err("Unexpected delivered crypto mutation".into()),
    }
    Ok(Journal {
        alice: alice.snapshot().await?,
        bob: bob.snapshot().await?,
        records,
        next_id,
        blocked,
    })
}

async fn verify_replay(journal: &Journal) -> LabResult<bool> {
    // Reconstitute independent official stores from the serialized authenticated
    // snapshots. A failed replay cannot mutate the live transaction.
    let bytes = Zeroizing::new(bincode::serialize(journal).map_err(|e| e.to_string())?);
    let checked: Journal = bincode::deserialize(&bytes).map_err(|e| e.to_string())?;
    let Journal {
        alice,
        bob,
        records,
        ..
    } = checked;
    let (a, b) = addresses();
    let mut alice = Device::reopen(a.clone(), b.clone(), alice).await?;
    let mut bob = Device::reopen(b, a, bob).await?;
    let mut verified = false;
    let mut rng = rng()?;
    for record in records
        .iter()
        .filter(|r| r.state == Delivery::Delivered && !r.wire.is_empty())
    {
        let recipient = if record.mine { &mut bob } else { &mut alice };
        if recipient.decrypt(&decode(record)?, &mut rng).await.is_ok() {
            return Err("Committed ciphertext replay was accepted".into());
        }
        verified = true;
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transaction_restart_and_replay() {
        let root = std::env::temp_dir().join(format!("signal-chat-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let store = ChatStore::create(&root).unwrap();
        assert_eq!(store.view().unwrap().sequence, 1);
        let view = store.queue("hello chat").unwrap();
        assert_eq!(view.messages[0].state, Delivery::Pending);
        drop(store);
        let store = ChatStore::open(&root).unwrap();
        assert_eq!(store.advance().unwrap().messages[0].state, Delivery::Sent);
        drop(store);
        let store = ChatStore::open(&root).unwrap();
        let (_, before) = store.load().unwrap();
        let first_wire = before.records[0].wire.clone();
        assert!(store.mark_error().unwrap().blocked);
        drop(store);
        let store = ChatStore::open(&root).unwrap();
        assert!(store.view().unwrap().blocked && store.advance().is_err());
        assert_eq!(store.retry().unwrap().messages[0].state, Delivery::Sent);
        assert_eq!(
            store.advance().unwrap().messages[0].state,
            Delivery::Delivered
        );
        assert_eq!(store.load().unwrap().1.records[0].wire, first_wire);
        assert!(store.advance().unwrap().unfinished); // Bob pending reply
        assert_eq!(store.advance().unwrap().messages[1].state, Delivery::Sent);
        drop(store);
        let store = ChatStore::open(&root).unwrap();
        let view = store.advance().unwrap();
        assert!(!view.unfinished && view.replay_verified);
        assert_eq!(view.messages[0].id, 1);
        assert_eq!(view.messages[1].id, 2);
        assert_eq!(view.messages[0].text, "hello chat");
        assert_eq!(view.messages[1].state, Delivery::Delivered);
        assert_eq!(store.advance().unwrap().sequence, view.sequence);
        store.queue("next").unwrap();
        for _ in 0..5 {
            store.advance().unwrap();
        }
        let view = store.view().unwrap();
        assert_eq!(view.messages.len(), 4);
        assert!(view.replay_verified);
        let encoded = fs::read(root.join(ACTIVE)).unwrap();
        assert!(!encoded.windows(10).any(|w| w == b"hello chat"));
        ChatStore::clear(&root).unwrap();
        assert!(ChatStore::open(&root).is_err());
        fs::remove_dir(root).unwrap();
    }
}
