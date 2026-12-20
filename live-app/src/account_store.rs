// SPDX-License-Identifier: AGPL-3.0-only
//! Persistent linked-device registration state. The only on-disk key material
//! outside the authenticated account snapshot is the OS-wrapped data key.
use crate::vault::Vault;
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use violet::credential_vault;
use zeroize::{Zeroize, Zeroizing};

const SLOT: &str = "signal-account";
const DOMAIN: &str = "violet signal linked account v1";
const ROOT: &str = "/data";
const WRAPPER_BYTES: usize = credential_vault::SEALED_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Empty,
    Pending,
    Linked,
}

#[derive(Serialize, Deserialize)]
pub enum Record {
    Pending(Vec<u8>),
    Linked(Vec<u8>),
}

impl Record {
    pub fn status(&self) -> Status {
        match self {
            Self::Pending(_) => Status::Pending,
            Self::Linked(_) => Status::Linked,
        }
    }
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Pending(bytes) | Self::Linked(bytes) => bytes,
        }
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        match self {
            Self::Pending(bytes) | Self::Linked(bytes) => bytes.zeroize(),
        }
    }
}

struct Paths {
    wrapper: PathBuf,
    wrapper_stage: PathBuf,
    record: PathBuf,
    record_stage: PathBuf,
}

impl Paths {
    fn at(root: &Path) -> Self {
        Self {
            wrapper: root.join("signal.account-key"),
            wrapper_stage: root.join("signal.account-key.new"),
            record: root.join("signal.account"),
            record_stage: root.join("signal.account.new"),
        }
    }

    fn record_exists(&self) -> io::Result<bool> {
        Ok(self.record.try_exists()? || self.record_stage.try_exists()?)
    }

    // Preserve a volume with a lost account record and a surviving encrypted
    // message journal or history import. It cannot safely start a new link.
    fn orphaned_store_exists(&self) -> io::Result<bool> {
        if self.record_exists()? {
            return Ok(false);
        }
        let root = self.record.parent().expect("account directory");
        for name in [
            "signal.messages",
            "signal.messages.new",
            "signal.restored.archive.index",
            "signal.restored.archive.index.new",
            "signal.restored.history.index",
            "signal.restored.history.index.new",
        ] {
            if root.join(name).try_exists()? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn protected_data_exists(&self) -> io::Result<bool> {
        Ok(self.record_exists()? || self.orphaned_store_exists()?)
    }
}

fn read_wrapper(path: &Path) -> io::Result<Option<[u8; WRAPPER_BYTES]>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take((WRAPPER_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    let wrapper = bytes
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Malformed wrapped key"))?;
    Ok(Some(wrapper))
}

fn install_wrapper(paths: &Paths, wrapper: &[u8; WRAPPER_BYTES]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&paths.wrapper_stage)?;
    file.write_all(wrapper)?;
    file.sync_all()?;
    fs::rename(&paths.wrapper_stage, &paths.wrapper)?;
    File::open(paths.wrapper.parent().expect("account directory"))?.sync_all()
}

pub struct AccountStore {
    paths: Paths,
    key: Zeroizing<[u8; 32]>,
}

impl AccountStore {
    /// Must be called in the foreground. Every operation gets a fresh, scoped
    /// key from the trusted OS and releases it before returning to the UI.
    pub fn open() -> Result<Self, String> {
        let paths = Paths::at(Path::new(ROOT));
        let store = Self::open_with(
            Paths::at(Path::new(ROOT)),
            |key| credential_vault::wrap(SLOT, key),
            |wrapper| credential_vault::unwrap_or_migrate(SLOT, wrapper, |replacement| install_wrapper(&paths, replacement)),
        )?;
        // A crash after the atomic rename but before acknowledgment may leave
        // the new wrapper already readable. Retry only after the file and
        // containing directory have been synchronized again.
        if let Ok(Some(wrapper)) = read_wrapper(&paths.wrapper) {
            if File::open(&paths.wrapper).and_then(|file| file.sync_all()).is_ok()
                && File::open(Path::new(ROOT)).and_then(|dir| dir.sync_all()).is_ok() {
                let _ = credential_vault::acknowledge_migration(SLOT, &wrapper);
            }
        }
        Ok(store)
    }

    /// Select the appropriate recovery screen from file existence alone.
    pub fn protected_data_exists() -> io::Result<bool> {
        Paths::at(Path::new(ROOT)).protected_data_exists()
    }

    fn open_with(
        paths: Paths,
        wrap: impl FnOnce(&[u8; 32]) -> io::Result<[u8; WRAPPER_BYTES]>,
        unwrap: impl Fn(&[u8; WRAPPER_BYTES]) -> io::Result<[u8; 32]>,
    ) -> Result<Self, String> {
        if paths
            .orphaned_store_exists()
            .map_err(|_| "Cannot check stored data")?
        {
            return Err("Existing protected data requires its original account".into());
        }
        if let Some(wrapper) = read_wrapper(&paths.wrapper).map_err(|_| "Read protected key")? {
            if let Ok(key) = unwrap(&wrapper) {
                return Ok(Self {
                    paths,
                    key: Zeroizing::new(key),
                });
            }
        }
        // A new executable may replace an unused wrapping key from an earlier
        // development build. Existing active or staged account data must fail
        // closed instead, including a pending registration.
        if paths.record_exists().map_err(|_| "Cannot check the stored account")? {
            return Err("Account is missing its accessible protected key".into());
        }
        let mut created_key = Zeroizing::new([0u8; 32]);
        StdRng::try_from_os_rng()
            .map_err(|_| "Secure random unavailable")?
            .fill_bytes(&mut *created_key);
        let wrapper = wrap(&created_key).map_err(|_| "Credential vault is unavailable")?;
        let key = Zeroizing::new(unwrap(&wrapper).map_err(|_| "Credential vault refused the key")?);
        if *created_key != *key {
            return Err("Credential vault key did not round-trip".into());
        }
        install_wrapper(&paths, &wrapper).map_err(|_| "Could not save protected key")?;
        Ok(Self { paths, key })
    }

    fn vault(&self) -> Vault<'_> {
        Vault::new(
            self.paths.record.clone(),
            self.paths.record_stage.clone(),
            DOMAIN,
            &self.key,
        )
    }

    pub fn load(&self) -> Result<Option<Record>, String> {
        self.vault()
            .load::<Record>()
            .map(|record| record.map(|(_, data)| data))
    }

    pub fn status(&self) -> Result<Status, String> {
        Ok(self.load()?.as_ref().map_or(Status::Empty, Record::status))
    }

    /// Independent history storage domain derived from the OS-wrapped account
    /// key. No extra plaintext key or wrapper is written to /data.
    pub fn history_storage_key(&self) -> Result<Zeroizing<[u8; 32]>, String> {
        let salt =
            ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"Violet Signal history vault v1");
        let prk = salt.extract(&*self.key);
        let info = [b"owner-protected history storage".as_slice()];
        let mut output = Zeroizing::new([0u8; 32]);
        prk.expand(&info, ring::hkdf::HKDF_SHA256)
            .map_err(|_| "History vault key derivation failed")?
            .fill(&mut *output)
            .map_err(|_| "History vault key derivation failed")?;
        Ok(output)
    }

    pub fn save_pending(&self, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() || self.load()?.is_some() {
            return Err("An account or interrupted registration already exists".into());
        }
        let mut rng = StdRng::try_from_os_rng().map_err(|_| "Secure random unavailable")?;
        self.vault()
            .commit(0, &Record::Pending(bytes.to_vec()), &mut rng)?;
        Ok(())
    }

    pub fn save_linked(&self, bytes: &[u8]) -> Result<(), String> {
        let Some((sequence, pending)) = self.vault().load::<Record>()? else {
            return Err("Missing pending registration".into());
        };
        if bytes.is_empty() || pending.status() != Status::Pending {
            return Err("Account cannot be promoted".into());
        }
        let mut rng = StdRng::try_from_os_rng().map_err(|_| "Secure random unavailable")?;
        self.vault()
            .commit(sequence, &Record::Linked(bytes.to_vec()), &mut rng)?;
        Ok(())
    }

    /// Atomically replace an already-linked record obtained from `load`.
    /// A restore worker can clear a consumed history key without overwriting a
    /// newer account record or accidentally promoting a pending registration.
    pub fn replace_linked(&self, expected: &[u8], bytes: &[u8]) -> Result<(), String> {
        let Some((sequence, current)) = self.vault().load::<Record>()? else {
            return Err("Missing linked account".into());
        };
        if bytes.is_empty() || current.status() != Status::Linked || current.bytes() != expected {
            return Err("Linked account changed during update".into());
        }
        let mut rng = StdRng::try_from_os_rng().map_err(|_| "Secure random unavailable")?;
        self.vault()
            .commit(sequence, &Record::Linked(bytes.to_vec()), &mut rng)?;
        Ok(())
    }

    /// Called only after a definitive pre-registration failure or the user's
    /// explicit confirmation that an interrupted device was removed on their phone.
    pub fn discard_pending(&self) -> Result<(), String> {
        if self.status()? != Status::Pending {
            return Err("There is no pending registration to discard".into());
        }
        for path in [&self.paths.record_stage, &self.paths.record] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err("Could not remove interrupted registration".into()),
            }
        }
        File::open(self.paths.record.parent().expect("account directory"))
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "Could not synchronize the account directory".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_pending_and_confirmed_records_fail_closed() {
        let root = std::env::temp_dir().join(format!("signal-link-vault-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        // The fake service exists only in this test. Its wrapped data are
        // dummy bytes and its DEK is never written alongside the test record.
        let mut remembered = Zeroizing::new([0u8; 32]);
        let key = std::cell::RefCell::new(&mut *remembered);
        let store = AccountStore::open_with(
            Paths::at(&root),
            |raw| {
                key.borrow_mut().copy_from_slice(raw);
                Ok([0xAA; WRAPPER_BYTES])
            },
            |_| Ok(**key.borrow()),
        )
        .unwrap();
        assert!(store.status().unwrap() == Status::Empty);
        assert!(store.save_linked(b"no pending").is_err());
        store
            .save_pending(b"synthetic provisioned credential")
            .unwrap();
        assert!(store.save_pending(b"overwriting pending").is_err());
        drop(store);
        let reopen = || {
            AccountStore::open_with(
                Paths::at(&root),
                |_| panic!("must reuse existing wrapper"),
                |_| Ok(**key.borrow()),
            )
        };
        let store = reopen().unwrap();
        assert!(store.status().unwrap() == Status::Pending);
        assert_eq!(
            store.load().unwrap().unwrap().bytes(),
            b"synthetic provisioned credential"
        );
        store.save_linked(b"synthetic device credential").unwrap();
        assert!(store.save_linked(b"second promotion").is_err());
        drop(store);
        let store = reopen().unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().bytes(),
            b"synthetic device credential"
        );
        assert!(store.replace_linked(b"stale", b"replacement").is_err());
        store
            .replace_linked(
                b"synthetic device credential",
                b"synthetic updated credential",
            )
            .unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().bytes(),
            b"synthetic updated credential"
        );
        let paths = Paths::at(&root);
        let disk = fs::read(&paths.record).unwrap();
        assert!(
            !disk
                .windows(b"synthetic updated credential".len())
                .any(|w| w == b"synthetic updated credential")
        );
        assert!(!disk.windows(32).any(|w| w == &**key.borrow()));
        drop(store);
        fs::remove_file(&paths.wrapper).unwrap();
        assert!(
            AccountStore::open_with(
                Paths::at(&root),
                |_| panic!("must refuse missing wrapper"),
                |_| panic!("must not unwrap")
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refused_upgrade_preserves_wrapper_and_records() {
        let root = std::env::temp_dir().join(format!(
            "signal-upgrade-lock-test-{}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let key = std::cell::RefCell::new(Zeroizing::new([0u8; 32]));
        let store = AccountStore::open_with(
            Paths::at(&root),
            |data| {
                **key.borrow_mut() = *data;
                Ok([b's'; WRAPPER_BYTES])
            },
            |_| Ok(**key.borrow()),
        )
        .unwrap();
        store.save_pending(b"synthetic pending").unwrap();
        store.save_linked(b"synthetic linked").unwrap();
        drop(store);
        let paths = Paths::at(&root);
        let old_wrapper = fs::read(&paths.wrapper).unwrap();
        let old_account = fs::read(&paths.record).unwrap();
        assert!(paths.protected_data_exists().unwrap());
        let result = AccountStore::open_with(
            Paths::at(&root),
            |_| panic!("an updated executable must not replace the wrapped account key"),
            |_| Err(io::Error::new(io::ErrorKind::PermissionDenied, "synthetic changed digest")),
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&paths.wrapper).unwrap(), old_wrapper);
        assert_eq!(fs::read(&paths.record).unwrap(), old_account);
        let original = AccountStore::open_with(
            Paths::at(&root),
            |_| panic!("the original executable uses its original wrapper"),
            |_| Ok(**key.borrow()),
        )
        .unwrap();
        assert_eq!(original.load().unwrap().unwrap().bytes(), b"synthetic linked");
        drop(original);
        // Synthetic authorized rewrap: the wrapper file changes but the same
        // data key and encrypted account journal survive a new executable.
        let upgraded = AccountStore::open_with(Paths::at(&root),
            |_| panic!("migration must not generate a replacement account key"),
            |wrapper| {
                assert_eq!(wrapper, &[b's'; WRAPPER_BYTES]);
                install_wrapper(&paths, &[b't'; WRAPPER_BYTES])?;
                Ok(**key.borrow())
            },
        ).unwrap();
        assert_eq!(upgraded.load().unwrap().unwrap().bytes(), b"synthetic linked");
        assert_eq!(fs::read(&paths.record).unwrap(), old_account);
        drop(upgraded);
        let reopened = AccountStore::open_with(Paths::at(&root),
            |_| panic!("an interrupted acknowledgment must reuse the new wrapper"),
            |wrapper| { assert_eq!(wrapper, &[b't'; WRAPPER_BYTES]); Ok(**key.borrow()) },
        ).unwrap();
        assert_eq!(reopened.load().unwrap().unwrap().bytes(), b"synthetic linked");
        drop(reopened);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn orphaned_message_journal_blocks_a_fresh_link() {
        let root = std::env::temp_dir().join(format!(
            "signal-orphan-lock-test-{}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("signal.messages.new"), b"synthetic existing journal").unwrap();
        let paths = Paths::at(&root);
        assert!(paths.protected_data_exists().unwrap());
        let result = AccountStore::open_with(
            paths,
            |_| panic!("no new credential wrapping while a journal is present"),
            |_| panic!("no attempt to unwrap a key for a new account"),
        );
        assert!(result.is_err());
        assert_eq!(
            fs::read(root.join("signal.messages.new")).unwrap(),
            b"synthetic existing journal"
        );
        assert!(!root.join("signal.account-key").exists());
        fs::remove_dir_all(root).unwrap();
    }
}
