// SPDX-License-Identifier: AGPL-3.0-only
//! Single-writer, authenticated Signal message/protocol snapshot. Storage key belongs to
//! the caller and is never written alongside the snapshot.
use bincode::Options;
use rand::{CryptoRng, RngCore};
use ring::aead;
use serde::{Serialize, de::DeserializeOwned};
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 4] = b"VMS1";
const HEADER: usize = 4 + 8 + 12;
pub const MAX_BYTES: usize = 8 * 1024 * 1024;

pub type LabResult<T> = Result<T, String>;

fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_BYTES as u64)
        .reject_trailing_bytes()
}

pub struct Vault<'a> {
    pub active: PathBuf,
    pub staging: PathBuf,
    domain: &'static str,
    key: &'a [u8; 32],
}

impl<'a> Vault<'a> {
    pub fn new(active: PathBuf, staging: PathBuf, domain: &'static str, key: &'a [u8; 32]) -> Self {
        Self {
            active,
            staging,
            domain,
            key,
        }
    }

    fn aad(&self, header: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(header.len() + self.domain.len());
        aad.extend_from_slice(header);
        aad.extend_from_slice(self.domain.as_bytes());
        aad
    }

    fn cipher(&self) -> LabResult<aead::LessSafeKey> {
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, self.key)
            .map_err(|_| "Invalid key".to_string())?;
        Ok(aead::LessSafeKey::new(key))
    }

    pub fn encode<T: Serialize>(
        &self,
        data: &T,
        sequence: u64,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> LabResult<Vec<u8>> {
        let mut nonce_bytes = [0u8; 12];
        rng.fill_bytes(&mut nonce_bytes);
        let mut encoded = Vec::with_capacity(HEADER);
        encoded.extend_from_slice(MAGIC);
        encoded.extend_from_slice(&sequence.to_le_bytes());
        encoded.extend_from_slice(&nonce_bytes);
        let mut plaintext = Zeroizing::new(
            codec()
                .serialize(data)
                .map_err(|error| format!("Serialize snapshot: {error}"))?,
        );
        let aad = self.aad(&encoded);
        self.cipher()?
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce_bytes),
                aead::Aad::from(aad),
                &mut *plaintext,
            )
            .map_err(|_| "Snapshot encryption failed".to_string())?;
        if HEADER + plaintext.len() > MAX_BYTES {
            return Err("Snapshot exceeds 64 KiB".into());
        }
        encoded.extend_from_slice(&plaintext);
        Ok(encoded)
    }

    fn decode<T: DeserializeOwned>(&self, bytes: Vec<u8>) -> LabResult<(u64, T)> {
        let mut bytes = Zeroizing::new(bytes);
        if bytes.len() < HEADER + aead::AES_256_GCM.tag_len()
            || bytes.len() > MAX_BYTES
            || &bytes[..4] != MAGIC
        {
            return Err("Invalid snapshot header or size".into());
        }
        let sequence = u64::from_le_bytes(bytes[4..12].try_into().map_err(|_| "Invalid sequence")?);
        if sequence == 0 {
            return Err("Invalid zero sequence".into());
        }
        let nonce_bytes: [u8; 12] = bytes[12..HEADER].try_into().map_err(|_| "Invalid nonce")?;
        let aad = self.aad(&bytes[..HEADER]);
        let plaintext = self
            .cipher()?
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce_bytes),
                aead::Aad::from(aad),
                &mut bytes[HEADER..],
            )
            .map_err(|_| "Snapshot authentication failed".to_string())?;
        let data = codec()
            .deserialize(plaintext)
            .map_err(|error| format!("Invalid authenticated snapshot: {error}"))?;
        plaintext.zeroize();
        Ok((sequence, data))
    }

    pub fn load<T: DeserializeOwned>(&self) -> LabResult<Option<(u64, T)>> {
        let file = match File::open(&self.active) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("Read committed snapshot: {error}")),
        };
        let mut bytes = Vec::new();
        file.take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("Read committed snapshot: {error}"))?;
        self.decode(bytes).map(Some)
    }

    pub fn stage(&self, bytes: &[u8]) -> LabResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&self.staging)
            .map_err(|error| format!("Open staging snapshot: {error}"))?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("Write or sync staging snapshot: {error}"))
    }

    pub fn commit<T: Serialize + DeserializeOwned>(
        &self,
        expected: u64,
        snapshot: &T,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> LabResult<u64> {
        let current = self.load::<T>()?.map_or(0, |(sequence, _)| sequence);
        if current != expected {
            return Err("Snapshot sequence changed; discard staged mutation".into());
        }
        let next = expected
            .checked_add(1)
            .ok_or("Snapshot sequence exhausted")?;
        let bytes = self.encode(snapshot, next, rng)?;
        self.stage(&bytes)?;
        fs::rename(&self.staging, &self.active)
            .map_err(|error| format!("Commit rename: {error}"))?;
        // A filesystem must durably flush the new directory entry too. The guest
        // bridge supports fsync for /data; report uncertain commit if that fails.
        let parent = self
            .active
            .parent()
            .ok_or("Snapshot has no parent directory")?;
        if let Err(error) = sync_directory(parent) {
            return Err(format!(
                "Commit renamed but directory sync is uncertain: {error}"
            ));
        }
        Ok(next)
    }
}

fn sync_directory(parent: &Path) -> std::io::Result<()> {
    File::open(parent)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};
    #[test]
    fn authenticated_atomic_commit() {
        let dir = std::env::temp_dir().join(format!("signal-vault-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let key = [5u8; 32];
        let wrong = [9u8; 32];
        let vault = Vault::new(
            dir.join("active"),
            dir.join("staging"),
            "alice-fixture",
            &key,
        );
        let mut rng = StdRng::seed_from_u64(19);
        let first = "first test data".to_string();
        let second = "second test data".to_string();
        assert_eq!(vault.commit(0, &first, &mut rng).unwrap(), 1);
        let old = fs::read(&vault.active).unwrap();
        assert!(!old.windows(first.len()).any(|x| x == first.as_bytes()));
        let staged = vault.encode(&second, 2, &mut rng).unwrap();
        vault.stage(&staged[..17]).unwrap();
        assert_eq!(vault.load::<String>().unwrap(), Some((1, first.clone())));
        vault.stage(&staged).unwrap();
        assert_eq!(vault.load::<String>().unwrap(), Some((1, first.clone())));
        assert!(vault.commit(0, &second, &mut rng).is_err());
        assert_eq!(vault.commit(1, &second, &mut rng).unwrap(), 2);
        assert_eq!(vault.load::<String>().unwrap(), Some((2, second.clone())));
        let wrong_vault = Vault::new(
            vault.active.clone(),
            vault.staging.clone(),
            "alice-fixture",
            &wrong,
        );
        assert!(wrong_vault.load::<String>().is_err());
        let other_domain = Vault::new(
            vault.active.clone(),
            vault.staging.clone(),
            "bob-fixture",
            &key,
        );
        assert!(other_domain.load::<String>().is_err());
        let mut corrupted = fs::read(&vault.active).unwrap();
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(&vault.active, corrupted).unwrap();
        fs::write(&vault.staging, old).unwrap();
        assert!(vault.load::<String>().is_err());
        assert!(vault.commit(2, &second, &mut rng).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
