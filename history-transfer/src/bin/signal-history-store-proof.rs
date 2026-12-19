use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use flate2::{Compression, write::GzEncoder};
use hmac::{Hmac, KeyInit, Mac};
use libsignal_account_keys::BackupKey;
use libsignal_core::Aci;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Sha256;
use signal_history_transfer::{history_store::synthetic_store_self_test, project_link_archive};
use std::{io::Write, path::PathBuf};

#[path = "../../../libsignal/rust/message-backup/src/key.rs"]
mod key;
const CANONICAL: &[u8] =
    include_bytes!("../../../libsignal/rust/message-backup/tests/res/canonical-backup.binproto");

fn fixture_archive(root: &[u8; 32], owner: Aci) -> Vec<u8> {
    let key: &BackupKey = root.into();
    let keys = key::MessageBackupKey::derive(key, &key.derive_backup_id(&owner), None);
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(CANONICAL).unwrap();
    let mut bytes = gzip.finish().unwrap();
    let length = bytes.len();
    bytes.resize(length + 16, 0);
    let iv = [0x52; 16];
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new((&keys.aes_key).into(), (&iv).into())
        .encrypt_padded::<Pkcs7>(&mut bytes, length)
        .unwrap();
    let mut archive = iv.to_vec();
    archive.extend_from_slice(ciphertext);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&keys.hmac_key).unwrap();
    mac.update(&archive);
    archive.extend_from_slice(&mac.finalize().into_bytes());
    archive
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let large = std::env::args().any(|value| value == "--large");
    let owner = Aci::from_uuid_bytes([0x11; 16]);
    let root = [0x4a; 32];
    let archive = fixture_archive(&root, owner);
    let projection = project_link_archive(&root, owner, &archive)?;
    let mut random = [0u8; 8];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "secure random unavailable")?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let prefix = format!("sighistproof.proof-{suffix}");
    // Reuse the isolated history-proof app slot in the Violet guest.
    let directory: PathBuf = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        PathBuf::from("/data")
    } else {
        std::env::temp_dir()
    };
    let audit = synthetic_store_self_test(&directory, &prefix, &projection, large)?;
    println!(
        "PASS isolated authenticated paged history store, {} rows; no live account data",
        audit.rows
    );
    Ok(())
}
