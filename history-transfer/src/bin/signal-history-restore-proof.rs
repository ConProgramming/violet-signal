use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use flate2::{Compression, write::GzEncoder};
use hmac::{Hmac, KeyInit, Mac};
use libsignal_account_keys::BackupKey;
use libsignal_core::Aci;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Sha256;
use signal_history_transfer::spool::{CHUNK_BYTES, synthetic_restore_self_test};
use std::{io::Write, path::PathBuf};
#[path = "../../../libsignal/rust/message-backup/src/key.rs"]
mod key;
const CANONICAL: &[u8] =
    include_bytes!("../../../libsignal/rust/message-backup/tests/res/canonical-backup.binproto");
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let owner = Aci::from_uuid_bytes([0x11; 16]);
    let root = [0x6a; 32];
    let root_key: &BackupKey = (&root).into();
    let keys = key::MessageBackupKey::derive(root_key, &root_key.derive_backup_id(&owner), None);
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(CANONICAL)?;
    let mut compressed = gzip.finish()?;
    compressed.resize(CHUNK_BYTES + 501, 0);
    let length = compressed.len();
    compressed.resize(length + 16, 0);
    let iv = [0x56; 16];
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new((&keys.aes_key).into(), (&iv).into())
        .encrypt_padded::<Pkcs7>(&mut compressed, length)
        .unwrap();
    let mut archive = iv.to_vec();
    archive.extend_from_slice(ciphertext);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&keys.hmac_key).unwrap();
    mac.update(&archive);
    archive.extend_from_slice(&mac.finalize().into_bytes());
    let mut random = [0u8; 8];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "secure random unavailable")?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let prefix = format!("sighistres.proof-{suffix}");
    let directory = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        PathBuf::from("/data")
    } else {
        std::env::temp_dir()
    };
    synthetic_restore_self_test(&directory, &prefix, owner, &root, &archive)?;
    println!("PASS resumable Signal history restore; synthetic archive only, no service calls");
    Ok(())
}
