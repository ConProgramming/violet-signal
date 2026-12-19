use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use flate2::{Compression, write::GzEncoder};
use hmac::{Hmac, KeyInit, Mac};
use libsignal_account_keys::BackupKey;
use libsignal_core::Aci;
use libsignal_net::chat::{ChatConnection, ResponseProto, fake::FakeChatOptions};
use sha2::Sha256;
use signal_history_transfer::{
    Direction, Error, project_link_archive,
    transport::{TransferStatus, poll_archive},
};
use std::io::Write;

// Independent fixture encryptor uses the official upstream key implementation.
#[path = "../../libsignal/rust/message-backup/src/key.rs"]
mod key;

const CANONICAL: &[u8] =
    include_bytes!("../../libsignal/rust/message-backup/tests/res/canonical-backup.binproto");
const LEGACY_CIPHERTEXT: &[u8] = include_bytes!(
    "../../libsignal/rust/message-backup/tests/res/test-cases/valid-encrypted/legacy-account.binproto.encrypted"
);

fn encrypt_fixture(root: &[u8; 32], aci: Aci, frame_bytes: &[u8]) -> Vec<u8> {
    let root: &BackupKey = root.into();
    let keys = key::MessageBackupKey::derive(root, &root.derive_backup_id(&aci), None);
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(frame_bytes).unwrap();
    let mut compressed = gzip.finish().unwrap();
    compressed.extend_from_slice(&[0; 27]);
    let iv = [0x49; 16];
    let length = compressed.len();
    compressed.resize(length + 16, 0);
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new((&keys.aes_key).into(), (&iv).into())
        .encrypt_padded::<Pkcs7>(&mut compressed, length)
        .unwrap();
    let mut archive = iv.to_vec();
    archive.extend_from_slice(ciphertext);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&keys.hmac_key).unwrap();
    mac.update(&archive);
    archive.extend_from_slice(&mac.finalize().into_bytes());
    archive
}

fn archive_proof() -> Result<(), Error> {
    // Published upstream encrypted vector uses these synthetic account values.
    let aci = Aci::from_uuid_bytes([0x11; 16]);
    let aep = "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm"
        .parse()
        .unwrap();
    let root = BackupKey::derive_from_account_entropy_pool(&aep);
    let legacy = project_link_archive(&root.0, aci, LEGACY_CIPHERTEXT)?;
    assert_eq!(legacy.backup_time_ms, 1_705_692_409_729);
    assert_eq!(legacy.frames, 3);
    assert!(legacy.texts.is_empty());
    println!(
        "PASS unchanged upstream legacy encrypted backup authenticates and decodes with pinned key derivation"
    );

    let ephemeral_root = [0x4a; 32];
    let archive = encrypt_fixture(&ephemeral_root, aci, CANONICAL);
    let projected = project_link_archive(&ephemeral_root, aci, &archive)?;
    assert_eq!(projected.texts.len(), 2);
    assert_eq!(projected.contacts.len(), 1);
    assert_eq!(projected.contacts[0].name.as_str(), "Han Solo");
    assert_eq!(projected.texts[0].body.as_str(), "He's no good to me dead");
    assert_eq!(projected.texts[1].body.as_str(), "Who said that?");
    assert!(
        projected
            .texts
            .iter()
            .all(|text| text.read && text.direction == Direction::Incoming)
    );
    assert!(
        projected
            .texts
            .iter()
            .all(|text| text.has_unsupported_details)
    );
    assert!(projected.unsupported_frames > 0);
    assert_eq!(projected.unsupported_chat_items, 2);
    println!(
        "PASS actual pinned backup protobuf canonical archive projects two historical messages, contact, timestamps and read state"
    );

    let mut tampered = archive.clone();
    tampered[19] ^= 0x40;
    assert!(matches!(
        project_link_archive(&ephemeral_root, aci, &tampered),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        project_link_archive(&[0x19; 32], aci, &archive),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        project_link_archive(&ephemeral_root, Aci::from_uuid_bytes([0x22; 16]), &archive),
        Err(Error::Authentication)
    ));
    let bad = encrypt_fixture(&ephemeral_root, aci, &[0xff]);
    assert!(matches!(
        project_link_archive(&ephemeral_root, aci, &bad),
        Err(Error::InvalidArchive)
    ));
    println!(
        "PASS archive authentication rejects tamper, wrong ephemeral key and wrong account, and malformed authenticated protobuf"
    );
    Ok(())
}

async fn poll_proof() -> Result<(), Error> {
    let (connection, remote) = ChatConnection::new_fake(
        tokio::runtime::Handle::current(),
        Box::new(|_| {}),
        FakeChatOptions::default(),
    );
    let (client, ()) = tokio::join!(
        async {
            assert!(matches!(
                poll_archive(&connection).await?,
                TransferStatus::Waiting
            ));
            match poll_archive(&connection).await? {
                TransferStatus::Ready(pointer) => {
                    assert_eq!(pointer.cdn, 3);
                    assert_eq!(pointer.key.as_str(), "fixture-key");
                }
                _ => panic!("expected ready archive"),
            }
            assert!(matches!(
                poll_archive(&connection).await?,
                TransferStatus::RelinkRequested
            ));
            assert!(matches!(
                poll_archive(&connection).await?,
                TransferStatus::ContinueWithoutUpload
            ));
            assert!(matches!(
                poll_archive(&connection).await,
                Err(Error::RateLimited)
            ));
            assert!(matches!(
                poll_archive(&connection).await,
                Err(Error::InvalidArchive)
            ));
            Ok::<(), Error>(())
        },
        async {
            for (status, body) in [
                (204, ""),
                (200, r#"{"cdn":3,"key":"fixture-key"}"#),
                (200, r#"{"error":"RELINK_REQUESTED"}"#),
                (200, r#"{"error":"CONTINUE_WITHOUT_UPLOAD"}"#),
                (429, ""),
                (200, r#"{"cdn":99,"key":"fixture-key"}"#),
            ] {
                let request = remote.receive_request().await.unwrap().unwrap();
                assert_eq!(request.verb.as_deref(), Some("GET"));
                assert_eq!(
                    request.path.as_deref(),
                    Some("/v1/devices/transfer_archive?timeout=30")
                );
                assert!(request.body.is_none());
                remote
                    .send_response(ResponseProto {
                        id: request.id,
                        status: Some(status),
                        message: None,
                        headers: vec![],
                        body: Some(body.as_bytes().to_vec().into()),
                    })
                    .unwrap();
            }
        }
    );
    client?;
    println!(
        "PASS upstream WebSocket history poll waiting, archive ready, primary cancellation choices, rate limit and invalid CDN"
    );
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    archive_proof()?;
    tokio::time::timeout(std::time::Duration::from_secs(15), poll_proof()).await??;
    println!(
        "PASS isolated Signal linked-device history transfer proof; no active account or external network"
    );
    Ok(())
}
