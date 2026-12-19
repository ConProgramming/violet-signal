//! A bounded mock of the actual upstream generated service, using libsignal's
//! in-process ChatConnection (gRPC HTTP/2 and WebSocket state machines).
use super::*;
use libsignal_net::chat::{
    RequestProto,
    fake::{BodyWithTrailers, FakeChatOptions, FakeGrpcRemote, ReceiveRequestError},
};
use libsignal_net_grpc::proto::chat::{common, keys, messages};
use libsignal_protocol::{KeyPair, SignalMessage, kem};
use prost::Message;

fn decode<T: Message + Default>(bytes: &[u8]) -> T {
    assert!(bytes.len() >= 5 && bytes[0] == 0);
    assert_eq!(
        u32::from_be_bytes(bytes[1..5].try_into().unwrap()) as usize,
        bytes.len() - 5
    );
    T::decode(&bytes[5..]).expect("valid fixture RPC request")
}

fn response(message: impl Message) -> http::Response<BodyWithTrailers> {
    let mut bytes = Vec::new();
    bytes.push(0);
    bytes.extend_from_slice(&(message.encoded_len() as u32).to_be_bytes());
    message.encode(&mut bytes).unwrap();
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", "0".parse().unwrap());
    http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(BodyWithTrailers {
            data: bytes,
            trailers,
        })
        .unwrap()
}

async fn read_rpc(peer: &mut FakeGrpcRemote, path: &str) -> (u64, Bytes) {
    let (id, request) = peer.receive_request().await.unwrap().unwrap();
    assert_eq!(request.uri().path(), path);
    (id, request.into_body())
}

fn reply(peer: &mut FakeGrpcRemote, id: u64, message: impl Message) {
    peer.send_response(id, response(message)).unwrap();
}

fn message_result(
    success: bool,
    target: ServiceId,
) -> messages::SendMessageAuthenticatedSenderResponse {
    let value = if success {
        messages::send_message_authenticated_sender_response::Response::Success(())
    } else {
        messages::send_message_authenticated_sender_response::Response::MismatchedDevices(
            messages::MismatchedDevices {
                service_identifier: Some(target.into()),
                missing_devices: vec![3],
                extra_devices: vec![4],
                stale_devices: vec![5],
            },
        )
    };
    messages::SendMessageAuthenticatedSenderResponse {
        response: Some(value),
    }
}

pub async fn run() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(20), exercise())
        .await
        .map_err(|_| MessagingError::Timeout)?
}

async fn exercise() -> Result<()> {
    let mut rng = rand::rng();
    let identity = IdentityKeyPair::generate(&mut rng);
    let peer_identity = IdentityKeyPair::generate(&mut rng);
    let ec_key = KeyPair::generate(&mut rng);
    let signed_key = KeyPair::generate(&mut rng);
    let pq_key = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
    let ec = PreKeyRecord::new(4.into(), &ec_key);
    let ec_sig = identity
        .private_key()
        .calculate_signature(&signed_key.public_key.serialize(), &mut rng)
        .unwrap();
    let pq_sig = identity
        .private_key()
        .calculate_signature(&pq_key.public_key.serialize(), &mut rng)
        .unwrap();
    let timestamp = Timestamp::from_epoch_millis(12345);
    let signed = SignedPreKeyRecord::new(5.into(), timestamp, &signed_key, &ec_sig);
    let pq = KyberPreKeyRecord::new(6.into(), timestamp, &pq_key, &pq_sig);
    let own = Aci::from_uuid_bytes([1; 16]);
    let target = ServiceId::from(Aci::from_uuid_bytes([2; 16]));
    let device = DeviceId::try_from(2u8).unwrap();
    let own_device = DeviceId::try_from(9u8).unwrap();
    let (listener, events) = event_queue();
    let (connection, remote) = ChatConnection::new_fake(
        tokio::runtime::Handle::current(),
        listener,
        FakeChatOptions::default(),
    );
    let client = MessagingConnection::from_connection(
        connection,
        events,
        Environment::Production,
        own,
        own_device,
        *identity.public_key(),
        None,
    )?;

    assert_eq!(
        client
            .resolve_recipient(&target.service_id_string())
            .await?,
        target
    );
    assert!(matches!(
        client.upload_one_time_ec(ServiceIdKind::Aci, &[]).await,
        Err(MessagingError::InvalidPreKeys)
    ));
    assert!(matches!(
        client
            .upload_one_time_ec(ServiceIdKind::Pni, &[ec.clone()])
            .await,
        Err(MessagingError::InvalidPreKeys)
    ));
    assert!(matches!(
        client.send_message(target, timestamp, &[], true).await,
        Err(MessagingError::InvalidInput)
    ));

    let payload = SignalMessage::new(
        4,
        &[0x77; 32],
        None,
        signed_key.public_key,
        1,
        0,
        &[0x93; 48],
        identity.identity_key(),
        peer_identity.identity_key(),
        &[],
    )
    .unwrap();
    let messages = [DeviceMessage {
        device_id: device,
        registration_id: 17,
        ciphertext: CiphertextMessage::SignalMessage(payload),
    }];

    let peer_signed = KeyPair::generate(&mut rng);
    let peer_pq = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
    let peer_ec_sig = peer_identity
        .private_key()
        .calculate_signature(&peer_signed.public_key.serialize(), &mut rng)
        .unwrap();
    let peer_pq_sig = peer_identity
        .private_key()
        .calculate_signature(&peer_pq.public_key.serialize(), &mut rng)
        .unwrap();
    let bundle = keys::DevicePreKeyBundle {
        ec_signed_pre_key: Some(common::EcSignedPreKey {
            key_id: 12,
            public_key: peer_signed.public_key.serialize().to_vec(),
            signature: peer_ec_sig.to_vec(),
        }),
        ec_one_time_pre_key: None,
        kem_pre_key: Some(common::KemSignedPreKey {
            key_id: 13,
            public_key: peer_pq.public_key.serialize().to_vec(),
            signature: peer_pq_sig.to_vec(),
        }),
        registration_id: 17,
    };

    // Both tasks use the authentic upstream client APIs. The fixture observes
    // exact generated protobuf requests on the fake HTTP/2 service.
    let (client_result, ()) = tokio::join!(
        async {
            let counts = client.pre_key_counts().await?;
            assert_eq!(counts.aci_ec_pre_key_count, 3);
            assert_eq!(counts.aci_kem_pre_key_count, 4);
            client.upload_one_time_ec(ServiceIdKind::Aci, &[ec]).await?;
            client
                .upload_one_time_kyber(ServiceIdKind::Aci, &[pq.clone()])
                .await?;
            client.upload_signed_ec(ServiceIdKind::Aci, &signed).await?;
            client
                .upload_last_resort_kyber(ServiceIdKind::Aci, &pq)
                .await?;
            let keys = client.fetch_pre_keys(target, Some(device)).await?;
            assert_eq!(keys.identity_key, *peer_identity.identity_key());
            assert_eq!(keys.pre_key_bundles.len(), 1);
            assert_eq!(keys.pre_key_bundles[0].registration_id().unwrap(), 17);
            client
                .send_message(target, timestamp, &messages, true)
                .await?;
            match client
                .send_message(target, timestamp, &messages, true)
                .await
            {
                Err(MessagingError::MismatchedDevices {
                    missing,
                    extra,
                    stale,
                }) => {
                    assert_eq!(missing, vec![DeviceId::try_from(3u8).unwrap()]);
                    assert_eq!(extra, vec![DeviceId::try_from(4u8).unwrap()]);
                    assert_eq!(stale, vec![DeviceId::try_from(5u8).unwrap()]);
                }
                _ => panic!("expected mismatch response"),
            }
            client.send_sync(timestamp, &messages, true).await?;
            Ok::<(), MessagingError>(())
        },
        async {
            let mut rpc = remote.grpc().await;
            let (id, request) =
                read_rpc(&mut rpc, "/org.signal.chat.keys.Keys/GetPreKeyCount").await;
            decode::<keys::GetPreKeyCountRequest>(&request);
            reply(
                &mut rpc,
                id,
                keys::GetPreKeyCountResponse {
                    aci_ec_pre_key_count: 3,
                    aci_kem_pre_key_count: 4,
                    pni_ec_pre_key_count: 0,
                    pni_kem_pre_key_count: 0,
                },
            );
            let (id, request) =
                read_rpc(&mut rpc, "/org.signal.chat.keys.Keys/SetOneTimeEcPreKeys").await;
            let request = decode::<keys::SetOneTimeEcPreKeysRequest>(&request);
            assert_eq!(request.pre_keys.len(), 1);
            assert_eq!(request.pre_keys[0].key_id, 4);
            assert_eq!(
                request.pre_keys[0].public_key,
                ec_key.public_key.serialize().as_ref()
            );
            reply(&mut rpc, id, keys::SetPreKeyResponse {});
            let (id, request) = read_rpc(
                &mut rpc,
                "/org.signal.chat.keys.Keys/SetOneTimeKemSignedPreKeys",
            )
            .await;
            let request = decode::<keys::SetOneTimeKemSignedPreKeysRequest>(&request);
            assert_eq!(request.pre_keys[0].key_id, 6);
            assert!(identity.public_key().verify_signature(
                &request.pre_keys[0].public_key,
                &request.pre_keys[0].signature
            ));
            reply(&mut rpc, id, keys::SetPreKeyResponse {});
            let (id, request) =
                read_rpc(&mut rpc, "/org.signal.chat.keys.Keys/SetEcSignedPreKey").await;
            let key = decode::<keys::SetEcSignedPreKeyRequest>(&request)
                .signed_pre_key
                .unwrap();
            assert_eq!(key.key_id, 5);
            assert!(
                identity
                    .public_key()
                    .verify_signature(&key.public_key, &key.signature)
            );
            reply(&mut rpc, id, keys::SetPreKeyResponse {});
            let (id, request) = read_rpc(
                &mut rpc,
                "/org.signal.chat.keys.Keys/SetKemLastResortPreKey",
            )
            .await;
            let key = decode::<keys::SetKemLastResortPreKeyRequest>(&request)
                .signed_pre_key
                .unwrap();
            assert_eq!(key.key_id, 6);
            assert!(
                identity
                    .public_key()
                    .verify_signature(&key.public_key, &key.signature)
            );
            reply(&mut rpc, id, keys::SetPreKeyResponse {});
            let (id, request) = read_rpc(&mut rpc, "/org.signal.chat.keys.Keys/GetPreKeys").await;
            let request = decode::<keys::GetPreKeysRequest>(&request);
            assert_eq!(request.device_id, Some(2));
            assert_eq!(request.target_identifier, Some(target.into()));
            reply(
                &mut rpc,
                id,
                keys::GetPreKeysResponse {
                    response: Some(keys::get_pre_keys_response::Response::PreKeys(
                        keys::AccountPreKeyBundles {
                            identity_key: peer_identity.identity_key().serialize().to_vec(),
                            device_pre_keys: std::collections::HashMap::from([(2, bundle)]),
                            ..Default::default()
                        },
                    )),
                },
            );
            for success in [true, false] {
                let (id, request) =
                    read_rpc(&mut rpc, "/org.signal.chat.messages.Messages/SendMessage").await;
                let request = decode::<messages::SendAuthenticatedSenderMessageRequest>(&request);
                assert_eq!(request.destination, Some(target.into()));
                assert!(request.urgent);
                assert!(!request.ephemeral);
                let bundle = request.messages.unwrap();
                assert_eq!(bundle.timestamp, 12345);
                assert_eq!(bundle.messages[&2].registration_id, 17);
                assert_eq!(
                    bundle.messages[&2].payload,
                    messages[0].ciphertext.serialize()
                );
                reply(&mut rpc, id, message_result(success, target));
            }
            let (id, request) = read_rpc(
                &mut rpc,
                "/org.signal.chat.messages.Messages/SendSyncMessage",
            )
            .await;
            let request = decode::<messages::SendSyncMessageRequest>(&request);
            assert_eq!(
                request.messages.unwrap().messages[&2].payload,
                messages[0].ciphertext.serialize()
            );
            reply(&mut rpc, id, message_result(true, own.into()));
        }
    );
    client_result?;
    println!(
        "PASS upstream authenticated gRPC counts, four prekey uploads, prekey fetch, encrypted send, mismatch response and sync send"
    );

    let encrypted = b"synthetic received encrypted Signal envelope";
    remote
        .send_request(RequestProto {
            verb: Some("PUT".into()),
            path: Some("/api/v1/message".into()),
            body: Some(Bytes::from_static(encrypted)),
            headers: vec!["x-signal-timestamp: 12345".into()],
            id: Some(40),
        })
        .unwrap();
    let envelope = loop {
        if let MessagingEvent::Envelope(envelope) = client.receive().await? {
            break envelope;
        }
    };
    assert_eq!(envelope.bytes(), encrypted);
    assert_eq!(envelope.server_delivery_timestamp(), timestamp);
    envelope.ack()?;
    assert!(matches!(
        remote.receive_request().await,
        Err(ReceiveRequestError::GotResponse)
    ));
    remote
        .send_request(RequestProto {
            verb: Some("PUT".into()),
            path: Some("/api/v1/queue/empty".into()),
            body: None,
            headers: vec![],
            id: Some(41),
        })
        .unwrap();
    assert!(matches!(
        client.receive().await?,
        MessagingEvent::QueueEmpty
    ));
    remote
        .send_request(RequestProto {
            verb: Some("PUT".into()),
            path: Some("/api/v1/message".into()),
            body: Some(Bytes::from_static(encrypted)),
            headers: vec![],
            id: Some(42),
        })
        .unwrap();
    match client.receive().await? {
        MessagingEvent::Envelope(envelope) => envelope.reject(),
        _ => panic!("expected pending envelope"),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), remote.receive_request())
            .await
            .is_err()
    );
    remote.send_close(None).unwrap();
    assert!(matches!(
        client.receive().await?,
        MessagingEvent::Disconnected
    ));
    println!(
        "PASS raw upstream WebSocket envelope delivery, explicit ACK, unacknowledged rejection, empty queue and disconnect"
    );
    let (listener, events) = event_queue();
    let (connection, remote) = ChatConnection::new_fake(
        tokio::runtime::Handle::current(),
        listener,
        FakeChatOptions::default(),
    );
    let client = MessagingConnection::from_connection(
        connection,
        events,
        Environment::Production,
        own,
        own_device,
        *identity.public_key(),
        None,
    )?;
    for id in 0..(MAX_QUEUED_ENVELOPES + 4) {
        remote
            .send_request(RequestProto {
                verb: Some("PUT".into()),
                path: Some("/api/v1/message".into()),
                body: Some(Bytes::from_static(encrypted)),
                headers: vec![],
                id: Some(id as u64),
            })
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while !client.events.overflow.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| MessagingError::Timeout)?;
    let mut delivered = 0;
    loop {
        match client.receive().await {
            Ok(MessagingEvent::Envelope(envelope)) => {
                envelope.ack()?;
                delivered += 1;
            }
            Ok(MessagingEvent::ServerTimestamp(_)) => {}
            Err(MessagingError::QueueOverflow) => break,
            _ => panic!("expected buffered prefix followed by overflow"),
        }
    }
    assert!((MAX_QUEUED_ENVELOPES - 1..=MAX_QUEUED_ENVELOPES).contains(&delivered));
    println!(
        "PASS bounded message backlog drains its acknowledged prefix before requesting reconnect"
    );
    assert_eq!(cdn_host(Environment::Production, 3)?, "cdn3.signal.org");
    assert_eq!(
        attachment_path(Some("a/b +"), None)?,
        "/attachments/a%2Fb%20%2B"
    );
    assert!(attachment_path(Some("a"), Some(1)).is_err());
    assert!(attachment_path(Some(".."), None).is_err());
    assert!(cdn_host(Environment::Production, 1).is_err());
    println!("PASS local service-ID resolution and fixed CDN origin/path policy");
    Ok(())
}
