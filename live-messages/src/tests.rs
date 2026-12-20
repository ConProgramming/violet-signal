// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use futures_executor::block_on;
use rand::RngCore;
use std::cell::RefCell;
use uuid::Uuid;

fn synthetic_group_state(
    key: [u8; 32],
    revision: u32,
    members: &[ServiceId],
    announcements_only: bool,
) -> GroupState {
    use zkgroup::groups::{GroupMasterKey, GroupSecretParams};
    GroupState {
        group_id: GroupSecretParams::derive_from_master_key(GroupMasterKey::new(key))
            .get_group_identifier(),
        title: "Synthetic project group".to_owned(),
        revision,
        members: members
            .iter()
            .map(|member| GroupMemberState {
                service_id: *member,
                administrator: false,
                joined_revision: 1,
            })
            .collect(),
        announcements_only,
        terminated: false,
        disappearing_seconds: 0,
    }
}

#[test]
fn explicit_group_creation_survives_restart_and_fanout_without_fake_messages() {
    block_on(async {
        let trust = KeyPair::generate(&mut rng().unwrap());
        let alice_f = Fixture::new(61, 1, None, trust.public_key, false);
        let bob_f = Fixture::new(62, 1, None, trust.public_key, false);
        let carol_f = Fixture::new(63, 1, None, trust.public_key, false);
        let mut alice = alice_f.open();
        let mut bob = bob_f.open();
        let mut carol = carol_f.open();
        for store in [&mut alice, &mut bob, &mut carol] {
            store.prepare_prekeys(ServiceIdKind::Aci, 2).unwrap();
        }
        let own = alice.own_aci();
        for (index, peer) in [&mut bob, &mut carol].into_iter().enumerate() {
            let stamp = time(100 + index as u64);
            peer.queue_text(own, "Synthetic direct profile offer", stamp)
                .unwrap();
            let job = peer.next_queued().unwrap().unwrap();
            let outgoing = peer
                .prepare_queued(job.id, &[bundle(&alice, ServiceIdKind::Aci, true)])
                .await
                .unwrap();
            let raw = envelope(
                peer.own_aci(),
                peer.own_device_id(),
                own,
                job.timestamp,
                &outgoing[0],
                22 + index as u8,
            );
            assert!(matches!(
                alice.receive(&raw, stamp).await.unwrap(),
                ReceiveOutcome::Message(_)
            ));
        }
        let (_, mut journal) = alice.load().unwrap();
        let unknown: ServiceId = Aci::from(Uuid::from_bytes([64; 16])).into();
        journal.contact_for(unknown).unwrap();
        let unknown_contact = journal.contacts[&unknown.service_id_string()].id;
        let (seq, _) = alice.load().unwrap();
        alice.commit(seq, &journal).unwrap();
        let (selected, pending) = alice.group_creation_info().unwrap();
        assert_eq!(selected.len(), 2);
        assert!(!pending && !selected.contains(&unknown_contact));
        assert!(
            alice
                .queue_group_creation("Synthetic creation", &[unknown_contact], time(200))
                .is_err()
        );
        assert!(
            alice
                .queue_group_creation("Synthetic creation", &[selected[0], selected[0]], time(200))
                .is_err()
        );
        assert!(
            alice
                .queue_group_creation("", &selected, time(200))
                .is_err()
        );
        let id = alice
            .queue_group_creation("Synthetic creation", &selected, time(200))
            .unwrap();
        assert!(
            alice
                .queue_group_creation("Duplicate", &selected, time(201))
                .is_err()
        );
        let first = alice.next_group_creation().unwrap().unwrap();
        assert_eq!(first.id, id);
        assert_eq!(first.profiles.as_ref().unwrap().len(), 3);
        for profile in first.profiles.as_ref().unwrap() {
            let expected = if profile.service_id == own {
                61
            } else if profile.service_id == bob.own_aci() {
                62
            } else {
                63
            };
            assert_eq!(*profile.profile_key, [expected; 32]);
        }
        assert!(alice.group_conversations().unwrap().is_empty());
        let key = *first.master_key;
        alice.mark_group_creation_attempted(id).unwrap();
        assert!(alice.mark_group_creation_attempted(id).is_err());
        assert!(alice.discard_unattempted_group_creation().is_err());
        drop(alice);
        let mut alice = alice_f.open();
        let reopened = alice.next_group_creation().unwrap().unwrap();
        assert_eq!(*reopened.master_key, key);
        assert!(reopened.profiles.is_none());
        alice.defer_group_creation_verification(id).unwrap();
        assert!(alice.next_group_creation().unwrap().is_none());
        assert!(alice.group_creation_info().unwrap().1);
        alice.retry_group_creation_verification().unwrap();
        assert!(
            alice
                .next_group_creation()
                .unwrap()
                .unwrap()
                .profiles
                .is_none()
        );
        let members = [own, bob.own_aci(), carol.own_aci()];
        let state = || GroupState {
            group_id: id,
            title: "Synthetic creation".into(),
            revision: 0,
            members: members
                .iter()
                .map(|target| GroupMemberState {
                    service_id: *target,
                    administrator: *target == own,
                    joined_revision: 0,
                })
                .collect(),
            announcements_only: false,
            terminated: false,
            disappearing_seconds: 0,
        };
        let mut changed = state();
        changed.members[1].administrator = true;
        assert!(alice.finish_group_creation(id, changed).is_err());
        let mut changed = state();
        changed.members[1].service_id = unknown;
        assert!(alice.finish_group_creation(id, changed).is_err());
        let mut changed = state();
        changed.title = "Unexpected".into();
        assert!(alice.finish_group_creation(id, changed).is_err());
        let conversation = alice.finish_group_creation(id, state()).unwrap();
        assert!(alice.finish_group_creation(id, state()).is_err());
        let groups = alice.group_conversations().unwrap();
        assert_eq!(groups.len(), 1);
        assert!(groups[0].can_send && groups[0].messages.is_empty());
        assert_eq!(groups[0].id, conversation);
        assert!(!alice.group_creation_info().unwrap().1);
        let jobs = alice
            .queued()
            .unwrap()
            .into_iter()
            .filter(|job| job.kind == QueueKind::GroupText)
            .collect::<Vec<_>>();
        assert_eq!(jobs.len(), 2);
        assert!(
            jobs.iter()
                .all(|job| job.message_id.is_none() && job.target != own && job.target != unknown)
        );
        for (index, peer) in [&mut bob, &mut carol].into_iter().enumerate() {
            let job = jobs
                .iter()
                .find(|job| job.target == peer.own_aci())
                .unwrap();
            assert!(alice.group_send_authorized(job.id).unwrap());
            let outgoing = alice
                .prepare_queued(job.id, &[bundle(peer, ServiceIdKind::Aci, true)])
                .await
                .unwrap();
            alice.mark_attempted(job.id).unwrap();
            if index == 0 {
                assert!(alice.group_conversations().unwrap()[0].can_retry);
                alice.retry_group(conversation).unwrap();
                assert_eq!(alice.outbox_item(job.id).unwrap().state, Delivery::Ready);
                alice.mark_attempted(job.id).unwrap();
            }
            let raw = envelope(
                own,
                alice.own_device_id(),
                peer.own_aci(),
                job.timestamp,
                &outgoing[0],
                51 + index as u8,
            );
            assert_eq!(
                peer.receive(&raw, time(300)).await.unwrap(),
                ReceiveOutcome::Sync
            );
            assert_eq!(peer.next_group_fetch().unwrap().unwrap().group_id, id);
            peer.apply_group_state(state()).unwrap();
            assert_eq!(peer.group_conversations().unwrap().len(), 1);
            assert!(peer.group_conversations().unwrap()[0].messages.is_empty());
            assert_eq!(peer.ui_snapshot_with_attachments().unwrap().4, 0);
            alice.mark_submitted(job.id).unwrap();
        }
        let (_, saved) = alice.load().unwrap();
        let transcripts = saved
            .outbox
            .iter()
            .filter(|job| job.kind == QueueKind::Sync)
            .filter_map(|job| {
                let content = wire::Content::decode(wire::unpad(&job.payload.0)?).ok()?;
                content.sync?.sent
            })
            .collect::<Vec<_>>();
        assert_eq!(transcripts.len(), 1);
        let group_update = transcripts[0].message.as_ref().unwrap();
        assert!(group_update.body.is_none());
        let context = wire::GroupContextV2::decode(group_update.group.as_deref().unwrap()).unwrap();
        assert_eq!(context.revision, Some(0));
        assert_eq!(context.master_key.as_deref(), Some(key.as_slice()));
        assert_eq!(transcripts[0].unidentified_status.len(), 2);
        assert!(alice.group_conversations().unwrap()[0].messages.is_empty());
    });
}

#[test]
fn authenticated_group_text_fanout_and_linked_sync_are_durable() {
    block_on(async {
        let mut random = rng().unwrap();
        let root = KeyPair::generate(&mut random);
        let shared = IdentityKeyPair::generate(&mut random);
        let alice_f = Fixture::new(71, 1, Some(shared), root.public_key, false);
        let linked_f = Fixture::new(71, 2, Some(shared), root.public_key, false);
        let bob_f = Fixture::new(72, 1, None, root.public_key, false);
        let carol_f = Fixture::new(73, 1, None, root.public_key, false);
        let mut alice = alice_f.open();
        let mut bob = bob_f.open();
        let mut carol = carol_f.open();
        let mut linked = linked_f.open();
        for fixture in [&mut alice, &mut bob, &mut carol, &mut linked] {
            fixture.prepare_prekeys(ServiceIdKind::Aci, 2).unwrap();
        }
        let members = [alice.own_aci(), bob.own_aci(), carol.own_aci()];
        let key = [44; 32];
        let stamp = time(100).epoch_millis();
        let context = wire::GroupContextV2 {
            master_key: Some(key.to_vec()),
            revision: Some(2),
            group_change: None,
            delete_data: None,
        };
        // Genuine libsignal unicast encryption of a GroupContextV2, as used in
        // Signal's normal group-send fallback, not plain fixture injection.
        let (sequence, mut journal) = bob.load().unwrap();
        let inbound_job = journal
            .add_queue(
                alice.own_aci(),
                stamp,
                QueueKind::Text,
                wire::Content {
                    data: Some(wire::DataMessage {
                        body: Some("Synthetic incoming group message".into()),
                        timestamp: Some(stamp),
                        group: Some(context.encode_to_vec()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        bob.commit(sequence, &journal).unwrap();
        let encrypted = bob
            .prepare_queued(inbound_job, &[bundle(&alice, ServiceIdKind::Aci, true)])
            .await
            .unwrap();
        let raw = envelope(
            bob.own_aci(),
            bob.own_device_id(),
            alice.own_aci(),
            Timestamp::from_epoch_millis(stamp),
            &encrypted[0],
            91,
        );
        assert_eq!(
            alice.receive(&raw, time(200)).await.unwrap(),
            ReceiveOutcome::Sync
        );
        assert!(alice.group_conversations().unwrap().is_empty());
        // Group context and ratchet mutation survived a restart, before
        // membership was authenticated by the separate group transport.
        drop(alice);
        let mut alice = alice_f.open();
        let pending = alice.next_group_fetch().unwrap().unwrap();
        assert_eq!(*pending.master_key, key);
        alice
            .apply_group_state(synthetic_group_state(key, 2, &members, false))
            .unwrap();
        let groups = alice.group_conversations().unwrap();
        let id = groups[0].id;
        assert_eq!(groups[0].messages.len(), 1);
        assert!(
            groups[0].messages[0]
                .text
                .ends_with("Synthetic incoming group message")
        );
        assert!(groups[0].can_send && groups[0].unread == 1);
        assert!(alice.next_group_fetch().unwrap().is_none());
        assert_eq!(
            alice.receive(&raw, time(200)).await.unwrap(),
            ReceiveOutcome::Duplicate
        );
        // Even a sender who learns the group key cannot become a member by
        // placing the correct GroupContextV2 inside a valid pairwise message.
        let outsider_f = Fixture::new(74, 1, None, root.public_key, false);
        let mut outsider = outsider_f.open();
        let (sequence, mut forged) = outsider.load().unwrap();
        let outsider_stamp = time(250).epoch_millis();
        let outsider_job = forged
            .add_queue(
                alice.own_aci(),
                outsider_stamp,
                QueueKind::Text,
                wire::Content {
                    data: Some(wire::DataMessage {
                        body: Some("Synthetic outsider group injection".into()),
                        timestamp: Some(outsider_stamp),
                        group: Some(context.encode_to_vec()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        outsider.commit(sequence, &forged).unwrap();
        let wire = outsider
            .prepare_queued(outsider_job, &[bundle(&alice, ServiceIdKind::Aci, false)])
            .await
            .unwrap();
        let raw = envelope(
            outsider.own_aci(),
            outsider.own_device_id(),
            alice.own_aci(),
            Timestamp::from_epoch_millis(outsider_stamp),
            &wire[0],
            96,
        );
        alice.receive(&raw, time(260)).await.unwrap();
        assert_eq!(
            alice
                .apply_group_state(synthetic_group_state(key, 2, &members, false))
                .unwrap(),
            0
        );
        assert_eq!(alice.group_conversations().unwrap()[0].messages.len(), 1);
        assert_eq!(alice.ui_snapshot_with_attachments().unwrap().4, 1);
        let (_, state) = alice.load().unwrap();
        let withheld = state
            .deferred
            .iter()
            .find(|event| event._source == "unsupported-group")
            .unwrap();
        assert_eq!(
            withheld._content.0, raw,
            "unauthorized group content retains only its original encrypted envelope"
        );
        let message = alice
            .queue_group_text(id, "Synthetic outbound group message", time(300))
            .unwrap();
        // No members are inferred from the sender or contact list. The queue
        // has no group ciphertext jobs until the service snapshot is applied.
        assert!(
            !alice
                .queued()
                .unwrap()
                .iter()
                .any(|q| q.kind == QueueKind::GroupText)
        );
        alice
            .apply_group_state(synthetic_group_state(key, 2, &members, false))
            .unwrap();
        let jobs = alice
            .queued()
            .unwrap()
            .into_iter()
            .filter(|q| q.kind == QueueKind::GroupText)
            .collect::<Vec<_>>();
        assert_eq!(jobs.len(), 2);
        assert!(
            jobs.iter()
                .all(|q| q.message_id == Some(message) && q.target != alice.own_aci())
        );
        for (i, target) in [&mut bob, &mut carol].into_iter().enumerate() {
            let job = jobs.iter().find(|q| q.target == target.own_aci()).unwrap();
            assert!(alice.group_send_authorized(job.id).unwrap());
            let prepared = alice
                .prepare_queued(job.id, &[bundle(target, ServiceIdKind::Aci, true)])
                .await
                .unwrap();
            alice.mark_attempted(job.id).unwrap();
            let raw = envelope(
                alice.own_aci(),
                alice.own_device_id(),
                target.own_aci(),
                job.timestamp,
                &prepared[0],
                92 + i as u8,
            );
            target.receive(&raw, time(400)).await.unwrap();
            target
                .apply_group_state(synthetic_group_state(key, 2, &members, false))
                .unwrap();
            let conversations = target.group_conversations().unwrap();
            let received = conversations[0].messages.last().unwrap();
            assert_eq!(received.text, "Synthetic outbound group message");
            assert!(received.sender_label.is_some());
            alice.mark_submitted(job.id).unwrap();
            let row = alice
                .messages()
                .unwrap()
                .into_iter()
                .find(|row| row.id == message)
                .unwrap();
            if i == 0 {
                assert!(row.state < Delivery::Submitted);
            } else {
                assert_eq!(row.state, Delivery::Submitted);
            }
        }
        let (_, journal) = alice.load().unwrap();
        let sync_jobs = journal
            .outbox
            .iter()
            .filter(|q| q.kind == QueueKind::Sync)
            .filter_map(|q| {
                let content = wire::Content::decode(wire::unpad(&q.payload.0)?).ok()?;
                let sent = content.sync?.sent?;
                Some((q.id, sent))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            sync_jobs.len(),
            1,
            "one linked-device group transcript for the complete fanout"
        );
        assert!(
            sync_jobs[0].1.destination.is_none() && sync_jobs[0].1.destination_binary.is_none()
        );
        let sync_recipients = sync_jobs[0]
            .1
            .unidentified_status
            .iter()
            .map(|recipient| {
                assert_eq!(recipient.unidentified, Some(false));
                wire::service_id(
                    recipient.destination.as_deref(),
                    recipient.destination_binary.as_deref(),
                )
                .unwrap()
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            sync_recipients,
            [bob.own_aci(), carol.own_aci()].into_iter().collect()
        );
        let sync = alice.outbox_item(sync_jobs[0].0).unwrap();
        let prepared = alice
            .prepare_queued(sync.id, &[bundle(&linked, ServiceIdKind::Aci, true)])
            .await
            .unwrap();
        let raw = envelope(
            alice.own_aci(),
            alice.own_device_id(),
            linked.own_aci(),
            sync.timestamp,
            &prepared[0],
            95,
        );
        linked.receive(&raw, time(500)).await.unwrap();
        linked
            .apply_group_state(synthetic_group_state(key, 2, &members, false))
            .unwrap();
        assert!(linked.group_conversations().unwrap()[0].messages[0].mine);
        assert_eq!(
            linked.group_conversations().unwrap()[0].messages[0].text,
            "Synthetic outbound group message"
        );
        // Consume real pairwise-encrypted delivery/read receipts from the two
        // independent members. Every member must advance for the aggregate.
        let original_timestamp = jobs[0].timestamp.epoch_millis();
        for (kind, previous, complete) in [
            (0, Delivery::Submitted, Delivery::Delivered),
            (1, Delivery::Delivered, Delivery::Read),
        ] {
            for (index, target) in [&mut bob, &mut carol].into_iter().enumerate() {
                let stamp = time(530 + kind as u64 * 10 + index as u64);
                let (sequence, mut journal) = target.load().unwrap();
                let receipt = journal
                    .add_queue(
                        alice.own_aci(),
                        stamp.epoch_millis(),
                        QueueKind::Receipt,
                        wire::Content {
                            receipt: Some(wire::ReceiptMessage {
                                kind: Some(kind),
                                timestamps: vec![original_timestamp],
                            }),
                            ..Default::default()
                        },
                        None,
                    )
                    .unwrap();
                target.commit(sequence, &journal).unwrap();
                let prepared = target
                    .prepare_queued(
                        receipt,
                        &[RecipientDevice {
                            device_id: alice.own_device_id(),
                            bundle: None,
                        }],
                    )
                    .await
                    .unwrap();
                let raw = envelope(
                    target.own_aci(),
                    target.own_device_id(),
                    alice.own_aci(),
                    stamp,
                    &prepared[0],
                    97 + kind as u8 * 2 + index as u8,
                );
                assert_eq!(
                    alice.receive(&raw, time(560)).await.unwrap(),
                    ReceiveOutcome::Receipt
                );
                let row = alice
                    .messages()
                    .unwrap()
                    .into_iter()
                    .find(|row| row.id == message)
                    .unwrap();
                assert_eq!(row.state, if index == 0 { previous } else { complete });
            }
        }
        alice.mark_group_read(id).unwrap();
        assert_eq!(alice.group_conversations().unwrap()[0].unread, 0);
        let next = alice
            .queue_group_text(id, "Synthetic future send", time(600))
            .unwrap();
        alice
            .apply_group_state(synthetic_group_state(key, 2, &members, false))
            .unwrap();
        let old = alice
            .queued()
            .unwrap()
            .into_iter()
            .filter(|q| q.message_id == Some(next))
            .collect::<Vec<_>>();
        assert_eq!(old.len(), 2);
        let remaining = [alice.own_aci(), bob.own_aci()];
        alice
            .apply_group_state(synthetic_group_state(key, 3, &remaining, false))
            .unwrap();
        for job in old {
            assert!(
                !alice.group_send_authorized(job.id).unwrap(),
                "previous revision ciphertext cannot resume"
            );
        }
        assert!(
            alice
                .apply_group_state(synthetic_group_state(key, 2, &members, false))
                .is_err()
        );
        alice
            .apply_group_state(synthetic_group_state(key, 4, &remaining, true))
            .unwrap();
        assert!(!alice.group_conversations().unwrap()[0].can_send);
        assert!(
            alice
                .queue_group_text(id, "Not allowed", time(700))
                .is_err()
        );
    });
}

struct Fixture {
    root: PathBuf,
    seed: AccountSeed,
    key: RefCell<Option<Zeroizing<[u8; 32]>>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
impl Fixture {
    fn new(
        id: u8,
        device: u8,
        shared: Option<IdentityKeyPair>,
        trust: PublicKey,
        pni: bool,
    ) -> Self {
        let mut rand = rng().unwrap();
        let pair = shared.unwrap_or_else(|| IdentityKeyPair::generate(&mut rand));
        let aci = ServiceId::Aci(Aci::from(Uuid::from_bytes([id; 16])));
        let (pni, pni_keys) = if pni {
            let pair = IdentityKeyPair::generate(&mut rand);
            (
                Some(ServiceId::Pni(Pni::from(Uuid::from_bytes([id + 50; 16])))),
                Some(seed(&pair, 102, &mut rand)),
            )
        } else {
            (None, None)
        };
        let root = std::env::temp_dir().join(format!(
            "violet-msg-{}-{}-{}",
            std::process::id(),
            id,
            rand.next_u64()
        ));
        fs::create_dir(&root).unwrap();
        Self {
            root,
            seed: AccountSeed {
                aci,
                pni,
                device: DeviceId::new(device).unwrap(),
                aci_keys: seed(&pair, 101, &mut rand),
                pni_keys,
                profile: Zeroizing::new([id; 32]),
                read_receipts: true,
                trust_roots: vec![trust],
            },
            key: RefCell::new(None),
        }
    }
    fn open(&self) -> MessageStore {
        MessageStore::open_wrapped(
            &self.root,
            self.seed.clone(),
            |key| {
                *self.key.borrow_mut() = Some(Zeroizing::new(*key));
                Ok([0x61; KEY_BYTES])
            },
            |wrapper| {
                assert_eq!(*wrapper, [0x61; KEY_BYTES]);
                Ok(**self.key.borrow().as_ref().unwrap())
            },
        )
        .unwrap()
    }
}
fn seed(pair: &IdentityKeyPair, registration_id: u32, rng: &mut StdRng) -> IdentitySeed {
    let now = now().unwrap();
    let signed = KeyPair::generate(rng);
    let signed_signature = pair
        .private_key()
        .calculate_signature(&signed.public_key.serialize(), rng)
        .unwrap();
    let pq = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng);
    let pq_signature = pair
        .private_key()
        .calculate_signature(&pq.public_key.serialize(), rng)
        .unwrap();
    IdentitySeed {
        identity: SecretBytes(pair.serialize().to_vec()),
        signed: SecretBytes(
            SignedPreKeyRecord::new(310.into(), now, &signed, &signed_signature)
                .serialize()
                .unwrap(),
        ),
        kyber: SecretBytes(
            KyberPreKeyRecord::new(410.into(), now, &pq, &pq_signature)
                .serialize()
                .unwrap(),
        ),
        registration_id,
    }
}
fn bundle(store: &MessageStore, kind: ServiceIdKind, one_time: bool) -> RecipientDevice {
    let (_, state) = store.load().unwrap();
    let state = state.local(kind).unwrap();
    let signed =
        SignedPreKeyRecord::deserialize(&state.signed.0.values().next().unwrap().0).unwrap();
    let pq = state
        .kyber
        .records
        .iter()
        .find(|(id, _)| {
            if one_time {
                !state.kyber.last_resort.contains(id)
            } else {
                state.kyber.last_resort.contains(id)
            }
        })
        .unwrap()
        .1;
    let pq = KyberPreKeyRecord::deserialize(&pq.0).unwrap();
    let ec = if one_time {
        let ec = PreKeyRecord::deserialize(&state.ec.0.values().next().unwrap().0).unwrap();
        Some((ec.id().unwrap(), ec.public_key().unwrap()))
    } else {
        None
    };
    RecipientDevice {
        device_id: store.account.device,
        bundle: Some(
            PreKeyBundle::new(
                state.identities.registration_id(),
                store.account.device,
                ec,
                signed.id().unwrap(),
                signed.public_key().unwrap(),
                signed.signature().unwrap(),
                pq.id().unwrap(),
                pq.public_key().unwrap(),
                pq.signature().unwrap(),
                *state.identities.keypair().unwrap().identity_key(),
            )
            .unwrap(),
        ),
    }
}
fn envelope(
    source: ServiceId,
    source_device: DeviceId,
    destination: ServiceId,
    timestamp: Timestamp,
    outgoing: &OutgoingDevice,
    guid: u8,
) -> Vec<u8> {
    let kind = if outgoing.ciphertext.message_type() == CiphertextMessageType::PreKey {
        wire::PREKEY
    } else {
        wire::DOUBLE_RATCHET
    };
    wire::Envelope {
        kind: Some(kind),
        client_timestamp: Some(timestamp.epoch_millis()),
        source: Some(source.service_id_string()),
        source_binary: Some(source.service_id_binary()),
        source_device: Some(source_device.into()),
        destination_binary: Some(destination.service_id_binary()),
        server_guid_binary: Some(Uuid::from_bytes([guid; 16]).as_bytes().to_vec()),
        server_timestamp: Some(timestamp.epoch_millis()),
        content: Some(outgoing.ciphertext.serialize().to_vec()),
        ..Default::default()
    }
    .encode_to_vec()
}
fn time(offset: u64) -> Timestamp {
    now().unwrap().add_millis(offset)
}

#[test]
fn durable_direct_send_receive_receipt_replay_and_pni() {
    block_on(async {
        let trust = KeyPair::generate(&mut rng().unwrap());
        let alice_fixture = Fixture::new(40, 2, None, trust.public_key, false);
        let bob_fixture = Fixture::new(41, 3, None, trust.public_key, true);
        let mut alice = alice_fixture.open();
        let mut bob = bob_fixture.open();
        let batch = bob.prepare_prekeys(ServiceIdKind::Aci, 2).unwrap();
        assert_eq!((batch.ec.len(), batch.kyber.len()), (2, 2));
        let ec_ids: Vec<_> = batch.ec.iter().map(|key| key.id().unwrap()).collect();
        bob.mark_prekeys_attempted(ServiceIdKind::Aci, PreKeyKind::Ec)
            .unwrap();
        drop(bob);
        let mut bob = bob_fixture.open();
        let retry = bob.prepare_prekeys(ServiceIdKind::Aci, 2).unwrap();
        assert!(retry.ec.is_empty() && retry.ec_uncertain);
        assert_eq!(retry.kyber.len(), 2);
        bob.resolve_prekey_upload(ServiceIdKind::Aci, PreKeyKind::Ec, false)
            .unwrap();
        let replacement = bob.prepare_prekeys(ServiceIdKind::Aci, 2).unwrap();
        assert!(
            replacement
                .ec
                .iter()
                .all(|key| !ec_ids.contains(&key.id().unwrap()))
        );
        bob.mark_prekeys_attempted(ServiceIdKind::Aci, PreKeyKind::Ec)
            .unwrap();
        bob.mark_prekeys_uploaded(ServiceIdKind::Aci, PreKeyKind::Ec)
            .unwrap();
        bob.mark_prekeys_attempted(ServiceIdKind::Aci, PreKeyKind::Kyber)
            .unwrap();
        bob.mark_prekeys_uploaded(ServiceIdKind::Aci, PreKeyKind::Kyber)
            .unwrap();
        assert_eq!(
            bob.prekeys_uploaded(ServiceIdKind::Aci).unwrap(),
            (true, true)
        );
        let alice_id = alice.own_aci();
        let bob_id = bob.own_aci();
        let stamp = time(100);
        let q = alice
            .queue_text(bob_id, "local synthetic greeting", stamp)
            .unwrap();
        let job = alice.outbox_item(q).unwrap();
        let first = alice
            .prepare_queued(q, &[bundle(&bob, ServiceIdKind::Aci, true)])
            .await
            .unwrap();
        assert_eq!(
            first[0].ciphertext.message_type(),
            CiphertextMessageType::PreKey
        );
        let saved_wire = first[0].ciphertext.serialize().to_vec();
        drop(alice);
        let mut alice = alice_fixture.open();
        let retry = alice.prepare_queued(q, &[]).await.unwrap();
        assert_eq!(retry[0].ciphertext.serialize(), saved_wire);
        alice.mark_uncertain(q).unwrap();
        assert!(alice.next_queued().unwrap().is_none());
        alice.retry(q).unwrap();
        assert_eq!(
            alice.prepare_queued(q, &[]).await.unwrap()[0]
                .ciphertext
                .serialize(),
            saved_wire
        );
        let raw = envelope(
            alice_id,
            alice.own_device_id(),
            bob_id,
            job.timestamp,
            &first[0],
            9,
        );
        let before = bob.sequence().unwrap();
        let mut damaged = wire::Envelope::decode(raw.as_slice()).unwrap();
        damaged.content.as_mut().unwrap()[20] ^= 1;
        assert!(
            bob.receive(&damaged.encode_to_vec(), time(200))
                .await
                .is_err()
        );
        assert_eq!(bob.sequence().unwrap(), before);
        assert!(matches!(
            bob.receive(&raw, time(200)).await.unwrap(),
            ReceiveOutcome::Message(_)
        ));
        assert_eq!(bob.messages().unwrap()[0].body, "local synthetic greeting");
        let after = bob.sequence().unwrap();
        assert_eq!(
            bob.receive(&raw, time(200)).await.unwrap(),
            ReceiveOutcome::Duplicate
        );
        assert_eq!(bob.sequence().unwrap(), after);
        drop(bob);
        let mut bob = bob_fixture.open();
        assert_eq!(
            bob.receive(&raw, time(200)).await.unwrap(),
            ReceiveOutcome::Duplicate
        );
        let private = fs::read(&bob.paths.active).unwrap();
        assert!(
            !private
                .windows(24)
                .any(|b| b == b"local synthetic greeting")
        );
        assert!(
            !private
                .windows(32)
                .any(|b| b == &**bob_fixture.key.borrow().as_ref().unwrap())
        );
        alice.mark_submitted(q).unwrap();
        assert!(
            alice
                .queued()
                .unwrap()
                .iter()
                .any(|job| job.kind == QueueKind::Sync)
        );
        let reply = bob
            .queue_text(alice_id, "local ratchet reply", time(300))
            .unwrap();
        let reply_job = bob.outbox_item(reply).unwrap();
        let reply_wire = bob
            .prepare_queued(
                reply,
                &[RecipientDevice {
                    device_id: alice.own_device_id(),
                    bundle: None,
                }],
            )
            .await
            .unwrap();
        assert_eq!(
            reply_wire[0].ciphertext.message_type(),
            CiphertextMessageType::Whisper
        );
        let raw_reply = envelope(
            bob_id,
            bob.own_device_id(),
            alice_id,
            reply_job.timestamp,
            &reply_wire[0],
            10,
        );
        assert!(matches!(
            alice.receive(&raw_reply, time(400)).await.unwrap(),
            ReceiveOutcome::Message(_)
        ));
        let receipt = wire::Envelope {
            kind: Some(wire::SERVER_RECEIPT),
            client_timestamp: Some(job.timestamp.epoch_millis()),
            source_binary: Some(bob_id.service_id_binary()),
            destination_binary: Some(alice_id.service_id_binary()),
            server_guid_binary: Some(vec![11; 16]),
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(
            alice.receive(&receipt, time(400)).await.unwrap(),
            ReceiveOutcome::Receipt
        );
        assert_eq!(alice.messages().unwrap()[0].state, Delivery::Delivered);
        let conversation = bob
            .conversations()
            .unwrap()
            .into_iter()
            .find(|c| c.target == alice_id)
            .unwrap();
        bob.mark_read(conversation.id).unwrap();
        assert_eq!(bob.conversations().unwrap()[0].unread, 0);
        let read = bob
            .queued()
            .unwrap()
            .into_iter()
            .find(|q| q.kind == QueueKind::Receipt)
            .unwrap();
        let read_wire = bob
            .prepare_queued(
                read.id,
                &[RecipientDevice {
                    device_id: alice.own_device_id(),
                    bundle: None,
                }],
            )
            .await
            .unwrap();
        assert_eq!(
            alice
                .receive(
                    &envelope(
                        bob_id,
                        bob.own_device_id(),
                        alice_id,
                        read.timestamp,
                        &read_wire[0],
                        12
                    ),
                    time(500)
                )
                .await
                .unwrap(),
            ReceiveOutcome::Receipt
        );
        assert_eq!(alice.messages().unwrap()[0].state, Delivery::Read);
        let pni = bob.account.pni.unwrap();
        let pq = alice
            .queue_text(pni, "PNI synthetic delivery", time(600))
            .unwrap();
        let pjob = alice.outbox_item(pq).unwrap();
        let pmessage = alice
            .prepare_queued(pq, &[bundle(&bob, ServiceIdKind::Pni, false)])
            .await
            .unwrap();
        assert!(matches!(
            bob.receive(
                &envelope(
                    alice_id,
                    alice.own_device_id(),
                    pni,
                    pjob.timestamp,
                    &pmessage[0],
                    13
                ),
                time(700)
            )
            .await
            .unwrap(),
            ReceiveOutcome::Message(_)
        ));
        assert!(
            bob.messages()
                .unwrap()
                .iter()
                .any(|m| m.body == "PNI synthetic delivery")
        );
        let mut tampered = fs::read(&alice.paths.active).unwrap();
        *tampered.last_mut().unwrap() ^= 1;
        fs::write(&alice.paths.active, tampered).unwrap();
        assert!(alice.messages().is_err());
    })
}

#[test]
fn sealed_sender_and_primary_sync_and_contact_blob() {
    block_on(async {
        let trust = KeyPair::generate(&mut rng().unwrap());
        let remote_fixture = Fixture::new(50, 2, None, trust.public_key, false);
        let linked_fixture = Fixture::new(51, 2, None, trust.public_key, false);
        let pair =
            IdentityKeyPair::try_from(linked_fixture.seed.aci_keys.identity.0.as_slice()).unwrap();
        let primary_fixture = Fixture::new(51, 1, Some(pair), trust.public_key, false);
        let mut remote = remote_fixture.open();
        let mut linked = linked_fixture.open();
        let mut primary = primary_fixture.open();
        let remote_id = remote.own_aci();
        let own_id = linked.own_aci();
        let q = remote
            .queue_text(own_id, "sealed synthetic peer", time(100))
            .unwrap();
        let item = remote.outbox_item(q).unwrap();
        let cipher = remote
            .prepare_queued(q, &[bundle(&linked, ServiceIdKind::Aci, false)])
            .await
            .unwrap();
        let mut random = rng().unwrap();
        let server = KeyPair::generate(&mut random);
        let cert = ServerCertificate::new(1234, server.public_key, &trust.private_key, &mut random)
            .unwrap();
        let remote_key =
            IdentityKeyPair::try_from(remote_fixture.seed.aci_keys.identity.0.as_slice()).unwrap();
        let sender = SenderCertificate::new(
            remote_id.service_id_string(),
            None,
            *remote_key.public_key(),
            remote.own_device_id(),
            time(60_000),
            cert,
            &server.private_key,
            &mut random,
        )
        .unwrap();
        let content = UnidentifiedSenderMessageContent::new(
            cipher[0].ciphertext.message_type(),
            sender,
            cipher[0].ciphertext.serialize().to_vec(),
            ContentHint::Default,
            None,
        )
        .unwrap();
        let (_, remote_state) = remote.load().unwrap();
        let sealed = sealed_sender_encrypt_from_usmc(
            &address(own_id, linked.own_device_id()),
            &content,
            &remote_state.aci.identities,
            &mut random,
        )
        .await
        .unwrap();
        let raw = wire::Envelope {
            kind: Some(wire::SEALED_SENDER),
            client_timestamp: Some(item.timestamp.epoch_millis()),
            server_timestamp: Some(item.timestamp.epoch_millis()),
            destination_binary: Some(own_id.service_id_binary()),
            server_guid_binary: Some(vec![21; 16]),
            content: Some(sealed),
            ..Default::default()
        }
        .encode_to_vec();
        assert!(matches!(
            linked.receive(&raw, time(500)).await.unwrap(),
            ReceiveOutcome::Message(_)
        ));
        assert!(
            linked
                .queued()
                .unwrap()
                .iter()
                .any(|job| job.kind == QueueKind::Receipt)
        );
        // Primary's actual identity was pre-pinned when the linked device was created.
        let sync = primary
            .queue_text(own_id, "note synced by primary", time(600))
            .unwrap();
        let syn = primary.outbox_item(sync).unwrap();
        assert_eq!(syn.kind, QueueKind::Sync);
        let bytes = primary
            .prepare_queued(sync, &[bundle(&linked, ServiceIdKind::Aci, false)])
            .await
            .unwrap();
        assert_eq!(
            linked
                .receive(
                    &envelope(
                        own_id,
                        primary.own_device_id(),
                        own_id,
                        syn.timestamp,
                        &bytes[0],
                        22
                    ),
                    time(800)
                )
                .await
                .unwrap(),
            ReceiveOutcome::Sync
        );
        assert!(
            linked
                .messages()
                .unwrap()
                .iter()
                .any(|m| m.outgoing && m.body == "note synced by primary")
        );
        // Primary sends the same actual Content/SyncMessage.Contacts attachment
        // pointer layout used by Signal Desktop, with an authenticated CDN fixture.
        let contact = wire::ContactDetails {
            aci_binary: Some(remote_id.service_id_binary()),
            name: Some("Synced contact".into()),
            number: Some("+12025550101".into()),
            ..Default::default()
        };
        let mut payload = Vec::new();
        contact.encode_length_delimited(&mut payload).unwrap();
        let key = [0x32u8; 64];
        let iv = [0x41u8; 16];
        let cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key[..32], &iv).unwrap();
        let mut encrypted = iv.to_vec();
        encrypted.extend_from_slice(&cipher.encrypt_padded_vec::<Pkcs7>(&payload));
        let mac = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key[32..]),
            &encrypted,
        );
        encrypted.extend_from_slice(mac.as_ref());
        let pointer = wire::AttachmentPointer {
            cdn_number: Some(3),
            cdn_key: Some("synthetic-blob".into()),
            key: Some(key.to_vec()),
            size: Some(payload.len() as u32),
            digest: Some(hex_sha(&encrypted).to_vec()),
            ..Default::default()
        };
        let (seq, mut state) = primary.load().unwrap();
        let timestamp = state.timestamp(time(900)).unwrap();
        let contact_job = state
            .add_queue(
                own_id,
                timestamp,
                QueueKind::Sync,
                wire::Content {
                    sync: Some(wire::SyncMessage {
                        contacts: Some(wire::SyncContacts {
                            blob: Some(pointer),
                            complete: Some(true),
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        primary.commit(seq, &state).unwrap();
        let job = primary.outbox_item(contact_job).unwrap();
        let bytes = primary
            .prepare_queued(
                contact_job,
                &[RecipientDevice {
                    device_id: linked.own_device_id(),
                    bundle: None,
                }],
            )
            .await
            .unwrap();
        let outcome = linked
            .receive(
                &envelope(
                    own_id,
                    primary.own_device_id(),
                    own_id,
                    job.timestamp,
                    &bytes[0],
                    23,
                ),
                time(1000),
            )
            .await
            .unwrap();
        let id = match outcome {
            ReceiveOutcome::ContactSync(id) => id,
            _ => panic!("missing contact job"),
        };
        let mut bad = encrypted.clone();
        bad[17] ^= 1;
        assert!(linked.apply_contact_blob(id, &bad).is_err());
        assert_eq!(linked.contact_jobs().unwrap().len(), 1);
        drop(linked);
        let mut linked = linked_fixture.open();
        linked.apply_contact_blob(id, &encrypted).unwrap();
        assert!(linked.contact_jobs().unwrap().is_empty());
        assert_eq!(
            linked
                .contacts()
                .unwrap()
                .iter()
                .find(|c| c.target == Some(remote_id))
                .unwrap()
                .name,
            "Synced contact"
        );
        let cid = linked
            .ensure_conversation(remote_id, Some("typed number"))
            .unwrap();
        assert_eq!(
            linked
                .conversations()
                .unwrap()
                .iter()
                .find(|c| c.id == cid)
                .unwrap()
                .name,
            "Synced contact"
        );
        assert!(linked.ensure_contact_sync(time(1100)).is_ok());
        let again = linked.ensure_contact_sync(time(1200)).unwrap();
        assert_eq!(linked.outbox_item(again).unwrap().kind, QueueKind::Sync);
    })
}

#[test]
fn durable_device_repair_and_quarantine_tombstone() {
    block_on(async {
        let trust = KeyPair::generate(&mut rng().unwrap());
        let a = Fixture::new(60, 2, None, trust.public_key, false);
        let b = Fixture::new(61, 3, None, trust.public_key, false);
        let shared = IdentityKeyPair::try_from(b.seed.aci_keys.identity.0.as_slice()).unwrap();
        let b2 = Fixture::new(61, 4, Some(shared), trust.public_key, false);
        let mut alice = a.open();
        let mut bob = b.open();
        let other = b2.open();
        let aid = alice.own_aci();
        let bid = bob.own_aci();
        let job = alice
            .queue_text(bid, "retained device bytes", time(10))
            .unwrap();
        let first = alice
            .prepare_queued(job, &[bundle(&bob, ServiceIdKind::Aci, false)])
            .await
            .unwrap();
        let retained = first[0].ciphertext.serialize().to_vec();
        alice.mark_attempted(job).unwrap();
        alice
            .reconcile_device_mismatch(job, &[other.own_device_id()], &[], &[])
            .unwrap();
        drop(alice);
        let mut alice = a.open();
        assert_eq!(
            alice.required_devices(job).unwrap(),
            vec![other.own_device_id()]
        );
        let bob_device = bob.own_device_id();
        let retained_device = || RecipientDevice {
            device_id: bob_device,
            bundle: None,
        };
        assert!(
            alice
                .prepare_queued(job, &[retained_device()])
                .await
                .is_err()
        );
        assert!(
            alice
                .prepare_queued(
                    job,
                    &[
                        retained_device(),
                        RecipientDevice {
                            device_id: other.own_device_id(),
                            bundle: None
                        }
                    ]
                )
                .await
                .is_err()
        );
        let repaired = alice
            .prepare_queued(
                job,
                &[retained_device(), bundle(&other, ServiceIdKind::Aci, false)],
            )
            .await
            .unwrap();
        assert_eq!(repaired.len(), 2);
        assert_eq!(repaired[0].ciphertext.serialize(), retained);
        assert!(alice.required_devices(job).unwrap().is_empty());
        let item = alice.outbox_item(job).unwrap();
        let raw = envelope(
            aid,
            alice.own_device_id(),
            bid,
            item.timestamp,
            &repaired[0],
            31,
        );
        assert!(matches!(
            bob.receive(&raw, time(20)).await.unwrap(),
            ReceiveOutcome::Message(_)
        ));
        alice.mark_attempted(job).unwrap(); // no software success result yet
        let receipt = wire::Envelope {
            kind: Some(wire::SERVER_RECEIPT),
            client_timestamp: Some(item.timestamp.epoch_millis()),
            source_binary: Some(bid.service_id_binary()),
            destination_binary: Some(aid.service_id_binary()),
            server_guid_binary: Some(vec![32; 16]),
            ..Default::default()
        }
        .encode_to_vec();
        alice.receive(&receipt, time(25)).await.unwrap();
        assert_eq!(alice.outbox_item(job).unwrap().state, Delivery::Submitted);
        assert!(
            alice
                .queued()
                .unwrap()
                .iter()
                .any(|entry| entry.kind == QueueKind::Sync)
        );
        // A deletion arriving before its text is still a durable tombstone. Both
        // the initial-chain ciphertexts are real libsignal messages.
        let text = alice
            .queue_text(bid, "deleted before arrival", time(30))
            .unwrap();
        let text_job = alice.outbox_item(text).unwrap();
        let text_wire = alice
            .prepare_queued(text, &[retained_device()])
            .await
            .unwrap();
        let (seq, mut state) = alice.load().unwrap();
        let stamp = state.timestamp(time(40)).unwrap();
        let delete = state
            .add_queue(
                bid,
                stamp,
                QueueKind::Text,
                wire::Content {
                    data: Some(wire::DataMessage {
                        timestamp: Some(stamp),
                        delete: Some(
                            wire::RemoteDelete {
                                target_timestamp: Some(text_job.timestamp.epoch_millis()),
                            }
                            .encode_to_vec(),
                        ),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        alice.commit(seq, &state).unwrap();
        let del_job = alice.outbox_item(delete).unwrap();
        let del_wire = alice
            .prepare_queued(delete, &[retained_device()])
            .await
            .unwrap();
        assert_eq!(
            bob.receive(
                &envelope(
                    aid,
                    alice.own_device_id(),
                    bid,
                    del_job.timestamp,
                    &del_wire[0],
                    33
                ),
                time(50)
            )
            .await
            .unwrap(),
            ReceiveOutcome::Sync
        );
        let text_env = envelope(
            aid,
            alice.own_device_id(),
            bid,
            text_job.timestamp,
            &text_wire[0],
            34,
        );
        let stored = bob.receive(&text_env, time(60)).await.unwrap();
        let id = match stored {
            ReceiveOutcome::Message(id) => id,
            _ => panic!("message expected"),
        };
        assert!(
            bob.messages()
                .unwrap()
                .iter()
                .any(|r| r.id == id && r.deleted && r.body == "Message deleted")
        );
        assert!(!bob.load().unwrap().1.raw_content.contains_key(&id));
        // Authenticated transport delivery with a tampered ciphertext: rejection
        // mutates no protocol data. Explicit quarantine is durable across reopen;
        // ACK may now proceed without discarding the raw bytes.
        let mut invalid = wire::Envelope::decode(text_env.as_slice()).unwrap();
        invalid.server_guid_binary = Some(vec![35; 16]);
        invalid.content.as_mut().unwrap()[20] ^= 0x80;
        let invalid = invalid.encode_to_vec();
        let before = bob.sequence().unwrap();
        assert!(bob.receive(&invalid, time(70)).await.is_err());
        assert_eq!(bob.sequence().unwrap(), before);
        assert_eq!(
            bob.quarantine_received(&invalid, time(70)).unwrap(),
            ReceiveOutcome::StoredUnsupported
        );
        let qid = bob.quarantined_ids().unwrap()[0];
        drop(bob);
        let mut bob = b.open();
        assert_eq!(
            bob.receive(&invalid, time(70)).await.unwrap(),
            ReceiveOutcome::Duplicate
        );
        assert!(bob.retry_quarantined(qid).await.is_err());
        assert_eq!(bob.quarantined_ids().unwrap(), vec![qid]);
    })
}

#[test]
fn official_inline_utf8_limit_urgent_contact_refresh_and_full_envelope_quarantine() {
    block_on(async {
        let trust = KeyPair::generate(&mut rng().unwrap());
        let fixture = Fixture::new(64, 2, None, trust.public_key, false);
        let same_identity =
            IdentityKeyPair::try_from(fixture.seed.aci_keys.identity.0.as_slice()).unwrap();
        let primary_fixture = Fixture::new(64, 1, Some(same_identity), trust.public_key, false);
        let primary = primary_fixture.open();
        let remote = Fixture::new(65, 3, None, trust.public_key, false);
        let mut linked = fixture.open();
        let exact = "é".repeat(1024);
        let large = "é".repeat(1025);
        assert_eq!(exact.len(), MAX_INLINE_TEXT_BYTES);
        assert_eq!(large.len(), MAX_INLINE_TEXT_BYTES + 2);
        let before = linked.sequence().unwrap();
        assert_eq!(
            linked.queue_text(remote.seed.aci, &large, time(10)),
            Err(Error::Invalid)
        );
        assert_eq!(linked.sequence().unwrap(), before);
        let text = linked
            .queue_text(remote.seed.aci, &exact, time(11))
            .unwrap();
        assert!(linked.outbox_item(text).unwrap().urgent);
        let note = linked
            .queue_text(linked.own_aci(), "self note", time(12))
            .unwrap();
        assert!(!linked.outbox_item(note).unwrap().urgent);
        let request = linked.ensure_contact_sync(time(20)).unwrap();
        assert!(linked.outbox_item(request).unwrap().urgent);
        assert_eq!(
            linked.queue_contact_request(time(21)).unwrap(),
            request,
            "pending refresh is coalesced"
        );
        linked
            .prepare_queued(request, &[bundle(&primary, ServiceIdKind::Aci, false)])
            .await
            .unwrap();
        assert_eq!(
            linked.queue_contact_request(time(22)).unwrap(),
            request,
            "prepared refresh is coalesced"
        );
        linked.mark_attempted(request).unwrap();
        drop(linked);
        let mut linked = fixture.open();
        assert_eq!(
            linked.ensure_contact_sync(time(23)).unwrap(),
            request,
            "reconnect never recreates an uncertain request"
        );
        assert_eq!(
            linked.outbox_item(request).unwrap().state,
            Delivery::Uncertain
        );
        let replacement = linked.queue_contact_request(time(24)).unwrap();
        assert_ne!(replacement, request);
        assert!(linked.outbox_item(replacement).unwrap().urgent);
        assert!(
            linked.outbox_item(replacement).unwrap().timestamp
                > linked.outbox_item(request).unwrap().timestamp
        );
        assert_eq!(
            linked.outbox_item(request).unwrap().state,
            Delivery::Uncertain
        );
        assert_eq!(linked.ensure_contact_sync(time(25)).unwrap(), replacement);
        linked
            .prepare_queued(
                replacement,
                &[RecipientDevice {
                    device_id: primary.own_device_id(),
                    bundle: None,
                }],
            )
            .await
            .unwrap();
        linked.mark_attempted(replacement).unwrap();
        linked.mark_submitted(replacement).unwrap();
        assert_ne!(
            linked.queue_contact_request(time(26)).unwrap(),
            replacement,
            "explicit refresh can request fresh contact data after completion"
        );
        // A transport-accepted envelope above the old 512KiB store limit is
        // retained unmodified for later processing, permitting its durable ACK.
        let large_envelope = vec![0xff; 700 * 1024];
        assert!(linked.receive(&large_envelope, time(30)).await.is_err());
        assert_eq!(
            linked
                .quarantine_received(&large_envelope, time(30))
                .unwrap(),
            ReceiveOutcome::StoredUnsupported
        );
        let quarantined = linked.quarantined_ids().unwrap()[0];
        drop(linked);
        let mut linked = fixture.open();
        assert_eq!(linked.quarantined_ids().unwrap(), vec![quarantined]);
        assert_eq!(
            linked
                .quarantine_received(&large_envelope, time(30))
                .unwrap(),
            ReceiveOutcome::Duplicate
        );
    });
}

#[test]
fn recovered_quarantined_contact_sync_creates_durable_attachment_job() {
    block_on(async {
        let trust = KeyPair::generate(&mut rng().unwrap());
        let fixture = Fixture::new(66, 2, None, trust.public_key, false);
        let same_identity =
            IdentityKeyPair::try_from(fixture.seed.aci_keys.identity.0.as_slice()).unwrap();
        let primary_fixture = Fixture::new(66, 1, Some(same_identity), trust.public_key, false);
        let mut primary = primary_fixture.open();
        let mut linked = fixture.open();
        linked.prepare_prekeys(ServiceIdKind::Aci, 1).unwrap();
        let recipient = bundle(&linked, ServiceIdKind::Aci, true);
        let ec_id: u32 = recipient
            .bundle
            .as_ref()
            .unwrap()
            .pre_key_id()
            .unwrap()
            .unwrap()
            .into();
        let pq_id: u32 = recipient
            .bundle
            .as_ref()
            .unwrap()
            .kyber_pre_key_id()
            .unwrap()
            .into();
        // Simulate unavailable local prekey material using only synthetic
        // keys. The later restore represents a recovered durable key record.
        let (seq, mut state) = linked.load().unwrap();
        let ec = state.aci.ec.0.remove(&ec_id).unwrap();
        let pq = state.aci.kyber.records.remove(&pq_id).unwrap();
        linked.commit(seq, &state).unwrap();
        let pointer = wire::AttachmentPointer {
            cdn_number: Some(3),
            cdn_key: Some("synthetic-recovered-contact".into()),
            key: Some(vec![3; 64]),
            size: Some(32),
            digest: Some(vec![4; 32]),
            ..Default::default()
        };
        let (seq, mut state) = primary.load().unwrap();
        let timestamp = state.timestamp(time(40)).unwrap();
        let job = state
            .add_queue(
                primary.own_aci(),
                timestamp,
                QueueKind::Sync,
                wire::Content {
                    sync: Some(wire::SyncMessage {
                        contacts: Some(wire::SyncContacts {
                            blob: Some(pointer),
                            complete: Some(true),
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        primary.commit(seq, &state).unwrap();
        let item = primary.outbox_item(job).unwrap();
        assert!(
            !item.urgent,
            "contact response is ordinary sync, distinct from the request"
        );
        let message = primary.prepare_queued(job, &[recipient]).await.unwrap();
        let raw = envelope(
            primary.own_aci(),
            primary.own_device_id(),
            linked.own_aci(),
            item.timestamp,
            &message[0],
            0x51,
        );
        assert!(linked.receive(&raw, time(50)).await.is_err());
        assert_eq!(
            linked.quarantine_received(&raw, time(50)).unwrap(),
            ReceiveOutcome::StoredUnsupported
        );
        let quarantine = linked.quarantined_ids().unwrap()[0];
        assert!(linked.contact_jobs().unwrap().is_empty());
        let (seq, mut state) = linked.load().unwrap();
        state.aci.ec.0.insert(ec_id, ec);
        state.aci.kyber.records.insert(pq_id, pq);
        linked.commit(seq, &state).unwrap();
        drop(linked);
        let mut linked = fixture.open();
        let outcome = linked.retry_quarantined(quarantine).await.unwrap();
        let ReceiveOutcome::ContactSync(job) = outcome else {
            panic!("recovered contact sync must create an attachment job")
        };
        assert!(linked.quarantined_ids().unwrap().is_empty());
        assert_eq!(linked.contact_jobs().unwrap()[0].id, job);
        drop(linked);
        assert_eq!(fixture.open().contact_jobs().unwrap()[0].id, job);
    });
}

/// The peer uses the actual Signal transport pointer encryption and v4
/// libsignal ciphertext. No credentials, account, or live CDN is involved.
#[test]
fn authenticated_direct_media_and_full_text_survive_restart_and_deletion() {
    block_on(async {
        let trust = KeyPair::generate(&mut rng().unwrap());
        let alice_fixture = Fixture::new(69, 2, None, trust.public_key, false);
        let bob_fixture = Fixture::new(70, 3, None, trust.public_key, false);
        let mut alice = alice_fixture.open();
        let mut bob = bob_fixture.open();
        let aid = alice.own_aci();
        let bid = bob.own_aci();
        let image = b"synthetic protected attachment bytes";
        let full_text = "Synthetic original long message. ".repeat(160);

        fn encrypted_attachment(
            payload: &[u8],
            mime: &str,
            cdn_key: &str,
        ) -> (wire::AttachmentPointer, Vec<u8>) {
            let mut random = rng().unwrap();
            let mut key = [0u8; 64];
            let mut iv = [0u8; 16];
            random.fill_bytes(&mut key);
            random.fill_bytes(&mut iv);
            let cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key[..32], &iv).unwrap();
            let mut encrypted = iv.to_vec();
            let mut padded = payload.to_vec();
            padded.extend_from_slice(&[0u8; 47]); // Signal extra cleartext-size privacy padding.
            encrypted.extend_from_slice(&cipher.encrypt_padded_vec::<Pkcs7>(&padded));
            let mac = ring::hmac::sign(
                &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key[32..]),
                &encrypted,
            );
            encrypted.extend_from_slice(mac.as_ref());
            (
                wire::AttachmentPointer {
                    cdn_number: Some(3),
                    cdn_key: Some(cdn_key.to_owned()),
                    content_type: Some(mime.to_owned()),
                    file_name: Some("fixture.bin".into()),
                    key: Some(key.to_vec()),
                    size: Some(payload.len() as u32),
                    digest: Some(hex_sha(&encrypted).to_vec()),
                    ..Default::default()
                },
                encrypted,
            )
        }

        let (image_pointer, image_blob) =
            encrypted_attachment(image, "image/png", "synthetic-image");
        let (text_pointer, text_blob) = encrypted_attachment(
            full_text.as_bytes(),
            "text/x-signal-plain",
            "synthetic-long-text",
        );
        let (seq, mut state) = alice.load().unwrap();
        let stamp = state.timestamp(time(100)).unwrap();
        let q = state
            .add_queue(
                bid,
                stamp,
                QueueKind::Text,
                wire::Content {
                    data: Some(wire::DataMessage {
                        timestamp: Some(stamp),
                        attachments: vec![
                            image_pointer.encode_to_vec(),
                            text_pointer.encode_to_vec(),
                        ],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        alice.commit(seq, &state).unwrap();
        let job = alice.outbox_item(q).unwrap();
        let encrypted = alice
            .prepare_queued(q, &[bundle(&bob, ServiceIdKind::Aci, false)])
            .await
            .unwrap();
        let incoming = envelope(
            aid,
            alice.own_device_id(),
            bid,
            job.timestamp,
            &encrypted[0],
            91,
        );
        let ReceiveOutcome::Message(mid) = bob.receive(&incoming, time(200)).await.unwrap() else {
            panic!("attachment-only message missing");
        };
        assert_eq!(
            bob.receive(&incoming, time(210)).await.unwrap(),
            ReceiveOutcome::Duplicate
        );
        let images = bob.attachment_views().unwrap();
        assert_eq!(images.len(), 2);
        let iid = AttachmentId {
            message: mid,
            index: 0,
        };
        let tid = AttachmentId {
            message: mid,
            index: 1,
        };
        assert_eq!(images[0].id, iid);
        assert_eq!(images[0].state, AttachmentState::Remote);
        assert_eq!(images[1].kind, AttachmentKind::LongText);
        assert_eq!(images[1].state, AttachmentState::Queued);
        assert_eq!(
            bob.pending_attachment_jobs()
                .unwrap()
                .iter()
                .map(|j| j.id)
                .collect::<Vec<_>>(),
            vec![tid]
        );
        assert!(bob.conversations().unwrap()[0].messages[0].text.is_empty());
        bob.request_attachment(iid).unwrap();
        assert_eq!(bob.pending_attachment_jobs().unwrap()[0].id, iid);
        bob.mark_attachment_failed(iid).unwrap();
        assert_eq!(
            bob.attachment_views().unwrap()[0].state,
            AttachmentState::Failed
        );
        bob.request_attachment(iid).unwrap();
        let mut tampered = image_blob.clone();
        tampered[19] ^= 1;
        assert!(matches!(
            bob.apply_attachment_blob(iid, &tampered),
            Err(Error::Decryption)
        ));
        assert!(bob.read_attachment(iid).is_err());
        assert!(bob.apply_attachment_blob(iid, &text_blob).is_err());
        bob.apply_attachment_blob(iid, &image_blob).unwrap();
        bob.apply_attachment_blob(tid, &text_blob).unwrap();
        assert!(bob.pending_attachment_jobs().unwrap().is_empty());
        assert_eq!(bob.read_attachment(iid).unwrap().bytes.as_slice(), image);
        assert_eq!(
            bob.read_attachment(tid).unwrap().bytes.as_slice(),
            full_text.as_bytes()
        );
        let image_path = bob_fixture.root.join(format!("signal.media.{mid}.0"));
        let text_path = bob_fixture.root.join(format!("signal.media.{mid}.1"));
        assert!(
            !fs::read(&image_path)
                .unwrap()
                .windows(image.len())
                .any(|w| w == image)
        );
        assert!(
            !fs::read(&text_path)
                .unwrap()
                .windows(32)
                .any(|w| w == &full_text.as_bytes()[..32])
        );
        drop(bob);
        let mut bob = bob_fixture.open();
        assert!(
            bob.attachment_views()
                .unwrap()
                .iter()
                .all(|v| v.state == AttachmentState::Downloaded)
        );
        assert_eq!(
            bob.read_attachment(tid).unwrap().bytes.as_slice(),
            full_text.as_bytes()
        );
        assert!(
            bob.read_attachment(AttachmentId {
                message: mid,
                index: 9
            })
            .is_err()
        );
        // An authenticated group message is retained separately; it never
        // impersonates a direct conversation or enters the attachment queue.
        let (seq, mut state) = alice.load().unwrap();
        let group_stamp = state.timestamp(time(300)).unwrap();
        let group = state
            .add_queue(
                bid,
                group_stamp,
                QueueKind::Text,
                wire::Content {
                    data: Some(wire::DataMessage {
                        timestamp: Some(group_stamp),
                        body: Some("synthetic unsupported group".into()),
                        group: Some(vec![0x0a, 1, 0x20]),
                        attachments: vec![image_pointer.encode_to_vec()],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        alice.commit(seq, &state).unwrap();
        let wire = alice
            .prepare_queued(
                group,
                &[RecipientDevice {
                    device_id: bob.own_device_id(),
                    bundle: None,
                }],
            )
            .await
            .unwrap();
        assert_eq!(
            bob.receive(
                &envelope(
                    aid,
                    alice.own_device_id(),
                    bid,
                    Timestamp::from_epoch_millis(group_stamp),
                    &wire[0],
                    92
                ),
                time(310)
            )
            .await
            .unwrap(),
            ReceiveOutcome::StoredUnsupported
        );
        let (conversations, _, _, attachments, group_count) =
            bob.ui_snapshot_with_attachments().unwrap();
        assert_eq!(conversations[0].messages.len(), 1);
        assert_eq!(attachments.len(), 2);
        assert_eq!(group_count, 1);

        let (seq, mut state) = alice.load().unwrap();
        let delete_stamp = state.timestamp(time(400)).unwrap();
        let delete = state
            .add_queue(
                bid,
                delete_stamp,
                QueueKind::Text,
                wire::Content {
                    data: Some(wire::DataMessage {
                        timestamp: Some(delete_stamp),
                        delete: Some(
                            wire::RemoteDelete {
                                target_timestamp: Some(stamp),
                            }
                            .encode_to_vec(),
                        ),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        alice.commit(seq, &state).unwrap();
        let ciphertext = alice
            .prepare_queued(
                delete,
                &[RecipientDevice {
                    device_id: bob.own_device_id(),
                    bundle: None,
                }],
            )
            .await
            .unwrap();
        assert_eq!(
            bob.receive(
                &envelope(
                    aid,
                    alice.own_device_id(),
                    bid,
                    Timestamp::from_epoch_millis(delete_stamp),
                    &ciphertext[0],
                    93
                ),
                time(410)
            )
            .await
            .unwrap(),
            ReceiveOutcome::Sync
        );
        assert!(bob.attachment_views().unwrap().is_empty());
        assert!(bob.read_attachment(iid).is_err());
        assert!(!image_path.exists() && !text_path.exists());
    });
}

#[test]
fn outbound_file_upload_recovers_before_real_ratchet_and_decrypts_on_recipient() {
    block_on(async {
        let trust = KeyPair::generate(&mut rng().unwrap());
        let alice_fixture = Fixture::new(74, 2, None, trust.public_key, false);
        let bob_fixture = Fixture::new(75, 3, None, trust.public_key, false);
        let mut alice = alice_fixture.open();
        let mut bob = bob_fixture.open();
        bob.prepare_prekeys(ServiceIdKind::Aci, 2).unwrap();
        let target = bob.own_aci();
        let clear = b"Synthetic outgoing confidential file fixture";
        let caption = "Synthetic confidential caption";
        let id = alice
            .queue_attachment(
                target,
                caption,
                "synthetic.txt",
                "text/plain",
                clear,
                time(100),
            )
            .unwrap();
        // Even an authenticated peer guessing the timestamp cannot mark a
        // file delivered before a CDN pointer or recipient send exists.
        let stamp = alice.outbox_item(id).unwrap().timestamp.epoch_millis();
        let (sequence, mut state) = alice.load().unwrap();
        update_receipt(
            &mut state,
            alice.own_aci(),
            target,
            &[stamp],
            Delivery::Delivered,
        )
        .unwrap();
        alice.commit(sequence, &state).unwrap();
        assert_eq!(alice.messages().unwrap()[0].state, Delivery::Pending);
        assert!(alice.next_queued().unwrap().is_none());
        assert_eq!(
            alice.attachment_views().unwrap()[0].state,
            AttachmentState::OutboundQueued
        );
        assert!(alice.prepare_queued(id, &[]).await.is_err());
        let upload = alice.begin_media_upload().unwrap().unwrap();
        assert_eq!(upload.id, id);
        assert_eq!(
            alice.attachment_views().unwrap()[0].state,
            AttachmentState::Uploading
        );
        assert!(alice.mark_attempted(id).is_err());
        assert!(alice.retry(id).is_err());
        assert!(alice.begin_media_upload().unwrap().is_none());
        let encrypted = upload.ciphertext;
        for entry in fs::read_dir(&alice_fixture.root).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes.windows(clear.len()).any(|w| w == clear));
            assert!(
                !bytes
                    .windows(caption.len())
                    .any(|w| w == caption.as_bytes())
            );
        }
        drop(alice);
        let mut alice = alice_fixture.open();
        assert_eq!(alice.outbox_item(id).unwrap().state, Delivery::Paused);
        assert_eq!(
            alice.attachment_views().unwrap()[0].state,
            AttachmentState::UploadFailed
        );
        assert!(alice.next_queued().unwrap().is_none());
        alice.retry(id).unwrap();
        let resumed = alice.begin_media_upload().unwrap().unwrap();
        assert_eq!(&*resumed.ciphertext, &*encrypted);
        alice.fail_media_upload(id).unwrap();
        assert!(alice.next_queued().unwrap().is_none());
        alice.retry(id).unwrap();
        let resumed = alice.begin_media_upload().unwrap().unwrap();
        assert_eq!(&*resumed.ciphertext, &*encrypted);
        assert!(
            alice
                .finish_media_upload(id, 2, "wrong-storage", time(120))
                .is_err()
        );
        assert!(alice.next_queued().unwrap().is_none());
        assert!(
            alice
                .finish_media_upload(id, 3, "invalid/object", time(120))
                .is_err()
        );
        assert!(alice.next_queued().unwrap().is_none());
        alice
            .finish_media_upload(id, 3, "synthetic-upload-key", time(120))
            .unwrap();
        let job = alice.next_queued().unwrap().unwrap();
        assert_eq!(job.id, id);
        assert_eq!(job.kind, QueueKind::Text);
        assert_eq!(job.state, Delivery::Pending);
        let (sequence, mut state) = alice.load().unwrap();
        update_receipt(
            &mut state,
            alice.own_aci(),
            target,
            &[stamp],
            Delivery::Delivered,
        )
        .unwrap();
        alice.commit(sequence, &state).unwrap();
        assert_eq!(alice.messages().unwrap()[0].state, Delivery::Pending);
        let own = alice.attachment_views().unwrap();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].state, AttachmentState::Downloaded);
        assert_eq!(&*alice.read_attachment(own[0].id).unwrap().bytes, clear);
        assert!(alice.begin_media_upload().unwrap().is_none());
        let prepared = alice
            .prepare_queued(id, &[bundle(&bob, ServiceIdKind::Aci, true)])
            .await
            .unwrap();
        let incoming = envelope(
            alice.own_aci(),
            alice.own_device_id(),
            target,
            job.timestamp,
            &prepared[0],
            92,
        );
        let ReceiveOutcome::Message(message) = bob.receive(&incoming, time(200)).await.unwrap()
        else {
            panic!("real encrypted recipient envelope must carry the attachment");
        };
        assert_eq!(bob.messages().unwrap()[0].body, caption);
        let id = AttachmentId { message, index: 0 };
        bob.request_attachment(id).unwrap();
        let download = bob.pending_attachment_jobs().unwrap();
        assert_eq!(download[0].cdn_key.as_deref(), Some("synthetic-upload-key"));
        let mut tampered = encrypted.to_vec();
        tampered[16] ^= 1;
        assert!(bob.apply_attachment_blob(id, &tampered).is_err());
        bob.apply_attachment_blob(id, &encrypted).unwrap();
        assert_eq!(&*bob.read_attachment(id).unwrap().bytes, clear);
    });
}

#[test]
fn outbound_note_to_self_is_normal_sync_only_after_upload_ack() {
    let trust = KeyPair::generate(&mut rng().unwrap());
    let fixture = Fixture::new(76, 2, None, trust.public_key, false);
    let mut store = fixture.open();
    let target = store.own_aci();
    let id = store
        .queue_attachment(
            target,
            "",
            "self.txt",
            "text/plain",
            b"synthetic",
            time(100),
        )
        .unwrap();
    assert!(store.next_queued().unwrap().is_none());
    assert_eq!(store.begin_media_upload().unwrap().unwrap().id, id);
    store
        .finish_media_upload(id, 3, "synthetic-self-key", time(110))
        .unwrap();
    drop(store);
    let store = fixture.open();
    let job = store.next_queued().unwrap().unwrap();
    assert_eq!(job.id, id);
    assert_eq!(job.kind, QueueKind::Sync);
    assert_eq!(
        store.attachment_views().unwrap()[0].state,
        AttachmentState::Downloaded
    );
}

#[test]
fn direct_text_selector_preserves_pending_uploaded_media_and_skips_it() {
    let trust = KeyPair::generate(&mut rng().unwrap());
    let fixture = Fixture::new(78, 2, None, trust.public_key, false);
    let remote = Fixture::new(79, 3, None, trust.public_key, false);
    let mut store = fixture.open();
    let peer = remote.open().own_aci();
    let mut media = Vec::new();
    for target in [store.own_aci(), peer] {
        let id = store.queue_attachment(target, "", "fixture.txt", "text/plain", b"synthetic", time(100)).unwrap();
        assert_eq!(store.begin_media_upload().unwrap().unwrap().id, id);
        store.finish_media_upload(id, 3, "fixture-object", time(110)).unwrap();
        media.push(id);
    }
    assert!(store.next_direct_queued().unwrap().is_none());
    let text = store.queue_text(peer, "Synthetic direct text", time(120)).unwrap();
    let selected = store.next_direct_queued().unwrap().unwrap();
    assert_eq!(selected.id, text);
    assert!(selected.direct_text_compatible);
    let own_text = store.queue_text(store.own_aci(), "Synthetic Note to Self", time(121)).unwrap();
    let sync = store.outbox_item(own_text).unwrap();
    assert_eq!(sync.kind, QueueKind::Sync);
    assert!(sync.direct_text_compatible);
    let contact_sync = store.queue_contact_request(time(122)).unwrap();
    assert!(store.outbox_item(contact_sync).unwrap().direct_text_compatible);
    for id in &media {
        let retained = store.outbox_item(*id).unwrap();
        assert_eq!(retained.state, Delivery::Pending);
        assert!(!retained.direct_text_compatible);
    }
    drop(store);
    let reopened = fixture.open();
    assert_eq!(reopened.next_direct_queued().unwrap().unwrap().id, text);
    assert_eq!(reopened.next_queued().unwrap().unwrap().id, media[0]);
}

#[test]
fn outbound_upload_discard_is_only_available_before_acknowledged_pointer() {
    let trust = KeyPair::generate(&mut rng().unwrap());
    let fixture = Fixture::new(77, 2, None, trust.public_key, false);
    let mut store = fixture.open();
    let target = store.own_aci();
    let clear = b"synthetic discard";
    let queue = store
        .queue_attachment(target, "", "file.txt", "text/plain", clear, time(100))
        .unwrap();
    let attachment = store.attachment_views().unwrap()[0].id;
    assert_eq!(store.begin_media_upload().unwrap().unwrap().id, queue);
    assert!(store.discard_media_upload(attachment).is_err());
    store.fail_media_upload(queue).unwrap();
    store.discard_media_upload(attachment).unwrap();
    assert!(store.attachment_views().unwrap().is_empty());
    assert!(store.queued().unwrap().is_empty());
    assert!(store.messages().unwrap().is_empty());
    drop(store);
    let mut store = fixture.open();
    let queue = store
        .queue_attachment(target, "", "file.txt", "text/plain", clear, time(110))
        .unwrap();
    let attachment = store.attachment_views().unwrap()[0].id;
    assert_eq!(store.begin_media_upload().unwrap().unwrap().id, queue);
    store
        .finish_media_upload(queue, 3, "synthetic-confirmed", time(120))
        .unwrap();
    assert!(store.discard_media_upload(attachment).is_err());
    assert_eq!(store.next_queued().unwrap().unwrap().kind, QueueKind::Sync);
}

#[test]
fn group_attachment_upload_fanout_and_linked_sync_are_authenticated() {
    block_on(async {
        let trust = KeyPair::generate(&mut rng().unwrap());
        let shared = IdentityKeyPair::generate(&mut rng().unwrap());
        let alice_f = Fixture::new(81, 1, Some(shared), trust.public_key, false);
        let linked_f = Fixture::new(81, 2, Some(shared), trust.public_key, false);
        let bob_f = Fixture::new(82, 1, None, trust.public_key, false);
        let carol_f = Fixture::new(83, 1, None, trust.public_key, false);
        let outsider_f = Fixture::new(84, 1, None, trust.public_key, false);
        let mut alice = alice_f.open();
        let mut bob = bob_f.open();
        let mut carol = carol_f.open();
        let mut linked = linked_f.open();
        let mut outsider = outsider_f.open();
        for store in [&mut alice, &mut bob, &mut carol, &mut linked, &mut outsider] {
            store.prepare_prekeys(ServiceIdKind::Aci, 2).unwrap();
        }
        let key = [0x45; 32];
        let own = alice.own_aci();
        let original = [own, bob.own_aci(), outsider.own_aci()];
        let latest = [own, bob.own_aci(), carol.own_aci()];
        let context = |revision| {
            wire::GroupContextV2 {
                master_key: Some(key.to_vec()),
                revision: Some(revision),
                group_change: None,
                delete_data: None,
            }
            .encode_to_vec()
        };
        // Bootstrap the synthetic discovered group at the already authenticated
        // store boundary. Every actual attachment recipient and sync below
        // goes through real libsignal ratchet encryption and envelope opening.
        let (sequence, mut journal) = alice.load().unwrap();
        let stamp = time(100).epoch_millis();
        groups::receive_group(
            &mut journal,
            bob.own_aci(),
            bob.own_device_id(),
            false,
            false,
            stamp,
            &wire::DataMessage {
                body: Some("Synthetic discovery".into()),
                timestamp: Some(stamp),
                group: Some(context(1)),
                ..Default::default()
            },
            b"synthetic discovery envelope",
        )
        .unwrap();
        alice.commit(sequence, &journal).unwrap();
        alice
            .apply_group_state(synthetic_group_state(key, 1, &original, false))
            .unwrap();
        let group = alice.group_conversations().unwrap()[0].id;
        let clear = b"synthetic group attachment contents";
        let caption = "Synthetic group attachment caption";
        let upload_id = alice
            .queue_group_attachment(
                group,
                caption,
                "fixture.txt",
                "text/plain",
                clear,
                time(200),
            )
            .unwrap();
        let item = alice.outbox_item(upload_id).unwrap();
        let message = item.message_id.unwrap();
        assert_eq!(item.kind, QueueKind::MediaUpload);
        assert!(item.group && item.target == own);
        assert!(alice.next_queued().unwrap().is_none());
        assert_eq!(
            alice.attachment_views().unwrap()[0].state,
            AttachmentState::OutboundQueued
        );
        let upload = alice.begin_media_upload().unwrap().unwrap();
        assert_eq!(upload.id, upload_id);
        assert_eq!(*upload.group.unwrap().master_key, key);
        let encrypted = upload.ciphertext;
        drop(alice);
        let mut alice = alice_f.open();
        assert_eq!(
            alice.outbox_item(upload_id).unwrap().state,
            Delivery::Paused
        );
        assert!(alice.group_conversations().unwrap()[0].can_retry);
        alice.retry_group(group).unwrap();
        let resumed = alice.begin_media_upload().unwrap().unwrap();
        assert_eq!(&*resumed.ciphertext, &*encrypted);
        assert!(resumed.group.is_some());
        // Fresh membership before CDN allocation changes the original roster.
        alice
            .apply_group_state(synthetic_group_state(key, 2, &latest, false))
            .unwrap();
        assert!(alice.group_media_upload_authorized(upload_id).unwrap());
        assert!(alice.next_queued().unwrap().is_none());
        alice
            .finish_media_upload(upload_id, 3, "synthetic-group-upload-key", time(220))
            .unwrap();
        assert!(alice.begin_media_upload().unwrap().is_none());
        assert!(
            alice.next_queued().unwrap().is_none(),
            "CDN ACK is not a recipient send"
        );
        let pending = alice.next_group_fetch().unwrap().unwrap();
        assert_eq!(*pending.master_key, key);
        assert_eq!(
            alice.attachment_views().unwrap()[0].state,
            AttachmentState::Downloaded
        );
        assert_eq!(
            &*alice
                .read_attachment(AttachmentId { message, index: 0 })
                .unwrap()
                .bytes,
            clear
        );
        drop(alice);
        let mut alice = alice_f.open();
        assert!(alice.next_queued().unwrap().is_none());
        // Fanout is generated only with a fresh roster after the ACK.
        alice
            .apply_group_state(synthetic_group_state(key, 3, &latest, false))
            .unwrap();
        let jobs = alice
            .queued()
            .unwrap()
            .into_iter()
            .filter(|job| job.kind == QueueKind::GroupText)
            .collect::<Vec<_>>();
        assert_eq!(
            jobs.iter().map(|job| job.target).collect::<BTreeSet<_>>(),
            [bob.own_aci(), carol.own_aci()].into_iter().collect()
        );
        assert!(
            jobs.iter()
                .all(|job| job.group && job.message_id == Some(message))
        );
        let (_, state) = alice.load().unwrap();
        let pointers = state
            .outbox
            .iter()
            .filter(|job| job.kind == QueueKind::GroupText)
            .map(|job| {
                let data = wire::Content::decode(wire::unpad(&job.payload.0).unwrap())
                    .unwrap()
                    .data
                    .unwrap();
                assert_eq!(
                    wire::GroupContextV2::decode(data.group.as_deref().unwrap())
                        .unwrap()
                        .revision,
                    Some(3)
                );
                data.attachments[0].clone()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            pointers[0], pointers[1],
            "one acknowledged pointer reused for all members"
        );
        let ptr = wire::AttachmentPointer::decode(pointers[0].as_slice()).unwrap();
        assert_eq!(ptr.cdn_key.as_deref(), Some("synthetic-group-upload-key"));
        let pointer = pointers[0].clone();
        for (index, recipient) in [&mut bob, &mut carol].into_iter().enumerate() {
            let job = jobs
                .iter()
                .find(|job| job.target == recipient.own_aci())
                .unwrap();
            assert!(alice.group_send_authorized(job.id).unwrap());
            let prepared = alice
                .prepare_queued(job.id, &[bundle(recipient, ServiceIdKind::Aci, true)])
                .await
                .unwrap();
            alice.mark_attempted(job.id).unwrap();
            let raw = envelope(
                own,
                alice.own_device_id(),
                recipient.own_aci(),
                job.timestamp,
                &prepared[0],
                121 + index as u8,
            );
            assert_eq!(
                recipient.receive(&raw, time(300)).await.unwrap(),
                ReceiveOutcome::Sync
            );
            assert!(
                recipient.attachment_views().unwrap().is_empty(),
                "no group pointer before roster authentication"
            );
            assert_eq!(
                recipient
                    .apply_group_state(synthetic_group_state(key, 3, &latest, false))
                    .unwrap(),
                1
            );
            let views = recipient.attachment_views().unwrap();
            assert_eq!(views.len(), 1);
            assert_eq!(views[0].state, AttachmentState::Remote);
            recipient.request_attachment(views[0].id).unwrap();
            assert_eq!(
                recipient.pending_attachment_jobs().unwrap()[0]
                    .cdn_key
                    .as_deref(),
                Some("synthetic-group-upload-key")
            );
            let mut corrupted = encrypted.to_vec();
            corrupted[18] ^= 1;
            assert!(
                recipient
                    .apply_attachment_blob(views[0].id, &corrupted)
                    .is_err()
            );
            recipient
                .apply_attachment_blob(views[0].id, &encrypted)
                .unwrap();
            assert_eq!(
                &*recipient.read_attachment(views[0].id).unwrap().bytes,
                clear
            );
            alice.mark_submitted(job.id).unwrap();
            let state = alice
                .messages()
                .unwrap()
                .into_iter()
                .find(|row| row.id == message)
                .unwrap()
                .state;
            assert_eq!(
                state,
                if index == 0 {
                    Delivery::Pending
                } else {
                    Delivery::Submitted
                }
            );
        }
        let (_, state) = alice.load().unwrap();
        let transcript = state
            .outbox
            .iter()
            .filter(|job| job.kind == QueueKind::Sync)
            .filter_map(|job| {
                Some((
                    job.id,
                    wire::Content::decode(wire::unpad(&job.payload.0)?)
                        .ok()?
                        .sync?
                        .sent?,
                ))
            })
            .collect::<Vec<_>>();
        assert_eq!(transcript.len(), 1);
        assert_eq!(
            transcript[0].1.message.as_ref().unwrap().attachments,
            vec![pointer.clone()]
        );
        assert_eq!(transcript[0].1.unidentified_status.len(), 2);
        let sync = alice.outbox_item(transcript[0].0).unwrap();
        let prepared = alice
            .prepare_queued(sync.id, &[bundle(&linked, ServiceIdKind::Aci, true)])
            .await
            .unwrap();
        let raw = envelope(
            own,
            alice.own_device_id(),
            linked.own_aci(),
            sync.timestamp,
            &prepared[0],
            124,
        );
        linked.receive(&raw, time(400)).await.unwrap();
        assert!(linked.attachment_views().unwrap().is_empty());
        drop(linked);
        let mut linked = linked_f.open();
        linked
            .apply_group_state(synthetic_group_state(key, 3, &latest, false))
            .unwrap();
        assert!(linked.group_conversations().unwrap()[0].messages[0].mine);
        let view = linked.attachment_views().unwrap().pop().unwrap();
        linked.apply_attachment_blob(view.id, &encrypted).unwrap();
        assert_eq!(&*linked.read_attachment(view.id).unwrap().bytes, clear);
        // Independent member receipts determine aggregate delivery/read state.
        let stamp = jobs[0].timestamp.epoch_millis();
        for (receipt, before, after) in [
            (
                Delivery::Delivered,
                Delivery::Submitted,
                Delivery::Delivered,
            ),
            (Delivery::Read, Delivery::Delivered, Delivery::Read),
        ] {
            for (index, member) in [bob.own_aci(), carol.own_aci()].into_iter().enumerate() {
                let (sequence, mut state) = alice.load().unwrap();
                update_receipt(&mut state, own, member, &[stamp], receipt).unwrap();
                alice.commit(sequence, &state).unwrap();
                assert_eq!(
                    alice
                        .messages()
                        .unwrap()
                        .into_iter()
                        .find(|row| row.id == message)
                        .unwrap()
                        .state,
                    if index == 0 { before } else { after }
                );
            }
        }
        // An authenticated pairwise sender outside the current roster cannot
        // introduce a pointer by presenting a valid GroupContextV2.
        let (sequence, mut state) = outsider.load().unwrap();
        let stamp = time(500).epoch_millis();
        let forged = state
            .add_queue(
                own,
                stamp,
                QueueKind::Text,
                wire::Content {
                    data: Some(wire::DataMessage {
                        group: Some(context(3)),
                        timestamp: Some(stamp),
                        attachments: vec![pointer],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        outsider.commit(sequence, &state).unwrap();
        let prepared = outsider
            .prepare_queued(forged, &[bundle(&alice, ServiceIdKind::Aci, false)])
            .await
            .unwrap();
        let raw = envelope(
            outsider.own_aci(),
            outsider.own_device_id(),
            own,
            Timestamp::from_epoch_millis(stamp),
            &prepared[0],
            125,
        );
        alice.receive(&raw, time(510)).await.unwrap();
        assert_eq!(
            alice
                .apply_group_state(synthetic_group_state(key, 3, &latest, false))
                .unwrap(),
            0
        );
        assert_eq!(alice.attachment_views().unwrap().len(), 1);
        let (_, state) = alice.load().unwrap();
        assert!(
            state
                .deferred
                .iter()
                .any(|record| record._source == "unsupported-group" && record._content.0 == raw)
        );
        assert!(
            !state
                .deferred
                .iter()
                .any(|record| record._source == "signal-group-receive-media-v1")
        );
        // A later attachment's committed fanout may not resume after revision drift.
        let second = alice
            .queue_group_attachment(group, "", "next.txt", "text/plain", clear, time(600))
            .unwrap();
        let second_message = alice.outbox_item(second).unwrap().message_id;
        alice.begin_media_upload().unwrap().unwrap();
        alice
            .finish_media_upload(second, 3, "synthetic-second-object", time(610))
            .unwrap();
        alice
            .apply_group_state(synthetic_group_state(key, 3, &latest, false))
            .unwrap();
        let old = alice
            .queued()
            .unwrap()
            .into_iter()
            .filter(|job| job.message_id == second_message)
            .collect::<Vec<_>>();
        assert_eq!(old.len(), 2);
        alice
            .apply_group_state(synthetic_group_state(key, 4, &[own, bob.own_aci()], false))
            .unwrap();
        for job in old {
            assert!(!alice.group_send_authorized(job.id).unwrap());
        }
        assert!(!alice.group_conversations().unwrap()[0].can_retry);
        // Membership denied before CDN creation leaves a cancellable local upload.
        let denied = alice
            .queue_group_attachment(group, "", "denied.txt", "text/plain", clear, time(700))
            .unwrap();
        let denied_message = alice.outbox_item(denied).unwrap().message_id.unwrap();
        assert_eq!(alice.begin_media_upload().unwrap().unwrap().id, denied);
        alice
            .apply_group_state(synthetic_group_state(key, 5, &[own, bob.own_aci()], true))
            .unwrap();
        assert!(!alice.group_media_upload_authorized(denied).unwrap());
        alice.fail_media_upload(denied).unwrap();
        assert!(
            alice
                .queue_group_attachment(
                    group,
                    "",
                    "not-allowed.txt",
                    "text/plain",
                    clear,
                    time(800)
                )
                .is_err()
        );
        alice
            .discard_media_upload(AttachmentId {
                message: denied_message,
                index: 0,
            })
            .unwrap();
    });
}
