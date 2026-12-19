// SPDX-License-Identifier: AGPL-3.0-only
//! Explicitly synthetic fixture only. The feature is never enabled by default.
//! Guest files belong exclusively to the `sigmsgproof` app ID.
use super::*;
use uuid::Uuid;
#[derive(Clone, Copy, Debug)]
pub enum Peer {
    Alice,
    Bob,
    Primary,
}
impl Peer {
    fn prefix(self) -> &'static str {
        match self {
            Self::Alice => "sigmsgproof.alice",
            Self::Bob => "sigmsgproof.bob",
            Self::Primary => "sigmsgproof.primary",
        }
    }
    fn slot(self) -> &'static str {
        match self {
            Self::Alice => "sigproof-alice",
            Self::Bob => "sigproof-bob",
            Self::Primary => "sigproof-primary",
        }
    }
    fn account(self) -> Result<AccountSeed> {
        let (id, device, seed) = match self {
            Self::Alice => (0x31, 2, 0x55),
            Self::Bob => (0x32, 3, 0x56),
            Self::Primary => (0x31, 1, 0x57),
        };
        let aci = ServiceId::Aci(Aci::from(Uuid::from_bytes([id; 16])));
        let pair = IdentityKeyPair::generate(&mut StdRng::from_seed([id; 32]));
        let mut random = StdRng::from_seed([seed; 32]);
        let signed = KeyPair::generate(&mut random);
        let pq = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut random);
        let signature = pair
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut random)
            .map_err(|_| Error::Invalid)?;
        let pq_signature = pair
            .private_key()
            .calculate_signature(&pq.public_key.serialize(), &mut random)
            .map_err(|_| Error::Invalid)?;
        let stamp = Timestamp::from_epoch_millis(1_700_000_000_000);
        let ec = SignedPreKeyRecord::new(100.into(), stamp, &signed, &signature);
        let pq = KyberPreKeyRecord::new(200.into(), stamp, &pq, &pq_signature);
        let seed = IdentitySeed {
            identity: SecretBytes(pair.serialize().to_vec()),
            signed: SecretBytes(ec.serialize()?),
            kyber: SecretBytes(pq.serialize()?),
            registration_id: 100 + u32::from(device),
        };
        let trust = KeyPair::generate(&mut StdRng::from_seed([0x68; 32]));
        Ok(AccountSeed {
            aci,
            pni: None,
            device: DeviceId::new(device).map_err(|_| Error::Invalid)?,
            aci_keys: seed,
            pni_keys: None,
            profile: Zeroizing::new([id; 32]),
            read_receipts: true,
            trust_roots: vec![trust.public_key],
        })
    }
}
/// Synthetic host wrapping adapter for controller tests. `synthetic_key` stays
/// in test memory. A fixed known wrapper is intentionally invalid for live use.
pub fn open_host(root: &Path, peer: Peer, synthetic_key: &[u8; 32]) -> Result<MessageStore> {
    let key = Zeroizing::new(*synthetic_key);
    let wrapper = [0x61; KEY_BYTES];
    // Use a synthetic in-memory wrapping adapter that authenticates the fixture
    // by actual AEAD. The caller's deterministic fixture key can reopen it.
    let remembered = std::cell::RefCell::new(Some(Zeroizing::new(*key)));
    let paths = Paths::with_prefix(root, peer.prefix());
    if !paths.wrapper.try_exists()? {
        install_wrap(&paths, &wrapper)?;
    }
    MessageStore::open_wrapped_paths(
        paths,
        peer.account()?,
        |_| Err(io::ErrorKind::PermissionDenied.into()),
        |wrapped| {
            if wrapped != &wrapper {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(**remembered.borrow().as_ref().expect("synthetic host key"))
        },
    )
}
/// Actual OS-wrapped synthetic fixture. Installed app ID must be sigmsgproof.
pub fn open_guest(peer: Peer) -> Result<MessageStore> {
    MessageStore::open_wrapped_paths(
        Paths::with_prefix(Path::new("/data"), peer.prefix()),
        peer.account()?,
        |key| violet::credential_vault::wrap(peer.slot(), key),
        |wrapper| violet::credential_vault::unwrap(peer.slot(), wrapper),
    )
}
/// A test peer's actual registered last-resort PQXDH bundle; no network.
pub fn bundle(store: &MessageStore) -> Result<RecipientDevice> {
    let (_, state) = store.load()?;
    let state = &state.aci;
    let signed =
        SignedPreKeyRecord::deserialize(&state.signed.0.values().next().ok_or(Error::State)?.0)?;
    let pq_id = state.kyber.last_resort.iter().next().ok_or(Error::State)?;
    let pq =
        KyberPreKeyRecord::deserialize(&state.kyber.records.get(pq_id).ok_or(Error::State)?.0)?;
    let bundle = PreKeyBundle::new(
        state.identities.registration_id(),
        store.own_device_id(),
        None,
        signed.id()?,
        signed.public_key()?,
        signed.signature()?,
        pq.id()?,
        pq.public_key()?,
        pq.signature()?,
        *state.identities.keypair()?.identity_key(),
    )?;
    RecipientDevice::from_bundle(bundle)
}
pub fn envelope(
    sender: &MessageStore,
    recipient: &MessageStore,
    job: &OutboxItem,
    out: &OutgoingDevice,
    guid: u8,
) -> Vec<u8> {
    wire::Envelope {
        kind: Some(
            if out.ciphertext.message_type() == CiphertextMessageType::PreKey {
                wire::PREKEY
            } else {
                wire::DOUBLE_RATCHET
            },
        ),
        client_timestamp: Some(job.timestamp.epoch_millis()),
        source_binary: Some(sender.own_aci().service_id_binary()),
        source_device: Some(sender.own_device_id().into()),
        destination_binary: Some(recipient.own_aci().service_id_binary()),
        server_guid_binary: Some(vec![guid; 16]),
        server_timestamp: Some(job.timestamp.epoch_millis()),
        content: Some(out.ciphertext.serialize().to_vec()),
        ..Default::default()
    }
    .encode_to_vec()
}
/// Actual Signal libsignal protocol exercise that also works after a full guest
/// reboot, because both peer identities and retained sent bytes are reproducible.
pub async fn exercise_guest() -> Result<bool> {
    let mut alice = open_guest(Peer::Alice)?;
    let mut bob = open_guest(Peer::Bob)?;
    let a = alice.own_aci();
    let b = bob.own_aci();
    let existing = !alice.messages()?.is_empty() || !bob.messages()?.is_empty();
    if !existing {
        alice.queue_text(b, "Synthetic native Signal ping", now()?)?;
    }
    let direct = alice
        .queued()?
        .into_iter()
        .find(|q| q.kind == QueueKind::Text && q.target == b)
        .ok_or(Error::State)?;
    let first = if direct.state == Delivery::Ready {
        alice.prepare_queued(direct.id, &[]).await?
    } else {
        alice.prepare_queued(direct.id, &[bundle(&bob)?]).await?
    };
    if first[0].ciphertext.message_type() != CiphertextMessageType::PreKey {
        return Err(Error::State);
    }
    let raw = envelope(&alice, &bob, &direct, &first[0], 0x31);
    let result = bob.receive(&raw, now()?).await?;
    if !matches!(
        result,
        ReceiveOutcome::Message(_) | ReceiveOutcome::Duplicate
    ) {
        return Err(Error::State);
    }
    if bob.receive(&raw, now()?).await? != ReceiveOutcome::Duplicate {
        return Err(Error::State);
    }
    if !bob
        .messages()?
        .iter()
        .any(|m| m.body == "Synthetic native Signal ping")
    {
        return Err(Error::State);
    }
    if bob
        .queued()?
        .iter()
        .all(|q| q.kind != QueueKind::Text || q.target != a)
    {
        bob.queue_text(a, "Synthetic native Signal reply", now()?)?;
    }
    let reply = bob
        .queued()?
        .into_iter()
        .find(|q| q.kind == QueueKind::Text && q.target == a)
        .ok_or(Error::State)?;
    let second = if reply.state == Delivery::Ready {
        bob.prepare_queued(reply.id, &[]).await?
    } else {
        bob.prepare_queued(
            reply.id,
            &[RecipientDevice {
                device_id: alice.own_device_id(),
                bundle: None,
            }],
        )
        .await?
    };
    if second[0].ciphertext.message_type() != CiphertextMessageType::Whisper {
        return Err(Error::State);
    }
    let raw = envelope(&bob, &alice, &reply, &second[0], 0x32);
    let result = alice.receive(&raw, now()?).await?;
    if !matches!(
        result,
        ReceiveOutcome::Message(_) | ReceiveOutcome::Duplicate
    ) {
        return Err(Error::State);
    }
    if alice.receive(&raw, now()?).await? != ReceiveOutcome::Duplicate {
        return Err(Error::State);
    }
    if !alice
        .messages()?
        .iter()
        .any(|m| m.body == "Synthetic native Signal reply")
    {
        return Err(Error::State);
    }
    println!(
        "Signal native synthetic fixture PASS: PQXDH prekey, ratchet reply, encrypted journals, durable replay markers; {}",
        if existing {
            "reopened previous store"
        } else {
            "created protected stores"
        }
    );
    Ok(existing)
}

/// A test-only discovered group on the deterministic synthetic Alice account.
/// The synthetic sent context follows the normal deferred roster path; no
/// network service or real linked-account state is used.
pub fn known_group(store: &mut MessageStore) -> Result<u64> {
    let alice = ServiceId::Aci(Aci::from(Uuid::from_bytes([0x31; 16])));
    let bob = ServiceId::Aci(Aci::from(Uuid::from_bytes([0x32; 16])));
    if store.own_aci() != alice {
        return Err(Error::Invalid);
    }
    let key = [0x47; 32];
    let (sequence, mut state) = store.load()?;
    let stamp = state.timestamp(now()?)?;
    let context = wire::GroupContextV2 {
        master_key: Some(key.to_vec()),
        revision: Some(1),
        group_change: None,
        delete_data: None,
    };
    groups::receive_group(
        &mut state,
        alice,
        DeviceId::new(1).map_err(|_| Error::Invalid)?,
        true,
        false,
        stamp,
        &wire::DataMessage {
            body: Some("Synthetic group discovery".into()),
            group: Some(context.encode_to_vec()),
            timestamp: Some(stamp),
            ..Default::default()
        },
        b"synthetic group fixture envelope",
    )?;
    store.commit(sequence, &state)?;
    let pending = store.next_group_fetch()?.ok_or(Error::State)?;
    store.apply_group_state(GroupState {
        group_id: pending.group_id,
        title: "Synthetic group fixture".into(),
        revision: 1,
        members: [alice, bob]
            .into_iter()
            .map(|service_id| GroupMemberState {
                service_id,
                administrator: false,
                joined_revision: 1,
            })
            .collect(),
        announcements_only: false,
        terminated: false,
        disappearing_seconds: 0,
    })?;
    store
        .group_conversations()?
        .into_iter()
        .find(|group| group.group_id == pending.group_id)
        .map(|group| group.id)
        .ok_or(Error::State)
}
