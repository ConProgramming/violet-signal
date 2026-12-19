// SPDX-License-Identifier: AGPL-3.0-only
//! A single-peer synthetic device using official identity/session/prekey traits.
//! The one-time Kyber store deletes a consumed key instead of acting as a
//! last-resort key store. This fixture deliberately does not model groups or
//! arbitrary peer enumeration.
use crate::vault::LabResult;
use async_trait::async_trait;
use libsignal_protocol::*;
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use std::time::SystemTime;
use zeroize::Zeroize;

const PRE_ID: u32 = 1;
const SIGNED_ID: u32 = 2;
const KYBER_ID: u32 = 3;

#[derive(Clone, Default)]
struct OneTimeKyber(Option<KyberPreKeyRecord>);

#[async_trait(?Send)]
impl KyberPreKeyStore for OneTimeKyber {
    async fn get_kyber_pre_key(
        &self,
        id: KyberPreKeyId,
    ) -> Result<KyberPreKeyRecord, SignalProtocolError> {
        if id != KYBER_ID.into() {
            return Err(SignalProtocolError::InvalidKyberPreKeyId);
        }
        self.0
            .clone()
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)
    }
    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        if id != KYBER_ID.into() {
            return Err(SignalProtocolError::InvalidKyberPreKeyId);
        }
        self.0 = Some(record.clone());
        Ok(())
    }
    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        _ec: SignedPreKeyId,
        _base: &PublicKey,
    ) -> Result<(), SignalProtocolError> {
        if id != KYBER_ID.into() || self.0.take().is_none() {
            return Err(SignalProtocolError::InvalidKyberPreKeyId);
        }
        Ok(())
    }
}

// Fixed synthetic IDs and one known remote peer make the proof easy to audit.
// Every serialized crypto record is official; the enclosing format is local.
#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    version: u32,
    registration: u32,
    own_address: String,
    remote_address: String,
    identity_keypair: Vec<u8>,
    remote_identity: Option<Vec<u8>>,
    session: Option<Vec<u8>>,
    ec_prekey: Option<Vec<u8>>,
    signed_prekey: Option<Vec<u8>>,
    pq_prekey: Option<Vec<u8>>,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        self.identity_keypair.zeroize();
        self.remote_identity.zeroize();
        self.session.zeroize();
        self.ec_prekey.zeroize();
        self.signed_prekey.zeroize();
        self.pq_prekey.zeroize();
    }
}

pub struct Device {
    local: ProtocolAddress,
    remote: ProtocolAddress,
    store: InMemSignalProtocolStore,
    kyber: OneTimeKyber,
}

fn signal<T, E: std::fmt::Display>(result: Result<T, E>) -> LabResult<T> {
    result.map_err(|error| error.to_string())
}

impl Device {
    pub fn new(
        local: ProtocolAddress,
        remote: ProtocolAddress,
        registration: u32,
        rng: &mut (impl Rng + CryptoRng),
    ) -> LabResult<Self> {
        let store = signal(InMemSignalProtocolStore::new(
            IdentityKeyPair::generate(rng),
            registration,
        ))?;
        Ok(Self {
            local,
            remote,
            store,
            kyber: OneTimeKyber::default(),
        })
    }

    pub async fn issue_prekeys(
        &mut self,
        rng: &mut (impl Rng + CryptoRng),
    ) -> LabResult<PreKeyBundle> {
        let identity = signal(self.store.get_identity_key_pair().await)?;
        let ec = KeyPair::generate(rng);
        let signed = KeyPair::generate(rng);
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng);
        let signed_signature = signal(
            identity
                .private_key()
                .calculate_signature(&signed.public_key.serialize(), rng),
        )?;
        let kyber_signature = signal(
            identity
                .private_key()
                .calculate_signature(&kyber.public_key.serialize(), rng),
        )?;
        let time = Timestamp::from_epoch_millis(1);
        signal(
            self.store
                .save_pre_key(PRE_ID.into(), &PreKeyRecord::new(PRE_ID.into(), &ec))
                .await,
        )?;
        signal(
            self.store
                .save_signed_pre_key(
                    SIGNED_ID.into(),
                    &SignedPreKeyRecord::new(SIGNED_ID.into(), time, &signed, &signed_signature),
                )
                .await,
        )?;
        signal(
            self.kyber
                .save_kyber_pre_key(
                    KYBER_ID.into(),
                    &KyberPreKeyRecord::new(KYBER_ID.into(), time, &kyber, &kyber_signature),
                )
                .await,
        )?;
        signal(PreKeyBundle::new(
            signal(self.store.get_local_registration_id().await)?,
            self.local.device_id(),
            Some((PRE_ID.into(), ec.public_key)),
            SIGNED_ID.into(),
            signed.public_key,
            signed_signature.into_vec(),
            KYBER_ID.into(),
            kyber.public_key,
            kyber_signature.into_vec(),
            *identity.identity_key(),
        ))
    }

    pub async fn start(
        &mut self,
        bundle: &PreKeyBundle,
        rng: &mut (impl Rng + CryptoRng),
    ) -> LabResult<()> {
        signal(
            initiate_session(
                &self.remote,
                &self.local,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                bundle,
                SystemTime::now(),
                rng,
            )
            .await,
        )
    }

    pub async fn encrypt(
        &mut self,
        text: &[u8],
        rng: &mut (impl Rng + CryptoRng),
    ) -> LabResult<CiphertextMessage> {
        signal(
            message_encrypt(
                text,
                &self.remote,
                &self.local,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                SystemTime::now(),
                rng,
            )
            .await,
        )
    }

    pub async fn decrypt(
        &mut self,
        wire: &CiphertextMessage,
        rng: &mut (impl Rng + CryptoRng),
    ) -> LabResult<Vec<u8>> {
        signal(
            message_decrypt(
                wire,
                &self.remote,
                &self.local,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &mut self.store.pre_key_store,
                &self.store.signed_pre_key_store,
                &mut self.kyber,
                rng,
            )
            .await,
        )
    }

    pub async fn version(&self) -> LabResult<u32> {
        let record =
            signal(self.store.load_session(&self.remote).await)?.ok_or("Session missing")?;
        signal(record.session_version())
    }

    pub async fn one_time_keys_consumed(&self) -> bool {
        matches!(
            self.store.get_pre_key(PRE_ID.into()).await,
            Err(SignalProtocolError::InvalidPreKeyId)
        ) && matches!(
            self.kyber.get_kyber_pre_key(KYBER_ID.into()).await,
            Err(SignalProtocolError::InvalidKyberPreKeyId)
        )
    }

    pub async fn snapshot(&self) -> LabResult<Snapshot> {
        let ec_prekey = match self.store.get_pre_key(PRE_ID.into()).await {
            Ok(record) => Some(signal(record.serialize())?),
            Err(SignalProtocolError::InvalidPreKeyId) => None,
            Err(error) => return Err(error.to_string()),
        };
        let signed_prekey = match self.store.get_signed_pre_key(SIGNED_ID.into()).await {
            Ok(record) => Some(signal(record.serialize())?),
            Err(SignalProtocolError::InvalidSignedPreKeyId) => None,
            Err(error) => return Err(error.to_string()),
        };
        let pq_prekey = match self.kyber.get_kyber_pre_key(KYBER_ID.into()).await {
            Ok(record) => Some(signal(record.serialize())?),
            Err(SignalProtocolError::InvalidKyberPreKeyId) => None,
            Err(error) => return Err(error.to_string()),
        };
        Ok(Snapshot {
            version: 1,
            registration: signal(self.store.get_local_registration_id().await)?,
            own_address: self.local.to_string(),
            remote_address: self.remote.to_string(),
            identity_keypair: signal(self.store.get_identity_key_pair().await)?
                .serialize()
                .into_vec(),
            remote_identity: signal(self.store.get_identity(&self.remote).await)?
                .map(|key| key.serialize().into_vec()),
            session: signal(self.store.load_session(&self.remote).await)?
                .map(|record| record.serialize())
                .transpose()
                .map_err(|error| error.to_string())?,
            ec_prekey,
            signed_prekey,
            pq_prekey,
        })
    }

    pub async fn reopen(
        local: ProtocolAddress,
        remote: ProtocolAddress,
        snapshot: Snapshot,
    ) -> LabResult<Self> {
        if snapshot.version != 1
            || snapshot.own_address != local.to_string()
            || snapshot.remote_address != remote.to_string()
            || snapshot.registration == 0
            || snapshot.registration >= 1 << 14
        {
            return Err("Snapshot does not match this synthetic device".into());
        }
        let identity = signal(IdentityKeyPair::try_from(
            snapshot.identity_keypair.as_slice(),
        ))?;
        if signal(identity.private_key().public_key())? != *identity.public_key() {
            return Err("Snapshot identity keys disagree".into());
        }
        let mut store = signal(InMemSignalProtocolStore::new(
            identity,
            snapshot.registration,
        ))?;
        if let Some(bytes) = &snapshot.remote_identity {
            let identity = signal(IdentityKey::try_from(bytes.as_slice()))?;
            signal(store.save_identity(&remote, &identity).await)?;
        }
        if let Some(bytes) = &snapshot.session {
            let record = signal(SessionRecord::deserialize(bytes))?;
            signal(store.store_session(&remote, &record).await)?;
        }
        if let Some(bytes) = &snapshot.ec_prekey {
            let record = signal(PreKeyRecord::deserialize(bytes))?;
            if signal(record.id())? != PRE_ID.into() {
                return Err("Wrong EC prekey ID".into());
            }
            signal(store.save_pre_key(PRE_ID.into(), &record).await)?;
        }
        if let Some(bytes) = &snapshot.signed_prekey {
            let record = signal(SignedPreKeyRecord::deserialize(bytes))?;
            if signal(record.id())? != SIGNED_ID.into() {
                return Err("Wrong signed prekey ID".into());
            }
            signal(store.save_signed_pre_key(SIGNED_ID.into(), &record).await)?;
        }
        let mut kyber = OneTimeKyber::default();
        if let Some(bytes) = &snapshot.pq_prekey {
            let record = signal(KyberPreKeyRecord::deserialize(bytes))?;
            if signal(record.id())? != KYBER_ID.into() {
                return Err("Wrong Kyber prekey ID".into());
            }
            signal(kyber.save_kyber_pre_key(KYBER_ID.into(), &record).await)?;
        }
        Ok(Self {
            local,
            remote,
            store,
            kyber,
        })
    }
}

pub fn parse_prekey(bytes: &[u8]) -> LabResult<CiphertextMessage> {
    signal(PreKeySignalMessage::try_from(bytes)).map(CiphertextMessage::PreKeySignalMessage)
}

pub fn parse_ratchet(bytes: &[u8]) -> LabResult<CiphertextMessage> {
    signal(SignalMessage::try_from(bytes)).map(CiphertextMessage::SignalMessage)
}
