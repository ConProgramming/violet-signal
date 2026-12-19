// SPDX-License-Identifier: AGPL-3.0-only
//! Transaction-local libsignal trait implementations. Actual upstream records
//! are serialized inside the app's single encrypted commit, never separately.
use async_trait::async_trait;
use libsignal_protocol::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SecretBytes(pub Vec<u8>);
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct Peer {
    service: String,
    device: u32,
}
impl From<&ProtocolAddress> for Peer {
    fn from(address: &ProtocolAddress) -> Self {
        Self {
            service: address.name().to_owned(),
            device: address.device_id().into(),
        }
    }
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Identities {
    local: SecretBytes,
    registration: u32,
    peers: BTreeMap<String, SecretBytes>,
}
impl Identities {
    pub fn new(
        local: Vec<u8>,
        registration: u32,
        own_aci: &str,
        own_aci_key: &IdentityKey,
    ) -> Self {
        let mut peers = BTreeMap::new();
        peers.insert(
            own_aci.to_owned(),
            SecretBytes(own_aci_key.serialize().to_vec()),
        );
        Self {
            local: SecretBytes(local),
            registration,
            peers,
        }
    }
    pub fn matches(&self, bytes: &[u8], registration: u32) -> bool {
        self.local.0 == bytes && self.registration == registration
    }
    pub fn keypair(&self) -> Result<IdentityKeyPair, SignalProtocolError> {
        IdentityKeyPair::try_from(self.local.0.as_slice())
    }
    pub fn registration_id(&self) -> u32 {
        self.registration
    }
}
#[async_trait(?Send)]
impl IdentityKeyStore for Identities {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair, SignalProtocolError> {
        self.keypair()
    }
    async fn get_local_registration_id(&self) -> Result<u32, SignalProtocolError> {
        Ok(self.registration)
    }
    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        key: &IdentityKey,
    ) -> Result<IdentityChange, SignalProtocolError> {
        if !self
            .is_trusted_identity(address, key, Direction::Receiving)
            .await?
        {
            return Err(SignalProtocolError::UntrustedIdentity(address.clone()));
        }
        self.peers.insert(
            address.name().to_owned(),
            SecretBytes(key.serialize().to_vec()),
        );
        Ok(IdentityChange::NewOrUnchanged)
    }
    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        key: &IdentityKey,
        _: Direction,
    ) -> Result<bool, SignalProtocolError> {
        Ok(self
            .get_identity(address)
            .await?
            .is_none_or(|known| known == *key))
    }
    async fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<IdentityKey>, SignalProtocolError> {
        self.peers
            .get(address.name())
            .map(|b| IdentityKey::decode(&b.0))
            .transpose()
    }
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Sessions(BTreeMap<Peer, SecretBytes>);
impl Sessions {
    pub fn remove(&mut self, address: &ProtocolAddress) {
        self.0.remove(&Peer::from(address));
    }
    pub fn devices(&self, service: &str) -> Vec<DeviceId> {
        self.0
            .keys()
            .filter(|p| p.service == service)
            .filter_map(|p| DeviceId::try_from(p.device).ok())
            .collect()
    }
}
#[async_trait(?Send)]
impl SessionStore for Sessions {
    async fn load_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<SessionRecord>, SignalProtocolError> {
        self.0
            .get(&Peer::from(address))
            .map(|b| SessionRecord::deserialize(&b.0))
            .transpose()
    }
    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<(), SignalProtocolError> {
        self.0
            .insert(Peer::from(address), SecretBytes(record.serialize()?));
        Ok(())
    }
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct EcKeys(pub BTreeMap<u32, SecretBytes>);
#[async_trait(?Send)]
impl PreKeyStore for EcKeys {
    async fn get_pre_key(&self, id: PreKeyId) -> Result<PreKeyRecord, SignalProtocolError> {
        PreKeyRecord::deserialize(
            &self
                .0
                .get(&id.into())
                .ok_or(SignalProtocolError::InvalidPreKeyId)?
                .0,
        )
    }
    async fn save_pre_key(
        &mut self,
        id: PreKeyId,
        record: &PreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.0.insert(id.into(), SecretBytes(record.serialize()?));
        Ok(())
    }
    async fn remove_pre_key(&mut self, id: PreKeyId) -> Result<(), SignalProtocolError> {
        self.0.remove(&id.into());
        Ok(())
    }
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct SignedKeys(pub BTreeMap<u32, SecretBytes>);
#[async_trait(?Send)]
impl SignedPreKeyStore for SignedKeys {
    async fn get_signed_pre_key(
        &self,
        id: SignedPreKeyId,
    ) -> Result<SignedPreKeyRecord, SignalProtocolError> {
        SignedPreKeyRecord::deserialize(
            &self
                .0
                .get(&id.into())
                .ok_or(SignalProtocolError::InvalidSignedPreKeyId)?
                .0,
        )
    }
    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.0.insert(id.into(), SecretBytes(record.serialize()?));
        Ok(())
    }
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct KyberKeys {
    pub records: BTreeMap<u32, SecretBytes>,
    pub last_resort: BTreeSet<u32>,
    used: BTreeSet<(u32, u32, Vec<u8>)>,
}
#[async_trait(?Send)]
impl KyberPreKeyStore for KyberKeys {
    async fn get_kyber_pre_key(
        &self,
        id: KyberPreKeyId,
    ) -> Result<KyberPreKeyRecord, SignalProtocolError> {
        KyberPreKeyRecord::deserialize(
            &self
                .records
                .get(&id.into())
                .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?
                .0,
        )
    }
    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.records
            .insert(id.into(), SecretBytes(record.serialize()?));
        Ok(())
    }
    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        signed: SignedPreKeyId,
        base: &PublicKey,
    ) -> Result<(), SignalProtocolError> {
        let id: u32 = id.into();
        if !self.records.contains_key(&id) {
            return Err(SignalProtocolError::InvalidKyberPreKeyId);
        }
        if self.last_resort.contains(&id) {
            if !self
                .used
                .insert((id, signed.into(), base.serialize().to_vec()))
            {
                return Err(SignalProtocolError::InvalidMessage(
                    CiphertextMessageType::PreKey,
                    "reused last-resort base key".to_owned(),
                ));
            }
        } else {
            self.records.remove(&id);
        }
        Ok(())
    }
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct SenderKeys(BTreeMap<(Peer, Uuid), SecretBytes>);
#[async_trait(?Send)]
impl SenderKeyStore for SenderKeys {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        id: Uuid,
        record: &SenderKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.0
            .insert((Peer::from(sender), id), SecretBytes(record.serialize()?));
        Ok(())
    }
    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        id: Uuid,
    ) -> Result<Option<SenderKeyRecord>, SignalProtocolError> {
        self.0
            .get(&(Peer::from(sender), id))
            .map(|b| SenderKeyRecord::deserialize(&b.0))
            .transpose()
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct LocalState {
    pub identities: Identities,
    pub sessions: Sessions,
    pub ec: EcKeys,
    pub signed: SignedKeys,
    pub kyber: KyberKeys,
    pub sender_keys: SenderKeys,
    pub ec_counter: u32,
    pub pq_counter: u32,
    pub uploaded_ec: bool,
    pub uploaded_pq: bool,
    pub ec_upload_ids: BTreeSet<u32>,
    pub pq_upload_ids: BTreeSet<u32>,
    pub ec_attempted: bool,
    pub pq_attempted: bool,
}
impl LocalState {
    pub fn from_seed(
        own_aci: &str,
        own_aci_key: &IdentityKey,
        seed: &crate::IdentitySeed,
    ) -> Result<Self, SignalProtocolError> {
        let ec = SignedPreKeyRecord::deserialize(&seed.signed.0)?;
        let pq = KyberPreKeyRecord::deserialize(&seed.kyber.0)?;
        let signed_id: u32 = ec.id()?.into();
        let pq_id: u32 = pq.id()?.into();
        let mut signed = SignedKeys::default();
        signed.0.insert(signed_id, seed.signed.clone());
        let mut kyber = KyberKeys::default();
        kyber.records.insert(pq_id, seed.kyber.clone());
        kyber.last_resort.insert(pq_id);
        Ok(Self {
            identities: Identities::new(
                seed.identity.0.clone(),
                seed.registration_id,
                own_aci,
                own_aci_key,
            ),
            sessions: Sessions::default(),
            ec: EcKeys::default(),
            signed,
            kyber,
            sender_keys: SenderKeys::default(),
            ec_counter: 1,
            pq_counter: 1,
            uploaded_ec: false,
            uploaded_pq: false,
            ec_upload_ids: BTreeSet::new(),
            pq_upload_ids: BTreeSet::new(),
            ec_attempted: false,
            pq_attempted: false,
        })
    }
    pub fn identity_matches(&self, seed: &crate::IdentitySeed) -> bool {
        self.identities
            .matches(&seed.identity.0, seed.registration_id)
    }
}
