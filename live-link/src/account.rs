use crate::{BAD_PROVISION, BAD_RECORD, Environment, LinkError, LinkErrorKind, Result, UNKNOWN_SUBMIT, network, wire::{DeviceName, ProvisionMessage}};
use aes::{Aes256, cipher::{KeyIvInit, StreamCipher}};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use libsignal_account_keys::AccountEntropyPool;
use libsignal_protocol::{GenericSignedPreKey, IdentityKey, IdentityKeyPair, KeyPair, KyberPreKeyRecord, PrivateKey, PublicKey, SignedPreKeyRecord, Timestamp, kem};
use prost::Message;
use rand::{CryptoRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{collections::BTreeMap, time::{SystemTime, UNIX_EPOCH}};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const RECORD_VERSION: u32 = 1;
const MAX_RECORD: usize = 128 * 1024;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Keys {
    identity: Vec<u8>, signed: Vec<u8>, kyber: Vec<u8>, registration_id: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublicPreKey { key_id: u32, public_key: String, signature: String }

impl Keys {
    fn generate(identity: IdentityKeyPair, rng: &mut (impl Rng + CryptoRng)) -> Result<Self> {
        let signed = KeyPair::generate(rng);
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng);
        let ec_sig = identity.private_key().calculate_signature(&signed.public_key.serialize(), rng).map_err(|_| BAD_PROVISION)?;
        let pq_sig = identity.private_key().calculate_signature(&kyber.public_key.serialize(), rng).map_err(|_| BAD_PROVISION)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| BAD_PROVISION)?;
        let timestamp = Timestamp::from_epoch_millis(now.as_millis().min(u64::MAX as u128) as u64);
        let ec_id = rng.random_range(1..=0x00ff_ffffu32);
        let pq_id = rng.random_range(1..=0x00ff_ffffu32);
        let ec = SignedPreKeyRecord::new(ec_id.into(), timestamp, &signed, &ec_sig);
        let pq = KyberPreKeyRecord::new(pq_id.into(), timestamp, &kyber, &pq_sig);
        Ok(Self { identity: identity.serialize().to_vec(), signed: ec.serialize().map_err(|_| BAD_PROVISION)?,
            kyber: pq.serialize().map_err(|_| BAD_PROVISION)?, registration_id: rng.random_range(1..=0x3fffu32) })
    }

    fn pair(&self) -> Result<IdentityKeyPair> {
        let pair = IdentityKeyPair::try_from(self.identity.as_slice()).map_err(|_| BAD_RECORD)?;
        if pair.private_key().public_key().map_err(|_| BAD_RECORD)? != *pair.public_key() { return Err(BAD_RECORD); }
        Ok(pair)
    }

    fn public_prekeys(&self) -> Result<(PublicPreKey, PublicPreKey)> {
        let ec = SignedPreKeyRecord::deserialize(&self.signed).map_err(|_| BAD_RECORD)?;
        let pq = KyberPreKeyRecord::deserialize(&self.kyber).map_err(|_| BAD_RECORD)?;
        let ec_keypair = ec.key_pair().map_err(|_| BAD_RECORD)?;
        pq.key_pair().map_err(|_| BAD_RECORD)?;
        let identity = self.pair()?;
        let ec_key = ec.public_key().map_err(|_| BAD_RECORD)?;
        let pq_key = pq.public_key().map_err(|_| BAD_RECORD)?;
        let ec_sig = ec.signature().map_err(|_| BAD_RECORD)?;
        let pq_sig = pq.signature().map_err(|_| BAD_RECORD)?;
        let ec_id: u32 = ec.id().map_err(|_| BAD_RECORD)?.into();
        let pq_id: u32 = pq.id().map_err(|_| BAD_RECORD)?.into();
        if ec_id == 0 || pq_id == 0 || !(1..=0x3fff).contains(&self.registration_id)
            || ec_keypair.private_key.public_key().map_err(|_| BAD_RECORD)? != ec_key
            || !identity.public_key().verify_signature(&ec_key.serialize(), &ec_sig)
            || !identity.public_key().verify_signature(&pq_key.serialize(), &pq_sig) {
            return Err(BAD_RECORD);
        }
        Ok((PublicPreKey { key_id: ec_id, public_key: STANDARD.encode(ec_key.serialize()), signature: STANDARD.encode(ec_sig) },
            PublicPreKey { key_id: pq_id, public_key: STANDARD.encode(pq_key.serialize()), signature: STANDARD.encode(pq_sig) }))
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PendingFields { verification_code: String, encrypted_device_name: String }

#[derive(Serialize, Deserialize)]
struct Record {
    version: u32,
    environment: Environment,
    aci: String,
    pni: Option<String>,
    number: Option<String>,
    password: String,
    device_id: Option<u32>,
    aci_keys: Keys,
    pni_keys: Option<Keys>,
    profile_key: Vec<u8>,
    account_entropy_pool: Option<String>,
    master_key: Option<Vec<u8>>,
    auth_credential_salt: Option<Vec<u8>>,
    media_root_backup_key: Option<Vec<u8>>,
    ephemeral_backup_key: Option<Vec<u8>>,
    read_receipts: bool,
    pending: Option<PendingFields>,
}

impl Drop for Record {
    fn drop(&mut self) {
        self.aci.zeroize(); self.pni.zeroize(); self.number.zeroize(); self.password.zeroize();
        self.profile_key.zeroize(); self.account_entropy_pool.zeroize(); self.master_key.zeroize();
        self.auth_credential_salt.zeroize(); self.media_root_backup_key.zeroize(); self.ephemeral_backup_key.zeroize();
    }
}

fn uuid_from(binary: Option<&[u8]>, string: Option<&str>) -> Result<Option<Uuid>> {
    let binary = binary.map(|bytes| Uuid::from_slice(bytes).map_err(|_| BAD_PROVISION)).transpose()?;
    let string = string.map(|value| Uuid::parse_str(value).map_err(|_| BAD_PROVISION)).transpose()?;
    if let (Some(a), Some(b)) = (binary, string) { if a != b { return Err(BAD_PROVISION); } }
    let value = binary.or(string);
    if value.is_some_and(|id| id.is_nil()) { return Err(BAD_PROVISION); }
    Ok(value)
}

fn identity(public: Option<&[u8]>, private: Option<&[u8]>) -> Result<IdentityKeyPair> {
    let public = PublicKey::deserialize(public.ok_or(BAD_PROVISION)?).map_err(|_| BAD_PROVISION)?;
    let private = PrivateKey::deserialize(private.ok_or(BAD_PROVISION)?).map_err(|_| BAD_PROVISION)?;
    if private.public_key().map_err(|_| BAD_PROVISION)? != public { return Err(BAD_PROVISION); }
    Ok(IdentityKeyPair::new(IdentityKey::new(public), private))
}

fn valid_number(number: &str) -> bool {
    number.strip_prefix('+').is_some_and(|v| (2..=15).contains(&v.len()) && !v.starts_with('0') && v.bytes().all(|b| b.is_ascii_digit()))
}

fn length_or_absent(value: Option<&Vec<u8>>, size: usize) -> bool { value.is_none_or(|bytes| bytes.len() == size) }

impl Record {
    fn validate(&self, pending: bool) -> Result<()> {
        let password_bytes = Zeroizing::new(STANDARD.decode(&self.password).map_err(|_| BAD_RECORD)?);
        if self.version != RECORD_VERSION || Uuid::parse_str(&self.aci).map_err(|_| BAD_RECORD)?.is_nil()
            || password_bytes.len() != 24
            || self.profile_key.len() != 32 || !length_or_absent(self.master_key.as_ref(), 32)
            || !length_or_absent(self.media_root_backup_key.as_ref(), 32) || !length_or_absent(self.ephemeral_backup_key.as_ref(), 32)
            || !length_or_absent(self.auth_credential_salt.as_ref(), 16) || self.pending.is_some() != pending
            || self.device_id.is_some() == pending || self.device_id.is_some_and(|id| !(2..=127).contains(&id)) {
            return Err(BAD_RECORD);
        }
        if let Some(pool) = &self.account_entropy_pool { pool.parse::<AccountEntropyPool>().map_err(|_| BAD_RECORD)?; }
        else if self.master_key.is_none() { return Err(BAD_RECORD); }
        match (&self.pni, &self.number, &self.pni_keys) {
            (Some(pni), Some(number), Some(keys)) if !Uuid::parse_str(pni).map_err(|_| BAD_RECORD)?.is_nil() && valid_number(number) => { keys.public_prekeys()?; }
            (None, None, None) if self.auth_credential_salt.is_some() => {}
            _ => return Err(BAD_RECORD),
        }
        if let Some(link) = &self.pending {
            if link.verification_code.is_empty() || link.verification_code.len() > 512 || link.encrypted_device_name.len() > 1024 { return Err(BAD_RECORD); }
        }
        self.aci_keys.public_prekeys()?;
        Ok(())
    }
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        serde_json::to_vec(self).map(Zeroizing::new).map_err(|_| BAD_RECORD)
    }
    fn decode(data: &[u8], pending: bool) -> Result<Self> {
        if data.len() > MAX_RECORD { return Err(BAD_RECORD); }
        let record: Self = serde_json::from_slice(data).map_err(|_| BAD_RECORD)?;
        record.validate(pending)?;
        Ok(record)
    }
}

/// Decrypted owner-provided provisioning data, before generating the device.
pub struct PreparedLink { environment: Environment, message: ProvisionMessage }

impl PreparedLink {
    pub(crate) fn from_plain(environment: Environment, plaintext: &[u8]) -> Result<Self> {
        if plaintext.len() > 96 * 1024 { return Err(BAD_PROVISION); }
        let msg = ProvisionMessage::decode(plaintext).map_err(|_| BAD_PROVISION)?;
        if msg.provisioning_version.unwrap_or(0) < 1 { return Err(BAD_PROVISION); }
        // Validate the entire received envelope's account data before offering confirmation.
        Self::check(&msg)?;
        Ok(Self { environment, message: msg })
    }

    fn check(msg: &ProvisionMessage) -> Result<()> {
        uuid_from(msg.aci_binary.as_deref(), msg.aci.as_deref())?.ok_or(BAD_PROVISION)?;
        identity(msg.aci_public.as_deref(), msg.aci_private.as_deref())?;
        let pni = uuid_from(msg.pni_binary.as_deref(), msg.pni.as_deref())?;
        match (msg.number.as_deref(), pni, msg.pni_public.as_deref(), msg.pni_private.as_deref()) {
            (Some(number), Some(_), Some(public), Some(private)) if valid_number(number) => { identity(Some(public), Some(private))?; }
            (None, None, None, None) if msg.auth_credential_salt.as_ref().is_some_and(|v| v.len() == 16) => {}
            _ => return Err(BAD_PROVISION),
        }
        if !msg.profile_key.as_ref().is_some_and(|bytes| bytes.len() == 32)
            || !msg.provisioning_code.as_ref().is_some_and(|code| !code.is_empty() && code.len() <= 512)
            || !length_or_absent(msg.master_key.as_ref(), 32) || !length_or_absent(msg.media_root_backup_key.as_ref(), 32)
            || !length_or_absent(msg.ephemeral_backup_key.as_ref(), 32) || !length_or_absent(msg.auth_credential_salt.as_ref(), 16) {
            return Err(BAD_PROVISION);
        }
        if let Some(pool) = &msg.account_entropy_pool { pool.parse::<AccountEntropyPool>().map_err(|_| BAD_PROVISION)?; }
        else if msg.master_key.is_none() { return Err(BAD_PROVISION); }
        Ok(())
    }

    /// Generates new per-device prekeys, registration IDs and password while
    /// retaining the primary's verified account identity. No network request.
    pub fn prepare_registration(mut self, device_name: &str) -> Result<PendingRegistration> {
        let name = device_name.trim();
        if name.is_empty() || name.chars().count() > 50 || name.len() > 100 || name.chars().any(char::is_control) {
            return Err(LinkError::new(LinkErrorKind::InvalidInput, "Choose a device name between 1 and 50 characters."));
        }
        let msg = &mut self.message;
        let aci = uuid_from(msg.aci_binary.as_deref(), msg.aci.as_deref())?.ok_or(BAD_PROVISION)?.to_string();
        let pni = uuid_from(msg.pni_binary.as_deref(), msg.pni.as_deref())?.map(|v| v.to_string());
        let aci_pair = identity(msg.aci_public.as_deref(), msg.aci_private.as_deref())?;
        let pni_pair = if pni.is_some() { Some(identity(msg.pni_public.as_deref(), msg.pni_private.as_deref())?) } else { None };
        let mut rng = rand::rng();
        let encrypted_name = encrypt_name(name, aci_pair.public_key(), &mut rng)?;
        let mut password = Zeroizing::new([0u8; 24]);
        rng.fill_bytes(&mut *password);
        let record = Record {
            version: RECORD_VERSION, environment: self.environment, aci, pni, number: msg.number.take(),
            password: STANDARD.encode(&*password), device_id: None,
            aci_keys: Keys::generate(aci_pair, &mut rng)?, pni_keys: pni_pair.map(|pair| Keys::generate(pair, &mut rng)).transpose()?,
            profile_key: msg.profile_key.take().ok_or(BAD_PROVISION)?, account_entropy_pool: msg.account_entropy_pool.take(), master_key: msg.master_key.take(),
            auth_credential_salt: msg.auth_credential_salt.take(), media_root_backup_key: msg.media_root_backup_key.take(),
            ephemeral_backup_key: msg.ephemeral_backup_key.take(), read_receipts: msg.read_receipts.unwrap_or(false),
            pending: Some(PendingFields { verification_code: msg.provisioning_code.take().ok_or(BAD_PROVISION)?, encrypted_device_name: encrypted_name }),
        };
        record.validate(true)?;
        Ok(PendingRegistration { record })
    }
}

fn hmac(key: &[u8], bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts arbitrary key lengths");
    mac.update(bytes);
    Zeroizing::new(mac.finalize().into_bytes().into())
}

fn encrypt_name(name: &str, recipient: &PublicKey, rng: &mut (impl Rng + CryptoRng)) -> Result<String> {
    let ephemeral = KeyPair::generate(rng);
    let shared = Zeroizing::new(ephemeral.private_key.calculate_agreement(recipient).map_err(|_| BAD_PROVISION)?.to_vec());
    let key1 = hmac(&shared, b"auth");
    let iv = hmac(&*key1, name.as_bytes());
    let iv = &iv[..16];
    let key2 = hmac(&shared, b"cipher");
    let cipher_key = hmac(&*key2, iv);
    let mut ciphertext = name.as_bytes().to_vec();
    let mut cipher = ctr::Ctr128BE::<Aes256>::new((&*cipher_key).into(), (&[0u8; 16]).into());
    cipher.apply_keystream(&mut ciphertext);
    Ok(STANDARD.encode(DeviceName { ephemeral_public: ephemeral.public_key.serialize().to_vec(), synthetic_iv: iv.to_vec(), ciphertext }.encode_to_vec()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Attributes<'a> {
    fetches_messages: bool,
    name: &'a str,
    registration_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")] pni_registration_id: Option<u32>,
    capabilities: BTreeMap<&'static str, bool>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkRequest<'a> {
    verification_code: &'a str,
    account_attributes: Attributes<'a>,
    aci_signed_pre_key: PublicPreKey,
    aci_pq_last_resort_pre_key: PublicPreKey,
    #[serde(skip_serializing_if = "Option::is_none")] pni_signed_pre_key: Option<PublicPreKey>,
    #[serde(skip_serializing_if = "Option::is_none")] pni_pq_last_resort_pre_key: Option<PublicPreKey>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkReply { uuid: String, pni: Option<String>, device_id: u32 }

/// Generated private keys and exact request state to commit securely before PUT.
pub struct PendingRegistration { record: Record }

impl PendingRegistration {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> { self.record.encode() }
    pub fn decode(data: &[u8]) -> Result<Self> { Ok(Self {record: Record::decode(data, true)?}) }
    pub fn aci(&self) -> &str { &self.record.aci }
    pub fn environment(&self) -> Environment { self.record.environment }
    fn request_body(&self) -> Result<Zeroizing<Vec<u8>>> {
        let fields = self.record.pending.as_ref().ok_or(BAD_RECORD)?;
        let (aci_ec, aci_pq) = self.record.aci_keys.public_prekeys()?;
        let (pni_ec, pni_pq) = match &self.record.pni_keys { Some(keys) => {let (ec,pq)=keys.public_prekeys()?; (Some(ec),Some(pq))}, None => (None,None) };
        let attributes = Attributes {
            fetches_messages: true, name: &fields.encrypted_device_name, registration_id: self.record.aci_keys.registration_id,
            pni_registration_id: self.record.pni_keys.as_ref().map(|key| key.registration_id),
            // Advertise only functionality provided by this initial client.
            capabilities: BTreeMap::from([("optionalPhoneNumber", self.record.pni.is_none()), ("storage", false),
                ("attachmentBackfill", false), ("replyPrivately", false), ("usernameChangeSyncMessage", false), ("adminRemoveAndDelete", false)]),
        };
        serde_json::to_vec(&LinkRequest { verification_code: &fields.verification_code, account_attributes: attributes,
            aci_signed_pre_key: aci_ec, aci_pq_last_resort_pre_key: aci_pq, pni_signed_pre_key: pni_ec, pni_pq_last_resort_pre_key: pni_pq })
            .map(Zeroizing::new).map_err(|_| BAD_RECORD)
    }
    fn complete(mut self, status: u16, body: &[u8]) -> Result<LinkedAccount> {
        if status != 200 {
            return Err(match status {
                409 => LinkError::response(LinkErrorKind::Rejected, "Signal refused this version of the linked device.", status),
                411 => LinkError::response(LinkErrorKind::Rejected, "Signal's linked-device limit has been reached.", status),
                _ => LinkError::response(LinkErrorKind::Uncertain, UNKNOWN_SUBMIT.user_message(), status),
            });
        }
        if body.len() > 64 * 1024 { return Err(UNKNOWN_SUBMIT); }
        let reply: LinkReply = serde_json::from_slice(body).map_err(|_| UNKNOWN_SUBMIT)?;
        let aci = Uuid::parse_str(&reply.uuid).map_err(|_| UNKNOWN_SUBMIT)?.to_string();
        let pni = reply.pni.as_ref().map(|value| Uuid::parse_str(value).map(|id| id.to_string()).map_err(|_| UNKNOWN_SUBMIT)).transpose()?;
        if aci != self.record.aci || pni != self.record.pni || !(2..=127).contains(&reply.device_id) { return Err(UNKNOWN_SUBMIT); }
        self.record.device_id = Some(reply.device_id);
        self.record.pending = None;
        self.record.validate(false).map_err(|_| UNKNOWN_SUBMIT)?;
        Ok(LinkedAccount { record: self.record })
    }
    /// One account-mutating PUT. The caller must have already committed
    /// `encode()` in its durable encrypted owner store. No automatic retries.
    pub async fn confirm(self) -> Result<LinkedAccount> {
        let body = self.request_body()?;
        let (status, response) = network::register(self.record.environment, &self.record.aci, &self.record.password, &body).await?;
        self.complete(status, &response)
    }

    pub(crate) async fn synthetic_confirm_wire(self) -> Result<()> {
        use libsignal_net::chat::{ChatConnection, ResponseProto, fake::FakeChatOptions};
        let encoded = self.encode()?;
        let restored = Self::decode(&encoded)?;
        let body = restored.request_body()?;
        let raw_auth = Zeroizing::new(format!("{}:{}", restored.record.aci, restored.record.password));
        let expected_auth = Zeroizing::new(format!("authorization: Basic {}", STANDARD.encode(raw_auth.as_bytes())));
        let aci = restored.record.aci.clone();
        let expected_aci = aci.clone();
        let (connection, remote) = ChatConnection::new_fake(tokio::runtime::Handle::current(), Box::new(|_| {}), FakeChatOptions::default());
        let (reply, witness) = tokio::join!(network::send_registration(connection, &aci, &restored.record.password, &body), async {
            let request = remote.receive_request().await.ok().flatten().ok_or(BAD_RECORD)?;
            assert_eq!(request.verb.as_deref(), Some("PUT"));
            assert_eq!(request.path.as_deref(), Some("/v1/devices/link"));
            assert!(request.headers.iter().any(|value| value == expected_auth.as_str()));
            assert_eq!(request.body.as_deref(), Some(body.as_slice()));
            let response = serde_json::to_vec(&serde_json::json!({"uuid":expected_aci,"pni":null,"deviceId":2})).map_err(|_| BAD_RECORD)?;
            remote.send_response(ResponseProto {id: request.id, status: Some(200), message: Some("OK".into()), headers: vec![], body: Some(response.into())})
                .map_err(|_| BAD_RECORD)?;
            let _ = remote.send_close(None);
            Ok::<(), LinkError>(())
        });
        witness?;
        let (status, response) = reply?;
        let account = restored.complete(status, &response)?;
        assert_eq!(account.device_id(), 2);
        Ok(())
    }
}

/// Confirmed account. Private material and credentials have no Debug impl.
pub struct LinkedAccount { record: Record }
impl LinkedAccount {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> { self.record.encode() }
    pub fn decode(data: &[u8]) -> Result<Self> { Ok(Self {record: Record::decode(data, false)?}) }
    pub fn aci(&self) -> &str { &self.record.aci }
    pub fn pni(&self) -> Option<&str> { self.record.pni.as_deref() }
    pub fn number(&self) -> Option<&str> { self.record.number.as_deref() }
    pub fn device_id(&self) -> u32 { self.record.device_id.expect("validated confirmed account") }
    pub fn environment(&self) -> Environment { self.record.environment }
    pub fn password(&self) -> &str { &self.record.password }
    pub fn aci_registration_id(&self) -> u32 { self.record.aci_keys.registration_id }
    pub fn profile_key(&self) -> &[u8; 32] { self.record.profile_key.as_slice().try_into().expect("validated profile key") }
    /// Present only if the primary chose historical transfer during linking.
    pub fn ephemeral_backup_key(&self) -> Option<&[u8; 32]> {
        self.record.ephemeral_backup_key.as_deref().map(|key| key.try_into().expect("validated backup key"))
    }
    /// Caller must atomically persist the updated linked record only after the
    /// transfer is durably processed and no retained archive needs this key.
    pub fn clear_ephemeral_backup_key(&mut self) {
        if let Some(mut key) = self.record.ephemeral_backup_key.take() { key.zeroize(); }
    }
    pub fn read_receipts(&self) -> bool { self.record.read_receipts }
    pub fn pni_registration_id(&self) -> Option<u32> { self.record.pni_keys.as_ref().map(|keys| keys.registration_id) }
    pub fn aci_identity(&self) -> &[u8] { &self.record.aci_keys.identity }
    pub fn aci_signed_prekey(&self) -> &[u8] { &self.record.aci_keys.signed }
    pub fn aci_kyber_prekey(&self) -> &[u8] { &self.record.aci_keys.kyber }
    pub fn pni_identity(&self) -> Option<&[u8]> { self.record.pni_keys.as_ref().map(|keys| keys.identity.as_slice()) }
    pub fn pni_signed_prekey(&self) -> Option<&[u8]> { self.record.pni_keys.as_ref().map(|keys| keys.signed.as_slice()) }
    pub fn pni_kyber_prekey(&self) -> Option<&[u8]> { self.record.pni_keys.as_ref().map(|keys| keys.kyber.as_slice()) }
    pub async fn verify(&self) -> Result<()> { network::verify(self).await }
}

pub(crate) fn synthetic_self_test() -> Result<()> {
    // Both phone-numberful and numberless records with genuine upstream v1
    // encrypted provisioning envelopes and locally generated primary keys.
    for phone in [false, true] {
        let mut rng = rand::rng();
        let primary = IdentityKeyPair::generate(&mut rng);
        let pni_pair = phone.then(|| IdentityKeyPair::generate(&mut rng));
        let aci = Uuid::from_bytes([1; 16]);
        let pni = phone.then(|| Uuid::from_bytes([2; 16]));
        let msg = ProvisionMessage { aci_public: Some(primary.public_key().serialize().to_vec()),
            aci_private: Some(primary.private_key().serialize().to_vec()), number: phone.then(|| "+12025550101".into()),
            provisioning_code: Some("local-fixture-only".into()), profile_key: Some(vec![3;32]), read_receipts: Some(true), provisioning_version: Some(1),
            aci_binary: Some(aci.as_bytes().to_vec()), pni_binary: pni.map(|id| id.as_bytes().to_vec()),
            pni_public: pni_pair.as_ref().map(|pair| pair.public_key().serialize().to_vec()), pni_private: pni_pair.as_ref().map(|pair| pair.private_key().serialize().to_vec()),
            account_entropy_pool: Some("a".repeat(64)), media_root_backup_key: Some(vec![4;32]), auth_credential_salt: (!phone).then(|| vec![5;16]),
            user_agent: None, aci: None, pni: None, master_key: None, ephemeral_backup_key: None };
        let cipher = libsignal_provisioning::v1::RecvProvisionCiphertextState::generate(&mut rng);
        let plain = Zeroizing::new(msg.encode_to_vec());
        let encrypted = libsignal_provisioning::v1::encrypt_provision_message(&mut rng, &cipher.public_key(), &plain).map_err(|_| BAD_PROVISION)?;
        let plaintext = Zeroizing::new(cipher.decrypt_envelope(&encrypted).map_err(|_| BAD_PROVISION)?);
        let mut tampered = encrypted.clone(); *tampered.last_mut().expect("encrypted fixture") ^= 0x80;
        assert!(cipher.decrypt_envelope(&tampered).is_err());
        let pending = PreparedLink::from_plain(Environment::Production, &plaintext)?.prepare_registration("Violet fixture")?;
        let encoded = pending.encode()?;
        let restored = PendingRegistration::decode(&encoded)?;
        let body = restored.request_body()?;
        let request: serde_json::Value = serde_json::from_slice(&body).map_err(|_| BAD_RECORD)?;
        assert_eq!(request["accountAttributes"]["fetchesMessages"], true);
        assert_eq!(request["verificationCode"], "local-fixture-only");
        assert_eq!(request.get("pniSignedPreKey").is_some(), phone);
        let response = serde_json::to_vec(&serde_json::json!({"uuid":aci,"pni":pni,"deviceId":2})).map_err(|_| BAD_RECORD)?;
        let account = restored.complete(200, &response)?;
        assert_eq!(account.device_id(),2);
        assert_eq!(account.aci_identity(), primary.serialize().as_ref());
        let confirmed = account.encode()?;
        assert!(LinkedAccount::decode(&confirmed).is_ok());
        assert!(PendingRegistration::decode(&confirmed).is_err());
        assert_eq!(PendingRegistration::decode(&encoded)?.complete(411,b"").err().unwrap().kind(),LinkErrorKind::Rejected);
        assert_eq!(PendingRegistration::decode(&encoded)?.complete(500,b"").err().unwrap().kind(),LinkErrorKind::Uncertain);
        assert_eq!(PendingRegistration::decode(&encoded)?.complete(200,b"garbled").err().unwrap().kind(),LinkErrorKind::Uncertain);
    }
    println!("PASS genuine v1 provisioning decryption/tamper rejection, account identity preservation, fresh signed prekeys, pending serialization and link confirmation classification (synthetic only)");
    Ok(())
}
