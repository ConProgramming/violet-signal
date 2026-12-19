// SPDX-License-Identifier: AGPL-3.0-only
//! Wire-compatible subset of Signal Desktop's public SignalService.proto.
//! Unknown message classes retain their original encrypted-at-rest content.
use libsignal_core::ServiceId;
use prost::Message;
use uuid::Uuid;

#[derive(Clone, PartialEq, Message)]
pub struct Envelope {
    #[prost(int32, optional, tag = "1")]
    pub kind: Option<i32>,
    #[prost(uint64, optional, tag = "5")]
    pub client_timestamp: Option<u64>,
    #[prost(uint32, optional, tag = "7")]
    pub source_device: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "8")]
    pub content: Option<Vec<u8>>,
    #[prost(string, optional, tag = "9")]
    pub server_guid: Option<String>,
    #[prost(uint64, optional, tag = "10")]
    pub server_timestamp: Option<u64>,
    #[prost(string, optional, tag = "11")]
    pub source: Option<String>,
    #[prost(bool, optional, tag = "12")]
    pub ephemeral: Option<bool>,
    #[prost(string, optional, tag = "13")]
    pub destination: Option<String>,
    #[prost(bool, optional, tag = "16")]
    pub story: Option<bool>,
    #[prost(bytes = "vec", optional, tag = "19")]
    pub source_binary: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "20")]
    pub destination_binary: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "21")]
    pub server_guid_binary: Option<Vec<u8>>,
}
pub const DOUBLE_RATCHET: i32 = 1;
pub const PREKEY: i32 = 3;
pub const SERVER_RECEIPT: i32 = 5;
pub const SEALED_SENDER: i32 = 6;
pub const PLAINTEXT: i32 = 8;

#[derive(Clone, PartialEq, Message)]
pub struct Content {
    #[prost(message, optional, tag = "1")]
    pub data: Option<DataMessage>,
    #[prost(message, optional, tag = "2")]
    pub sync: Option<SyncMessage>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub call: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub null: Option<Vec<u8>>,
    #[prost(message, optional, tag = "5")]
    pub receipt: Option<ReceiptMessage>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub typing: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "7")]
    pub sender_key_distribution: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "8")]
    pub decryption_error: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "9")]
    pub story: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "10")]
    pub pni_signature: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "11")]
    pub edit: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, Message)]
pub struct DataMessage {
    #[prost(string, optional, tag = "1")]
    pub body: Option<String>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub attachments: Vec<Vec<u8>>,
    #[prost(uint32, optional, tag = "4")]
    pub flags: Option<u32>,
    #[prost(uint32, optional, tag = "5")]
    pub expire_timer: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub profile_key: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "7")]
    pub timestamp: Option<u64>,
    #[prost(uint32, optional, tag = "12")]
    pub required_protocol_version: Option<u32>,
    #[prost(bool, optional, tag = "14")]
    pub view_once: Option<bool>,
    #[prost(bytes = "vec", optional, tag = "15")]
    pub group: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "16")]
    pub reaction: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "17")]
    pub delete: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "23")]
    pub expire_timer_version: Option<u32>,
}
/// SignalService.proto GroupContextV2, encoded inside DataMessage.group.
#[derive(Clone, PartialEq, Message)]
pub struct GroupContextV2 {
    #[prost(bytes, optional, tag = "1")]
    pub master_key: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "2")]
    pub revision: Option<u32>,
    #[prost(bytes, optional, tag = "3")]
    pub group_change: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "4")]
    pub delete_data: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, Message)]
pub struct ReceiptMessage {
    #[prost(int32, optional, tag = "1")]
    pub kind: Option<i32>,
    #[prost(uint64, repeated, tag = "2")]
    pub timestamps: Vec<u64>,
}
#[derive(Clone, PartialEq, Message)]
pub struct SyncMessage {
    #[prost(message, optional, tag = "1")]
    pub sent: Option<SyncSent>,
    #[prost(message, optional, tag = "2")]
    pub contacts: Option<SyncContacts>,
    #[prost(message, optional, tag = "4")]
    pub request: Option<SyncRequest>,
    #[prost(message, repeated, tag = "5")]
    pub read: Vec<SyncRead>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub blocked: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "9")]
    pub config: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "8")]
    pub padding: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, Message)]
pub struct SyncSent {
    #[prost(string, optional, tag = "7")]
    pub destination: Option<String>,
    #[prost(bytes = "vec", optional, tag = "12")]
    pub destination_binary: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "2")]
    pub timestamp: Option<u64>,
    #[prost(message, optional, tag = "3")]
    pub message: Option<DataMessage>,
    #[prost(uint64, optional, tag = "4")]
    pub expiration_start: Option<u64>,
    #[prost(bool, optional, tag = "6")]
    pub recipient_update: Option<bool>,
    #[prost(message, repeated, tag = "5")]
    pub unidentified_status: Vec<UnidentifiedDeliveryStatus>,
}
#[derive(Clone, PartialEq, Message)]
pub struct UnidentifiedDeliveryStatus {
    #[prost(string, optional, tag = "3")]
    pub destination: Option<String>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub destination_binary: Option<Vec<u8>>,
    #[prost(bool, optional, tag = "2")]
    pub unidentified: Option<bool>,
}
#[derive(Clone, PartialEq, Message)]
pub struct SyncContacts {
    #[prost(message, optional, tag = "1")]
    pub blob: Option<AttachmentPointer>,
    #[prost(bool, optional, tag = "2")]
    pub complete: Option<bool>,
}
#[derive(Clone, PartialEq, Message)]
pub struct SyncRequest {
    #[prost(int32, optional, tag = "1")]
    pub kind: Option<i32>,
}
#[derive(Clone, PartialEq, Message)]
pub struct SyncRead {
    #[prost(uint64, optional, tag = "2")]
    pub timestamp: Option<u64>,
    #[prost(string, optional, tag = "3")]
    pub sender: Option<String>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub sender_binary: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, Message)]
pub struct AttachmentPointer {
    #[prost(fixed64, optional, tag = "1")]
    pub cdn_id: Option<u64>,
    #[prost(string, optional, tag = "15")]
    pub cdn_key: Option<String>,
    #[prost(uint32, optional, tag = "14")]
    pub cdn_number: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub key: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "4")]
    pub size: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub digest: Option<Vec<u8>>,
    #[prost(string, optional, tag = "2")]
    pub content_type: Option<String>,
    #[prost(string, optional, tag = "7")]
    pub file_name: Option<String>,
    #[prost(uint32, optional, tag = "8")]
    pub flags: Option<u32>,
    #[prost(uint32, optional, tag = "9")]
    pub width: Option<u32>,
    #[prost(uint32, optional, tag = "10")]
    pub height: Option<u32>,
    #[prost(string, optional, tag = "11")]
    pub caption: Option<String>,
    #[prost(uint64, optional, tag = "13")]
    pub upload_timestamp: Option<u64>,
}
#[derive(Clone, PartialEq, Message)]
pub struct ContactDetails {
    #[prost(string, optional, tag = "1")]
    pub number: Option<String>,
    #[prost(string, optional, tag = "2")]
    pub name: Option<String>,
    #[prost(message, optional, tag = "3")]
    pub avatar: Option<ContactAvatar>,
    #[prost(string, optional, tag = "9")]
    pub aci: Option<String>,
    #[prost(bytes = "vec", optional, tag = "13")]
    pub aci_binary: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "8")]
    pub expire_timer: Option<u32>,
    #[prost(uint32, optional, tag = "12")]
    pub expire_timer_version: Option<u32>,
}
#[derive(Clone, PartialEq, Message)]
pub struct ContactAvatar {
    #[prost(uint32, optional, tag = "2")]
    pub length: Option<u32>,
}

pub fn service_id(text: Option<&str>, binary: Option<&[u8]>) -> Option<ServiceId> {
    let text = text
        .map(ServiceId::parse_from_service_id_string)
        .transpose_option()?;
    let binary = binary
        .map(ServiceId::parse_from_service_id_binary)
        .transpose_option()?;
    if text.is_some() && binary.is_some() && text != binary {
        return None;
    }
    let id = text.or(binary)?;
    (!id.raw_uuid().is_nil()).then_some(id)
}
trait TransposeOption<T> {
    fn transpose_option(self) -> Option<Option<T>>;
}
impl<T> TransposeOption<T> for Option<Option<T>> {
    fn transpose_option(self) -> Option<Option<T>> {
        match self {
            None => Some(None),
            Some(Some(value)) => Some(Some(value)),
            Some(None) => None,
        }
    }
}
pub fn guid(envelope: &Envelope) -> Option<Uuid> {
    let text = envelope
        .server_guid
        .as_deref()
        .map(|s| Uuid::parse_str(s).ok())
        .transpose_option()?;
    let binary = envelope
        .server_guid_binary
        .as_deref()
        .map(|s| Uuid::from_slice(s).ok())
        .transpose_option()?;
    if text.is_some() && binary.is_some() && text != binary {
        return None;
    }
    text.or(binary).filter(|id| !id.is_nil())
}

pub fn padded(content: &Content) -> Vec<u8> {
    let mut bytes = content.encode_to_vec();
    let padded_len = (bytes.len() + 2).div_ceil(160) * 160 - 1;
    bytes.push(0x80);
    bytes.resize(padded_len, 0);
    bytes
}
pub fn unpad(bytes: &[u8]) -> Option<&[u8]> {
    let marker = bytes.iter().rposition(|b| *b != 0)?;
    (bytes[marker] == 0x80).then_some(&bytes[..marker])
}

#[derive(Clone, PartialEq, Message)]
pub struct RemoteDelete {
    #[prost(uint64, optional, tag = "1")]
    pub target_timestamp: Option<u64>,
}
