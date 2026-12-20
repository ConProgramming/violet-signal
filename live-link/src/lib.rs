//! Native linked-device provisioning using pinned upstream libsignal transports.
//! Account-mutating confirmation is separated from receiving a scan and requires
//! a caller to retain its pending record before invoking `confirm`.
mod account;
mod network;
mod messaging;
mod wire;

pub use account::{LinkedAccount, PendingRegistration, PreparedLink};
pub use network::{LinkSession, connect_history_transport};
pub use messaging::{HistoryCdnResponse, history_cdn_get};
pub use messaging::{
    GroupCreateMember, GroupMember, GroupSnapshot, MAX_CREATE_MEMBERS, MAX_CREATE_TITLE_BYTES,
    PreparedGroupCreation,
};
pub use messaging::{
    DeviceMessage, IncomingEnvelope, MessagingConnection, MessagingError, MessagingEvent,
    PreKeyCounts, PreKeysResponse, LinkedDevice, UploadedAttachment,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment { Production, Staging }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkErrorKind { Cancelled, Timeout, Network, InvalidProvisioning, InvalidInput, Storage, Rejected, Uncertain }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkError {
    kind: LinkErrorKind,
    message: &'static str,
    status: Option<u16>,
}
impl LinkError {
    pub(crate) const fn new(kind: LinkErrorKind, message: &'static str) -> Self { Self {kind, message, status: None} }
    pub(crate) const fn response(kind: LinkErrorKind, message: &'static str, status: u16) -> Self { Self {kind, message, status: Some(status)} }
    pub fn kind(&self) -> LinkErrorKind { self.kind }
    pub fn user_message(&self) -> &'static str { self.message }
    pub fn status_code(&self) -> Option<u16> { self.status }
}
impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.message) }
}
impl std::error::Error for LinkError {}
pub type Result<T> = std::result::Result<T, LinkError>;

pub(crate) const BAD_PROVISION: LinkError = LinkError::new(LinkErrorKind::InvalidProvisioning, "The phone's provisioning message was invalid or unsupported.");
pub(crate) const BAD_RECORD: LinkError = LinkError::new(LinkErrorKind::Storage, "The saved Signal account record is invalid.");
pub(crate) const NET_FAILED: LinkError = LinkError::new(LinkErrorKind::Network, "Unable to establish a secure Signal connection.");
pub(crate) const UNKNOWN_SUBMIT: LinkError = LinkError::new(LinkErrorKind::Uncertain, "Signal may have registered this device. Check the linked devices on your primary phone before trying again.");

/// Synthetic, account-free regression proof; never contacts a real service.
pub fn synthetic_self_test() -> Result<()> {
    network::synthetic_qr_check()?;
    account::synthetic_self_test()
}

pub async fn synthetic_transport_self_test() -> Result<()> {
    network::synthetic_transport_test().await
}

/// Exercises actual upstream message/key RPCs and message WebSocket ACKs with
/// an entirely local mock peer. No service credentials or external traffic.
pub async fn synthetic_messaging_self_test() -> std::result::Result<(), MessagingError> {
    messaging::fixture::run().await
}
