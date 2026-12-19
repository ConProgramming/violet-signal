// SPDX-License-Identifier: AGPL-3.0-only
//! Authenticated ContactDetails attachment from the primary linked device.
use crate::{Contact, Error, Result, wire};
use libsignal_core::ServiceIdKind;
use prost::Message;
const MAX_BLOB: usize = 16 * 1024 * 1024;
const MAX_CONTACT: usize = 64 * 1024;
fn valid_number(value: &str) -> bool {
    value.strip_prefix('+').is_some_and(|s| {
        (2..=15).contains(&s.len()) && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit())
    })
}
pub(crate) fn validate_pointer(pointer: &wire::AttachmentPointer) -> Result<()> {
    crate::attachments::validate_pointer(pointer, MAX_BLOB - 64)
}
pub(crate) fn decrypt_contacts(
    pointer: &wire::AttachmentPointer,
    encrypted: &[u8],
) -> Result<Vec<Contact>> {
    validate_pointer(pointer)?;
    let plaintext = crate::attachments::decrypt(pointer, encrypted, MAX_BLOB - 64, MAX_BLOB)?;
    parse_contacts(&plaintext)
}
fn parse_contacts(mut bytes: &[u8]) -> Result<Vec<Contact>> {
    let mut contacts = Vec::new();
    while !bytes.is_empty() {
        if contacts.len() >= crate::MAX_CONTACTS {
            return Err(Error::Capacity);
        }
        let length = prost::decode_length_delimiter(&mut bytes).map_err(|_| Error::Invalid)?;
        if length == 0 || length > MAX_CONTACT || length > bytes.len() {
            return Err(Error::Invalid);
        }
        let record = wire::ContactDetails::decode(&bytes[..length]).map_err(|_| Error::Invalid)?;
        bytes = &bytes[length..];
        let avatar = record
            .avatar
            .as_ref()
            .and_then(|a| a.length)
            .unwrap_or_default() as usize;
        if avatar > bytes.len() {
            return Err(Error::Invalid);
        }
        bytes = &bytes[avatar..];
        let service_id = wire::service_id(record.aci.as_deref(), record.aci_binary.as_deref());
        if (record.aci.is_some() || record.aci_binary.is_some()) && service_id.is_none() {
            return Err(Error::Invalid);
        }
        if service_id.is_some_and(|id| id.kind() != ServiceIdKind::Aci) {
            return Err(Error::Invalid);
        }
        let number = record.number.filter(|number| valid_number(number));
        if service_id.is_none() && number.is_none() {
            continue;
        }
        let name = record
            .name
            .filter(|name| name.len() <= 1024 && !name.chars().any(char::is_control));
        contacts.push(Contact {
            id: 0,
            service_id: service_id.map(|id| id.service_id_string()),
            number,
            name,
            expire_timer: record.expire_timer,
            expire_timer_version: record.expire_timer_version,
            synced_at: 0,
        });
    }
    Ok(contacts)
}
