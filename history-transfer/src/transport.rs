//! Official Signal linked-device archive readiness endpoint. The caller must
//! supply an authenticated account chat connection after explicit linking.
use crate::{Error, Result};
use http::{HeaderMap, Method, StatusCode};
use libsignal_net::chat::{ChatConnection, Request};
use serde::Deserialize;
use std::time::Duration;
use zeroize::Zeroizing;

pub struct ArchivePointer {
    pub cdn: u32,
    pub key: Zeroizing<String>,
}

pub enum TransferStatus {
    Waiting,
    Ready(ArchivePointer),
    RelinkRequested,
    ContinueWithoutUpload,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PointerResponse {
    cdn: u32,
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorResponse {
    error: ArchiveFailure,
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ArchiveFailure {
    RelinkRequested,
    ContinueWithoutUpload,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ResponseBody {
    Pointer(PointerResponse),
    Error(ErrorResponse),
}

fn interpret(status: StatusCode, body: &[u8]) -> Result<TransferStatus> {
    match status {
        StatusCode::NO_CONTENT if body.is_empty() => Ok(TransferStatus::Waiting),
        StatusCode::TOO_MANY_REQUESTS => Err(Error::RateLimited),
        StatusCode::OK if body.len() <= 4096 => {
            let response: ResponseBody =
                serde_json::from_slice(body).map_err(|_| Error::InvalidArchive)?;
            match response {
                ResponseBody::Pointer(pointer) => {
                    let key = Zeroizing::new(pointer.key);
                    if ![0, 2, 3].contains(&pointer.cdn)
                        || key.is_empty()
                        || key.len() > 512
                        || key.as_str() == "."
                        || key.as_str() == ".."
                        || key.chars().any(char::is_control)
                    {
                        return Err(Error::InvalidArchive);
                    }
                    Ok(TransferStatus::Ready(ArchivePointer {
                        cdn: pointer.cdn,
                        key,
                    }))
                }
                ResponseBody::Error(error) => match error.error {
                    ArchiveFailure::RelinkRequested => Ok(TransferStatus::RelinkRequested),
                    ArchiveFailure::ContinueWithoutUpload => {
                        Ok(TransferStatus::ContinueWithoutUpload)
                    }
                },
            }
        }
        _ => Err(Error::Network),
    }
}

/// One cancellable, read-only long poll. A 204 is the normal waiting state.
/// Persist the returned archive pointer with the ephemeral key before download.
pub async fn poll_archive(connection: &ChatConnection) -> Result<TransferStatus> {
    let response = connection
        .send(
            Request {
                method: Method::GET,
                path: "/v1/devices/transfer_archive?timeout=30"
                    .parse()
                    .expect("static path"),
                headers: HeaderMap::new(),
                body: None,
            },
            Duration::from_secs(45),
        )
        .await
        .map_err(|_| Error::Network)?;
    let body = Zeroizing::new(response.body.unwrap_or_default().to_vec());
    interpret(response.status, &body)
}
