// SPDX-License-Identifier: AGPL-3.0-only
//! Signal transit attachment upload using the authenticated v4 upload form and CDN3 TUS.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderValue, Uri};
use libsignal_net_chat::api::{UploadForm, messages::AuthenticatedChatApi as _};
use sha2::{Digest, Sha256};

const MAX_ENCRYPTED: usize = 6 * 1024 * 1024;
const MAX_REPLY: usize = 64 * 1024;

pub struct UploadedAttachment {
    pub cdn_number: u32,
    pub cdn_key: String,
}

impl Drop for UploadedAttachment {
    fn drop(&mut self) {
        self.cdn_key.zeroize();
    }
}

struct UploadPlan {
    host: &'static str,
    key: String,
    path: String,
    headers: HeaderMap,
}

impl UploadPlan {
    fn new(environment: Environment, form: UploadForm) -> Result<Self> {
        if form.cdn != 3 {
            return Err(MessagingError::Unsupported);
        }
        let host = cdn_host(environment, form.cdn)?;
        let url: Uri = form
            .signed_upload_url
            .parse()
            .map_err(|_| MessagingError::InvalidInput)?;
        let authority = url
            .authority()
            .ok_or(MessagingError::InvalidInput)?
            .as_str();
        if url.scheme_str() != Some("https")
            || url.host() != Some(host)
            || (authority != host && authority != format!("{host}:443"))
            || url.path() != "/upload/attachments"
            || url.query().is_some()
            || form.key.is_empty()
            || form.key.len() > 128
            || !form
                .key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(MessagingError::InvalidInput);
        }
        let mut headers = HeaderMap::new();
        let metadata = format!("filename {}", STANDARD.encode(form.key.as_bytes()));
        for (name, value) in form.headers {
            // Do not forward arbitrary headers or credentials to a supplied origin.
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| MessagingError::InvalidInput)?;
            if name == http::header::AUTHORIZATION {
                if headers.contains_key(&name)
                    || !value.starts_with("Bearer ")
                    || value.len() > 4096
                {
                    return Err(MessagingError::InvalidInput);
                }
                headers.insert(
                    name,
                    HeaderValue::from_str(&value).map_err(|_| MessagingError::InvalidInput)?,
                );
            } else if name.as_str() == "upload-metadata" {
                if value != metadata {
                    return Err(MessagingError::InvalidInput);
                }
            } else {
                return Err(MessagingError::InvalidInput);
            }
        }
        if !headers.contains_key(http::header::AUTHORIZATION) {
            return Err(MessagingError::InvalidInput);
        }
        headers.insert("tus-resumable", HeaderValue::from_static("1.0.0"));
        Ok(Self {
            host,
            key: form.key,
            path: url.path().to_owned(),
            headers,
        })
    }
    fn object_path(&self) -> String {
        format!("{}/{}", self.path, self.key)
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
}
trait TransitHttp {
    async fn request(
        &mut self,
        method: Method,
        path: &str,
        headers: HeaderMap,
        bytes: Bytes,
    ) -> Result<Reply>;
}

struct PinnedCdn {
    host: &'static str,
}
impl TransitHttp for PinnedCdn {
    async fn request(
        &mut self,
        method: Method,
        path: &str,
        headers: HeaderMap,
        bytes: Bytes,
    ) -> Result<Reply> {
        let mut client = AggregatingHttp2Client::new(connect_cdn(self.host).await?, MAX_REPLY);
        let (parts, _) = client
            .send_request_aggregate_response(
                path.parse().map_err(|_| MessagingError::InvalidInput)?,
                method,
                headers,
                bytes,
            )
            .await
            .map_err(|_| MessagingError::Network)?;
        Ok(Reply {
            status: parts.status,
            headers: parts.headers,
        })
    }
}

fn offset(reply: &Reply, total: usize, require_length: bool) -> Result<usize> {
    let offset = reply
        .headers
        .get("upload-offset")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or(MessagingError::Uncertain)?;
    if offset > total {
        return Err(MessagingError::Uncertain);
    }
    match reply.headers.get("upload-length") {
        Some(length)
            if length
                .to_str()
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                == Some(total) => {}
        None if !require_length => {}
        _ => return Err(MessagingError::Uncertain),
    }
    Ok(offset)
}

fn number(value: usize) -> HeaderValue {
    HeaderValue::from_str(&value.to_string()).expect("usize is an HTTP header")
}

async fn upload_tus(
    plan: &UploadPlan,
    encrypted: Bytes,
    transport: &mut impl TransitHttp,
) -> Result<()> {
    let total = encrypted.len();
    if total < 64 || total > MAX_ENCRYPTED {
        return Err(MessagingError::InvalidInput);
    }
    let mut headers = plan.headers.clone();
    headers.insert("upload-length", number(total));
    headers.insert(
        "upload-metadata",
        HeaderValue::from_str(&format!(
            "filename {}",
            STANDARD.encode(plan.key.as_bytes())
        ))
        .map_err(|_| MessagingError::InvalidInput)?,
    );
    headers.insert(
        "x-signal-checksum-sha256",
        HeaderValue::from_str(&STANDARD.encode(Sha256::digest(&encrypted)))
            .map_err(|_| MessagingError::InvalidInput)?,
    );
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/offset+octet-stream"),
    );
    // TUS creation-with-upload. The filename is the opaque server-issued
    // key; neither user filename nor account password is sent to CDN.
    let created = transport
        .request(Method::POST, &plan.path, headers, encrypted.clone())
        .await;
    match &created {
        Ok(reply) if matches!(reply.status.as_u16(), 200 | 201 | 204 | 409) => {}
        Ok(reply) if matches!(reply.status.as_u16(), 401 | 403) => {
            return Err(MessagingError::Rejected);
        }
        Ok(_) => return Err(MessagingError::Network),
        Err(_) => {} // Check the same object; do not guess whether creation succeeded.
    }
    // Verify the exact server-issued object's path, even when POST reported
    // success. A collection-level creation response alone cannot identify it.
    let path = plan.object_path();
    // Recover an incomplete upload from the same form without re-encrypting.
    // A failed recovery is reported locally and no pointer is ever returned.
    for _ in 0..2 {
        let reply = transport
            .request(Method::HEAD, &path, plan.headers.clone(), Bytes::new())
            .await?;
        if !reply.status.is_success() {
            return Err(MessagingError::Uncertain);
        }
        let current = offset(&reply, total, true)?;
        if current == total {
            return Ok(());
        }
        let mut headers = plan.headers.clone();
        headers.insert("upload-offset", number(current));
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/offset+octet-stream"),
        );
        let resumed = transport
            .request(Method::PATCH, &path, headers, encrypted.slice(current..))
            .await;
        if let Ok(reply) = resumed {
            if reply.status.is_success() && offset(&reply, total, false).ok() == Some(total) {
                return Ok(());
            }
            if matches!(reply.status.as_u16(), 401 | 403) {
                return Err(MessagingError::Rejected);
            }
        }
    }
    Err(MessagingError::Uncertain)
}

impl MessagingConnection {
    /// Obtain a genuine authenticated upload form from the linked-device connection.
    /// No account credentials are passed to CDN; only scoped server upload headers.
    pub async fn upload_attachment(&self, encrypted: &[u8]) -> Result<UploadedAttachment> {
        if encrypted.len() < 64 || encrypted.len() > MAX_ENCRYPTED {
            return Err(MessagingError::InvalidInput);
        }
        let form = rpc(
            self.auth()?.get_upload_form(encrypted.len() as u64),
            false,
            |_| MessagingError::InvalidInput,
        )
        .await?;
        let plan = UploadPlan::new(self.environment, form)?;
        let mut transport = PinnedCdn { host: plan.host };
        tokio::time::timeout(
            Duration::from_secs(90),
            upload_tus(&plan, Bytes::copy_from_slice(encrypted), &mut transport),
        )
        .await
        .map_err(|_| MessagingError::Timeout)??;
        Ok(UploadedAttachment {
            cdn_number: 3,
            cdn_key: plan.key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn form() -> UploadForm {
        UploadForm {
            cdn: 3,
            key: "fixture-object".into(),
            headers: vec![("Authorization".into(), "Bearer synthetic-fixture".into())],
            signed_upload_url: "https://cdn3.signal.org/upload/attachments".into(),
        }
    }

    #[test]
    fn form_cannot_exfiltrate_data_or_authorization() {
        let mut invalid = form();
        invalid.signed_upload_url =
            "https://cdn3.signal.org.evil.invalid/upload/attachments".into();
        assert!(UploadPlan::new(Environment::Production, invalid).is_err());
        let mut invalid = form();
        invalid.cdn = 2;
        assert!(UploadPlan::new(Environment::Production, invalid).is_err());
        let mut invalid = form();
        invalid.headers.push(("Host".into(), "elsewhere".into()));
        assert!(UploadPlan::new(Environment::Production, invalid).is_err());
    }

    struct Fake {
        replies: VecDeque<Result<Reply>>,
        requests: Vec<(Method, String, HeaderMap, Bytes)>,
    }
    impl TransitHttp for Fake {
        async fn request(
            &mut self,
            method: Method,
            path: &str,
            headers: HeaderMap,
            bytes: Bytes,
        ) -> Result<Reply> {
            self.requests.push((method, path.into(), headers, bytes));
            self.replies
                .pop_front()
                .expect("expected synthetic request")
        }
    }
    fn reply(status: u16, offset: usize) -> Result<Reply> {
        let mut headers = HeaderMap::new();
        headers.insert("upload-offset", number(offset));
        headers.insert("upload-length", number(512));
        Ok(Reply {
            status: StatusCode::from_u16(status).unwrap(),
            headers,
        })
    }
    #[tokio::test]
    async fn verifies_partial_then_resumes_exact_encrypted_suffix() {
        let plan = UploadPlan::new(Environment::Production, form()).unwrap();
        let data = Bytes::from(vec![0x25; 512]);
        let mut fake = Fake {
            replies: [
                Err(MessagingError::Network),
                reply(200, 128),
                reply(204, 512),
            ]
            .into(),
            requests: Vec::new(),
        };
        upload_tus(&plan, data.clone(), &mut fake).await.unwrap();
        assert_eq!(fake.requests[0].0, Method::POST);
        assert_eq!(fake.requests[0].1, "/upload/attachments");
        assert_eq!(fake.requests[0].2.get("upload-length").unwrap(), "512");
        assert_eq!(
            fake.requests[0]
                .2
                .get("upload-metadata")
                .unwrap()
                .to_str()
                .unwrap(),
            format!("filename {}", STANDARD.encode("fixture-object"))
        );
        assert_eq!(fake.requests[0].3, data);
        assert_eq!(fake.requests[1].0, Method::HEAD);
        assert_eq!(fake.requests[2].0, Method::PATCH);
        assert_eq!(fake.requests[2].1, "/upload/attachments/fixture-object");
        assert_eq!(fake.requests[2].3, data.slice(128..));
    }
    #[tokio::test]
    async fn incomplete_or_wrong_length_never_acknowledges_an_attachment() {
        let plan = UploadPlan::new(Environment::Production, form()).unwrap();
        let mut fake = Fake {
            replies: [reply(201, 128), reply(200, 513)].into(),
            requests: Vec::new(),
        };
        assert!(
            upload_tus(&plan, Bytes::from(vec![0x44; 512]), &mut fake)
                .await
                .is_err()
        );
        let mut fake = Fake {
            replies: [reply(201, 512), reply(200, 512)].into(),
            requests: Vec::new(),
        };
        upload_tus(&plan, Bytes::from(vec![0x44; 512]), &mut fake)
            .await
            .unwrap();
    }
}
