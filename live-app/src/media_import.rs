// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded owner-imported file selection. The import tool writes only the app's
//! staged file and matching manifest; nothing is queued until the Rune Send tap.
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const MARKER: &str = "signal.attach";
const STAGE: &str = "signal.attach-in";
const LIMIT: usize = signal_live_messages::MAX_OUTBOUND_MEDIA_BYTES;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    schema: u32,
    name: String,
    mime: String,
    size: usize,
    sha256: String,
}
impl Drop for Metadata {
    fn drop(&mut self) {
        self.name.zeroize();
        self.mime.zeroize();
        self.sha256.zeroize();
    }
}

pub(crate) struct Imported {
    pub conversation: u64,
    metadata: Metadata,
    manifest: Zeroizing<Vec<u8>>,
    root: PathBuf,
    pub bytes: Zeroizing<Vec<u8>>,
}

fn bounded(path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(path)
        .map_err(|_| "Import a file before attaching it")?
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not read imported file")?;
    if bytes.len() > maximum {
        return Err("Imported file exceeds size limit".into());
    }
    Ok(bytes)
}

fn checksum(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl Imported {
    pub fn load(conversation: u64, root: &Path) -> Result<Self, String> {
        let manifest = bounded(&root.join(MARKER), 2048)?;
        let metadata: Metadata =
            serde_json::from_slice(&manifest).map_err(|_| "Invalid attachment import")?;
        if metadata.schema != 1
            || metadata.size == 0
            || metadata.size > LIMIT
            || !signal_live_messages::valid_outbound_metadata(&metadata.name, &metadata.mime)
            || metadata.sha256.len() != 64
        {
            return Err("Invalid attachment import metadata".into());
        }
        let bytes = bounded(&root.join(STAGE), LIMIT)?;
        if bytes.len() != metadata.size || checksum(&bytes) != metadata.sha256 {
            return Err("The imported file changed. Import it again.".into());
        }
        Ok(Self {
            conversation,
            metadata,
            manifest,
            root: root.to_path_buf(),
            bytes,
        })
    }
    pub fn name(&self) -> &str {
        &self.metadata.name
    }
    pub fn mime(&self) -> &str {
        &self.metadata.mime
    }
    pub fn size(&self) -> u32 {
        self.metadata.size as u32
    }

    /// Remove only the matching staging copy after a successful durable queue
    /// or explicit Remove. Preserve an independently replaced import.
    pub fn consume_if_current(&self) {
        if bounded(&self.root.join(MARKER), 2048).is_ok_and(|bytes| *bytes == *self.manifest)
            && bounded(&self.root.join(STAGE), LIMIT)
                .is_ok_and(|bytes| checksum(&bytes) == self.metadata.sha256)
        {
            let _ = fs::remove_file(self.root.join(MARKER));
            let _ = fs::remove_file(self.root.join(STAGE));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn staged_selection_validates_bytes_and_preserves_changed_import() {
        let root =
            std::env::temp_dir().join(format!("synthetic-signal-import-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let raw = b"synthetic import";
        fs::write(root.join(STAGE), raw).unwrap();
        fs::write(root.join(MARKER), format!(r#"{{"schema":1,"name":"document.txt","mime":"text/plain","size":{},"sha256":"{}"}}"#, raw.len(), checksum(raw))).unwrap();
        let selected = Imported::load(12, &root).unwrap();
        assert_eq!(&*selected.bytes, raw);
        fs::write(root.join(STAGE), b"replaced").unwrap();
        assert!(Imported::load(12, &root).is_err());
        selected.consume_if_current();
        assert_eq!(fs::read(root.join(STAGE)).unwrap(), b"replaced");
        fs::write(root.join(STAGE), raw).unwrap();
        selected.consume_if_current();
        assert!(!root.join(MARKER).exists());
        assert!(!root.join(STAGE).exists());
        fs::remove_dir(root).unwrap();
    }
}
