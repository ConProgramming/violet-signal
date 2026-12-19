#!/usr/bin/env python3
"""Verify a local VBDL through the real isolated APPSTORE host fixture."""
import argparse
import json
from pathlib import Path
import os
import re
import subprocess
import tempfile


TEST = r'''
#[test]
fn signal_native_bundle_stream_survives_restart() {
    let raw = std::fs::read(std::env::var_os("SIGNAL_VBDL_FIXTURE").unwrap()).unwrap();
    let mut medium = HostMedium::new((raw.len().div_ceil(512) + 512) * 2);
    let image = leaked_cpio(&[
        ("apps", &[], 0o040755),
        ("apps/.home", b"store\tStore\n", 0o100644),
        ("apps/.manifests", b"@store\ncaps: net\n", 0o100644),
    ]);
    let meta = bundle::parse_metadata(&raw).unwrap();
    assert_eq!(meta.entrypoint, "bin/signal");
    let mut fs = fs::Fs::new(image);
    let mut store = appstore::Store::load(&mut fs, &mut medium);
    for (i, chunk) in raw.chunks(64 << 10).enumerate() {
        assert_eq!(
            store.push_bundle_chunk(
                &mut fs, &mut medium, "signal", "Signal",
                (i * (64 << 10)) as u32, chunk, 1,
            ),
            Ok(false)
        );
    }
    assert_eq!(
        store.push_bundle_finish_verified(
            &mut fs, &mut medium, "signal", raw.len() as u32, sha256(&raw), 1,
        ),
        Ok(())
    );
    assert_eq!(fs.resolve_app_entry("/apps/signal"), Some("/apps/signal/bin/signal"));

    // Reload only the sealed in-memory medium with a fresh runtime filesystem.
    drop(store);
    drop(fs);
    let mut fs = fs::Fs::new(image);
    let store = appstore::Store::load(&mut fs, &mut medium);
    assert!(!store.verifying(), "chunked VBDL should mount from verified metadata");
    assert_eq!(fs.resolve_app_entry("/apps/signal"), Some("/apps/signal/bin/signal"));
    let file = meta.files.iter().find(|file| file.path == "bin/signal").unwrap();
    let backing = *fs.bundle_file("/apps/signal/bin/signal").unwrap();
    let expected = &raw[file.offset as usize..(file.offset + file.len) as usize];
    let mut hash = bundle::Sha256::new();
    for i in (0..file.len as usize).step_by(64 << 10) {
        let len = (file.len as usize - i).min(64 << 10);
        let bytes = appstore::read_bundle_slice(&mut medium, &backing, i as u64, len).unwrap();
        hash.update(&bytes);
    }
    assert_eq!(hash.finish(), sha256(expected));
    println!("verified {} native entry bytes after isolated APPSTORE restart", file.len);
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--violet-repo", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--descriptor", type=Path, required=True)
    parser.add_argument("--rustc", type=Path, required=True)
    args = parser.parse_args()
    import hashlib
    descriptor = json.loads(args.descriptor.read_text())
    expected = {"schema": 1, "package": "signal", "update_policy": "fresh-install-only",
                "artifact_sha256": hashlib.sha256(args.bundle.read_bytes()).hexdigest()}
    if descriptor != expected:
        raise ValueError("Install descriptor does not match the bundle")
    source = args.violet_repo.resolve() / "runtime/open/tests/appstore_reconcile_host.rs"
    # Retain the production fixture unchanged except for rebasing modules in a
    # temporary source location. The supplemental test uses synthetic storage.
    content = re.sub(r'#\[path = "([^"]+)"\]',
                     lambda m: f'#[path = "{(source.parent / m.group(1)).resolve()}"]',
                     source.read_text())
    with tempfile.TemporaryDirectory(prefix="signal-install-fixture-") as dirname:
        temp = Path(dirname)
        (temp / "fixture.rs").write_text(content + TEST)
        binary = temp / "fixture"
        subprocess.run([str(args.rustc.resolve()), "--edition=2021", "--test", "-O",
                        str(temp / "fixture.rs"), "-o", str(binary)], check=True)
        env = dict(os.environ, SIGNAL_VBDL_FIXTURE=str(args.bundle.resolve()))
        subprocess.run([str(binary), "signal_native_bundle_stream_survives_restart",
                        "--exact", "--nocapture"], env=env, check=True)


if __name__ == "__main__":
    main()
