#!/usr/bin/env python3
"""Collect applicable package notices from the actual locked guest graph."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = ("LICENSE*", "LICENCE*", "COPYING*", "NOTICE*", "COPYRIGHT*", "UNLICENSE*")
PRIVATE = re.compile(rb"/Users/|Documents/ChatGPT|\.codex/worktrees|"
                     rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I)


def safe_bytes(path):
    if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        return None
    data = path.read_bytes()
    if PRIVATE.search(data) or str(Path.home()).encode() in data:
        raise ValueError("A notice contains a private build path or key marker")
    return data


def writestr(archive, name, data):
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    archive.writestr(info, data)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cargo", type=Path, required=True)
    p.add_argument("--rustc", type=Path, required=True)
    p.add_argument("--cargo-home", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    env = dict(os.environ, CARGO_HOME=str(args.cargo_home.resolve()),
               RUSTC=str(args.rustc.resolve()), CARGO_NET_OFFLINE="true")
    meta = json.loads(subprocess.check_output([
        str(args.cargo.resolve()), "metadata", "--offline", "--locked",
        "--manifest-path", str(ROOT / "live-app/Cargo.toml"), "--format-version", "1",
        "--filter-platform", "aarch64-unknown-linux-musl",
    ], cwd=ROOT, env=env))
    resolved = {node["id"] for node in meta["resolve"]["nodes"]}
    supplemental = json.loads((ROOT / "notices/SOURCES.json").read_text())
    lock = tomllib.loads((ROOT / "live-app/Cargo.lock").read_text())["package"]
    lock_by_name = {(item["name"], item["version"]): item for item in lock}
    inventory = []
    missing = []
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.out, "w") as archive:
        packages = sorted((x for x in meta["packages"] if x["id"] in resolved),
                          key=lambda x: (x["name"], x["version"], x.get("source") or ""))
        for package in packages:
            name, version = package["name"], package["version"]
            crate = Path(package["manifest_path"]).parent
            source = package.get("source")
            # The separately pinned local-project licenses are supplied in the
            # top-level bundle. Still record their declared SPDX expressions.
            kind = (source.split("+", 1)[0] if source else "path")
            files = {f for pattern in PATTERNS for f in crate.glob(pattern) if f.is_file()}
            license_file = package.get("license_file")
            if license_file:
                files.add((crate / license_file).resolve())
            if name == "boring-sys":
                # The linked BoringSSL source contains its own notices.
                nested = crate / "deps/boringssl/LICENSE"
                if nested.is_file():
                    files.add(nested)
            supplement = supplemental["packages"].get(f"{name}-{version}")
            if supplement:
                # Supplement only the exact locked package for which the
                # original registry metadata and notice provenance were reviewed.
                manifest = (crate / "Cargo.toml").read_bytes()
                if (package.get("license") != supplement["license"] or
                        lock_by_name[(name, version)].get("checksum") != supplement["registry_checksum"] or
                        hashlib.sha256(manifest).hexdigest() != supplement["manifest_sha256"] or
                        json.loads((crate / ".cargo_vcs_info.json").read_text()) != supplement["vcs"]):
                    raise ValueError(f"Supplemental notice no longer matches package {name}")
                for filename in supplement["files"]:
                    path = ROOT / "notices" / filename
                    data = safe_bytes(path)
                    if data is None or hashlib.sha256(data).hexdigest() != supplemental["texts"][filename]["sha256"]:
                        raise ValueError(f"Supplemental notice differs from audited text for {name}")
                    files.add(path)
            names = []
            for path in sorted(files):
                data = safe_bytes(path)
                if data is None:
                    continue
                notice_name = (
                    "BoringSSL-LICENSE" if name == "boring-sys" and "boringssl" in path.parts
                    else path.name
                )
                name_in_zip = f"{name}-{version}/{notice_name}"
                if name_in_zip in archive.namelist():
                    if archive.read(name_in_zip) != data:
                        raise ValueError(f"Conflicting notice filename for {name}")
                else:
                    writestr(archive, name_in_zip, data)
                names.append(notice_name)
            inventory.append({"package": name, "version": version, "source_kind": kind,
                              "license": package.get("license"), "notice_files": sorted(set(names))})
            if source and not names:
                missing.append(f"{name}-{version}")
        writestr(archive, "inventory.json", json.dumps(inventory, indent=2) + "\n")
        writestr(archive, "SUPPLEMENTAL-PROVENANCE.json", json.dumps(supplemental, indent=2) + "\n")
        writestr(archive, "REVIEW.txt",
                 "Resolve any dependency lacking local notice text before distribution.\n"
                 + "\n".join(missing) + "\n")
    print(f"{len(inventory)} guest-graph packages; {len(missing)} registry/Git packages without local notice text")


if __name__ == "__main__":
    main()
