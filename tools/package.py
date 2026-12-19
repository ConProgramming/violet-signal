#!/usr/bin/env python3
"""Stage an inspected AArch64 Signal VBDL and digest-bound install descriptor."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = re.compile(rb"/Users/|(?<!/__build)/home/(?!runner/|build/)|Documents/ChatGPT|"
                     rb"\.codex/worktrees|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|"
                     rb"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{36,}", re.I)


def check_private(data):
    private_values = [str(Path.home()).encode()]
    if len(Path.home().name) >= 5:
        private_values.append(Path.home().name.encode())
    private_values.extend(value.encode() for name, value in os.environ.items()
                          if len(value) >= 12 and re.search(
                              r"TOKEN|SECRET|PASSWORD|API.?KEY|ACCESS.?KEY", name, re.I))
    if PRIVATE.search(data) or any(value in data for value in private_values):
        raise SystemExit("Private build-path or credential pattern found; packaging blocked")


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--violet-tools", type=Path, required=True)
    parser.add_argument("--notices", type=Path, required=True,
                        help="Reviewed third-party notices ZIP for the exact build")
    parser.add_argument("--violet-license", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.binary.read_bytes()
    check_private(data)
    sys.path.insert(0, str(args.violet_tools.resolve()))
    import elf_check
    details = elf_check.inspect(data, "aarch64")
    if not details or not details["pie"] or elf_check.problems(details):
        raise SystemExit("Invalid native ELF")
    with zipfile.ZipFile(args.notices) as archive:
        if archive.testzip() is not None:
            raise SystemExit("Invalid third-party notices ZIP")
        for item in archive.infolist():
            if Path(item.filename).is_absolute() or ".." in Path(item.filename).parts:
                raise SystemExit("Invalid notice archive path")
            if item.file_size > 2 * 1024 * 1024:
                raise SystemExit("Unexpectedly large notice archive entry")
            check_private(item.filename.encode())
            check_private(archive.read(item))
        inventory = json.loads(archive.read("inventory.json"))
        unresolved = [item["package"] for item in inventory
                      if item["source_kind"] in ("registry", "git") and not item["notice_files"]]
        if unresolved:
            raise SystemExit(f"Notice review incomplete for {len(unresolved)} dependencies")
        for item in inventory:
            for name in item["notice_files"]:
                entry = f'{item["package"]}-{item["version"]}/{name}'
                if entry not in archive.namelist():
                    raise SystemExit("Notice inventory references a missing file")
    args.out.mkdir(parents=True, exist_ok=True)
    bundle = args.out / "signal-aarch64.vbdl"
    descriptor = args.out / "violet-install.json"
    if bundle.exists() or descriptor.exists():
        raise SystemExit("Output already exists. Choose a fresh staging directory.")
    with tempfile.TemporaryDirectory(prefix="signal-vbdl-") as directory:
        stage = Path(directory)
        (stage / "bin").mkdir()
        (stage / "licenses").mkdir()
        binary = stage / "bin/signal"
        shutil.copyfile(args.binary, binary)
        binary.chmod(0o755)
        notices = {
            "Signal-AGPL-3.0.txt": ROOT / "LICENSE",
            "libsignal-AGPL.txt": ROOT / "libsignal/LICENSE",
            "Rune-MIT.txt": ROOT / "rune/LICENSE",
            "OpenCode-MIT.txt": ROOT / "rune-chat/OPENCode-LICENSE",
            "VioletOS-LICENSE.txt": args.violet_license,
            "Go-fonts-LICENSE.txt": ROOT / "violet-sdk/fonts/LICENSE",
            "Faceplate-Inter-OFL.txt": ROOT / "violet-sdk/fonts/faceplate/Inter-OFL.txt",
            "Faceplate-GeistMono-OFL.txt": ROOT / "violet-sdk/fonts/faceplate/GeistMono-OFL.txt",
            "Faceplate-SpaceGrotesk-OFL.txt": ROOT / "violet-sdk/fonts/faceplate/SpaceGrotesk-OFL.txt",
            "Rune-Inter-LICENSE.txt": ROOT / "rune/crates/rune-text-fonts/assets/Inter-LICENSE.txt",
            "Rune-IBMPlexMono-LICENSE.txt": ROOT / "rune/crates/rune-text-fonts/assets/IBMPlexMono-LICENSE.txt",
            "NOTICE.txt": ROOT / "NOTICE",
            "third-party-notices.zip": args.notices,
        }
        for name, source in notices.items():
            target = stage / "licenses" / name
            if name != "third-party-notices.zip":
                check_private(source.read_bytes())
            shutil.copyfile(source, target)
            target.chmod(0o644)
        subprocess.run([sys.executable, str(args.violet_tools / "vbundle.py"),
                        "--dir", str(stage), "--entry", "bin/signal", "--manifest",
                        str(ROOT / "live-app/manifest.txt"), "-o", str(bundle)], check=True)
    subprocess.run([sys.executable, str(args.violet_tools / "vbundle.py"),
                    "--inspect", str(bundle)], check=True)
    payload = {"schema": 1, "package": "signal", "update_policy": "fresh-install-only",
               "artifact_sha256": digest(bundle)}
    descriptor.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"Inspected {bundle.stat().st_size:,} byte bundle ({payload['artifact_sha256']})")


if __name__ == "__main__":
    main()
