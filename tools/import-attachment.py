#!/usr/bin/env python3
"""Stage one user-selected file for explicit attachment selection in Signal on Violet."""
import argparse
import hashlib
import json
import mimetypes
from pathlib import Path
import subprocess
import sys
import tempfile

LIMIT = 4 * 1024 * 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--violet-cli", type=Path, required=True, help="Violet tools/violet_emu.py")
    parser.add_argument("--support-dir", type=Path, required=True, help="An explicitly chosen emulator support directory")
    parser.add_argument("--mime", help="Override the MIME type reported in the encrypted pointer")
    args = parser.parse_args()
    name = args.source.name
    mime = args.mime or mimetypes.guess_type(name)[0] or "application/octet-stream"
    if not name.strip() or len(name.encode()) > 240 or any(ord(c) < 32 or c in "/\\" for c in name):
        parser.error("Choose a file with a simple filename under 240 UTF-8 bytes.")
    if len(mime) > 96 or mime.count("/") != 1 or mime.startswith("/") or mime.endswith("/") or mime.lower() == "text/x-signal-plain" or any(not c.isascii() or not (c.isalnum() or c in "/+-._") for c in mime):
        parser.error("Invalid MIME type.")
    with args.source.open("rb") as source:
        data = source.read(LIMIT + 1)
    if not 0 < len(data) <= LIMIT:
        parser.error("Choose a nonempty file at most 4 MiB.")
    # Stage a matching manifest only after the file transfer succeeds. The app
    # verifies size and checksum before displaying a selected file.
    with tempfile.TemporaryDirectory(prefix="signal-attach-") as tmp:
        folder = Path(tmp)
        raw, marker = folder / "data", folder / "marker"
        raw.write_bytes(data)
        marker.write_text(json.dumps({
            "schema": 1, "name": name, "mime": mime,
            "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        }), encoding="utf-8")
        def push(remote, path):
            subprocess.run([sys.executable, str(args.violet_cli), "ctl", "--support-dir",
                            str(args.support_dir), "data", "push", remote, str(path)], check=True, stdout=subprocess.DEVNULL)
        push("signal.attach-in", raw)
        push("signal.attach", marker)
    print("File imported. In the intended permitted Signal chat, tap +, review the selected attachment, then Send file.")


if __name__ == "__main__":
    main()
