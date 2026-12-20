#!/usr/bin/env python3
"""Stage one user-selected file for explicit attachment selection in Signal on Violet."""
import argparse
import hashlib
import importlib.util
import json
import mimetypes
from pathlib import Path
import subprocess
import sys
import tempfile

LIMIT = 4 * 1024 * 1024


def stage_attachment(push, name, mime, data):
    marker = json.dumps({
        "schema": 1, "name": name, "mime": mime,
        "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
    }).encode("utf-8")
    # Publish the marker only after the owner-selected file reaches the
    # device. The existing Signal importer validates both pieces.
    push("signal.attach-in", data)
    push("signal.attach", marker)


def load_usb_transport(tools_dir):
    # Locomo Music's USB bridge exposes the generic owner-gated data-push
    # transport used by both Moto boards. Import only that interface.
    tools_dir = tools_dir.resolve()
    module_path = tools_dir / "locomo_usb_sync.py"
    if not module_path.is_file() or not (tools_dir / "usb_access.py").is_file():
        raise ValueError("Choose the VioletOS tools directory containing the USB transport")
    spec = importlib.util.spec_from_file_location("signal_violet_usb", module_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    sys.path.insert(0, str(tools_dir))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


def stage_usb(module, selector, name, mime, data):
    selector = selector.strip()
    if not selector or selector.lower() == "default":
        raise ValueError("Choose an explicit USB handset port or location")
    matches = [
        device for device in module.list_usb_devices()
        if module.matches_device_selector(device, selector)
    ]
    if len(matches) != 1:
        raise ValueError("USB selection must match exactly one connected Violet phone")
    target = matches[0]
    exact_selector = target.location_hex if target.location_id else target.port
    if not exact_selector or exact_selector == "default":
        raise ValueError("The selected phone has no explicit USB location")
    transport = module.open_transport(device_selector=exact_selector)
    try:
        if not module.matches_device_selector(transport.device_info, exact_selector):
            raise ValueError("USB transport selected a different phone")
        stage_attachment(transport.push_data, name, mime, data)
    finally:
        transport.close()


def stage_emulator(violet_cli, support_dir, name, mime, data):
    with tempfile.TemporaryDirectory(prefix="signal-attach-") as tmp:
        path = Path(tmp) / "payload"

        def push(remote, payload):
            path.write_bytes(payload)
            subprocess.run([
                sys.executable, str(violet_cli), "ctl", "--support-dir",
                str(support_dir), "data", "push", remote, str(path)
            ], check=True, stdout=subprocess.DEVNULL)

        stage_attachment(push, name, mime, data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--violet-cli", type=Path, help="Violet tools/violet_emu.py for an emulator")
    parser.add_argument("--support-dir", type=Path, help="An explicitly chosen emulator support directory")
    parser.add_argument("--violet-tools", type=Path, help="VioletOS tools directory for physical USB import")
    parser.add_argument("--usb-device", help="Explicit USB handset port or location")
    parser.add_argument("--mime", help="Override the MIME type reported in the encrypted pointer")
    args = parser.parse_args(argv)
    if args.usb_device:
        if args.violet_cli or args.support_dir or not args.violet_tools:
            parser.error("USB import requires --violet-tools and --usb-device without emulator options")
    elif args.violet_tools or not (args.violet_cli and args.support_dir):
        parser.error("Emulator import requires --violet-cli and --support-dir; USB import requires --violet-tools and --usb-device")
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
    if args.usb_device:
        try:
            module = load_usb_transport(args.violet_tools)
        except (ValueError, ImportError) as error:
            parser.error(str(error))
        try:
            stage_usb(module, args.usb_device, name, mime, data)
        except (ValueError, module.SyncError) as error:
            parser.error(str(error))
    else:
        stage_emulator(args.violet_cli, args.support_dir, name, mime, data)
    print("File imported. In the intended permitted Signal chat, tap +, review the selected attachment, then Send file.")


if __name__ == "__main__":
    main()
