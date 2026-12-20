"""Synthetic transport tests for the existing Signal attachment staging format."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "signal_attachment_import", Path(__file__).with_name("import-attachment.py")
)
importer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(importer)


class FakeTransport:
    def __init__(self, device, fail=False):
        self.device_info = device
        self.fail = fail
        self.closed = False
        self.writes = []

    def push_data(self, name, payload):
        if self.fail:
            raise OSError("synthetic denied transfer")
        self.writes.append((name, payload))

    def close(self):
        self.closed = True


class ImportTests(unittest.TestCase):
    data = b"synthetic attachment"
    device = SimpleNamespace(location_id=1, location_hex="0x1", port="1-2")

    def module(self, devices, transport):
        def matches(device, selector):
            return selector in (device.location_hex, device.port)

        return SimpleNamespace(
            list_usb_devices=lambda: devices,
            matches_device_selector=matches,
            open_transport=lambda *, device_selector: transport,
        )

    def assert_staged(self, writes):
        self.assertEqual([name for name, _ in writes], ["signal.attach-in", "signal.attach"])
        self.assertEqual(writes[0][1], self.data)
        self.assertEqual(json.loads(writes[1][1]), {
            "schema": 1,
            "name": "notes.txt",
            "mime": "text/plain",
            "size": len(self.data),
            "sha256": hashlib.sha256(self.data).hexdigest(),
        })

    def test_usb_unique_device_same_staging_format(self):
        transport = FakeTransport(self.device)
        module = self.module([self.device], transport)
        with patch.object(module, "open_transport", wraps=module.open_transport) as opened:
            importer.stage_usb(module, "1-2", "notes.txt", "text/plain", self.data)
            opened.assert_called_once_with(device_selector="0x1")
        self.assert_staged(transport.writes)
        self.assertTrue(transport.closed)

    def test_usb_ambiguous_and_missing_target_never_open_transport(self):
        for devices in ([], [self.device, self.device]):
            transport = FakeTransport(self.device)
            module = self.module(devices, transport)
            with patch.object(module, "open_transport") as opened:
                with self.assertRaisesRegex(ValueError, "exactly one"):
                    importer.stage_usb(module, "1-2", "notes.txt", "text/plain", self.data)
                opened.assert_not_called()
            self.assertEqual(transport.writes, [])

    def test_usb_blank_or_default_selector_never_enumerates_devices(self):
        transport = FakeTransport(self.device)
        module = self.module([self.device], transport)
        with patch.object(module, "list_usb_devices") as enumerated:
            for selector in (" ", "default"):
                with self.assertRaisesRegex(ValueError, "explicit"):
                    importer.stage_usb(module, selector, "notes.txt", "text/plain", self.data)
            enumerated.assert_not_called()

    def test_usb_mismatched_transport_is_closed_before_writing(self):
        wrong = SimpleNamespace(location_id=2, location_hex="0x2", port="2-1")
        transport = FakeTransport(wrong)
        with self.assertRaisesRegex(ValueError, "different phone"):
            importer.stage_usb(self.module([self.device], transport), "1-2", "notes.txt", "text/plain", self.data)
        self.assertEqual(transport.writes, [])
        self.assertTrue(transport.closed)

    def test_usb_failed_file_transfer_closes_without_writing_marker(self):
        transport = FakeTransport(self.device, fail=True)
        with self.assertRaises(OSError):
            importer.stage_usb(self.module([self.device], transport), "1-2", "notes.txt", "text/plain", self.data)
        self.assertEqual(transport.writes, [])
        self.assertTrue(transport.closed)

    def test_emulator_reuses_the_identical_file_and_marker_format(self):
        writes = []

        def subprocess_run(command, **kwargs):
            writes.append((command[-2], Path(command[-1]).read_bytes()))

        with patch.object(importer.subprocess, "run", side_effect=subprocess_run):
            importer.stage_emulator(Path("violet_emu.py"), Path("selected-support"),
                                    "notes.txt", "text/plain", self.data)
        self.assert_staged(writes)

    def test_cli_rejects_mixed_or_implicit_transport_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "notes.txt"
            source.write_bytes(self.data)
            for args in (
                [],
                ["--usb-device", "1-2"],
                ["--violet-tools", "tools"],
                ["--usb-device", "1-2", "--violet-tools", "tools", "--support-dir", "emulator"],
            ):
                with self.assertRaises(SystemExit) as raised:
                    importer.main([str(source), *args])
                self.assertEqual(raised.exception.code, 2)

    def test_cli_usb_path_uses_the_selected_transport_and_file(self):
        transport = FakeTransport(self.device)
        module = self.module([self.device], transport)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "notes.txt"
            source.write_bytes(self.data)
            with patch.object(importer, "load_usb_transport", return_value=module) as load:
                importer.main([
                    str(source), "--violet-tools", "tools", "--usb-device", "1-2",
                    "--mime", "text/plain",
                ])
                load.assert_called_once_with(Path("tools"))
        self.assert_staged(transport.writes)
        self.assertTrue(transport.closed)


if __name__ == "__main__":
    unittest.main()
