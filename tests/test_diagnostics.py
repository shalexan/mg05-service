# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

from contextlib import redirect_stderr, redirect_stdout
from ctypes import POINTER, cast, memmove, string_at
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from mg05_service.__main__ import main
from mg05_service.ata import AtaDisk, Reply, SgIoHeader, taskfile_cdb
from mg05_service.collection import read_gpl
from mg05_service.diagnosis import classify
from mg05_service.files import read_capture, write_archive
from mg05_service.programming import apply_plan
from mg05_service.repair import digest
from mg05_service.service import read_flash


class DiagnosticTests(TestCase):
    def test_saved_uart_is_not_promoted_to_current_state(self):
        logs = {"controller": {"saved_states": ["7788"], "latest_boot": {"firmware": "GX001A1P"}},
                "free": {"write_gate_events": [{"ata_opcode": "3D", "condition": "01000000"}]},
                "ev01_35_counters": [0, 0, 0, 219]}
        result = classify({}, logs)["findings"]
        self.assertEqual(result["media_firmware"]["status"], "loaded_at_last_recorded_boot")
        self.assertEqual(result["write_inhibit"]["status"], "historical")
        self.assertEqual(result["factory_parameters"]["status"], "unknown")
        self.assertEqual(result["flash_integrity"]["status"], "unknown")

    def test_missing_evidence_stays_unknown(self):
        result = classify({}, {})["findings"]
        self.assertTrue(all(item["status"] == "unknown" for item in result.values()))

    def test_gpl_request_spans_page_high_byte(self):
        class Disk:
            requests = []

            def cmd(self, opcode, **fields):
                self.requests.append((opcode, fields["lba"], fields["count"]))
                return Reply(0x50, 0, bytes(fields["count"] * 512))

        disk = Disk()
        progress = []
        self.assertEqual(len(read_gpl(disk, 0x24, 257, progress=lambda *entry: progress.append(entry))), 257 * 512)
        self.assertEqual(disk.requests, [(0x2F, 0x24, 128), (0x2F, 0x8024, 128), (0x2F, 0x100000024, 1)])
        self.assertEqual(progress, [(0x24, 0, 257), (0x24, 128, 257), (0x24, 256, 257), (0x24, 257, 257)])

    def test_archive_uses_complete_capture_without_extraction(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "capture.zip"
            data = bytes(768 * 512)
            write_archive(path, {"ata/gpl-24.bin": b"partial", "ata/gpl-25.bin": data})
            self.assertEqual(read_capture(path), data)
            with self.assertRaisesRegex(ValueError, "complete"):
                read_capture(path, "24")
            with self.assertRaises(FileExistsError):
                write_archive(path, {})
            with ZipFile(path) as archive:
                self.assertEqual(sorted(archive.namelist()), ["ata/gpl-24.bin", "ata/gpl-25.bin"])


class FlashTests(TestCase):
    def test_range_and_bank_validation_precede_service_entry(self):
        disk = object()
        with self.assertRaisesRegex(ValueError, "aligned"):
            read_flash(disk, 1, 512)
        with self.assertRaisesRegex(ValueError, "within"):
            read_flash(disk, 0x100000, 512)
        with patch("mg05_service.__main__.service_session") as session, redirect_stderr(StringIO()):
            code = main(["read-flash", "/dev/invalid", "--serial", "EXAMPLE", "--bank", "1", "--out", "never-created"])
        self.assertEqual(code, 2)
        session.assert_not_called()

    def test_programming_packet_and_data_direction(self):
        command = taskfile_cdb(0x8E, feature=0x8263, count=128, lba=0x80000E0000, extended=True, data_out=True)
        self.assertEqual(command.hex(), "850b268263008000008000000e408e00")
        disk = AtaDisk.__new__(AtaDisk)
        disk.descriptor = 0

        def ioctl(_fd, _request, pointer):
            header = cast(pointer, POINTER(SgIoHeader)).contents
            self.assertEqual((header.direction, header.data_len), (-2, 65536))
            self.assertEqual(string_at(header.command, header.command_len), command)
            self.assertEqual(string_at(header.data, 2), b"DN")
            sense = bytes.fromhex("7201001d0000000e090c010000800000000000004050")
            memmove(header.sense, sense, len(sense))
            header.sense_len, header.status = len(sense), 2
            return 0

        disk.ioctl = ioctl
        response = disk.cmd(0x8E, feature=0x8263, count=128, lba=0x80000E0000, extended=True,
                            data_out=b"DN" + bytes(65534))
        self.assertTrue(response.complete)
        self.assertEqual(response.data, b"")

    def test_programming_requires_same_plan_and_full_readback(self):
        class Disk:
            writes = 0

            def cmd(self, opcode, **fields):
                self.assert_has_hash = fields.get("data_out") == block
                self.writes += 1
                return Reply(0x50, 0)

        block = bytes(65536)
        plan = {"target": {"serial": "EXAMPLE"}, "erase_offset": "0xe0000", "block_sha256": digest(block)}
        candidate = bytes(0x100000)
        disk = Disk()
        with TemporaryDirectory() as directory, patch("mg05_service.programming.sync_directory"):
            path = Path(directory)
            with self.assertRaisesRegex(ValueError, "reviewed plan"):
                apply_plan(disk, path, plan, {**plan, "erase_offset": "0xf0000"}, candidate, block)
            self.assertEqual(disk.writes, 0)
            with patch("mg05_service.programming.read_flash", return_value=candidate) as readback:
                result = apply_plan(disk, path, plan, dict(plan), candidate, block)
            self.assertEqual(disk.writes, 1)
            self.assertTrue(disk.assert_has_hash)
            readback.assert_called_once_with(disk, 0, 0x100000)
            self.assertEqual((path / "readback.bin").stat().st_size, 0x100000)
            self.assertTrue(result["verified"])

    def test_ambiguous_programming_is_read_back_without_retry(self):
        class Disk:
            writes = 0

            def cmd(self, _opcode, **_fields):
                self.writes += 1
                raise OSError("lost reply")

        block = bytes(65536)
        candidate = bytes(0x100000)
        plan = {"erase_offset": "0xe0000", "block_sha256": digest(block)}
        disk = Disk()
        with (TemporaryDirectory() as directory, patch("mg05_service.programming.sync_directory"),
              patch("mg05_service.programming.read_flash", return_value=b"\xff" + candidate[1:]) as readback):
            path = Path(directory)
            with self.assertRaisesRegex(ValueError, "outside"):
                apply_plan(disk, path, plan, dict(plan), candidate, block)
            saved = json.loads((path / "program-result.json").read_bytes())
        self.assertEqual(disk.writes, 1)
        readback.assert_called_once_with(disk, 0, 0x100000)
        self.assertFalse(saved["verified"])
        self.assertEqual(saved["transport_error"], "lost reply")
        self.assertIn("outside", saved["verification_error"])

    def test_default_programming_path_only_previews(self):
        disk = object()
        with (TemporaryDirectory() as directory, patch("mg05_service.__main__.service_session") as session,
              patch("mg05_service.__main__.plan_rom", return_value=({}, b"", b"", {})),
              patch("mg05_service.__main__.apply_plan") as apply, redirect_stdout(StringIO()) as stdout):
            session.return_value.__enter__.return_value = (disk, {})
            code = main(["program-rom", "/dev/invalid", "--serial", "EXAMPLE", "--out", str(Path(directory) / "preview")])
        self.assertEqual(code, 0)
        self.assertIn('"programmed": false', stdout.getvalue())
        apply.assert_not_called()
