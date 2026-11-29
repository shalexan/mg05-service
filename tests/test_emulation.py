# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

from importlib.util import find_spec
from os import environ
from pathlib import Path
from struct import iter_unpack, pack_into
from unittest import TestCase, skipUnless

from mg05_service.emulation import replay_boot, replay_media


class ReplayInputTests(TestCase):
    def test_requires_a_supported_flash_image(self):
        for image in (b"", bytes(0x100000)):
            for replay, args in ((replay_boot, ()), (replay_media, (None, None, None))):
                with self.subTest(size=len(image), replay=replay.__name__):
                    with self.assertRaisesRegex(ValueError, "Unsupported MG05 Flash"):
                        replay(image, *args)


@skipUnless(find_spec("unicorn"), "requires the emulation extra")
class NativeReplayTests(TestCase):
    def reference(self, name):
        path = environ.get(name)
        if not path:
            self.skipTest(f"set {name} to a local reference file")
        return Path(path).read_bytes()

    def test_gx0b_boot_and_prior_code_failure(self):
        rom = self.reference("MG05_TEST_GX0B_ROM")
        clean = replay_boot(rom)
        self.assertEqual(clean["factory_firmware"], "GXF00B1P")
        self.assertEqual(clean["phase_3_result"], "0000")
        self.assertEqual(clean["state"], "7788")
        self.assertEqual(clean["loader"], [{"argument": 0}, {"first_module_requested": "009c"}])
        earlier_failure = replay_boot(rom, prior_code_error=True)
        self.assertEqual(earlier_failure["phase_3_result"], "1041")
        self.assertEqual(earlier_failure["diagnostic_byte"], "05")
        self.assertEqual(earlier_failure["events"], [{"id": 0x35, "counters": [0, 0, 1, 0]}])
        self.assertEqual(earlier_failure["loader"], [])

    def test_gx1a_boot_before_and_after_dn_correction(self):
        rom = self.reference("MG05_TEST_GX1A_ROM")
        original = replay_boot(rom)
        self.assertEqual(original["factory_firmware"], "GXF01A1P")
        self.assertEqual(original["phase_3_result"], "1041")
        self.assertEqual(original["preloader_inhibit"], 1)
        self.assertEqual(original["diagnostic_byte"], "05")
        self.assertEqual(original["events"], [{"id": 0x35, "counters": [0, 0, 0, 1]}])
        self.assertEqual(original["loader"], [])
        candidate = self.reference("MG05_TEST_GX1A_CANDIDATE")
        repaired = replay_boot(candidate)
        self.assertEqual(repaired["phase_3_result"], "0000")
        self.assertEqual(repaired["preloader_inhibit"], 0)
        self.assertEqual(repaired["diagnostic_byte"], "01")
        self.assertEqual(repaired["events"], [])
        self.assertEqual(repaired["loader"], [{"argument": 0}, {"first_module_requested": "009c"}])

    def test_media_parameter_checksum_retry_and_alternate(self):
        rom = self.reference("MG05_TEST_GX0B_ROM")
        # Synthetic modules exercise the firmware sum without distributing Toshiba data.
        params = bytearray(0x1000)
        pack_into("<2sH", params, 0x200, b"MF", 3)
        pack_into("<H", params, 0x206, 1)
        pack_into("<H", params, 0x20E, 2)
        checksum = 0x55555555 + sum(word for word, in iter_unpack("<I", params[0x200:0x400]))
        pack_into("<I", params, 0x400, checksum)
        media = bytearray(0x102000)
        pack_into("<I", media, 0x100200, 0x55555555)
        good = replay_media(rom, bytes(params), bytes(media), None)
        self.assertEqual(good["parameters"]["status"], "00")
        self.assertEqual(good["loader"]["return"], "0000")
        self.assertEqual(good["loader"]["reads"], [{"module": "009e", "mode": 3, "stub_return": 0}])

        failures = replay_media(rom, bytes(params), None, None)
        self.assertEqual(failures["loader"]["status"], "a3")
        self.assertEqual(failures["loader"]["return"], "1076")
        self.assertEqual([(row["module"], row["mode"]) for row in failures["loader"]["reads"]],
                         [("009e", 3), ("009e", 4)])

        corrupt = bytes(0x102000)
        bad_checksum = replay_media(rom, bytes(params), corrupt, bytes(media))
        self.assertEqual(bad_checksum["loader"]["status"], "a4")
        params[0x200] ^= 1
        bad_parameters = replay_media(rom, bytes(params), bytes(media), None)
        self.assertEqual(bad_parameters["parameters"], {"status": "a0", "return": "1076", "events": ["0160"]})

        # A failed 009Ch read leaves zero parameters, enabling the alternate path.
        fallback = replay_media(rom, None, corrupt, bytes(media))
        self.assertEqual(fallback["parameters"], {"status": "a0", "return": "1076", "events": ["0160"]})
        self.assertEqual(fallback["loader"]["status"], "00")
        self.assertEqual([(row["module"], row["mode"]) for row in fallback["loader"]["reads"]],
                         [("009e", 3), ("009e", 4), ("009f", 3)])

    def test_rejects_modified_code_even_with_a_known_header(self):
        rom = bytearray(self.reference("MG05_TEST_GX0B_ROM"))
        rom[0x33D8] ^= 1
        with self.assertRaisesRegex(ValueError, "Unsupported MG05 Flash"):
            replay_boot(bytes(rom))
