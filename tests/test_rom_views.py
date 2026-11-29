# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

from struct import pack_into
from unittest import TestCase


def put_literals(image, routine, fields):
    for index, (offset, register, value) in enumerate(fields):
        instruction = routine + offset
        pool = routine + 0x100 + 4 * index
        delta = (pool - ((instruction + 4) & ~3)) // 4
        pack_into("<H", image, instruction, 0x4800 + (register << 8) + delta)
        pack_into("<I", image, pool, value)


def rom_fixture(*, factory=0xD8000, dn_tag=b"DN"):
    image = bytearray(0x100000)
    image[0xC4:0xC8] = b"GOOD"
    rows = (
        (0xFFFFFFFE, factory - 0x1000, 0x20000),
        (0, 0, 0x210),
        (0x210, 0x210, 0x1200),
        (0x1410, 0x1410, 4),
        (0x1500, 0x1500, 0x2B00),
        (0x4000, 0x4000, 4),
        (0x7000, 0xA0000000, 0x150),
        (0x7150, 0xA0000150, 0x1A0),
    )
    for index, row in enumerate(rows):
        pack_into("<3I", image, 0x8150 + index * 12, *row)
    banner = b"TOSHIBA MG05ACA800\0FACTORY VERSION  GXFTEST1"
    image[0x8310:0x8310 + len(banner)] = banner

    pattern = bytes.fromhex("f1b5004882b0019000490048004e081a84460048002400900048451a01986146")
    image[0x8500:0x8500 + len(pattern)] = pattern
    put_literals(image, 0x8500, (
        (2, 0, 0x210), (8, 1, 0x7000), (10, 0, 0x210), (12, 6, 0x55555555),
        (18, 0, 0xA0000000), (24, 0, 0x9000), (46, 1, 0x80002000),
        (50, 6, 0x1021), (70, 7, 0x80002004), (78, 0, 0xFFFF),
    ))

    pattern = bytes.fromhex("feb5004c004d004e641b0194004f004d004cf71b2d1b004c004e0100")
    image[0x1300:0x1300 + len(pattern)] = pattern
    put_literals(image, 0x1300, (
        (2, 4, 0xA00017FC), (4, 5, 0xA0000400), (6, 6, 0xA00003FC), (12, 7, 0xA0000000),
        (14, 5, 0x4000), (16, 4, 0x1500), (22, 4, 0x1410), (24, 6, 0x210),
    ))

    pattern = bytes.fromhex(
        "f1b5004888b004900048002503900048032189040290401806950190004e"
        "2800059500e018235843004a07908418a168"
    )
    image[0x8800:0x8800 + len(pattern)] = pattern
    pack_into("<H", image, 0x8822, 0xE02D)
    image[0x8882:0x8886] = bytes.fromhex("09888842")
    put_literals(image, 0x8800, (
        (2, 0, 0x800B0000), (8, 0, 0x800D0000), (0x28, 2, 0xA0001100),
        (0x80, 1, 0xA0000F00),
    ))
    entries = (
        (0x010C, b"DN", 0x210, 5840),
        (0x020C, b"CS", 0x2010, 96),
        (0x025C, b"ZF", 0x2100, 16),
        (0x0099, b"MO", 0x2200, 16),
        (0x0066, b"FB", 0x0000, 16),
        (0x0055, b"MN", 0x3010, 192),
    )
    pack_into("<H", image, 0x8F00, len(entries))
    for index, (identifier, tag, relative_offset, size) in enumerate(entries):
        pack_into("<H2sIII", image, 0x9100 + 24 * index, identifier, tag, 0, 0x800B0000 + relative_offset, size)
        start = factory + relative_offset
        image[start:start + 2] = dn_tag if identifier == 0x010C else tag
        image[start + size - 1] = 0 if identifier == 0x025C else tag[0] ^ tag[1]
    return image


class InspectCpTests(TestCase):
    def test_keeps_dn_and_cs_purpose_distinct(self):
        from mg05_service.rom_views import inspect_cp

        by_id = {row["id"]: row for row in inspect_cp(rom_fixture())["records"]}
        dn, cs = by_id["010c"], by_id["020c"]
        self.assertEqual((dn["offset"], dn["runtime_address"], dn["bytes"]), ("0xd8210", "0x800b0210", 5840))
        self.assertTrue(dn["checksum_match"])
        self.assertEqual(dn["stored"], "0a")
        self.assertIn("servo", dn["purpose"])
        self.assertEqual(dn["purpose_confidence"], "high")
        self.assertEqual((cs["offset"], cs["bytes"], cs["expected_tag"]), ("0xda010", 96, "4353"))
        self.assertEqual(cs["purpose_confidence"], "unknown")

    def test_raw_xor_exception_requires_a_matching_tag(self):
        from mg05_service.rom_views import inspect_cp

        fixture = rom_fixture()
        fixture[0xDA201] ^= 1
        report = inspect_cp(fixture)
        self.assertEqual(report["additional_parameter_mismatches"], ["0099"])
        by_id = {row["id"]: row for row in report["records"]}
        self.assertEqual(by_id["025c"]["checksum_status"], "observed_exception")

        fixture[0xDA100] ^= 1
        report = inspect_cp(fixture)
        self.assertEqual(report["additional_parameter_mismatches"], ["0099", "025c"])

    def test_reports_evidenced_record_purposes_without_exporting_their_contents(self):
        from mg05_service.rom_views import inspect_cp

        fixture = rom_fixture()
        fixture[0xDB022:0xDB029] = b"EXAMPLE"
        report = inspect_cp(fixture)
        by_id = {row["id"]: row for row in report["records"]}
        self.assertIn("feature", by_id["0066"]["purpose"])
        self.assertIn("serial number", by_id["0055"]["purpose"])
        self.assertEqual(by_id["0099"]["purpose_confidence"], "unknown")
        self.assertNotIn("EXAMPLE", repr(report))


class CompareRomTests(TestCase):
    def test_counts_each_change_in_its_structural_category(self):
        from mg05_service.rom_views import compare_rom

        first = rom_fixture()
        second = first.copy()
        for offset in (0x1210, 0xD8212, 0xD824A, 0xFD065):
            second[offset] ^= 1
        report = compare_rom(first, second)
        self.assertFalse(report["byte_identical"])
        self.assertEqual(report["changed_bytes"], 4)
        self.assertEqual(sum(group["bytes_compared"] for group in report["categories"].values()), 0x100000)
        for category, offset in (("executable_code", "0x1210"), ("factory_parameters", "0xd8212"),
                                 ("calibration", "0xd824a"), ("unknown", "0xfd065")):
            with self.subTest(category=category):
                group = report["categories"][category]
                self.assertEqual(group["changed_bytes"], 1)
                changed_region, = [region for region in group["regions"] if region["changed_bytes"]]
                self.assertEqual(changed_region["first_changed_offset"], offset)

    def test_shifted_factory_areas_and_unconfirmed_calibration(self):
        from mg05_service.rom_views import compare_rom

        first = rom_fixture()
        second = rom_fixture(factory=0xDA000)
        second[0xD8100] = 1
        report = compare_rom(first, second)
        calibration = report["categories"]["calibration"]
        self.assertEqual(calibration["bytes_compared"], 0)
        self.assertGreater(report["categories"]["unknown"]["changed_bytes"], 0)
        self.assertEqual(report["changed_bytes"], sum(a != b for a, b in zip(first, second, strict=True)))

        different_tag = rom_fixture(dn_tag=b"DX")
        report = compare_rom(first, different_tag)
        self.assertEqual(report["categories"]["calibration"]["bytes_compared"], 0)

    def test_rejects_non_raw_input(self):
        from mg05_service.rom_views import compare_rom

        with self.assertRaisesRegex(ValueError, "raw"):
            compare_rom(rom_fixture(), b"CS")
