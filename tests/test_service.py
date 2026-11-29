# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

from ctypes import POINTER, cast, memmove
from functools import reduce
from operator import xor
from struct import pack_into
from unittest import TestCase

from mg05_service.ata import AtaDisk, Reply, SgIoHeader, returned_registers, taskfile_cdb
from mg05_service.repair import IMAGE_SIZE, compare_copies
from mg05_service.service import MODEL, probe, read_cp, read_rom, service_mode


def identify_fixture(security):
    image = bytearray(512)
    for index, size, text in ((10, 20, "EXAMPLE"), (23, 8, "GX1A"), (27, 40, MODEL)):
        data = text.encode().ljust(size)
        for offset in range(0, size, 2):
            image[index * 2 + offset:index * 2 + offset + 2] = data[offset:offset + 2][::-1]
    for index, value in ((106, 0x6003), (128, security), (206, 0x003D), (209, 0x4000)):
        pack_into("<H", image, index * 2, value)
    image[510] = 0xA5
    image[511] = -sum(image) & 0xFF
    return bytes(image)


def smart_fixture(state):
    data = bytearray(512)
    data[0] = 0x10
    data[363] = state
    data[511] = -sum(data) & 0xFF
    return bytes(data)


class SimulatedDisk:
    def __init__(self, *, selftest=0, reject_entry=False):
        self.security = 0x0029
        self.smart = smart_fixture(selftest)
        self.reject_entry = reject_entry
        self.requests = []

    def cmd(self, operation, **options):
        self.requests.append((operation, options.get("feature", 0)))
        if operation == 0xEC:
            return Reply(0x50, 0, identify_fixture(self.security))
        if operation == 0xB0:
            return Reply(0x50, 0, self.smart)
        if operation == 0x2F:
            return Reply(0x50, 0, bytes(512))
        if operation == 0x80:
            if options["feature"] == 0x99:
                if self.reject_entry:
                    return Reply(0x51, 4)
                self.security = 0x0021
        if operation == 0xF5:
            self.security = 0x0029
        return Reply(0x50, 0)


class TransportTests(TestCase):
    def test_observed_taskfiles(self):
        cases = [
            (0x80, {"feature": 0x99, "count": 0x5E, "lba": 0x018694}, "8507200099005e009400860001408000"),
            (0x8E, {"feature": 0xF60C, "count": 1, "lba": 2, "data_in": True}, "85092ef60c0001000200000000408e00"),
            (0x8E, {"feature": 0x8243, "count": 128, "lba": 0x80000E0000, "data_in": True}, "85092e8243008000008000000e408e00"),
        ]
        for opcode, registers, expected in cases:
            with self.subTest(opcode=opcode, registers=registers):
                self.assertEqual(taskfile_cdb(opcode, extended=True, **registers).hex(), expected)

    def test_ata_sense(self):
        good = bytes.fromhex("7201001d0000000e090c010000800000000000004050")
        self.assertEqual(returned_registers(good), (0x50, 0))
        self.assertIsNone(returned_registers(good[:-1]))
        self.assertEqual(returned_registers(bytes.fromhex("f0000b0451400006000000000000")), (0x51, 4))
        self.assertIsNone(returned_registers(bytes.fromhex("7000050000000006000000002400")))

    def test_sg_io_uses_ata_completion_and_transfer_length(self):
        disk = AtaDisk.__new__(AtaDisk)
        disk.descriptor = 12

        def ioctl(descriptor, request, pointer):
            self.assertEqual((descriptor, request), (12, 0x2285))
            header = cast(pointer, POINTER(SgIoHeader)).contents
            self.assertEqual((header.direction, header.data_len), (-3, 512))
            sense = bytes.fromhex("7201001d0000000e090c010000800000000000004050")
            memmove(header.sense, sense, len(sense))
            memmove(header.data, b"data", 4)
            header.sense_len = len(sense)
            header.status = 2
            header.driver_status = 8
            header.residual = 508
            return 0

        disk.ioctl = ioctl
        reply = disk.cmd(0xEC, count=1, sectors=1)
        self.assertEqual(reply.require("test", 4), b"data")
        with self.assertRaisesRegex(RuntimeError, "received 4 of 512"):
            reply.require("test", 512)


class ServiceTests(TestCase):
    def test_probe_is_passive(self):
        disk = SimulatedDisk(selftest=0xF3)
        result = probe(disk)
        self.assertTrue(result["smart_self_test_running"])
        self.assertEqual(disk.requests, [(0xEC, 0), (0xB0, 0xD0), (0x2F, 0)])

    def test_exit_and_freeze_on_body_failure(self):
        disk = SimulatedDisk()
        with self.assertRaisesRegex(RuntimeError, "read failed"):
            with service_mode(disk, "EXAMPLE"):
                raise RuntimeError("read failed")
        self.assertEqual(disk.security, 0x0029)
        self.assertEqual(disk.requests[-4:], [(0x80, 0x77), (0xEC, 0), (0xF5, 0), (0xEC, 0)])

    def test_refuses_wrong_serial_and_running_smart_test(self):
        for serial, state in (("WRONG", 0), ("EXAMPLE", 0xF1)):
            disk = SimulatedDisk(selftest=state)
            with self.assertRaises((ValueError, RuntimeError)):
                with service_mode(disk, serial):
                    self.fail("Unexpected entry")
            self.assertNotIn((0x80, 0x99), disk.requests)

    def test_definite_entry_rejection(self):
        disk = SimulatedDisk(reject_entry=True)
        with self.assertRaisesRegex(RuntimeError, "51/04"):
            with service_mode(disk, "EXAMPLE"):
                self.fail("Unexpected entry")
        self.assertNotIn((0x80, 0x77), disk.requests)

    def test_cp_header_and_checksum(self):
        data = bytearray(512)
        data[:2] = b"CS"
        data[95] = reduce(xor, data[:95], 0x81)

        class CpDisk:
            def cmd(self, opcode, **fields):
                if (opcode, fields["feature"], fields["lba"]) != (0x8E, 0xF60C, 2):
                    raise AssertionError("Unexpected CP request")
                return Reply(0x50, 0, bytes(data))

        self.assertEqual(read_cp(CpDisk()), data)
        data[3] = 1
        with self.assertRaisesRegex(ValueError, "checksum"):
            read_cp(CpDisk())

    def test_two_complete_rom_reads(self):
        image = bytearray(IMAGE_SIZE)
        header = b"Copyright 2014 TOSHIBA Corporation"
        image[:len(header)] = header
        image[0xC4:0xC8] = b"GOOD"
        offsets = []

        class RomDisk:
            def cmd(self, opcode, **fields):
                if (opcode, fields["feature"], fields["count"], fields["lba"] >> 32) != (0x8E, 0x8243, 128, 128):
                    raise AssertionError("Unexpected Flash request")
                offset = fields["lba"] & 0xFFFFFFFF
                offsets.append(offset)
                return Reply(0x50, 0, bytes(image[offset:offset + 65536]))

        copies, report = read_rom(RomDisk(), lambda *_args: None)
        self.assertEqual(offsets, list(range(0, IMAGE_SIZE, 65536)) * 2)
        self.assertEqual(copies, [image, image])
        self.assertTrue(report["byte_identical"])

    def test_only_recognized_workload_entries_may_change(self):
        copy1 = bytearray(IMAGE_SIZE)
        copy1[0xFD000:0xFD002] = b"WL"
        copy1[0xFD00C:0xFD010] = b"HPWL"
        copy2 = copy1.copy()
        copy2[0xFD002] = 1
        self.assertEqual(compare_copies(copy1, copy2)["workload_bytes_changed"], 1)
        copy2[0xFD4C8] = 1
        with self.assertRaisesRegex(ValueError, "outside"):
            compare_copies(copy1, copy2)
