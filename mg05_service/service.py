# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Verified GX1A service commands and the Linux session lifecycle."""

from contextlib import contextmanager
from operator import xor
from functools import reduce
from struct import unpack

from .ata import SECTOR
from .repair import IMAGE_SIZE, compare_copies, digest


MODEL = "TOSHIBA MG05ACA800E"
FIRMWARE = "GX1A"


def identify(disk):
    return disk.cmd(0xEC, count=1, sectors=1, device=0xA0).require("IDENTIFY DEVICE", SECTOR)


def word(data, index):
    return int.from_bytes(data[2 * index:2 * index + 2], "little")


def identity(data):
    def string(first, stop):
        words = unpack(f"<{stop - first}H", data[first * 2:stop * 2])
        return b"".join(value.to_bytes(2, "big") for value in words).decode("ascii").strip()

    return {"model": string(27, 47), "serial": string(10, 20), "firmware": string(23, 27),
            "wwn": "".join(f"{word(data, i):04x}" for i in range(108, 112))}


def smart_data(disk):
    data = disk.cmd(0xB0, feature=0xD0, count=1, lba=0xC24F00, sectors=1, device=0xA0).require("SMART READ DATA", SECTOR)
    if sum(data) & 0xFF or word(data, 0) in (0, 0xFFFF):
        raise ValueError("SMART READ DATA has an invalid checksum or revision")
    return data


def probe(disk):
    data = identify(disk)
    found = identity(data)
    if found["model"] != MODEL:
        raise ValueError(f"Expected {MODEL}, got {found['model']}")
    smart = smart_data(disk)
    directory = disk.cmd(0x2F, count=1, sectors=1, extended=True).require("READ LOG EXT directory", SECTOR)
    return probe_data(data, smart, directory)


def probe_data(data, smart, directory):
    found = identity(data)
    return {**found, "logical_sectors": int.from_bytes(data[200:208], "little"),
            "smart_self_test_status": f"{smart[363]:02x}", "smart_self_test_running": smart[363] >> 4 == 0xF,
            "smart_raw": {f"{smart[offset]:02x}": int.from_bytes(smart[offset + 5:offset + 11], "little")
                          for offset in range(2, 362, 12) if smart[offset] in (0x05, 0x09, 0x0C, 0xC4, 0xC5, 0xC6, 0xC7)},
            "sct_capabilities": f"{word(data, 206):04x}",
            "gpl_directory": {f"{index:02x}": word(directory, index) for index in (0x04, 0x07, 0x08, 0x0A, 0x24, 0x25, 0xA3, 0xA4, 0xA6, 0xA7, 0xE0, 0xE1)}}


def mode(disk, selector):
    return disk.cmd(0x80, feature=selector, count=0x5E, lba=0x018694, extended=True)


def restore_freeze(disk, before):
    after = identify(disk)
    if before == after:
        return
    changes = {index for index in range(256) if word(before, index) != word(after, index)}
    if (changes != {128, 255} or word(before, 128) != 0x0029 or word(after, 128) != 0x0021
            or any(data[510] != 0xA5 or sum(data) & 0xFF for data in (before, after))):
        raise RuntimeError("Unexpected IDENTIFY change after service exit")
    disk.cmd(0xF5, device=0xA0).require("Restore ATA Security Freeze")
    if identify(disk) != before:
        raise RuntimeError("Original IDENTIFY could not be restored")


@contextmanager
def service_mode(disk, serial):
    before = identify(disk)
    found = identity(before)
    if (found["model"], found["firmware"], found["serial"]) != (MODEL, FIRMWARE, serial):
        raise ValueError("Model, firmware or serial did not match the requested GX1A target")
    if not serial or word(before, 128) not in (0x0021, 0x0029):
        raise ValueError("Unexpected ATA Security state")
    if word(before, 106) != 0x6003 or word(before, 209) != 0x4000:
        raise ValueError("Unexpected sector geometry")
    if smart_data(disk)[363] >> 4 == 0xF:
        raise RuntimeError("A SMART self-test is currently running")

    entry = None
    try:
        entry = mode(disk, 0x99)
        entry.require("Enter Toshiba service mode")
        yield found
    finally:
        if entry is None or (entry.status, entry.error) != (0x51, 0x04):
            try:
                mode(disk, 0x77).require("Exit Toshiba service mode")
                restore_freeze(disk, before)
            except (ValueError, OSError, RuntimeError) as error:
                raise RuntimeError(f"Service cleanup could not be verified: {error}") from error


def read_cp(disk):
    data = disk.cmd(0x8E, feature=0xF60C, count=1, lba=2, extended=True, sectors=1).require("Read CP 020Ch", SECTOR)
    if data[:2] != b"CS" or reduce(xor, data[:96], 0) != 0x81:
        raise ValueError("CP 020Ch export failed the tag or checksum check")
    return data


def read_flash(disk, offset, length, progress=lambda _done: None):
    if offset < 0 or length <= 0 or offset % SECTOR or length % SECTOR or offset + length > IMAGE_SIZE:
        raise ValueError("Flash reads require a 512-byte aligned range within the verified 1 MiB window")
    blocks = []
    for position in range(offset, offset + length, 128 * SECTOR):
        count = min(128, (offset + length - position) // SECTOR)
        result = disk.cmd(0x8E, feature=0x8243, count=count, lba=position | (count << 32), extended=True, sectors=count)
        blocks.append(result.require(f"Read Flash at 0x{position:05x}", count * SECTOR))
        progress(position - offset + count * SECTOR)
    return b"".join(blocks)


def read_rom(disk, progress):
    copies = []
    for number in (1, 2):
        copies.append(read_flash(disk, 0, IMAGE_SIZE, lambda done: progress(number, done)))
    comparison = compare_copies(*copies)
    # Check that the transport returned a recognizable image even if the Flash contains corruption.
    if any(image[0xC4:0xC8] != b"GOOD" or not image.startswith(b"Copyright 2014 TOSHIBA Corporation") for image in copies):
        raise ValueError("Flash read did not return a recognizable Toshiba image")
    return copies, {**comparison, "sha256": [digest(image) for image in copies]}
