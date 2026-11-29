# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Capture passive ATA diagnostics, with optional separately guarded service reads."""

from .ata import SECTOR
from .files import json_bytes
from .repair import digest
from .service import MODEL, identify, identity, probe_data, read_cp, read_rom, smart_data, word


TELEMETRY_PAGES = 16384
STANDARD_LOGS = {0x03: 64, 0x04: 64, 0x07: 32, 0x08: 64, 0x0A: 64, 0x11: 8, 0x30: 32, 0xA7: 8, 0xE0: 1}


def read_gpl(disk, address, pages, *, progress=None):
    if not 1 <= pages <= TELEMETRY_PAGES:
        raise ValueError("GPL page limit exceeded")
    blocks = []
    if progress:
        progress(address, 0, pages)
    for page in range(0, pages, 128):
        count = min(128, pages - page)
        lba = address | ((page & 255) << 8) | ((page >> 8) << 32)
        reply = disk.cmd(0x2F, count=count, sectors=count, lba=lba, extended=True)
        blocks.append(reply.require(f"GPL {address:02x}h page {page}", count * SECTOR))
        if progress:
            progress(address, page + count, pages)
    return b"".join(blocks)


def diagnostic_snapshot(disk):
    raw = identify(disk)
    if identity(raw)["model"] != MODEL:
        raise ValueError(f"Expected {MODEL}")
    smart = smart_data(disk)
    directory = read_gpl(disk, 0, 1)
    return probe_data(raw, smart, directory), {
        "ata/identify.bin": raw, "ata/smart.bin": smart, "ata/gpl-00.bin": directory,
    }, directory


def read_telemetry(disk, directory, address, *, progress=None):
    pages = word(directory, address)
    if pages not in (768, TELEMETRY_PAGES):
        raise ValueError(f"GPL {address:02x}h advertises {pages} pages, outside known A1/A2 dimensions")
    return read_gpl(disk, address, pages, progress=progress)


def collect_passive(disk, *, include_saved=True, progress=None):
    target, members, directory = diagnostic_snapshot(disk)
    failures = {}

    def attempt(name, read):
        try:
            members[name] = read()
        except (ValueError, OSError, RuntimeError) as error:
            failures[name] = str(error)

    def read_smart(feature, log=0):
        request = disk.cmd(0xB0, feature=feature, count=1, sectors=1, lba=0xC24F00 | log, device=0xA0)
        return request.require(f"SMART feature {feature:02x}h log {log:02x}h", SECTOR)

    attempt("ata/smart-thresholds.bin", lambda: read_smart(0xD1))
    attempt("ata/smart-self-test.bin", lambda: read_smart(0xD5, 0x06))
    for address, limit in STANDARD_LOGS.items():
        pages = word(directory, address)
        if pages:
            attempt(f"ata/gpl-{address:02x}.bin", lambda: read_gpl(disk, address, min(pages, limit)))
    for address in (0x24, 0x25) if include_saved else (0x24,):
        if word(directory, address):
            attempt(f"ata/gpl-{address:02x}.bin", lambda: read_telemetry(disk, directory, address, progress=progress))
    report = {"target": target, "failures": failures, "experimental_service": "not_requested"}
    return report, members


def collect_service(disk, members, progress):
    members["service/cp-020c.bin"] = read_cp(disk)
    copies, report = read_rom(disk, progress)
    for index, image in enumerate(copies, 1):
        members[f"service/rom-{index}.bin"] = image
    return report


def finish_manifest(report, members):
    report["files"] = {name: {"bytes": len(data), "sha256": digest(data)} for name, data in members.items()}
    members["manifest.json"] = json_bytes(report)
