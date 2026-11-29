# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Guarded programming of the single observed GX1A DN fault."""

import os

from .ata import SECTOR
from .files import json_bytes, write_private
from .repair import IMAGE_SIZE, WORKLOAD_LOGS, candidate_from_copies, compare_copies, digest
from .service import read_flash, read_rom


BLOCK_OFFSET = 0xE0000
BLOCK_SIZE = 0x10000


def stable_sha256(image):
    first, second = WORKLOAD_LOGS
    return digest(image[:first[0]] + image[first[1]:second[0]] + image[second[1]:])


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def plan_rom(disk, target, output, progress):
    copies, report = read_rom(disk, progress)
    for number, image in enumerate(copies, 1):
        write_private(output / f"backup-{number}.bin", image)
    sync_directory(output)
    serial = target["serial"].encode("ascii")
    if not serial or len(serial) > 20 or copies[0][0xE3010:0xE3012] != b"MN" or copies[0][0xE3022:0xE3022 + len(serial)] != serial:
        raise ValueError("Native ROM and target ATA serial did not agree")
    candidate, change = candidate_from_copies(*copies)
    block = candidate[BLOCK_OFFSET:BLOCK_OFFSET + BLOCK_SIZE]
    plan = {"schema": 1, "target": target, "baseline_stable_sha256": stable_sha256(copies[0]),
            "erase_offset": f"0x{BLOCK_OFFSET:x}", "erase_bytes": BLOCK_SIZE, "block_sha256": digest(block),
            "file_offset": change["file_offset"], "before": change["before"], "after": change["after"]}
    write_private(output / "plan.json", json_bytes(plan))
    write_private(output / "candidate.bin", candidate)
    sync_directory(output)
    return plan, candidate, block, report


def apply_plan(disk, output, plan, approved, candidate, block):
    if plan != approved:
        raise ValueError("The reviewed plan does not match a fresh backup from this disk")
    count = BLOCK_SIZE // SECTOR
    request = {"command": "8e", "feature": "8263", "offset": plan["erase_offset"], "bytes": BLOCK_SIZE,
               "block_sha256": plan["block_sha256"]}
    write_private(output / "program-request.json", json_bytes(request))
    sync_directory(output)
    result = {"request": request, "verified": False}
    try:
        try:
            reply = disk.cmd(0x8E, feature=0x8263, count=count, lba=BLOCK_OFFSET | (count << 32), extended=True,
                             data_out=block, timeout_ms=120_000)
            result["ata"] = {"status": f"{reply.status:02x}", "error": f"{reply.error:02x}", "complete": reply.complete}
        except (OSError, RuntimeError) as error:
            result["transport_error"] = str(error)
        image = read_flash(disk, 0, IMAGE_SIZE)
        write_private(output / "readback.bin", image)
        result["readback_sha256"] = digest(image)
        result["comparison_to_candidate"] = compare_copies(image, candidate)
        result["verified"] = True
    except (ValueError, OSError, RuntimeError) as error:
        result["verification_error"] = str(error)
        raise
    finally:
        write_private(output / "program-result.json", json_bytes(result))
    return result
