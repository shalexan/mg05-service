# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Verify the integrity fields of a supported raw MG05 flash image."""

from binascii import crc_hqx
from hashlib import sha256
import re
from struct import iter_unpack, unpack_from


HIGH_ADDRESS = 0xA0000000
ALIAS_ADDRESS = 0x80000000
SEED = 0x55555555
REGION_START = 0x210

# Stable Thumb instruction sequences from the GX0B image. PC-relative
# displacements and call destinations are decoded or checked separately.
GLOBAL_START = re.compile(
    rb"\xf1\xb5.\x48\x82\xb0\x01\x90.\x49.\x48.\x4e\x08\x1a\x84\x46"
    rb".\x48\x00\x24\x00\x90.\x48\x45\x1a\x01\x98\x61\x46", re.DOTALL
)
REGION_CHECKER = re.compile(
    rb"\xfe\xb5.\x4c.\x4d.\x4e\x64\x1b\x01\x94.\x4f.\x4d.\x4c\xf7\x1b"
    rb"\x2d\x1b.\x4c.\x4e\x01\x00", re.DOTALL
)


def u32(data, offset):
    return unpack_from("<I", data, offset)[0]


def literal(data, offset, register):
    instruction = int.from_bytes(data[offset:offset + 2], "little")
    if instruction >> 8 != 0x48 + register:
        raise ValueError(f"Unexpected literal load at 0x{offset:x}")
    address = ((offset + 4) & ~3) + 4 * (instruction & 0xFF)
    if address + 4 > len(data):
        raise ValueError(f"Literal at 0x{offset:x} points past the end of the image")
    return u32(data, address)


def unique_offset(candidates, name):
    if len(candidates) != 1:
        raise ValueError(f"Expected one matching {name}, found {len(candidates)}")
    return candidates[0]


def locate_relocation(data):
    candidates = []
    for match in re.finditer(rb"\xfe\xff\xff\xff.{8}\0{8}\x10\x02\0\0", data, flags=re.DOTALL):
        offset = match.start()
        if offset % 4 or offset + 12 * 8 > len(data):
            continue
        rows = [unpack_from("<3I", data, offset + index * 12) for index in range(8)]
        _, low_address, low_size = rows[2]
        high_source, high_address, high_size = rows[6]
        table_source, table_address, _ = rows[7]
        if (rows[0][2] == 0x20000 and rows[1] == (0, 0, REGION_START) and low_address == REGION_START
                and low_size > 0 and high_address == HIGH_ADDRESS and high_size == 0x150
                and table_source == high_source + high_size and table_address == HIGH_ADDRESS + high_size):
            candidates.append((offset, rows))
    return unique_offset(candidates, "flash relocation table")


def compare_sum(data, start, stop, format_string):
    expected = u32(data, stop)
    calculated = (SEED + sum(value for value, in iter_unpack(format_string, data[start:stop]))) & 0xFFFFFFFF
    return {"first_offset": f"0x{start:x}", "end_offset_exclusive": f"0x{stop:x}",
            "stored": f"{expected:08x}", "computed": f"{calculated:08x}", "match": expected == calculated}


def inspect(data):
    if len(data) < 0x80000 or data[0xC4:0xC8] != b"GOOD":
        raise ValueError("Missing MG05 raw Flash header")
    table, rows = locate_relocation(data)
    source_base = table - rows[7][0]
    first_offset = source_base + rows[2][0]
    high_offset = source_base + rows[6][0]
    low_address_delta = first_offset - REGION_START
    factory = re.search(rb"FACTORY VERSION  (GXF[0-9A-Z]{5})", data[high_offset + 0x300:high_offset + 0x500])
    if not factory or b"TOSHIBA MG05ACA800\0" not in data[high_offset + 0x300:high_offset + 0x500]:
        raise ValueError("Missing MG05 Flash firmware banner at the expected address")

    outer = unique_offset([match.start() for match in GLOBAL_START.finditer(data, high_offset)
                           if match.start() % 2 == 0], "global checksum routine")
    if ([literal(data, outer + offset, reg) for offset, reg in
         ((2, 0), (8, 1), (10, 0), (12, 6), (18, 0), (50, 6), (78, 0))]
            != [REGION_START, rows[6][0], rows[2][0], SEED, HIGH_ADDRESS, 0x1021, 0xFFFF]):
        raise ValueError("Unexpected global checksum literal values")
    stored_sum_runtime = literal(data, outer + 0x2E, 1)
    stored_crc_runtime = literal(data, outer + 0x46, 7)
    limit = source_base + literal(data, outer + 0x18, 0)
    if (not 0 <= first_offset < high_offset < outer < limit <= len(data) - 8 or first_offset % 4 or limit % 4
            or stored_sum_runtime != ALIAS_ADDRESS + limit - high_offset or stored_crc_runtime != stored_sum_runtime + 4):
        raise ValueError("Inconsistent global checksum region or trailer address")
    global_sum = compare_sum(data, first_offset, limit, "<I")
    stored_crc = u32(data, limit + 4)
    calculated_crc = crc_hqx(data[first_offset:limit + 4], 0xFFFF)
    global_crc = {"first_offset": f"0x{first_offset:x}", "end_offset_exclusive": f"0x{limit + 4:x}",
                  "stored": f"{stored_crc:04x}", "computed": f"{calculated_crc:04x}", "match": stored_crc == calculated_crc}

    region_routine = unique_offset([match.start() for match in REGION_CHECKER.finditer(data, first_offset, high_offset)
                                    if match.start() % 2 == 0], "regional checksum routine")
    high1_start, high1_end, high2_start, high2_end = (
        literal(data, region_routine + offset, reg) for offset, reg in ((12, 7), (6, 6), (4, 5), (2, 4))
    )
    low1_start, low1_end, low2_start, low2_end = (
        literal(data, region_routine + offset, reg) for offset, reg in ((24, 6), (22, 4), (16, 4), (14, 5))
    )
    if ([low1_start, low1_end, low2_start, low2_end] != [rows[2][1], rows[3][1], rows[4][1], rows[5][1]]
            or high1_start != HIGH_ADDRESS or high1_end + 4 != high2_start or high2_end <= high2_start):
        raise ValueError("Checksum boundaries do not agree with the relocation records")
    ranges = [(low1_start + low_address_delta, low1_end + low_address_delta),
              (low2_start + low_address_delta, low2_end + low_address_delta),
              (high1_start - HIGH_ADDRESS + high_offset, high1_end - HIGH_ADDRESS + high_offset),
              (high2_start - HIGH_ADDRESS + high_offset, high2_end - HIGH_ADDRESS + high_offset)]
    if any(not first_offset <= start < stop < limit - 4 or (stop - start) % 4 for start, stop in ranges):
        raise ValueError("Regional checksum boundaries lie outside the code")
    return {"factory_firmware": factory[1].decode("ascii"), "bytes": len(data), "sha256": sha256(data).hexdigest(),
            "relocation_table": f"0x{table:x}", "low_address_delta": f"0x{low_address_delta:x}",
            "high_code_offset": f"0x{high_offset:x}", "global_checker_offset": f"0x{outer:x}",
            "regional_checker_offset": f"0x{region_routine:x}", "global_sum": global_sum, "global_crc": global_crc,
            "regions": {name: compare_sum(data, start, stop, "<H") for name, (start, stop) in
                        zip(("low_code_1", "low_code_2", "high_header", "high_code"), ranges, strict=True)}}
