# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Inspect the headers and checksums of factory parameter records in an MG05 Flash dump."""

from functools import reduce
from hashlib import sha256
from operator import xor
import re
from struct import unpack_from

from .flash import HIGH_ADDRESS, literal, locate_relocation, unique_offset


CHECKER = re.compile(
    rb"\xf1\xb5.\x48\x88\xb0\x04\x90.\x48\x00\x25\x03\x90.\x48"
    rb"\x03\x21\x89\x04\x02\x90\x40\x18\x06\x95\x01\x90.\x4e"
    rb"\x28\x00\x05\x95..\x18\x23\x58\x43.\x4a\x07\x90\x84\x18\xa1\x68",
    re.DOTALL,
)


def inspect(data):
    if len(data) != 0x100000 or data[0xC4:0xC8] != b"GOOD":
        raise ValueError("Expected a 1 MiB raw MG05 Flash image")
    relocation, entries = locate_relocation(data)
    source_base = relocation - entries[7][0]
    high_code = source_base + entries[6][0]
    first_param = source_base + entries[0][1]
    param_bytes = entries[0][2]
    if first_param + param_bytes > len(data):
        raise ValueError("Factory parameter region lies outside the image")
    entry = unique_offset([match.start() for match in CHECKER.finditer(data, high_code, first_param)
                           if match.start() % 2 == 0], "factory parameter verifier")
    param_address = literal(data, entry + 2, 0)
    param_limit = literal(data, entry + 8, 0)
    table = high_code + literal(data, entry + 0x28, 2) - HIGH_ADDRESS
    branch = unpack_from("<H", data, entry + 0x22)[0]
    if branch >> 11 != 0x1C or not (0 <= table < first_param):
        raise ValueError("Unexpected factory parameter table layout")
    delta = (branch & 0x7FF) - (0x800 if branch & 0x400 else 0)
    count_load = entry + 0x26 + 2 * delta
    if not high_code <= count_load < first_param or data[count_load + 2:count_load + 6] != bytes.fromhex("09888842"):
        raise ValueError("Expected the factory parameter table counter")
    count_offset = high_code + literal(data, count_load, 1) - HIGH_ADDRESS
    if not high_code <= count_offset < first_param - 1:
        raise ValueError("Factory parameter count lies outside the high code")
    count = unpack_from("<H", data, count_offset)[0]
    if not (0 < param_limit - param_address <= param_bytes and 0 < count <= 1024
            and table + count * 24 <= first_param):
        raise ValueError("Factory parameter ranges are inconsistent")

    records = []
    compound = []
    for index in range(count):
        identifier, signature, _, address, size = unpack_from("<H2sIII", data, table + 24 * index)
        if not param_address <= address < param_limit:
            continue
        offset = first_param + address - param_address
        if size == 0:
            compound.append(f"{identifier:04x}")
            continue
        if size < 3 or offset + size > first_param + param_bytes:
            raise ValueError(f"Invalid factory record extent for {identifier:04x}h")
        record = data[offset:offset + size]
        checksum = reduce(xor, record[:-1], 0)
        records.append({"id": f"{identifier:04x}", "offset": f"0x{offset:x}", "bytes": size,
                        "expected_tag": signature.hex(), "observed_tag": record[:2].hex(),
                        "stored": f"{record[-1]:02x}", "computed": f"{checksum:02x}",
                        "match": record[:2] == signature and record[-1] == checksum})
    if not records:
        raise ValueError("No factory parameter records found")
    return {"sha256": sha256(data).hexdigest(), "factory_region_offset": f"0x{first_param:x}", "region_bytes": param_bytes,
            "checker_offset": f"0x{entry:x}", "descriptor_count": count, "records": records,
            "compound_records_not_checked": compound,
            "raw_mismatches": [item["id"] for item in records if not item["match"]]}
