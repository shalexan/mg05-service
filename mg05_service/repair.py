# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Identify the observed DN fault and produce a separate offline image."""

from hashlib import sha256
from struct import pack

from . import flash, parameters


IMAGE_SIZE = 1024 * 1024
DN_START = 0xE0210
DN_BYTES = 5840
DN_FIELD = 0xE1671
GX1A_FACTORY = "GXF01A1P"
RAW_XOR_EXCEPTIONS = {"025c", "025d", "823c", "823d", "825c", "825d"}
WORKLOAD_LOGS = ((0xFD000, 0xFD4C8), (0xFE000, 0xFE4C8))


def digest(data):
    return sha256(data).hexdigest()


def inspect_rom(image):
    if len(image) != IMAGE_SIZE:
        raise ValueError("Expected a 1 MiB raw Flash image")
    code = flash.inspect(image)
    cp = parameters.inspect(image)
    additional = [entry["id"] for entry in cp["records"] if not entry["match"] and
                  (entry["id"] not in RAW_XOR_EXCEPTIONS or entry["observed_tag"] != entry["expected_tag"])]
    return {
        "code": code,
        "all_code_checks_pass": all(check["match"] for check in (code["global_sum"], code["global_crc"], *code["regions"].values())),
        "parameters": cp,
        "additional_parameter_mismatches": sorted(set(additional)),
    }


def compare_copies(first, second):
    if len(first) != IMAGE_SIZE or len(second) != IMAGE_SIZE:
        raise ValueError("Expected two 1 MiB Flash copies")
    if first == second:
        return {"byte_identical": True, "workload_bytes_changed": 0}

    previous_end = 0
    changes = 0
    for start, end in WORKLOAD_LOGS:
        if first[previous_end:start] != second[previous_end:start]:
            raise ValueError("Flash copies differ outside the rotating workload logs")
        left, right = first[start:end], second[start:end]
        if left != right:
            if any(log[:2] != b"WL" or log[12:16] != b"HPWL" for log in (left, right)):
                raise ValueError("An altered workload area has unexpected headers")
            changes += sum(a != b for a, b in zip(left, right, strict=True))
        previous_end = end
    if first[previous_end:] != second[previous_end:]:
        raise ValueError("Flash copies differ outside the rotating workload logs")
    return {"byte_identical": False, "workload_bytes_changed": changes}


def candidate_from_copies(first, second):
    copies = compare_copies(first, second)
    report = inspect_rom(first)
    if report["code"]["factory_firmware"] != GX1A_FACTORY or not report["all_code_checks_pass"]:
        raise ValueError("The DN case requires intact GXF01A1P executable code")
    if report["additional_parameter_mismatches"] != ["010c"]:
        raise ValueError("CP 010Ch is not the only additional raw XOR mismatch")
    dn = next(entry for entry in report["parameters"]["records"] if entry["id"] == "010c")
    if (int(dn["offset"], 16), dn["bytes"], dn["observed_tag"], dn["stored"], dn["computed"]) != (
        DN_START, DN_BYTES, b"DN".hex(), "02", "00",
    ):
        raise ValueError("CP 010Ch differs from the documented DN case")

    coefficient_row = pack("<7H", 0xFF09, 0, 0, 0, 0, 0, 0) + pack("<5H", 0x33FE, 0x67FD, 0x33FE, 0x9A53, 0xD5B3)
    for group in range(14):
        start = DN_START + 0x3A + group * 408 + 10 * 24
        row = coefficient_row if group != 12 else coefficient_row[:-1] + b"\xd7"
        if first[start:start + len(row)] != row:
            raise ValueError("The DN coefficient and its neighboring copies do not match this case")

    candidate = first[:DN_FIELD] + b"\xd5" + first[DN_FIELD + 1:]
    repaired = inspect_rom(candidate)
    if repaired["additional_parameter_mismatches"] or not repaired["all_code_checks_pass"]:
        raise ValueError("Offline verification of the resulting image failed")
    return candidate, {"copies": copies, "input_sha256": [digest(first), digest(second)],
                       "candidate_sha256": digest(candidate), "file_offset": "0xe1671", "before": "d7", "after": "d5"}
