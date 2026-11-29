# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Read-only views of factory parameters and structural ROM differences."""

from dataclasses import dataclass
from hashlib import sha256

from . import flash, parameters
from .repair import DN_BYTES, IMAGE_SIZE, RAW_XOR_EXCEPTIONS


DN_TABLE_OFFSET = 0x3A
DN_TABLE_BYTES = 14 * 17 * 24
DN_RECORD = ("010c", "444e", DN_BYTES)
CS_RECORD = ("020c", "4353", 96)
RECORD_PURPOSES = {
    DN_RECORD: "Contains head-positioning servo filter parameters.",
    ("0066", "4642", 16): "Contains factory feature flags.",
    ("0067", "4642", 16): "Contains factory feature flags.",
    ("0055", "4d4e", 192): "Contains the drive serial number.",
    ("0056", "4d4e", 192): "Contains the drive serial number.",
}
CODE_REGIONS = ("low_code_1", "low_code_2", "high_code")
CATEGORIES = ("executable_code", "factory_parameters", "calibration", "unknown")


def _record_type(record):
    if record["expected_tag"] == record["observed_tag"]:
        return record["id"], record["expected_tag"], record["bytes"]
    return None


def inspect_cp(image: bytes) -> dict:
    """Report descriptor-backed raw CP records and observed checksum exceptions."""
    report = parameters.inspect(image)
    region_offset = int(report["factory_region_offset"], 16)
    runtime_base = flash.literal(image, int(report["checker_offset"], 16) + 2, 0)
    additional_mismatches = set()
    for record in report["records"]:
        tag_matches = record["expected_tag"] == record["observed_tag"]
        checksum_matches = record["stored"] == record["computed"]
        exception = tag_matches and record["id"] in RAW_XOR_EXCEPTIONS
        if not record["match"] and not exception:
            additional_mismatches.add(record["id"])

        if checksum_matches:
            checksum_status = "match"
        elif exception:
            checksum_status = "observed_exception"
        else:
            checksum_status = "unexpected_mismatch"

        record_type = _record_type(record)
        purpose = RECORD_PURPOSES.get(record_type)
        record.update(
            runtime_address=hex(runtime_base + int(record["offset"], 16) - region_offset),
            tag_match=tag_matches,
            checksum_match=checksum_matches,
            checksum_status=checksum_status,
            purpose=purpose,
            purpose_confidence="high" if purpose else "unknown",
        )
        if record_type == CS_RECORD:
            record["note"] = "This identifier and tag are confirmed in the GX1A service export."

    report.update(
        factory_region_runtime_address=hex(runtime_base),
        checksum={
            "algorithm": "xor8", "seed": "00", "stored_in": "last byte of each raw record",
            "observed_gx0b_class_0_exceptions": {
                "skipped": ["823c", "823d"],
                "mismatch_does_not_reach_result": ["025c", "025d", "825c", "825d"],
            },
        },
        additional_parameter_mismatches=sorted(additional_mismatches),
    )
    return report


@dataclass(frozen=True)
class _Region:
    start: int
    end: int
    category: str
    name: str


def _layout(image):
    info = {"sha256": sha256(image).hexdigest(), "factory_firmware": None, "mapping_issues": {}}
    regions = []
    try:
        code = flash.inspect(image)
    except ValueError as error:
        info["mapping_issues"]["executable_code"] = str(error)
    else:
        info["factory_firmware"] = code["factory_firmware"]
        for name in CODE_REGIONS:
            check = code["regions"][name]
            regions.append(_Region(int(check["first_offset"], 16), int(check["end_offset_exclusive"], 16),
                                   "executable_code", name))

    try:
        cp = parameters.inspect(image)
    except ValueError as error:
        info["mapping_issues"]["factory_parameters"] = str(error)
    else:
        start = int(cp["factory_region_offset"], 16)
        end = start + cp["region_bytes"]
        for record in sorted(cp["records"], key=lambda record: int(record["offset"], 16)):
            if _record_type(record) == DN_RECORD:
                dn_start = int(record["offset"], 16) + DN_TABLE_OFFSET
                dn_end = dn_start + DN_TABLE_BYTES
                if start <= dn_start < dn_end <= end:
                    regions.append(_Region(start, dn_start, "factory_parameters", "factory_cp"))
                    regions.append(_Region(dn_start, dn_end, "calibration", "010c_dn_servo_filter_table"))
                    start = dn_end
        if start < end:
            regions.append(_Region(start, end, "factory_parameters", "factory_cp"))
    return info, regions


def _region_at(regions, offset):
    candidates = [region for region in regions if region.start <= offset < region.end]
    return candidates[0] if len(candidates) == 1 else None


def _difference(first, second, start, end):
    first_slice, second_slice = first[start:end], second[start:end]
    count = 0
    first_change = last_change = None
    if first_slice != second_slice:
        for offset, (left, right) in enumerate(zip(first_slice, second_slice, strict=True), start):
            if left != right:
                if count == 0:
                    first_change = hex(offset)
                last_change = offset
                count += 1
    return {
        "offset": hex(start), "end_offset_exclusive": hex(end), "bytes": end - start,
        "changed_bytes": count,
        "first_changed_offset": first_change, "last_changed_offset": hex(last_change) if count else None,
    }


def compare_rom(first: bytes, second: bytes) -> dict:
    """Compare bytes at equal file offsets using both images' independently parsed regions."""
    if any(len(image) != IMAGE_SIZE or image[0xC4:0xC8] != b"GOOD" for image in (first, second)):
        raise ValueError("Expected two 1 MiB raw MG05 Flash images")
    first_info, first_regions = _layout(first)
    second_info, second_regions = _layout(second)
    boundaries = sorted({0, IMAGE_SIZE, *(point for region in first_regions + second_regions
                                         for point in (region.start, region.end))})
    groups = {name: {"bytes_compared": 0, "changed_bytes": 0, "regions": []} for name in CATEGORIES}
    for start, end in zip(boundaries, boundaries[1:]):
        left, right = _region_at(first_regions, start), _region_at(second_regions, start)
        category = left.category if left and right and left.category == right.category else "unknown"
        difference = _difference(first, second, start, end)
        difference["region_in_first"] = left.name if left else None
        difference["region_in_second"] = right.name if right else None
        group = groups[category]
        group["regions"].append(difference)
        group["bytes_compared"] += difference["bytes"]
        group["changed_bytes"] += difference["changed_bytes"]
    changed = sum(group["changed_bytes"] for group in groups.values())
    return {
        "first": first_info, "second": second_info, "bytes_compared": IMAGE_SIZE,
        "byte_identical": changed == 0, "changed_bytes": changed, "categories": groups,
    }
