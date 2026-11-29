# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Classify the observed MG05 signatures with their evidence and scope."""

from .repair import GX1A_FACTORY, inspect_rom


def finding(status, explanation, **evidence):
    return {"status": status, "explanation": explanation, "evidence": evidence}


def classify(target, logs=None, *, native_rom=None, comparison_rom=None):
    findings = {
        "media_firmware": finding("unknown", "No recognized boot record identifies the image currently in use."),
        "flash_integrity": finding("unknown", "A validated native Flash image is required."),
        "factory_parameters": finding("unknown", "A validated native Flash image is required."),
        "write_inhibit": finding("unknown", "No write is attempted by this diagnosis."),
        "firmware_compatibility": finding("unknown", "A native and a proposed raw image are required for a branch comparison."),
    }
    target = target or {}
    logs = logs or {}
    controller = logs.get("controller", {})
    boot = controller.get("latest_boot") or {}
    version = boot.get("firmware")
    if version == "GX001A1P":
        findings["media_firmware"] = finding("loaded_at_last_recorded_boot", "The latest GX1A boot record names the Media FW image.", boot=boot)
    elif version == GX1A_FACTORY:
        findings["media_firmware"] = finding("factory_flash_at_last_recorded_boot", "The latest GX1A boot record names the factory Flash image.", boot=boot)
    elif controller.get("saved_states"):
        findings["media_firmware"]["evidence"]["saved_uart_states"] = controller["saved_states"]

    gates = logs.get("free", {}).get("write_gate_events") or []
    if gates:
        status = "recorded" if version == GX1A_FACTORY else "historical"
        findings["write_inhibit"] = finding(status, "FREE records the known 01000000h reject condition for write commands.",
                                            counts=len(gates), example=gates[-1])
    if logs.get("ev01_35_counters") is not None:
        findings["factory_parameters"]["evidence"]["ev01_35_counters"] = logs["ev01_35_counters"]

    if native_rom is not None:
        try:
            rom = inspect_rom(native_rom)
        except ValueError as error:
            findings["flash_integrity"] = finding("unknown", "The supplied raw image could not be parsed.", error=str(error))
        else:
            factory = rom["code"]["factory_firmware"]
            serial = target.get("serial")
            serial = serial if isinstance(serial, str) and serial.isascii() and 0 < len(serial) <= 20 else ""
            # The native GX1A MN record carries its ATA serial at this observed offset.
            serial_region = native_rom[0xE3022:0xE3022 + len(serial)]
            associated = bool(target.get("firmware") == "GX1A" and factory == GX1A_FACTORY and serial
                              and native_rom[0xE3010:0xE3012] == b"MN" and serial_region == serial.encode("ascii"))
            scope = "target_verified" if associated else "supplied_image_only"
            findings["flash_integrity"] = finding("checks_pass" if rom["all_code_checks_pass"] else "checksum_failure",
                                                  "Six executable integrity fields were checked.", scope=scope, factory=factory)
            mismatches = rom["additional_parameter_mismatches"]
            findings["factory_parameters"] = finding("checksum_or_tag_failure" if mismatches else "checks_pass",
                                                    "Raw parameter checks after known XOR exceptions.", scope=scope, mismatches=mismatches,
                                                    ev01_35_counters=logs.get("ev01_35_counters"))
            if comparison_rom is not None:
                try:
                    compared = inspect_rom(comparison_rom)
                except ValueError as error:
                    findings["firmware_compatibility"] = finding("unknown", "Branch comparison requires a supported raw image.", error=str(error))
                else:
                    proposed = compared["code"]["factory_firmware"]
                    valid = rom["all_code_checks_pass"] and compared["all_code_checks_pass"]
                    if valid and factory != proposed:
                        findings["firmware_compatibility"] = finding("factory_id_mismatch", "The images have different factory IDs.",
                                                                    scope=scope, native=factory, proposed=proposed)
                    else:
                        findings["firmware_compatibility"] = finding("unknown", "A shared factory ID does not establish update compatibility.",
                                                                    scope=scope, native=factory, proposed=proposed, both_code_checks_pass=valid)

    return {"target": target, "findings": findings, "capture_scope": "saved_telemetry_and_ata_reads"}
