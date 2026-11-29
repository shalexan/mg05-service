# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Command-line entry point for mg05-service."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import signal
import sys
from zipfile import BadZipFile, ZipFile, is_zipfile

from .ata import open_disk
from .collection import collect_passive, collect_service, diagnostic_snapshot, finish_manifest, read_telemetry
from .diagnosis import classify
from .files import json_bytes, read_capture, write_archive, write_private
from .programming import apply_plan, plan_rom
from .repair import candidate_from_copies, digest, inspect_rom
from .service import probe, read_cp, read_flash, read_rom, service_mode, word


FLASH_REGIONS = {"image": (0, 0x100000), "factory": (0xD8000, 0x20000), "tail": (0xF8000, 0x8000)}


def show(value):
    print(json.dumps(value, indent=2))


def progress(number, done):
    print(f"Flash copy {number}/2  {done // 1024:4d}/1024 KiB", file=sys.stderr, flush=True)


def telemetry_progress(address, done, total):
    if done == total or done % 1024 == 0:
        print(f"ATA log {address:02x}h: {done}/{total} pages", file=sys.stderr, flush=True)


def interrupt(_signum, _frame):
    raise KeyboardInterrupt


@contextmanager
def service_session(device, serial):
    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        with open_disk(device, exclusive=True) as disk, service_mode(disk, serial) as target:
            yield disk, target
    finally:
        signal.signal(signal.SIGTERM, previous)


def collect(args):
    from .logs import decode_log, render_timeline

    if args.service and not args.serial:
        raise ValueError("collect --service requires --serial")
    if args.out.exists():
        raise FileExistsError(args.out)
    with open_disk(args.device) as disk:
        report, members = collect_passive(disk, progress=telemetry_progress)
    recognized = None
    for label in ("24", "25"):
        if capture := members.get(f"ata/gpl-{label}.bin"):
            try:
                decoded = decode_log(capture)
            except ValueError as error:
                report["failures"][f"decoded/{label}"] = str(error)
            else:
                members[f"decoded/{label}.json"] = json_bytes(decoded)
                members[f"decoded/{label}-timeline.txt"] = (render_timeline(decoded).rstrip() + "\n").encode("utf-8")
                if recognized is None:
                    recognized = decoded
    if args.service:
        try:
            with service_session(args.device, args.serial) as (disk, _target):
                service = collect_service(disk, members, progress)
            report["experimental_service"] = {"reads": service, "cleanup_verified": True}
        except (ValueError, OSError, RuntimeError) as error:
            report["failures"]["service"] = str(error)
            report["experimental_service"] = "failed"
    members["diagnosis.json"] = json_bytes(classify(report["target"], recognized, native_rom=members.get("service/rom-1.bin")))
    finish_manifest(report, members)
    write_archive(args.out, members)
    show({"archive": str(args.out), "files": len(members), "failures": report["failures"],
          "experimental_service": report["experimental_service"]})
    return 1 if report["experimental_service"] == "failed" else 0


def diagnose(args):
    from .logs import decode_log

    if bool(args.device) == bool(args.capture):
        raise ValueError("Supply a device or --capture, rather than both")
    if args.comparison_rom and not args.rom:
        raise ValueError("--comparison-rom requires --rom")
    native = args.rom.read_bytes() if args.rom else None
    comparison = args.comparison_rom.read_bytes() if args.comparison_rom else None
    target, decoded, failures = {}, None, {}
    if args.capture:
        decoded = decode_log(read_capture(args.capture))
        if is_zipfile(args.capture):
            with ZipFile(args.capture) as archive:
                if "manifest.json" in archive.namelist():
                    entry = archive.getinfo("manifest.json")
                    if entry.file_size > 64 * 1024:
                        raise ValueError("Archive manifest is larger than expected")
                    manifest = json.loads(archive.read(entry))
                    if not isinstance(manifest, dict) or not isinstance(manifest.get("target", {}), dict):
                        raise ValueError("Invalid capture manifest")
                    target = manifest.get("target", {})
    else:
        with open_disk(args.device) as disk:
            target, _, directory = diagnostic_snapshot(disk)
            for address in (0x24, 0x25):
                if not word(directory, address):
                    continue
                try:
                    decoded = decode_log(read_telemetry(disk, directory, address, progress=telemetry_progress))
                except (ValueError, OSError, RuntimeError) as error:
                    failures[f"{address:02x}"] = str(error)
                else:
                    break
    report = classify(target, decoded, native_rom=native, comparison_rom=comparison)
    report["capture_errors"] = failures
    show(report)
    return 0


def program(args):
    approved = json.loads(args.apply.read_text(encoding="utf-8")) if args.apply else None
    if args.apply and (not isinstance(approved, dict) or approved.get("schema") != 1):
        raise ValueError("--apply requires a program-rom plan.json")
    args.out.mkdir(mode=0o700)
    blocked = {signal.SIGTERM, signal.SIGINT}
    previous_mask = None
    try:
        with service_session(args.device, args.serial) as (disk, target):
            plan, candidate, block, copies = plan_rom(disk, target, args.out, progress)
            result = {"plan": plan, "backup_comparison": copies, "programmed": False}
            if approved is not None:
                previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
                print("Programming the reviewed 64 KiB Flash block and verifying full readback. Keep power connected.",
                      file=sys.stderr, flush=True)
                result["program"] = apply_plan(disk, args.out, plan, approved, candidate, block)
                result["programmed"] = result["program"]["verified"]
    finally:
        if previous_mask is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
    show({"output": str(args.out), "service_cleanup_verified": True, **result})
    return 0


def number(value):
    return int(value, 0)


def parser():
    app = argparse.ArgumentParser(description="Toshiba MG05 SATA diagnostics and offline Flash analysis")
    sub = app.add_subparsers(dest="action", required=True)
    detect = sub.add_parser("probe", help="Read IDENTIFY, SMART and the ATA log directory on Linux")
    detect.add_argument("device", type=Path)
    gather = sub.add_parser("collect", help="Collect passive diagnostics and telemetry in a private ZIP")
    gather.add_argument("device", type=Path)
    gather.add_argument("--out", type=Path, default=Path(datetime.now(timezone.utc).strftime("mg05-collect-%Y%m%dT%H%M%SZ.zip")))
    gather.add_argument("--service", action="store_true", help="Also attempt experimental CP and ROM service reads")
    gather.add_argument("--serial", help="Require this ATA serial for --service")
    decode = sub.add_parser("decode-logs", help="Decode raw A1/A2 capture or collect ZIP and render the event timeline")
    decode.add_argument("dump", type=Path)
    decode.add_argument("--log", choices=("24", "25"), help="Select the ATA log member in a capture ZIP")
    decode.add_argument("--json", action="store_true", help="Emit full structured results")
    decode.add_argument("--out", type=Path, help="Save to a new file")
    diagnostic = sub.add_parser("diagnose", help="Classify known symptoms from passive evidence")
    diagnostic.add_argument("device", type=Path, nargs="?")
    diagnostic.add_argument("--capture", type=Path, help="Use a collect ZIP or raw A1/A2 capture offline")
    diagnostic.add_argument("--rom", type=Path, help="Optional native raw ROM for code and factory checks")
    diagnostic.add_argument("--comparison-rom", type=Path, help="Optional proposed raw ROM for factory ID comparison")
    for action, description in (("read-rom", "Read two full Flash copies using GX1A service mode"),
                                ("read-cp", "Read the confirmed GX1A CP 020Ch export"),
                                ("read-flash", "Read a region in the verified GX1A Flash window"),
                                ("program-rom", "Experimental GX1A DN repair with review and full readback")):
        live = sub.add_parser(action, help=description)
        live.add_argument("device", type=Path)
        live.add_argument("--serial", required=True, help="Require this ATA serial from the disk label or IDENTIFY")
        live.add_argument("--out", type=Path, required=True, help="Create a new output directory")
        if action == "read-flash":
            live.add_argument("--bank", type=number, default=0, help="Verified bank 0 address window")
            live.add_argument("--region", choices=FLASH_REGIONS)
            live.add_argument("--offset", type=number, help="Flash byte offset, paired with --length")
            live.add_argument("--length", type=number, help="Byte length, paired with --offset")
        elif action == "program-rom":
            live.add_argument("--apply", type=Path, help="Apply a previously reviewed plan.json; default prepares a plan only")
    inspect = sub.add_parser("inspect-rom", help="Inspect executable checksums and factory CP XORs from a local image")
    inspect.add_argument("image", type=Path)
    cp = sub.add_parser("inspect-cp", help="Describe factory parameter records, checksums and known uses")
    cp.add_argument("image", type=Path)
    compare = sub.add_parser("compare-rom", help="Compare two ROMs by structural regions")
    compare.add_argument("first", type=Path)
    compare.add_argument("second", type=Path)
    replay = sub.add_parser("replay-boot", help="Replay the studied boot gate from a local ROM (optional Unicorn)")
    replay.add_argument("image", type=Path)
    media = sub.add_parser("replay-media", help="Replay the GX0B Media FW loader with local module files")
    media.add_argument("image", type=Path)
    media.add_argument("--parameters", type=Path, help="009Ch module")
    media.add_argument("--primary", type=Path, help="Primary Media FW")
    media.add_argument("--alternate", type=Path, help="Alternate Media FW")
    repair = sub.add_parser("make-dn-candidate", help="Create a separate image for the specific documented DN fault")
    repair.add_argument("first_copy", type=Path)
    repair.add_argument("second_copy", type=Path)
    repair.add_argument("--out", required=True, type=Path, help="Create a new file without overwriting an existing image")
    return app


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.action == "collect":
            return collect(args)
        if args.action == "diagnose":
            return diagnose(args)
        if args.action == "decode-logs":
            from .logs import decode_log, render_timeline

            report = decode_log(read_capture(args.dump, args.log))
            content = json_bytes(report) if args.json else (render_timeline(report).rstrip() + "\n").encode("utf-8")
            if args.out:
                write_private(args.out, content)
            else:
                print(content.decode("utf-8"), end="")
            return 0
        if args.action == "program-rom":
            return program(args)
        if args.action in ("replay-boot", "replay-media"):
            from .emulation import replay_boot, replay_media

            image = args.image.read_bytes()
            if args.action == "replay-boot":
                show(replay_boot(image))
            else:
                modules = [path.read_bytes() if path else None for path in (args.parameters, args.primary, args.alternate)]
                show(replay_media(image, *modules))
            return 0
        if args.action in ("inspect-cp", "compare-rom"):
            from .rom_views import compare_rom, inspect_cp

            if args.action == "inspect-cp":
                report = inspect_cp(args.image.read_bytes())
                show(report)
                return int(bool(report["additional_parameter_mismatches"]))
            show(compare_rom(args.first.read_bytes(), args.second.read_bytes()))
            return 0
        if args.action == "inspect-rom":
            report = inspect_rom(args.image.read_bytes())
            show(report)
            return int(not report["all_code_checks_pass"] or bool(report["additional_parameter_mismatches"]))
        if args.action == "make-dn-candidate":
            if args.first_copy.samefile(args.second_copy):
                raise ValueError("Supply two independently read files")
            candidate, report = candidate_from_copies(args.first_copy.read_bytes(), args.second_copy.read_bytes())
            write_private(args.out, candidate)
            show({"output": str(args.out), **report})
            return 0
        if args.action == "probe":
            with open_disk(args.device) as disk:
                show(probe(disk))
            return 0

        if args.action == "read-flash":
            if args.bank != 0:
                raise ValueError("Only the bank 0 address window is verified on GX1A")
            custom = args.offset is not None or args.length is not None
            if (custom and (args.region or args.offset is None or args.length is None)):
                raise ValueError("Select one named region or supply both --offset and --length")
            offset, length = (args.offset, args.length) if custom else FLASH_REGIONS[args.region or "image"]
            if offset < 0 or length <= 0 or offset % 512 or length % 512 or offset + length > 0x100000:
                raise ValueError("Flash range must be 512-byte aligned and within the verified 1 MiB window")
        args.out.mkdir(mode=0o700)
        with service_session(args.device, args.serial) as (disk, target):
            if args.action == "read-rom":
                copies, report = read_rom(disk, progress)
                files = [(f"rom-{index}.bin", data) for index, data in enumerate(copies, start=1)]
            elif args.action == "read-flash":
                data = read_flash(disk, offset, length)
                files = [("flash.bin", data)]
                report = {"bank": 0, "offset": f"0x{offset:x}", "bytes": len(data), "sha256": digest(data)}
            else:
                data = read_cp(disk)
                files = [("cp-020c.bin", data)]
                report = {"sha256": digest(data), "bytes": len(data)}
            for filename, data in files:
                write_private(args.out / filename, data)
        show({"target": target, "output": str(args.out), **report, "service_cleanup_verified": True})
        return 0
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130
    except (ValueError, OSError, RuntimeError, BadZipFile) as error:
        print(f"mg05-service: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
