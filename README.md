# mg05-service

[Русская версия](README.ru.md)

Diagnostics and firmware analysis for the Toshiba **MG05ACA800E**. The documented **GX1A** case traces an ATA write abort to a one-bit error in the `010Ch/DN` factory parameter. The project includes a decoder for the disk's internal telemetry and an offline replay of the affected boot path.

- [Firmware architecture](docs/firmware-architecture.md) covers the Flash and RAM map, CP records, ATA service commands, startup states and Media FW loading.
- [Internal telemetry](docs/telemetry.md) describes the RC4 stream, `FREE`, `UART`, `ERRL`, `GETP`, `TSLD` and event correlation.
- [GX1A repair case](docs/gx1a-dn-case.md) records the one-bit correction and post-reboot results.

## Commands

| Command | Output |
| --- | --- |
| `probe DEVICE` | ATA identity, SMART attributes, self-test status, SCT capabilities and GPL directory. |
| `collect DEVICE [--out FILE]` | Private ZIP with raw ATA replies and logs, decoded telemetry, a timeline, diagnostic findings and capture errors. `--service --serial SERIAL` also requests CP `020Ch` and two Flash copies. |
| `decode-logs DUMP [--json]` | Timeline or JSON from raw A1/A2 `24h` or `25h` data, or from a capture ZIP. `--log 25` selects the saved log in a ZIP. |
| `diagnose DEVICE` | Evidence-based classification of known failure signatures. `--capture DUMP` runs offline. `--rom IMAGE` adds Flash and CP checks. `--comparison-rom IMAGE` adds a factory-ID comparison. |
| `inspect-rom IMAGE` and `inspect-cp IMAGE` | Executable checksums, factory parameter record addresses, tags, XORs and interpretation confidence. |
| `compare-rom ROM1 ROM2` | Changed byte counts and offsets by executable code, factory parameters, calibration and unknown regions. |
| `read-rom DEVICE` and `read-cp DEVICE` | Two full Flash copies or the `020Ch/CS` service export, respectively. |
| `read-flash DEVICE` | A named region (`--region factory`, `tail` or `image`) or a byte range (`--offset` with `--length`) within the verified 1 MiB GX1A window. |
| `make-dn-candidate ROM1 ROM2 --out FILE` | Offline candidate for the documented `010Ch/DN` fault. |
| `replay-boot IMAGE` and `replay-media IMAGE` | Offline native-code replay with the optional Unicorn dependency. See the [replay guide](docs/firmware-architecture.md#offline-replay). |
| `program-rom DEVICE` | Experimental, two-stage recovery for the documented GX1A DN fault. See below. |

## Run

The CLI requires Python 3.10 or newer. Run it from the source directory or install it with `python3 -m pip install .` in a virtual environment. Live commands require Linux, direct SATA through `libata`, and privileges for ATA pass-through. Service commands require an `MG05ACA800E/GX1A`, its ATA serial, an unmounted disk and an idle self-test. The Linux service transport is experimental. The original service reads and physical repair were performed over Windows ATA pass-through. [Case report](docs/gx1a-dn-case.md)

```sh
sudo python3 -m mg05_service collect /dev/sdX --out capture.zip
python3 -m mg05_service decode-logs capture.zip --out timeline.txt
python3 -m mg05_service diagnose --capture capture.zip

sudo python3 -m mg05_service read-rom /dev/sdX --serial DISK_SERIAL --out ./rom
python3 -m mg05_service inspect-cp ./rom/rom-1.bin
python3 -m mg05_service compare-rom ./rom/rom-1.bin ./rom/rom-2.bin
```

Raw archives can contain disk identifiers and factory data. `diagnose` reports whether a finding applies to a saved boot event, a supplied image or a matched target. Unknown evidence remains unknown. `inspect-rom` and `inspect-cp` return `1` for an integrity mismatch. Exit `2` indicates an input or transport failure.

## Experimental programming

`program-rom` defaults to preview. It verifies the ATA serial against the native ROM, reads two backups, checks the exact DN fault and saves the 64 KiB block plan. Applying a reviewed plan requires a fresh matching backup, the same disk identity and a new output directory. A complete 1 MiB readback is required after the single write. An interruption can leave the drive unable to boot. Keep power connected until verification and service exit finish.

```sh
sudo python3 -m mg05_service program-rom /dev/sdX --serial DISK_SERIAL --out ./review
# Review ./review/plan.json and keep both backups on separate storage before applying.
sudo python3 -m mg05_service program-rom /dev/sdX --serial DISK_SERIAL \
  --out ./application --apply ./review/plan.json
```

## Tests and licensing

```sh
python3 -m unittest discover -s tests -v
```

Reference images for the native replay tests are documented in the [replay guide](docs/firmware-architecture.md#offline-replay).

Copyright (c) 2026 shalexan

The source and documentation are licensed under the [GNU General Public License](LICENSE), version 2 or any later version (`GPL-2.0-or-later`).
