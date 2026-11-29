# MG05 internal telemetry

MG05 exposes internal telemetry via ATA General Purpose Logging addresses `24h` and `25h`. A full A2 capture contains 16,384 sectors (8 MiB). An A1 capture contains the first 768 sectors (384 KiB).

## Container and RC4

The first 512-byte sector stays clear. Byte `+0` identifies the log address and the little-endian word at `+8` specifies the last A1 page (`02FFh`). The observed words at `+0Ah` and `+0Ch` both equal `3FFFh`. Section data starts at page 1 and uses one continuous RC4 stream. The decoder accepts either the stored bytes or output already decoded by a tool. The first decoded section begins with `GLST`.

Each section starts with a 512-byte header: four ASCII bytes at `+0`, a little-endian 32-bit total byte length at `+4`, and a little-endian 32-bit revision at `+8`. The length includes that header. `GLST` and `GETP` start A1, and `PLST` starts the extension at page 768. An unrecognized or inconsistent header chain causes the decoder to reject the capture.

## Sections

| Section | Decoded fields and interpretation |
| --- | --- |
| `FREE` | Saved firmware command trace. The decoder extracts ATA opcode, `cnd` bits, dispatcher return code, error branch and any data-transfer markers. On the investigated GX1A, write opcodes with `cnd=01000000h`, `0420h` and `Report_Abort_Err` were rejected before data transfer. A controlled out-of-range read instead set `cnd=08000000h` and reached `Report_Address_Err`. |
| `UART` | Saved startup banner, `STATE`, firmware strings, `TRNS`, and Command SRAM fields. UART may contain an earlier startup. Compare the latest TSLD `0161h` event before drawing conclusions about the boot that produced the current telemetry. A Command SRAM LBA alone cannot identify which FREE row it describes. |
| `ERRL` | Saved comprehensive error log. Each 512-byte page holds four 124-byte records; a record contains up to five 18-byte command snapshots, completion registers, and lifetime hours. The internal page trailer is `(sum(first 255 little-endian words) + 8001h) & FFFFh`. Its vendor fields and trailers differ from the direct GPL `03h` response. |
| `GETP` | Geometry, recognized from `GET PARA`. The observed layout has twelve 1 KiB blocks and 39 zones in each block. Each zone lists its ending cylinder, a flag, cylinder count and sectors per track. The parser validates continuity. The summed internal geometry includes reserved regions and differs from the usable ATA LBA count. |
| `TSLD` | Chronological 128-byte event records. Record ID is at `+0`, event number at `+4`, six-byte address at `+6`, signed raw value at `+0Ch`, local timer at `+1Ch`, and accumulated runtime in milliseconds at `+22h`. Recognized `0161h` events carry an eight-byte firmware label at `+2Eh`. Duplicate IDs are folded and conflicts reported. |
| `EV01` | Four counters in the entry at `35h × 16`. Observed fingerprint: a failure of the factory-parameter check increments counter four, and a code integrity failure increments counter three. The counters accumulate over time. |
| `ERCL` | In the investigated captures, the 4 KiB body matched the live GPL `A7h` response and began `TLTL`. |
| `SLFT` | In the investigated captures, the body repeated the first 1,024 bytes of `ERRL`. The actual SMART self-test log was available separately at GPL `07h` or SMART log `06h`. |

## Correlation and limits

- `STATE:7788` in UART is a saved observation. In the repair case it survived in the captured UART text after the latest boot event changed from `GXF01A1P` to `GX001A1P`.
- `90h` diagnostic completions with ATA error byte `05h` were saved as vendor word `0500h` in ERRL. The ROM populates that field with the already-converted ATA byte, so it supplies no second measurement of internal `1041h`.
- In the case archive, 177 adjacent TSLD `35h → 0161h` pairs were separated by 93–98 ms and reported `GXF01A1P`. The numeric values `−608`, `−801` and `−824` remain raw observations. Their meanings are unresolved.
- TSLD elapsed time, ERRL command uptime, and controller trace order have separate time bases. The renderer preserves their labels and source order so these values are not mixed into a single wall-clock timeline.

The command `decode-logs DUMP` accepts a raw capture or a ZIP produced by `collect`. Add `--json` for recognized fields and section offsets. The ZIP retains raw data for independent analysis. Treat it as private disk data. [Decoder](../mg05_service/logs.py) · [Firmware architecture](firmware-architecture.md) · [GX1A repair case](gx1a-dn-case.md)
