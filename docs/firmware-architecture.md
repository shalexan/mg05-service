# Toshiba MG05 firmware architecture

The observed MG05ACA800E GX1A system boots from a 1 MiB SPI Flash and loads additional firmware from the platter service area (SA). The raw Flash holds startup code, factory configuration parameters (CP), and small rotating workload records. MediaFW is separately stored in SA modules. The nearby GX0B donor provides a working comparison, and several observations below were reproduced on native GX1A code or confirmed on the repaired disk. Lab experiment IDs identify the scope of the underlying tests. [GX1A repair case](gx1a-dn-case.md) · [GX0B donor archive](https://files.hddguru.com/download/PC-3000-UDMA%20Support/Toshiba/MG05ACA/)

## Flash and RAM map

Flash offsets are zero-based byte offsets. RAM addresses are firmware-visible addresses. The reviewed GX0B and GX1A images use the same Flash layout for the regions shown here.

| Flash offset or RAM address | Role and evidence |
| --- | --- |
| Flash `[0x000000, 0x100000)` | Complete raw range verified by two matching live GX1A reads. Boot header at `0x000000`, `GOOD` at `0x0000C4`, and a second recognized header fragment at `0x001100`. The last readable byte in that acquisition was `0x0FFFFF`. FW-22. |
| Flash `0x003398` → RAM `0x00000210` | Start of checked low code. The two observed low-code ranges use a Flash-to-runtime delta of `0x3188`. FW-09 and FW-22. |
| Flash `0x02A100` → `0xA0000000` | High firmware entry and code. The relocation table begins at Flash `0x02A250` (`0xA0000150`). `0x80000000` is used as an alias in the code checksum logic and as a staging base during MediaFW load. FW-09 and FW-11. |
| Flash `0x0D7F78` and `0x0D7F7C` | Stored global additive sum and CRC respectively. The sum covers Flash `[0x003398, 0x0D7F78)`, using little-endian 32-bit words and seed `55555555h`. The CRC covers `[0x003398, 0x0D7F7C)`, including the stored sum, with polynomial `1021h` and initial value `FFFFh`. Four regional sums add little-endian 16-bit words to the same additive seed. FW-09 and FW-22. |
| Flash `[0x0D8000, 0x0F8000)` → `0x800ADF00` | 128 KiB factory parameter region and its ROM-time working location. The executable CRC ends before this region. The firmware checks selected CP records separately. FW-09, FW-14 and FW-23. |
| Flash `0x0E0210` and `0x0EA960` | Start of the `010Ch/DN` and `020Ch/CS` records respectively. Their sizes are 5,840 and 96 bytes including the raw checksum. FW-17 and FW-23. |
| Flash `0x0FD000` and `0x0FE000` | Rotating `WL` and `HPWL` workload records. The copy comparison recognizes changes only within the checked log extents and with recognizable headers. FW-22 and FW-25. |
| `0x04002476`, `0x040024F2`, `0x04002830` | MediaFW status byte, initialization result word, and parameters copied from `009Ch`. FW-06, FW-08 and FW-15. |
| `0x04006235`, `0x04006300`, `0x04006319`, `0x040067FE` | GX0B service-mode flag, preloader-inhibit flag, enable byte for the shared ATA state check, and 16-bit `STATE`. FW-05, FW-15 and FW-18. |
| `0x08241060` | Diagnostic byte observed in Thumb replay. FW-08 and FW-15. |
| `0x80100300` → `0x800D6000` | GX0B MediaFW handoff staging and final 128 KiB parameter copy. Before entering MediaFW, ROM reads the native parameters from Flash and incorporates them into the staging image. FW-11. |

The public Flash and CP parsers locate the relevant tables from the supplied image. The emulator deliberately maps low code at its file offsets for fault-trace hooks while also mapping the high alias. Its synthetic stack and stubbed controller regions are harness details. [Flash checks](../mg05_service/flash.py) · [CP parser](../mg05_service/parameters.py) · [Replay implementation](../mg05_service/emulation.py)

## Factory parameters and service commands

- **`010Ch` / `DN`** holds head-positioning filter coefficient groups. The repaired GX1A had one discrepant high byte within group 12 (zero-based). The traced initialization loop used groups 0–11, while the integrity check covered all groups. The raw record begins `DN` and ends at `0x0E18DF` with XOR `02h`. The original computed XOR was `00h`. Phase 3 reported `1041h`, set the load-inhibit flag, emitted event `35h` with the fourth counter increasing, and left the startup path at `7788h` without requesting `009Ch`. FW-15, FW-23 and FW-27. [GX1A repair case](gx1a-dn-case.md)
- **`020Ch` / `CS`** is the 96-byte parameter record used by the published service-read probe. A raw Flash record uses XOR seeded with `00h` over bytes preceding its trailer. A service export builds a sector from the working CP record, writes a trailer with the XOR seeded with `81h`, then leaves padding beyond the record. A valid export establishes that the service path returned consistent bytes. A raw Flash check is needed to evaluate the on-Flash trailer. FW-17, FW-20 and FW-21. [Service-read implementation](../mg05_service/service.py)
- The CP table has 300 descriptors on the analyzed images. The raw parser checks direct records in the factory region and reports compound records separately. Six raw XOR differences (`025Ch`, `025Dh`, `823Ch`, `823Dh`, `825Ch`, `825Dh`) also appear on the working GX0B control. Their presence alone does not identify the fault. FW-14, FW-17 and FW-23. [CP parser](../mg05_service/parameters.py)

The following vendor-specific ATA requests have live GX1A evidence. Taskfile LBA values for Flash access encode an SPI byte offset and a transfer field. User-data LBAs have a separate address space. [Service implementation](../mg05_service/service.py) · [Observed command details](gx1a-dn-case.md#service-protocol)

| ATA command / feature | Operation | Scope |
| --- | --- | --- |
| `80h / 99h` | Enter service mode | Extended taskfile, count `5Eh`, LBA `018694h`, non-data. GX0B replay shows buffer reallocation and a separate enable flag. GX1A returned `50h/00h`. FW-18 and FW-21. |
| `8Eh / F60Ch` | Export `020Ch` | Extended taskfile, count 1, LBA 2, one 512-byte sector in. GX1A returned `51h/04h` outside service mode and `50h/00h` inside it. FW-20 and FW-21. |
| `8Eh / 8243h` | Read raw Flash | Extended taskfile, count 128, `LBA = offset OR (128 << 32)`, 64 KiB data-in per call. Sixteen aligned requests covered the observed 1 MiB range. GX0B replay returned an internal `0426h` on a request beyond that range. FW-11 and FW-22. |
| `80h / 77h` | Exit service mode | Same count and LBA as entry. Live exit cleared ATA Security Freeze on the case disk, and standard `F5h` restored the original IDENTIFY when Freeze was the sole state change. FW-21 and FW-22. |
| `8Eh / 8263h` | Program Flash | Case-study operation. The GX1A handler coalesced both the tested four-byte edit and a 64 KiB payload into a full 64 KiB erase, program and verify cycle on `0x0E0000–0x0EFFFF`. One live block write and full readback verified the one-bit case. FW-24 and FW-25. |

The live service path has its own gate and can be available while the main firmware state is `7788h`. A closed gate produced internal `0420h` in GX0B replay. The current read/diagnostic support targets the observed `TOSHIBA MG05ACA800E` GX1A service protocol. A match on nearby static handlers alone leaves other revisions, models and transports unverified. [GX1A service case](gx1a-dn-case.md#service-protocol) · [Service implementation](../mg05_service/service.py)

## Startup and MediaFW

| `STATE` | Observed meaning |
| --- | --- |
| `1122h` | Early initialization in the GX0B ROM path. The inspected startup branch sets `7788h` before deciding whether to invoke MediaFW. FW-08 and FW-15. |
| `7788h` | ROM path before MediaFW initialization. An earlier fault can leave it here without a media read attempt. When the shared ATA check is active, this state gives condition bit `01000000h` for the tested writes (`30h`, `34h`, `35h`, `39h`, `3Dh`, `CAh`) and NCQ `60h/61h`; conventional reads `24h/25h/29h` lack that command attribute. FW-05, FW-12 and FW-15. |
| `99AAh` | Intermediate state observed after the GX0B entry copied the MediaFW image and factory parameters and before the MediaFW initialization call. The corresponding retry control entered at `5566h` and retained `5566h`. FW-11. |
| `3344h` | MediaFW initialization writes this state. With the relevant banner flag enabled, the ROM prints `MEDIA FW VERSION`. The state-dependent ATA condition bit cleared in the tested GX0B command set. FW-05. |
| `BBCCh` | GX0B wrapper state after a terminal MediaFW-load failure. The wrapper also sets `BBCCh` when valid parameters explicitly ask it to skip the MediaFW read, so diagnosis needs the return code and status byte too. FW-08. |

Phase 3 is dispatched through the initialization table. For GX0B, its pointer was `A00302B7h` (Thumb entry at file offset `0x05A3B6`). The result word `0x040024F2` and inhibit byte `0x04006300` can each block the later `LOAD_MediaFW(0)` call. The ready cold-start branch further checks phase, a readiness byte, and `MSTP`. On the sampled GX0B ATA-triggered retry branch, `LOAD_MediaFW(1)` required `7788h`, `MSTP:01`, and additional checks. The recorded GX1A and working GX0B both reported `MSTP:00`. FW-07, FW-08, FW-15 and FW-23. [Boot replay](../mg05_service/emulation.py)

1. **Read `009Ch`.** The GX0B routine verifies the 512 bytes at module offsets `[0x200, 0x400)` against the little-endian word at `0x400`. It adds little-endian 32-bit words to seed `55555555h` modulo `2^32`. A valid result copies `0xA4` bytes into `0x04002830` and marks them ready for the loader. A read or checksum failure sets `A0h` and returns `1076h`, with event `0160h`. The outer wrapper can continue with default parameters, after which the media status may be replaced. FW-06 and FW-08.
2. **Read MediaFW.** With the archived parameter module, the loader starts with `009Eh` in mode 3, and retries in mode 4 on read or checksum failure. Module choice depends on the parameters and retry state. In particular, a word of `0002h` at parameter offset `+6` allowed a switch to `009Fh` in a controlled test, and a zero-filled parameter area followed the default fallback path. The native loader checks the 1 MiB payload `[0x200, 0x100200)` against the word at `0x100200`, using the same additive sum. `A3h` identifies the failed retry read and `A4h` a checksum mismatch after a successful retry read. Both return `1076h` on the terminal failure paths, with events `015Ch` for `009Eh` and `015Dh` for `009Fh`. FW-06.
3. **Hand off or report failure.** A successful read permits the wrapper's size checks and the handoff code to run. The wrapper's `A8h` branch is a separate size guard. The handoff copies native factory parameters from Flash into the staged MediaFW image, then the relocated entry installs them at `0x800D6000`. An error `A3h` or `A4h` passed through the wrapper yielded `BBCCh` and initialization diagnostic `1076h → 40h`. A separate failure in code integrity or factory CP checks can yield `1041h → 05h`. The observed CP branch incremented the fourth `35h` counter, while the code branch incremented the third. A controlled RAM word-test failure returned `1040h → 03h`. FW-08, FW-11, FW-14 and FW-15.

These loader codes describe internal state. ATA completion uses its own status/error registers. In the GX1A case, the original drive's real `90h` diagnostic was `50h/05h` and recovered to `50h/01h` after repair and reboot. The repaired disk mounted a newly formatted full-size volume. The original A2 UART startup block still contained `7788h` after that reboot because that block was an older capture. The changed `0161h` event and fresh ATA diagnostics recorded the new boot behavior. FW-25 and FW-26. [Before/after case evidence](gx1a-dn-case.md#outcome)

## Diagnostic and package codes

| Code and layer | Observed meaning |
| --- | --- |
| `0420h`, internal ATA dispatcher result | Returned for the closed service gate and the tested write-inhibit path. A host can see `51h/04h` for either. Use the command and trace context to distinguish them. |
| `0426h`, internal parameter check | Returned by the studied Flash read routine for an out-of-window request, and observed in the trace of a rejected DCO Identify. The code alone does not identify the failing command. |
| `1021h`, internal ATA dispatcher result | Observed in a controlled out-of-range `READ VERIFY EXT` trace with `cnd=08000000h` and ATA `51h/10h`. |
| `1040h → 03h`, startup result to diagnostic byte | Reproduced by a RAM word-test mismatch in the GX0B replay. |
| `1041h → 05h`, startup result to diagnostic byte | Reproduced by either a code-integrity mismatch or a factory CP mismatch. In `EV01` event `35h`, the third and fourth counters distinguish those two branches respectively. |
| `1076h → 40h`, loader result to diagnostic byte | Terminal Media FW read or verification failure in the observed GX0B wrapper. The loader status byte provides the more specific `A0h`, `A3h` or `A4h` value described above. |
| `30h`, DOWNLOAD MICROCODE reply LBA-mid byte | The tested factory-ID selector returned this value for incompatible packages. The historical GX1A replies had `51h/04h` and LBA-mid `30h`. |
| `22h`, DOWNLOAD MICROCODE reply LBA-mid byte | Reproduced by a deliberate package payload-checksum mismatch. |

The analyzed whole-image update path preserves the disk's own final 160 KiB, including the factory records, before passing the image to the Flash writer. A successful code update through that path therefore preserves an existing DN checksum error. The package verifier checks the factory ID after the outer package and payload checks. A shared factory ID is only one compatibility check. FW-13. [Raw image checks](../mg05_service/flash.py)

## Offline replay

Install the optional `emulation` extra from the repository root with `python -m pip install '.[emulation]'`. Supply your own ROM and module files. The harness recognizes the executable and header bytes of the observed 1 MiB GX0B and GX1A images while allowing the factory data and logs to vary. [Replay source](../mg05_service/emulation.py)

```sh
mg05-service replay-boot original.rom
mg05-service replay-boot candidate.rom
mg05-service replay-media gx0b.rom --parameters 009C.bin --primary 009E.bin --alternate 009F.bin
```

```python
from pathlib import Path
from mg05_service.emulation import replay_boot, replay_media

print(replay_boot(Path("original.rom").read_bytes()))
print(replay_boot(Path("candidate.rom").read_bytes()))
print(replay_media(Path("gx0b.rom").read_bytes(), Path("009C.bin").read_bytes(),
                   Path("009E.bin").read_bytes(), Path("009F.bin").read_bytes()))
```

`replay_boot` executes the native Thumb phase-3 and cold-start gate code with representative ready-state inputs. It stops at the first `009Ch` request or the end of the gate. The result contains the phase result, startup diagnostic byte, inhibit flag, event counters, `STATE` at the test endpoint and any intercepted request. `prior_code_error=True` exercises the earlier `1041h` path separately.

`replay_media` executes the isolated **GX0B** `009Ch` reader and inner media loader. A `009Ch` fixture is 4 KiB and a `009Eh` or `009Fh` fixture is `0x102000` bytes. Omit a file option or pass `None` in Python to simulate a read error. Fixture bytes, stub returns and synthetic addresses stand in for the controller and SA. The result contains the parameter-reader status and the inner loader's module IDs, modes, events and result. The replay ends before the outer wrapper, RAM handoff or MediaFW initialization. Real media readability, head motion, Flash retention and physical disk behavior require live evidence.

The native unit tests can use local files by setting `MG05_TEST_GX0B_ROM`, `MG05_TEST_GX1A_ROM` and `MG05_TEST_GX1A_CANDIDATE` before running `python -m unittest discover -s tests -p test_emulation.py -v`. Synthetic media fixtures exercise the retry branches without archived module data. [Replay tests](../tests/test_emulation.py)
