# MG05ACA800E GX1A DN repair

The affected 8 TB disk could read user sectors, while tested ATA write commands all returned `51h/04h` (`ABRT`). The regression persisted across hosts and operating systems. The direct-write trace reached a condition bit `01000000h` before the device requested host data. `EXECUTE DEVICE DIAGNOSTIC` (`90h`) returned `50h/05h`.

## Fault and verification

1. Two independent SATA reads produced identical native 1 MiB Flash images. The four regional checksums, global checksum and global CRC all matched.
2. Factory parameter `010Ch`, tagged `DN`, occupied Flash offsets `0xE0210–0xE18DF`. Its stored XOR was `02h`, while the first 5,839 bytes computed to `00h`. The remaining raw XOR mismatches were the same six exceptions seen on a working comparison disk.
3. At `0xE1671`, the original byte was `D7h`. The other 13 instances of the coefficient record in this disk, and all 14 in the comparison image, ended in `D5h`. The only difference over all 5,840 bytes of this CP between the two disks was that bit. The byte is the high half of a 16-bit coefficient in a filter used by the head-positioning loop. The traced initialization loop used groups 0–11, and the damaged value was in group 12. The integrity check covers all groups.
4. In emulation using GX1A code, the original image reported `Check parameter:010C 1041`, incremented the fourth `35h` event counter and skipped `LOAD_MediaFW(0)`. The one-bit candidate passed both checks and requested service-area module `009Ch`. That emulation ended at the request, so the live reboot was the test of the subsequent boot path.
5. The live disk accepted one 64 KiB Flash write. Before/after readback of the complete MiB differed only at `0xE1671`, and the original ATA Security Freeze state was restored. After reboot, the owner formatted the disk and mounted a full-size NTFS volume. The startup journal reported `GX001A1P` again, with no new `35h` event in the comparison capture.

The first six historical power-on entries recorded `GX001A1P`. The first factory-parameter error appears after about 1 hour 45 minutes of accumulated runtime. That timestamps detection. The logs leave the origin of the error, the timing of the bit change and the cause of the original Flash corruption unresolved.

## Service protocol

These requests were observed on one GX1A through Windows ATA pass-through. Use the field layout in the program for Linux SAT. The addresses in the Flash requests are **byte offsets in Flash**.

| Operation | ATA command / feature | Other fields |
| --- | --- | --- |
| Enter service mode | `80h / 99h` | Extended taskfile, count `5Eh`, LBA `018694h`, non-data. |
| Read CP `020Ch` | `8Eh / F60Ch` | Extended, count 1, LBA 2, 512-byte data-in. |
| Read Flash | `8Eh / 8243h` | Extended, count 128, `LBA = flash_offset OR (128 << 32)`, 64 KiB data-in on each of 16 requests. |
| Exit service mode | `80h / 77h` | Same count and LBA as entry. |

Entry and exit returned `50h/00h`. CP `020Ch` returned `51h/04h` outside service mode. The export uses a separate XOR seeded with `81h`. Its valid checksum alone cannot validate the raw on-Flash CP. Full raw Flash comparison allows the two rotating workload logs at `0xFD000` and `0xFE000` to change when their `WL` and `HPWL` headers are intact. In the successful repair, those journals were identical before and after the write.

On the observed drive, a service session cleared the ATA Security Frozen bit in IDENTIFY word 128. If the only changes are that flag and the IDENTIFY checksum, the tool restores Freeze with standard ATA `F5h` and rereads IDENTIFY. The CLI requires an exclusive device handle for service mode and refuses entry during a SMART self-test.

The Flash programming operation used during the original Windows repair was `8Eh / 8263h`. GX1A erased and reprogrammed the complete block `0xE0000–0xEFFFF`. Static analysis and emulation showed the same 64 KiB erase boundary for a four-byte request. The published candidate command writes a local file for review. The live programming result is specific to the original disk and transport.

## Outcome

| Check | Before | After |
| --- | --- | --- |
| ATA `90h` diagnostic | `50h/05h` | `50h/01h` |
| ATA `0Bh` request sense | `51h/04h` | `50h/00h` |
| GPL `04h` and `0Ah` | Absent, reads aborted | Announced and readable |
| GPL `08h`, `A2h`, `A3h`, `A4h`, `A6h` | Absent | Still absent, reads aborted |
| SCT capabilities | `0039h` | `003Dh` |
| User data writes | Tested commands aborted before data transfer | Windows created and mounted an NTFS volume after reboot |

The post-repair TSBDRV Quick run passed all seven checks. A new SMART Short entry completed with status `00h`, and SMART reported zero reallocated, pending and offline uncorrectable sectors. The case demonstrates a repair of the write-inhibit condition. Long-term Flash retention and the condition of every user sector remain outside that result.

## Sources

- [Toshiba MG05ACA800x product manual](https://internet-lab.ru/sites/internet-lab.ru/files/inline-files/eHDD-MG05ACA800x-Product-Manual.pdf)
- [Toshiba engineering report on notch filters for head positioning](https://www.global.toshiba/content/dam/toshiba/migration/corp/techReviewAssets/tech/review/2016/01/71_01pdf/f01.pdf)
- [Linux libata SAT translation and ATA sense handling](https://github.com/torvalds/linux/blob/master/drivers/ata/libata-scsi.c)
- [Linux SG_IO interface](https://github.com/torvalds/linux/blob/master/include/scsi/sg.h)
