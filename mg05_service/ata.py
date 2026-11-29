# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Linux SG_IO ATA pass-through."""

from contextlib import contextmanager
import ctypes as c
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import sys


SECTOR = 512
SG_IO = 0x2285


class SgIoHeader(c.Structure):
    _fields_ = [
        ("interface_id", c.c_int), ("direction", c.c_int),
        ("command_len", c.c_ubyte), ("max_sense_len", c.c_ubyte), ("iovec_count", c.c_ushort),
        ("data_len", c.c_uint), ("data", c.c_void_p), ("command", c.c_void_p), ("sense", c.c_void_p),
        ("timeout", c.c_uint), ("flags", c.c_uint), ("pack_id", c.c_int), ("user_ptr", c.c_void_p),
        ("status", c.c_ubyte), ("masked_status", c.c_ubyte), ("message_status", c.c_ubyte), ("sense_len", c.c_ubyte),
        ("host_status", c.c_ushort), ("driver_status", c.c_ushort), ("residual", c.c_int),
        ("duration", c.c_uint), ("info", c.c_uint),
    ]


def taskfile_cdb(opcode, *, feature=0, count=0, lba=0, extended=False, device=0x40, data_in=False, data_out=False):
    if not (0 <= feature < 65536 and 0 <= count < 65536 and 0 <= lba < 2**48):
        raise ValueError("ATA taskfile fields are out of range")
    if not extended and (feature > 255 or count > 255 or lba >= 2**24):
        raise ValueError("Taskfile needs the EXTEND bit")
    if data_in and data_out:
        raise ValueError("ATA pass-through requires one data direction")
    encoded = bytearray(16)
    encoded[0] = 0x85
    encoded[1] = (0x08 if data_in else 0x0A if data_out else 0x06) | extended
    encoded[2] = 0x2E if data_in else 0x26 if data_out else 0x20
    encoded[3:7] = feature.to_bytes(2, "big") + count.to_bytes(2, "big")
    for index in range(3):
        encoded[7 + 2 * index] = (lba >> (8 * (index + 3))) & 0xFF
        encoded[8 + 2 * index] = (lba >> (8 * index)) & 0xFF
    encoded[13:15] = bytes((device, opcode))
    return bytes(encoded)


def returned_registers(sense):
    if len(sense) >= 8 and sense[0] == 0x72:
        stop = min(len(sense), 8 + sense[7])
        offset = 8
        while offset + 2 <= stop:
            size = sense[offset + 1] + 2
            if offset + size > stop:
                break
            if sense[offset] == 9 and size >= 14:
                return sense[offset + 13], sense[offset + 3]
            offset += size
    elif len(sense) >= 14 and sense[0] == 0xF0 and sense[2] & 0x0F not in (5, 6, 7):
        # Linux libata can return the taskfile in the fixed-format information field.
        return sense[4], sense[3]
    return None


@dataclass(frozen=True)
class Reply:
    status: int
    error: int
    data: bytes = b""

    @property
    def complete(self):
        return (self.status & 0xE9) == 0x40

    def require(self, description, length=0):
        if not self.complete or len(self.data) != length:
            raise RuntimeError(f"{description}: ATA {self.status:02x}/{self.error:02x}, received {len(self.data)} of {length} bytes")
        return self.data


class AtaDisk:
    def __init__(self, descriptor):
        self.descriptor = descriptor
        self.ioctl = c.CDLL(None, use_errno=True).ioctl
        self.ioctl.argtypes = [c.c_int, c.c_ulong, c.POINTER(SgIoHeader)]
        self.ioctl.restype = c.c_int

    def cmd(self, opcode, *, feature=0, count=0, lba=0, extended=False, device=0x40, sectors=0,
            data_out=b"", timeout_ms=10_000):
        if sectors and not (1 <= sectors <= 128 and sectors == count):
            raise ValueError("Invalid data-in sector count")
        if data_out and not (1 <= count <= 128 and len(data_out) == count * SECTOR and not sectors):
            raise ValueError("Invalid data-out sector count")
        packet = taskfile_cdb(opcode, feature=feature, count=count, lba=lba, extended=extended, device=device,
                              data_in=bool(sectors), data_out=bool(data_out))
        command = c.create_string_buffer(packet, len(packet))
        sense = c.create_string_buffer(96)
        data = c.create_string_buffer(data_out, len(data_out)) if data_out else c.create_string_buffer(sectors * SECTOR)
        header = SgIoHeader(interface_id=ord("S"), direction=-3 if sectors else -2 if data_out else -1,
                            command_len=len(packet), max_sense_len=len(sense), data_len=len(data),
                            data=c.addressof(data) if len(data) else None, command=c.addressof(command),
                            sense=c.addressof(sense), timeout=timeout_ms)
        if self.ioctl(self.descriptor, SG_IO, c.byref(header)) < 0:
            number = c.get_errno()
            raise OSError(number, f"ATA {opcode:02x}h via SG_IO: {os.strerror(number)}")
        sense_bytes = sense.raw[:header.sense_len]
        registers = returned_registers(sense_bytes)
        if (header.host_status or header.driver_status not in (0, 8) or header.status not in (0, 2)
                or registers is None or not (0 <= header.residual <= len(data))):
            raise RuntimeError(f"ATA {opcode:02x}h returned no reliable completion: SCSI {header.status:02x}, "
                               f"host {header.host_status:02x}, driver {header.driver_status:02x}, sense {sense_bytes.hex()}")
        status, error = registers
        reply = Reply(status, error, data.raw[:len(data) - header.residual] if sectors else b"")
        if data_out and reply.complete and header.residual:
            raise RuntimeError(f"ATA {opcode:02x}h reported a short data-out transfer ({header.residual} bytes missing)")
        return reply


@contextmanager
def open_disk(path, *, exclusive=False):
    if sys.platform != "linux":
        raise RuntimeError("Live commands require Linux and a direct SATA/libata block device")
    resolved = Path(path).resolve(strict=True)
    if not stat.S_ISBLK(resolved.stat().st_mode):
        raise ValueError("Expected a whole Linux SATA block device such as /dev/sdX")
    flags = os.O_NONBLOCK | (os.O_RDWR | os.O_EXCL if exclusive else os.O_RDONLY)
    descriptor = os.open(resolved, flags)
    try:
        node = os.fstat(descriptor)
        sysfs = Path(f"/sys/dev/block/{os.major(node.st_rdev)}:{os.minor(node.st_rdev)}").resolve(strict=True)
        if ((sysfs / "partition").exists() or not any(re.fullmatch(r"ata\d+", part) for part in sysfs.parts)
                or any(re.fullmatch(r"usb\d+", part) for part in sysfs.parts)):
            raise ValueError("Expected a whole disk connected directly through SATA/libata")
        yield AtaDisk(descriptor)
    finally:
        os.close(descriptor)
