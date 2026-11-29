# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Replay bounded MG05 Thumb routines against caller-supplied Flash and module files."""

from hashlib import sha256
from struct import pack, unpack


FLASH_SIZE = 0x100000
HIGH_CODE_OFFSET = 0x2A100
FACTORY_OFFSET = 0xD8000
FACTORY_SIZE = 0x20000
FACTORY_RAM = 0x800ADF00
STATE = 0x040067FE
INIT_RESULT = 0x040024F2
INIT_INHIBIT = 0x04006300
DIAGNOSTIC = 0x08241060
MEDIA_STATUS = 0x04002476
STAGING = 0x80000000
STOP = 0x02000000
PARAMETER_MODULE_SIZE = 0x1000
MEDIA_MODULE_SIZE = 0x102000

# FW-15 and FW-23 use file-offset mappings for low calls and a relocated high alias.
# Match the code and header while allowing changes to the factory records and logs.
PROFILES = {
    "ee0039e72712aac6cb6046bcacc09d5b00a1b6668658de60c1f56e842ca0b4c9": ("GXF00B1P", 0, 0),
    "11f25c464c38e874fdd851806fb0220e182a84f6c3fbff22ec5030a88dc97ce4": ("GXF01A1P", 0x40, 0x10),
}
BOOT_STUBS = {
    0x8E180, 0x8E188, 0x8E190, 0x668BE, 0x66834, 0x8E3D8, 0x58A3C, 0x8E150,
    0x59E76, 0x5A39A, 0x593DE, 0x59434, 0x5A264, 0x5A2E8, 0x58D92, 0x593D4,
    0x67878, 0x67A2C, 0x8DB88, 0x47AA0, 0x5A2B2, 0x71C80, 0x59500, 0x59444,
    0x66BA6, 0x8DA68,
}


def _profile(rom):
    if len(rom) == FLASH_SIZE:
        profile = PROFILES.get(sha256(rom[:FACTORY_OFFSET]).hexdigest())
        if profile is not None:
            return profile
    raise ValueError("Unsupported MG05 Flash image for replay (expected a known 1 MiB GX0B or GX1A image)")


class _Thumb:
    def __init__(self, rom, regions):
        try:
            from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc, UcError, arm_const
        except ImportError as error:
            raise RuntimeError("Firmware replay requires Unicorn. Install mg05-service[emulation].") from error
        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.registers = arm_const
        self.hook_code = UC_HOOK_CODE
        self.error = UcError
        for address, size in ((0, FLASH_SIZE), (STOP, 0x4000), (0x04002000, 0x1000), *regions):
            self.cpu.mem_map(address, size)
        self.cpu.mem_write(0, rom)

    def hook(self, callback, addresses):
        for address in addresses:
            self.cpu.hook_add(self.hook_code, callback, begin=address, end=address)

    def return_from_stub(self, result=0):
        self.cpu.reg_write(self.registers.UC_ARM_REG_R0, result)
        self.cpu.reg_write(self.registers.UC_ARM_REG_PC, self.cpu.reg_read(self.registers.UC_ARM_REG_LR))

    def run(self, entry, *, argument=0, end=STOP, intercepted=None, limit=2_000_000):
        self.cpu.reg_write(self.registers.UC_ARM_REG_R0, argument)
        self.cpu.reg_write(self.registers.UC_ARM_REG_SP, STOP + 0x3000)
        self.cpu.reg_write(self.registers.UC_ARM_REG_LR, STOP | 1)
        try:
            self.cpu.emu_start(entry | 1, end, count=limit, timeout=5_000_000)
        except self.error as error:
            raise RuntimeError(f"Replay of routine 0x{entry:x} failed: {error}") from error
        pc = self.cpu.reg_read(self.registers.UC_ARM_REG_PC)
        if pc not in (end, intercepted):
            raise RuntimeError(f"Replay of routine 0x{entry:x} stopped at unexpected address 0x{pc:x}")
        return self.cpu.reg_read(self.registers.UC_ARM_REG_R0)


def replay_boot(rom: bytes, *, prior_code_error: bool = False) -> dict:
    """Execute phase 3 and the MediaFW gate up to the first 009Ch request."""
    name, code_delta, veneer_delta = _profile(rom)
    thumb = _Thumb(rom, ((0x04001000, 0x1000), (0x04006000, 0x1000), (0x08241000, 0x2000),
                         (0x08402000, 0x1000), (0x08420000, 0x2000),
                         (0x800AD000, 0x22000), (0xA0000000, FLASH_SIZE)))
    cpu, reg = thumb.cpu, thumb.registers
    cpu.mem_write(0xA0000000, rom[HIGH_CODE_OFFSET:])
    cpu.mem_write(FACTORY_RAM, rom[FACTORY_OFFSET:FACTORY_OFFSET + FACTORY_SIZE])
    for address, value in ((0x04006319, 1), (0x0400241B, 3), (0x04002452, 3), (0x08421043, 1), (0x08421049, 1)):
        cpu.mem_write(address, bytes([value]))
    cpu.mem_write(STATE, pack("<H", 0x1122))
    if prior_code_error:
        cpu.mem_write(0x040024C8, pack("<H", 0x1041))
    events = []
    loader = []

    def boot_hook(engine, address, _size, _data):
        relative = address - code_delta
        if relative == 0x8DB80:
            engine.reg_write(reg.UC_ARM_REG_PC, 0x192C4 + veneer_delta)
            return
        if address == 0x1B7B8 + veneer_delta:
            loader.append({"argument": engine.reg_read(reg.UC_ARM_REG_R0)})
            engine.reg_write(reg.UC_ARM_REG_PC, 0x83993 + code_delta)
            return
        if relative == 0x83276:
            loader.append({"first_module_requested": f"{engine.reg_read(reg.UC_ARM_REG_R0):04x}"})
            engine.emu_stop()
            return
        if relative == 0x6F81E:
            pointer = engine.reg_read(reg.UC_ARM_REG_R1)
            counters = list(unpack("<4H", engine.mem_read(pointer, 8)))
            events.append({"id": engine.reg_read(reg.UC_ARM_REG_R0), "counters": counters})
        thumb.return_from_stub()

    thumb.hook(boot_hook, [0xDF5A, 0x1B7B8 + veneer_delta,
                           *(offset + code_delta for offset in BOOT_STUBS | {0x8DB80, 0x83276, 0x6F81E})])
    thumb.run(0x5A3B6 + code_delta)
    phase_result, = unpack("<H", cpu.mem_read(INIT_RESULT, 2))
    inhibit = cpu.mem_read(INIT_INHIBIT, 1)[0]
    diagnostic = cpu.mem_read(DIAGNOSTIC, 1).hex()
    thumb.run(0xC8F4, argument=0x1122, end=0xC99A, intercepted=0x83276 + code_delta, limit=1_000)
    state, = unpack("<H", cpu.mem_read(STATE, 2))
    return {"factory_firmware": name, "phase_3_result": f"{phase_result:04x}", "preloader_inhibit": inhibit,
            "diagnostic_byte": diagnostic, "events": events, "loader": loader, "state": f"{state:04x}"}


def replay_media(rom: bytes, parameters: bytes | None, primary: bytes | None, alternate: bytes | None) -> dict:
    """Execute the isolated GX0B 009Ch reader and MediaFW loader with offline read fixtures."""
    name, _, _ = _profile(rom)
    if name != "GXF00B1P":
        raise ValueError("The media loader replay requires the GX0B Flash revision")
    for key, fixture, size in (("009Ch", parameters, PARAMETER_MODULE_SIZE), ("009Eh", primary, MEDIA_MODULE_SIZE),
                               ("009Fh", alternate, MEDIA_MODULE_SIZE)):
        if fixture is not None and len(fixture) != size:
            raise ValueError(f"Expected {size} bytes for module {key}")
    thumb = _Thumb(rom, ((STAGING, MEDIA_MODULE_SIZE),))
    cpu, reg = thumb.cpu, thumb.registers
    reads = []
    events = []
    modules = {0x9E: primary, 0x9F: alternate}

    def media_hook(engine, address, _size, _data):
        r0 = engine.reg_read(reg.UC_ARM_REG_R0)
        result = 0
        if address == 0x864F0:
            if r0 != 0x9C:
                raise RuntimeError("Unexpected MediaFW parameter read")
            if parameters is not None:
                engine.mem_write(STAGING, parameters)
            result = int(parameters is None)
        elif address == 0x8752E:
            module, _, destination, mode = unpack("<HHII", engine.mem_read(r0, 12))
            if destination != 0 or module not in modules or mode not in (3, 4):
                raise RuntimeError("Unexpected MediaFW payload read")
            fixture = modules[module]
            result = int(fixture is None)
            engine.mem_write(STAGING, fixture if fixture is not None else bytes(MEDIA_MODULE_SIZE))
            reads.append({"module": f"{module:04x}", "mode": mode, "stub_return": result})
        elif address == 0x8E250:
            destination = engine.reg_read(reg.UC_ARM_REG_R1)
            size = engine.reg_read(reg.UC_ARM_REG_R2)
            engine.mem_write(destination, bytes(engine.mem_read(r0, size)))
        elif address in (0x8308C, 0x6F81E):
            events.append(f"{r0:04x}")
        thumb.return_from_stub(result)

    thumb.hook(media_hook, (0x864F0, 0x8752E, 0x8E250, 0x8308C, 0x6F81E, 0x8DBA0, 0x8DD30))
    read_result = thumb.run(0x83276, argument=0x9C, limit=10_000)
    parameter_result = {"status": cpu.mem_read(MEDIA_STATUS, 1).hex(), "return": f"{read_result:04x}", "events": events[:]}
    events.clear()
    cpu.mem_write(MEDIA_STATUS, b"\x00")
    load_result = thumb.run(0x83730, limit=12_000_000)
    return {"factory_firmware": name, "parameters": parameter_result,
            "loader": {"reads": reads, "events": events, "status": cpu.mem_read(MEDIA_STATUS, 1).hex(),
                       "return": f"{load_result:04x}"}}
