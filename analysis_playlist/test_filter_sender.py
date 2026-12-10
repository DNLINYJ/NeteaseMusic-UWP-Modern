"""Regression tests for the one verified .NET Native IHttpFilter sender."""

import hashlib
import struct
import sys
import unittest
from pathlib import Path

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn import x86_const as reg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native_hook import add_dispatch_import
from patchlib import verified_baseline

ORIGINAL = (ROOT / "baseline-x64" / "NeteaseMusic.dll").read_bytes()
BASE = 0x180000000
RVA_SETUP = 0xE45E0B
RVA_RETURN = 0xE45E59
RVA_WRAPPER = 0xE7F3F0
RVA_ADAPTER = 0x159A734
RVA_TYPE = 0x569D8
STACK = 0x210000
OBJECT, VTABLE, REQUEST, OUTPUT, OP = 0x201000, 0x202000, 0x203000, 0x204000, 0x205000
THREAD, FLAG = 0x206000, 0x207000
ORIGINAL_FN, HELPER, CONVERT, GET_THREAD, PRESERVE = 0x208000, 0x209000, 0x20A000, 0x20B000, 0x20C000


def qword(emu, address):
    return struct.unpack("<Q", emu.mem_read(address, 8))[0]


def put(emu, address, value):
    emu.mem_write(address, struct.pack("<Q", value))


class FilterSenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pe = verified_baseline(ORIGINAL)
        info = add_dispatch_import(pe, include_filter=True)
        cls.info = info["filter"]
        cls.binary = bytes(pe.data)
        cls.mapped = {}
        image = pefile.PE(data=cls.binary, fast_load=True)
        original_image = image.get_memory_mapped_image()
        reloc = image.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]]
        for base in (BASE, 0x65000000):
            mapped = bytearray(original_image)
            if base != BASE:
                # Apply the image's actual DIR64 relocations in place. This
                # baseline has >400,000 absolute pointer fields.
                pos = reloc.VirtualAddress
                while pos < reloc.VirtualAddress + reloc.Size:
                    page, size = struct.unpack_from("<II", mapped, pos)
                    if size < 8:
                        raise ValueError("Invalid relocation block")
                    for offset in range(pos + 8, pos + size, 2):
                        (entry,) = struct.unpack_from("<H", mapped, offset)
                        if entry >> 12 == 0:
                            continue
                        if entry >> 12 != 10:
                            raise ValueError("Unexpected relocation type")
                        address = page + (entry & 0xFFF)
                        (previous,) = struct.unpack_from("<Q", mapped, address)
                        struct.pack_into("<Q", mapped, address, previous + (base - BASE))
                    pos += size
            cls.mapped[base] = image.OPTIONAL_HEADER.SizeOfImage, bytes(mapped)

    def test_compatibility_and_guards(self):
        pe = verified_baseline(ORIGINAL)
        add_dispatch_import(pe)
        self.assertEqual(
            hashlib.sha256(pe.data).hexdigest(), "a9b569b6b04cf02bfad59fa0afb4721e1f52bd3bd29a1d0f9e517fffb09e14d9"
        )
        pe = verified_baseline(ORIGINAL)
        pe.data[pe.offset(BASE + RVA_ADAPTER - 4)] ^= 1
        before = bytes(pe.data)
        with self.assertRaisesRegex(ValueError, "callsite"):
            add_dispatch_import(pe, include_filter=True)
        self.assertEqual(bytes(pe.data), before)

    def test_pe_directories(self):
        before = pefile.PE(data=ORIGINAL, fast_load=True)
        after = pefile.PE(data=self.binary, fast_load=True)
        dirs = [
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
        ]
        for p in (before, after):
            p.parse_data_directories(directories=dirs)

        def imports(p):
            return [(d.dll, [i.name for i in d.imports]) for d in p.DIRECTORY_ENTRY_IMPORT]

        def entries(p):
            return [
                (e.struct.BeginAddress, e.struct.EndAddress, e.struct.UnwindData) for e in p.DIRECTORY_ENTRY_EXCEPTION
            ]

        self.assertEqual(
            imports(after), imports(before) + [(b"NcmModern.dll", [b"NcmDispatch2", b"NcmSendWithRecovery"])]
        )
        self.assertEqual(entries(after)[:-2], entries(before))
        self.assertEqual(entries(after), sorted(entries(after)))
        for row, source in zip(entries(after)[-2:], (0xE454DB, RVA_SETUP), strict=True):
            unwind = after.get_data(row[2], 16)
            parent = next(entry for entry in entries(before) if entry[0] <= source < entry[1])
            self.assertEqual(unwind[:3], bytes((0x21, 0, 0)))
            self.assertEqual(struct.unpack_from("<III", unwind, 4), parent)
        for begin, end in [(0xE45E23, 0xE45EA6), (0xE7F380, 0xE7F444), (0x159A530, 0x159A882)]:
            self.assertEqual(after.get_data(begin, end - begin), before.get_data(begin, end - begin))

    def emulate(
        self,
        base,
        *,
        slot=6,
        correct_type=True,
        correct_wrapper=True,
        correct_adapter=True,
        from_caller=False,
        suspend=False,
    ):
        image_size, image = self.mapped[base]
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(base, (image_size + 4095) & ~4095)
        uc.mem_write(base, image)
        uc.mem_map(0x200000, 0x30000)

        def rip_operand(rva, disp_offset, size):
            (disp,) = struct.unpack("<i", uc.mem_read(base + rva + disp_offset, 4))
            return base + rva + size + disp

        for rva in (0xE7F3BE, 0xE45E05):
            put(uc, rip_operand(rva, 2, 6), CONVERT)
        put(uc, rip_operand(0xE45DEB, 2, 6), GET_THREAD)
        put(uc, rip_operand(0xE45E41, 3, 7), FLAG)
        put(uc, rip_operand(0xE45E51, 2, 6), PRESERVE)
        put(uc, rip_operand(0xE45E78, 2, 6), PRESERVE)
        put(uc, FLAG, int(suspend))
        uc.mem_write(CONVERT, bytes.fromhex("4889c8 c3"))  # runtime marshaling fixture
        uc.mem_write(GET_THREAD, b"\x48\xb8" + struct.pack("<Q", THREAD) + b"\xc3")
        uc.mem_write(PRESERVE, b"\xc3")
        uc.mem_write(ORIGINAL_FN, b"\xc3")
        uc.mem_write(HELPER, b"\xc3")
        put(uc, int(self.info["iat_va"], 16) - BASE + base, HELPER)
        put(uc, OBJECT, VTABLE)
        put(uc, VTABLE + 8 * slot, ORIGINAL_FN)
        marker = 0x31234567
        calls = []

        def capture(emu, address, size, state):
            if address not in (HELPER, ORIGINAL_FN):
                return
            rsp = emu.reg_read(reg.UC_X86_REG_RSP)
            out = emu.reg_read(reg.UC_X86_REG_R8)
            calls.append(
                (
                    address,
                    emu.reg_read(reg.UC_X86_REG_RCX),
                    emu.reg_read(reg.UC_X86_REG_RDX),
                    out,
                    emu.reg_read(reg.UC_X86_REG_R9),
                    qword(emu, rsp),
                )
            )
            self.assertEqual(qword(emu, qword(emu, THREAD + 0x40)), base + RVA_RETURN)
            put(emu, out, OP)
            emu.reg_write(reg.UC_X86_REG_RAX, 0)

        uc.hook_add(UC_HOOK_CODE, capture)
        if from_caller:
            # Enter the actual HttpClient adapter just before its call. Run the
            # real managed projection prologue, both CALLs, and the real native
            # transition. Only marshaling helpers and the native methods are fixtures.
            stop = base + RVA_WRAPPER
            uc.reg_write(reg.UC_X86_REG_RSP, STACK)
            uc.reg_write(reg.UC_X86_REG_RDX, OBJECT)
            uc.reg_write(reg.UC_X86_REG_R8, REQUEST)
            uc.emu_start(base + 0x159A722, stop, count=200)
            self.assertEqual(calls[0][:3], (HELPER, OBJECT, REQUEST))
            self.assertEqual(calls[0][4:], (ORIGINAL_FN, base + RVA_RETURN))
            self.assertEqual(qword(uc, calls[0][3]), OP)
            self.assertEqual(uc.reg_read(reg.UC_X86_REG_RSP), STACK - 0x80)
        else:
            rbp = STACK
            put(uc, rbp + 0x70, OUTPUT)
            put(uc, rbp - 0x50, THREAD)
            put(uc, rbp + 0x48, base + RVA_WRAPPER + int(not correct_wrapper))
            put(uc, rbp + 0xC8, base + RVA_ADAPTER + int(not correct_adapter))
            for register, value in [
                (reg.UC_X86_REG_RBP, rbp),
                (reg.UC_X86_REG_RSP, rbp - 0x80),
                (reg.UC_X86_REG_RAX, OBJECT),
                (reg.UC_X86_REG_RDI, slot),
                (reg.UC_X86_REG_R14, REQUEST),
                (reg.UC_X86_REG_RBX, base + RVA_TYPE + int(not correct_type)),
                (reg.UC_X86_REG_R9, marker),
            ]:
                uc.reg_write(register, value)
            uc.emu_start(base + RVA_SETUP, base + 0xE45E93, count=140)
            intercepted = slot == 6 and correct_type and correct_wrapper and correct_adapter
            self.assertEqual(
                calls,
                [
                    (
                        HELPER if intercepted else ORIGINAL_FN,
                        OBJECT,
                        REQUEST,
                        OUTPUT,
                        ORIGINAL_FN if intercepted else marker,
                        base + RVA_RETURN,
                    )
                ],
            )
            self.assertEqual(qword(uc, OUTPUT), OP)
            self.assertEqual(uc.reg_read(reg.UC_X86_REG_RSP), rbp - 0x80)
        self.assertEqual(qword(uc, THREAD + 0x40), 0)

    def test_real_projection_frames_and_rebased_image(self):
        for base in self.mapped:
            for suspend in (False, True):
                with self.subTest(base=hex(base), suspend=suspend):
                    self.emulate(base, from_caller=True, suspend=suspend)

    def test_unrelated_calls_have_original_abi(self):
        for changes in (
            {},
            {"slot": 7},
            {"correct_type": False},
            {"correct_wrapper": False},
            {"correct_adapter": False},
        ):
            with self.subTest(changes=changes):
                self.emulate(BASE, **changes)


if __name__ == "__main__":
    unittest.main(verbosity=2)
