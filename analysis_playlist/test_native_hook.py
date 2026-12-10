"""Execute injected dispatcher + real transition/return instructions under Unicorn."""

import struct
import sys
import unittest
from pathlib import Path

import capstone
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native_hook import add_dispatch_import
from patchlib import verified_baseline

ORIGINAL = (ROOT / "baseline-x64" / "NeteaseMusic.dll").read_bytes()
PATCH = verified_baseline(ORIGINAL)
INFO = add_dispatch_import(PATCH)
OUTPUT = bytes(PATCH.data)
OLD_PE = pefile.PE(data=ORIGINAL)
NEW_PE = pefile.PE(data=OUTPUT)
IB = NEW_PE.OPTIONAL_HEADER.ImageBase


class NativeHookTests(unittest.TestCase):
    def test_original_imports_preserved_plus_one(self):
        def imps(p):
            return [(d.dll, [(i.name, i.ordinal) for i in d.imports]) for d in p.DIRECTORY_ENTRY_IMPORT]

        old, new = imps(OLD_PE), imps(NEW_PE)
        self.assertEqual(new[:-1], old)
        self.assertEqual(new[-1], (b"NcmModern.dll", [(b"NcmDispatch2", None)]))

    def test_sections_and_exception_metadata(self):
        self.assertEqual(NEW_PE.FILE_HEADER.NumberOfSections, OLD_PE.FILE_HEADER.NumberOfSections + 3)
        sections = NEW_PE.sections[-3:]
        self.assertEqual([s.Name.rstrip(b"\0") for s in sections], [b".ncmi", b".ncmc", b".ncmu"])
        self.assertEqual([s.Characteristics for s in sections], [0xC0000040, 0x60000020, 0x40000040])
        for s in sections:
            self.assertEqual(s.VirtualAddress % NEW_PE.OPTIONAL_HEADER.SectionAlignment, 0)
            self.assertEqual(s.PointerToRawData % NEW_PE.OPTIONAL_HEADER.FileAlignment, 0)
            self.assertEqual(s.SizeOfRawData % NEW_PE.OPTIONAL_HEADER.FileAlignment, 0)
        original = [
            (e.struct.BeginAddress, e.struct.EndAddress, e.struct.UnwindData) for e in OLD_PE.DIRECTORY_ENTRY_EXCEPTION
        ]
        revised = [
            (e.struct.BeginAddress, e.struct.EndAddress, e.struct.UnwindData) for e in NEW_PE.DIRECTORY_ENTRY_EXCEPTION
        ]
        self.assertEqual(revised[:-1], original)
        self.assertEqual(revised, sorted(revised))
        begin, end, unwind = revised[-1]
        self.assertEqual(begin, int(INFO["dispatcher_va"], 16) - IB)
        self.assertEqual(end - begin, len(bytes.fromhex(INFO["stub_bytes"])))
        uw = NEW_PE.get_data(unwind, 16)
        self.assertEqual(uw[:3], bytes([0x21, 0, 0]))
        self.assertEqual(struct.unpack_from("<III", uw, 4), tuple(INFO["chained_unwind"]))

    def test_managed_boundary_instructions_untouched(self):
        for rva, size in [(0xE454EF, 0x83), (0xE45523, 6)]:
            self.assertEqual(OLD_PE.get_data(rva, size), NEW_PE.get_data(rva, size))

    def test_stub_and_actual_call_return_execute(self):
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        # Runtime transition tests a pointer at this RIP-relative global.
        ins = next(md.disasm(OLD_PE.get_data(0xE4550D, 15), IB + 0xE4550D))
        flag_global = ins.address + ins.size + ins.operands[1].mem.disp
        for slot in [0, 2, 6, 9, 16, 40]:
            with self.subTest(slot=slot):
                uc = Uc(UC_ARCH_X86, UC_MODE_64)
                size = NEW_PE.OPTIONAL_HEADER.SizeOfImage
                uc.mem_map(IB, (size + 4095) & ~4095)
                uc.mem_write(IB, NEW_PE.get_memory_mapped_image())
                uc.mem_map(0x100000, 0x20000)
                obj, vtbl, out, thread, flag = 0x101000, 0x102000, 0x103000, 0x104000, 0x105000
                fn, dispatcher = 0x108000, 0x109000
                rbp, rsp = 0x118000, 0x117F80
                uc.mem_write(obj, struct.pack("<Q", vtbl))
                uc.mem_write(vtbl + slot * 8, struct.pack("<Q", fn))
                uc.mem_write(int(INFO["iat_va"], 16), struct.pack("<Q", dispatcher))
                uc.mem_write(rbp - 0x50, struct.pack("<Q", thread))
                uc.mem_write(flag_global, struct.pack("<Q", flag))
                # Helper success return (mov eax,0x1234; ret), no runtime calls.
                uc.mem_write(dispatcher, bytes.fromhex("b834120000c3"))
                vals = {
                    UC_X86_REG_RAX: obj,
                    UC_X86_REG_RDI: slot,
                    UC_X86_REG_R14: out,
                    UC_X86_REG_RSI: 0xABCABC,
                    UC_X86_REG_RBX: 0xDEFDEF,
                    UC_X86_REG_R12: 0x121212,
                    UC_X86_REG_R13: 0x131313,
                    UC_X86_REG_R15: 0x151515,
                    UC_X86_REG_RBP: rbp,
                    UC_X86_REG_RSP: rsp,
                }
                for r, v in vals.items():
                    uc.reg_write(r, v)
                calls = []

                def capture(emu, address, size, unused, *, expected_dispatcher=dispatcher, recorded_calls=calls):
                    if address == expected_dispatcher:
                        recorded_calls.append(
                            (
                                emu.reg_read(UC_X86_REG_RCX),
                                emu.reg_read(UC_X86_REG_RDX),
                                emu.reg_read(UC_X86_REG_R8),
                                emu.reg_read(UC_X86_REG_R9),
                                struct.unpack("<Q", emu.mem_read(emu.reg_read(UC_X86_REG_RSP), 8))[0],
                            )
                        )

                uc.hook_add(UC_HOOK_CODE, capture)
                uc.emu_start(IB + 0xE454DB, IB + 0xE4555F, count=100)
                self.assertEqual(calls, [(obj, out, fn, slot, IB + 0xE45525)])
                self.assertEqual(uc.reg_read(UC_X86_REG_RAX), 0x1234)
                self.assertEqual(uc.reg_read(UC_X86_REG_RSP), rsp)
                for r in [
                    UC_X86_REG_RBX,
                    UC_X86_REG_RBP,
                    UC_X86_REG_RSI,
                    UC_X86_REG_R12,
                    UC_X86_REG_R13,
                    UC_X86_REG_R14,
                    UC_X86_REG_R15,
                ]:
                    self.assertEqual(uc.reg_read(r), vals[r])
                self.assertEqual(struct.unpack("<Q", uc.mem_read(thread + 0x40, 8))[0], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
