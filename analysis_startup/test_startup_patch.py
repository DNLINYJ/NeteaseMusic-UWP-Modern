"""Offline verification for startup_patch.py: baseline guards, ASLR, Win64 unwind, and Unicorn emulation."""

import ctypes as ct
import struct
import sys
import unittest
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM, Cs
from capstone.x86 import X86_REG_RIP
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn.x86_const import (
    UC_X86_REG_R15,
    UC_X86_REG_RAX,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analysis_comments.like_count_patch import like_count_blocks
from analysis_comments.refresh_patch import like_thread_blocks, patch_refresh_call, refresh_blocks
from analysis_startup import startup_patch as sp
from native_hook import add_dispatch_import
from patchlib import PE, verified_baseline

BASE = 0x180000000
DATA = 0x4000000
STACK_TOP = DATA + 0x18000
END = DATA + 0x1C000

ORIGINAL = (ROOT / "baseline-x64" / "NeteaseMusic.dll").read_bytes()


def build_patched():
    pe = verified_baseline(ORIGINAL)
    comment_blocks = (*like_count_blocks(pe), *like_thread_blocks(pe), *refresh_blocks(pe))
    patch_refresh_call(pe)
    startup = sp.startup_blocks(pe)
    sp.patch_playback_wait(pe)
    report = add_dispatch_import(
        pe,
        include_filter=True,
        comment_ui_blocks=comment_blocks,
        startup_blocks=startup,
        startup_state_size=sp.STATE_SIZE,
    )
    return pe, report


PATCHED_PE, REPORT = build_patched()
PATCHED_BYTES = bytes(PATCHED_PE.data)
STATE_VA = int(REPORT["startup_state_va"], 16)


class Emu:
    def __init__(self):
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        pe = pefile.PE(data=PATCHED_BYTES, fast_load=True)
        size = (pe.OPTIONAL_HEADER.SizeOfImage + 4095) & ~4095
        self.uc.mem_map(BASE, size)
        self.uc.mem_write(BASE, pe.get_memory_mapped_image())
        self.uc.mem_map(DATA, 0x20000)
        self.uc.mem_write(END, b"\xc3")
        self.stop = set()
        self.stopped = None
        self.uc.hook_add(UC_HOOK_CODE, self._hook)

    def _hook(self, uc, addr, size, _):
        if addr in self.stop:
            self.stopped = addr
            uc.emu_stop()

    def u32(self, va):
        return struct.unpack("<I", self.uc.mem_read(va, 4))[0]

    def set_u32(self, va, v):
        self.uc.mem_write(va, struct.pack("<I", v))

    def set_u64(self, va, v):
        self.uc.mem_write(va, struct.pack("<Q", v))

    def set_u8(self, va, v):
        self.uc.mem_write(va, bytes([v]))

    def u8(self, va):
        return self.uc.mem_read(va, 1)[0]

    def state(self, off):
        return self.u32(STATE_VA + off)

    def set_state(self, off, v):
        self.set_u32(STATE_VA + off, v)

    def run(self, start, stops, count=2000):
        self.stop = set(stops)
        self.stopped = None
        self.uc.emu_start(start, END + 4, count=count)
        if self.stopped not in self.stop:
            raise AssertionError(f"Did not hit stop {list(map(hex, stops))}; rip={self.uc.reg_read(UC_X86_REG_RIP):#x}")
        return self.stopped


class StartupPatchStaticTests(unittest.TestCase):
    def test_baseline_guard_rejects_mutated_site(self):
        for va in (
            0x180F3B74A,
            0x180F3B810,
            0x180F3B8C4,
            0x180F836E8,
            0x180F83779,
            0x180F837AB,
            sp.CONTINUE_WITH_LEA_VA,
            0x180F82935,
            0x180F9FD1E,
            0x180EE8A2E,
            0x180F9EB10,
        ):
            with self.subTest(va=hex(va)):
                pe = verified_baseline(ORIGINAL)
                off = pe.offset(va)
                pe.data[off] ^= 0xFF
                with self.assertRaises(ValueError):
                    sp.startup_blocks(pe)

    def test_pe_pdata_aslr_and_zero_calls(self):
        pe = pefile.PE(data=PATCHED_BYTES)
        size = pe.OPTIONAL_HEADER.SizeOfImage
        pdata = [
            (e.struct.BeginAddress, e.struct.EndAddress, e.struct.UnwindData) for e in pe.DIRECTORY_ENTRY_EXCEPTION
        ]
        self.assertEqual(pdata, sorted(pdata))
        self.assertEqual(len(REPORT["startup"]), 10)
        # Ensure comment_ui report stayed strictly separate from startup blocks
        self.assertEqual(len(REPORT["comment_ui"]), 9)
        self.assertEqual(STATE_VA % 16, 0)

        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        allowed_mem_targets = {
            STATE_VA,
            sp.INITIAL_HELPER_INIT_FLAG,
            sp.EXTENDED_SPLASH_EETYPE,
        }
        for delta in (0, 0x41410000):
            for block in REPORT["startup"]:
                va = int(block["block_va"], 16)
                code = bytes.fromhex(block["stub_bytes"])
                for ins in md.disasm(code, va + delta):
                    self.assertNotEqual(ins.mnemonic, "call", f"Forbidden call in .ncmc: {block['name']}")
                    for op in ins.operands:
                        if op.type == CS_OP_MEM and op.mem.base == X86_REG_RIP:
                            target = ins.address + ins.size + op.mem.disp - delta
                            self.assertIn(
                                target, allowed_mem_targets, f"Unexpected RIP-rel target {target:#x} in {block['name']}"
                            )
                        elif op.type == CS_OP_MEM and not op.mem.base and not op.mem.index:
                            self.fail(f"Absolute memory operand in {block['name']}: {ins.mnemonic} {ins.op_str}")
                        elif ins.group(1) and op.type == CS_OP_IMM:
                            self.assertTrue(
                                BASE + delta <= op.imm < BASE + delta + size,
                                f"Branch target out of image: {ins.mnemonic} {ins.op_str}",
                            )

    def test_win64_rtl_virtual_unwind_on_all_startup_blocks(self):
        pe = PE(PATCHED_BYTES)
        size = pe.u32(pe.opt + 56)
        image = ct.create_string_buffer(size)
        base = ct.addressof(image)
        for s in pe.sections:
            ct.memmove(base + s["rva"], PATCHED_BYTES[s["raw"] : s["raw"] + s["rawsize"]], s["rawsize"])

        exc = pe.opt + 112 + 3 * 8
        pdata_rva, pdata_sz = pe.u32(exc), pe.u32(exc + 4)
        table = ct.string_at(base + pdata_rva, pdata_sz)
        rows = list(struct.iter_unpack("<III", table))

        def lookup_entry(rva):
            for idx, (b, e, _) in enumerate(rows):
                if b <= rva < e:
                    return base + pdata_rva + 12 * idx
            raise AssertionError(f"No .pdata entry for RVA {rva:#x}")

        ntdll = ct.WinDLL("ntdll")
        unwind = ntdll.RtlVirtualUnwind
        unwind.argtypes = [
            ct.c_ulong,
            ct.c_uint64,
            ct.c_uint64,
            ct.c_void_p,
            ct.c_void_p,
            ct.POINTER(ct.c_void_p),
            ct.POINTER(ct.c_uint64),
            ct.c_void_p,
        ]
        unwind.restype = ct.c_void_p

        def check_unwind(rva, stack_layout, regs, expect_regs, expect_rip, expect_rsp):
            raw_ctx = ct.create_string_buffer(0x600)
            ctx = (ct.addressof(raw_ctx) + 15) & ~15
            ct.c_uint32.from_address(ctx + 0x30).value = 0x100003  # CONTEXT_AMD64 | CONTROL | INTEGER
            reg_offsets = {
                "rbx": 0x90,
                "rsp": 0x98,
                "rbp": 0xA0,
                "rsi": 0xA8,
                "rdi": 0xB0,
                "r12": 0xD8,
                "r14": 0xE8,
                "r15": 0xF0,
                "rip": 0xF8,
            }
            for k, v in regs.items():
                ct.c_uint64.from_address(ctx + reg_offsets[k]).value = v
            ct.c_uint64.from_address(ctx + reg_offsets["rip"]).value = base + rva
            est = ct.c_uint64()
            hd = ct.c_void_p()
            unwind(0, base, base + rva, lookup_entry(rva), ctx, ct.byref(hd), ct.byref(est), None)
            self.assertEqual(
                ct.c_uint64.from_address(ctx + reg_offsets["rip"]).value, expect_rip, f"RIP mismatch at {rva:#x}"
            )
            self.assertEqual(
                ct.c_uint64.from_address(ctx + reg_offsets["rsp"]).value, expect_rsp, f"RSP mismatch at {rva:#x}"
            )
            for k, v in expect_regs.items():
                self.assertEqual(ct.c_uint64.from_address(ctx + reg_offsets[k]).value, v, f"{k} mismatch at {rva:#x}")

        md = Cs(CS_ARCH_X86, CS_MODE_64)
        stack = ct.create_string_buffer(0x1000)
        entry = ((ct.addressof(stack) + 0x500) & ~15) + 8
        sentinel = base + 0x2000
        ct.c_uint64.from_address(entry).value = sentinel

        # 1. App_OnLeavingBackground tail-call epilogue (push rbx; sub rsp, 0x30)
        blk = next(b for b in REPORT["startup"] if int(b["site_va"], 16) == 0x180F3B74A)
        rva = int(blk["block_va"], 16) - BASE
        insns = list(md.disasm(bytes.fromhex(blk["stub_bytes"]), rva))
        ct.c_uint64.from_address(entry - 8).value = 0x11112222
        ep = next(i for i, ins in enumerate(insns) if ins.mnemonic == "add")
        for pc, sp_val, rbx_val in [
            (insns[0].address, entry - 0x38, 0xAAA),
            (insns[ep].address, entry - 0x38, 0xAAA),
            (insns[ep + 1].address, entry - 8, 0xAAA),
            (insns[ep + 2].address, entry, 0x11112222),
        ]:
            check_unwind(pc, None, {"rsp": sp_val, "rbx": rbx_val}, {"rbx": 0x11112222}, sentinel, entry + 8)

        # 2. Pure-leaf ContinueWithWrapper (referenced by lea r8 at 0x180F828E2) + untouched 0x180F82920
        blk = next(b for b in REPORT["startup"] if int(b["site_va"], 16) == sp.CONTINUE_WITH_LEA_VA)
        rva = int(blk["block_va"], 16) - BASE
        insns = list(md.disasm(bytes.fromhex(blk["stub_bytes"]), rva))
        ct.c_uint64.from_address(entry - 8).value = 0x33334444
        # Verify 0x180F828E2 encodes lea r8, [ContinueWithWrapper]
        lea_off = pe.offset(sp.CONTINUE_WITH_LEA_VA)
        self.assertEqual(PATCHED_BYTES[lea_off : lea_off + 3], b"\x4c\x8d\x05")
        lea_disp = struct.unpack_from("<i", PATCHED_BYTES, lea_off + 3)[0]
        self.assertEqual(sp.CONTINUE_WITH_LEA_VA + 7 + lea_disp, int(blk["block_va"], 16))
        # Every SINGLE instruction of ContinueWithWrapper unwinds identically as a pure leaf!
        for ins in insns:
            check_unwind(ins.address, None, {"rsp": entry, "rbx": 0x33334444}, {"rbx": 0x33334444}, sentinel, entry + 8)
        # Original ExtendedSplash_ContinueWith (0x180F82920) prologue stays completely untouched
        orig_off = pe.offset(sp.EXTENDED_SPLASH_CONTINUE_WITH)
        self.assertEqual(PATCHED_BYTES[orig_off : orig_off + 5], bytes.fromhex("534883ec20"))

        # 3. ExtendedSplash_ContinueWith epilogue (both jmp and ret exits)
        blk = next(b for b in REPORT["startup"] if int(b["site_va"], 16) == 0x180F82935)
        rva = int(blk["block_va"], 16) - BASE
        insns = list(md.disasm(bytes.fromhex(blk["stub_bytes"]), rva))
        add_indices = [i for i, ins in enumerate(insns) if ins.mnemonic == "add"]
        self.assertEqual(len(add_indices), 2)
        check_unwind(
            insns[0].address, None, {"rsp": entry - 0x28, "rbx": 0x999}, {"rbx": 0x33334444}, sentinel, entry + 8
        )
        for ep in add_indices:
            for pc, sp_val, rbx_val in [
                (insns[ep].address, entry - 0x28, 0x999),
                (insns[ep + 1].address, entry - 8, 0x999),
                (insns[ep + 2].address, entry, 0x33334444),
            ]:
                check_unwind(pc, None, {"rsp": sp_val, "rbx": rbx_val}, {"rbx": 0x33334444}, sentinel, entry + 8)

        # 4. SendInitMsg2_UI epilogue (push rbx; push rdi; sub rsp, 0x28)
        blk = next(b for b in REPORT["startup"] if int(b["site_va"], 16) == 0x180F9FD1E)
        rva = int(blk["block_va"], 16) - BASE
        insns = list(md.disasm(bytes.fromhex(blk["stub_bytes"]), rva))
        ct.c_uint64.from_address(entry - 8).value = 0x55556666  # rbx
        ct.c_uint64.from_address(entry - 16).value = 0x77778888  # rdi
        ep = next(i for i, ins in enumerate(insns) if ins.mnemonic == "add")
        for pc, sp_val, rdi_val, rbx_val in [
            (insns[0].address, entry - 0x38, 0xAAA, 0xBBB),
            (insns[ep].address, entry - 0x38, 0xAAA, 0xBBB),
            (insns[ep + 1].address, entry - 0x10, 0xAAA, 0xBBB),
            (insns[ep + 2].address, entry - 0x08, 0x77778888, 0xBBB),
            (insns[ep + 3].address, entry, 0x77778888, 0x55556666),
        ]:
            check_unwind(
                pc,
                None,
                {"rsp": sp_val, "rdi": rdi_val, "rbx": rbx_val},
                {"rdi": 0x77778888, "rbx": 0x55556666},
                sentinel,
                entry + 8,
            )

        # 5. SideBar_ctor epilogue (push rbx; push rsi; push rdi; sub rsp, 0x20)
        blk = next(b for b in REPORT["startup"] if int(b["site_va"], 16) == 0x180EE8A2E)
        rva = int(blk["block_va"], 16) - BASE
        insns = list(md.disasm(bytes.fromhex(blk["stub_bytes"]), rva))
        ct.c_uint64.from_address(entry - 8).value = 0x10101010  # rbx
        ct.c_uint64.from_address(entry - 16).value = 0x20202020  # rsi
        ct.c_uint64.from_address(entry - 24).value = 0x30303030  # rdi
        add_indices = [i for i, ins in enumerate(insns) if ins.mnemonic == "add"]
        self.assertEqual(len(add_indices), 2)
        check_unwind(
            insns[0].address,
            None,
            {"rsp": entry - 0x38, "rdi": 1, "rsi": 2, "rbx": 3},
            {"rdi": 0x30303030, "rsi": 0x20202020, "rbx": 0x10101010},
            sentinel,
            entry + 8,
        )
        for ep in add_indices:
            for pc, sp_val, rdi_v, rsi_v, rbx_v in [
                (insns[ep].address, entry - 0x38, 1, 2, 3),
                (insns[ep + 1].address, entry - 0x18, 1, 2, 3),
                (insns[ep + 2].address, entry - 0x10, 0x30303030, 2, 3),
                (insns[ep + 3].address, entry - 0x08, 0x30303030, 0x20202020, 3),
                (insns[ep + 4].address, entry, 0x30303030, 0x20202020, 0x10101010),
            ]:
                check_unwind(
                    pc,
                    None,
                    {"rsp": sp_val, "rdi": rdi_v, "rsi": rsi_v, "rbx": rbx_v},
                    {"rdi": 0x30303030, "rsi": 0x20202020, "rbx": 0x10101010},
                    sentinel,
                    entry + 8,
                )

        # 6. Remaining chained body blocks (CreateRootFrame Sites A/B, MoveNext claim/success, CatchFunclet)
        #    App_CreateRootFrame: push rbx,rsi,rdi,r12,r14,r15; sub rsp, 0x28 -> frame = 0x58
        for site in (0x180F3B810, 0x180F3B8C4):
            blk = next(b for b in REPORT["startup"] if int(b["site_va"], 16) == site)
            rva = int(blk["block_va"], 16) - BASE
            ct.c_uint64.from_address(entry - 8).value = 0xA1
            ct.c_uint64.from_address(entry - 16).value = 0xA2
            ct.c_uint64.from_address(entry - 24).value = 0xA3
            ct.c_uint64.from_address(entry - 32).value = 0xA4
            ct.c_uint64.from_address(entry - 40).value = 0xA5
            ct.c_uint64.from_address(entry - 48).value = 0xA6
            check_unwind(
                rva,
                None,
                {"rsp": entry - 0x58, "rbx": 1, "rsi": 2, "rdi": 3, "r12": 4, "r14": 5, "r15": 6},
                {"rbx": 0xA1, "rsi": 0xA2, "rdi": 0xA3, "r12": 0xA4, "r14": 0xA5, "r15": 0xA6},
                sentinel,
                entry + 8,
            )

        #    InitialHelper_InitializeAsync_MoveNext: push rbp,rbx,rdi; sub rsp, 0x40; lea rbp,[rsp+0x20]
        for site in (0x180F836E8, 0x180F83779):
            blk = next(b for b in REPORT["startup"] if int(b["site_va"], 16) == site)
            rva = int(blk["block_va"], 16) - BASE
            ct.c_uint64.from_address(entry - 8).value = 0xB1  # rbp
            ct.c_uint64.from_address(entry - 16).value = 0xB2  # rbx
            ct.c_uint64.from_address(entry - 24).value = 0xB3  # rdi
            check_unwind(
                rva,
                None,
                {"rsp": entry - 0x58, "rbp": entry - 0x38, "rbx": 1, "rdi": 2},
                {"rbp": 0xB1, "rbx": 0xB2, "rdi": 0xB3},
                sentinel,
                entry + 8,
            )

        #    InitAsync_MoveNext_CatchFunclet: sub rsp, 0x28
        blk = next(b for b in REPORT["startup"] if int(b["site_va"], 16) == 0x180F837AB)
        rva = int(blk["block_va"], 16) - BASE
        check_unwind(rva, None, {"rsp": entry - 0x28}, {}, sentinel, entry + 8)


class StartupPatchEmulationTests(unittest.TestCase):
    def test_on_leaving_background_tail_calls_on_launched(self):
        emu = Emu()
        app_obj = DATA + 0x1000
        emu.set_u8(app_obj + 0x58, 1)
        entry_rsp = STACK_TOP - 8
        emu.set_u64(entry_rsp, END)
        emu.set_u64(entry_rsp - 8, 0xDEADBEEF)
        emu.uc.reg_write(UC_X86_REG_RSP, entry_rsp - 0x38)
        emu.uc.reg_write(UC_X86_REG_RBX, app_obj)
        emu.uc.reg_write(UC_X86_REG_RDX, 0x9999)
        dst = emu.run(0x180F3B74A, [sp.APP_ON_LAUNCHED])
        self.assertEqual(dst, sp.APP_ON_LAUNCHED)
        self.assertEqual(emu.u8(app_obj + 0x58), 0)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RCX), app_obj)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RDX), 0)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0xDEADBEEF)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp)

    def test_create_root_frame_null_args_routing(self):
        closure = DATA + 0x2000
        # Case 1: args == null, init_completed == 0 -> route to ExtendedSplash(null, null)
        emu = Emu()
        emu.set_u64(closure + 8, 0)
        emu.uc.reg_write(UC_X86_REG_R15, closure)
        emu.uc.reg_write(UC_X86_REG_RBX, 0xCAFE)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        dst = emu.run(0x180F3B810, [0x180F3B819, 0x180F3B837, 0x180F3B86E])
        self.assertEqual(dst, 0x180F3B837)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0)
        self.assertEqual(emu.state(sp.OFF_LEAVING_BG_SPLASH_COUNT), 1)

        # Case 2: args == null, init_completed == 1 -> skip Splash (0x180F3B86E)
        emu = Emu()
        emu.set_u64(closure + 8, 0)
        emu.set_state(sp.OFF_INIT_COMPLETED, 1)
        emu.uc.reg_write(UC_X86_REG_R15, closure)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        dst = emu.run(0x180F3B810, [0x180F3B819, 0x180F3B837, 0x180F3B86E])
        self.assertEqual(dst, 0x180F3B86E)
        self.assertEqual(emu.state(sp.OFF_LEAVING_BG_SPLASH_COUNT), 0)

        # Case 3: args != null -> normal splash path (0x180F3B819)
        emu = Emu()
        emu.set_u64(closure + 8, DATA + 0x2400)
        emu.uc.reg_write(UC_X86_REG_R15, closure)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        dst = emu.run(0x180F3B810, [0x180F3B819, 0x180F3B837, 0x180F3B86E])
        self.assertEqual(dst, 0x180F3B819)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RCX), DATA + 0x2400)

    def test_create_root_frame_stuck_frame_recovery(self):
        stops = [0x180F3B810, 0x180F3B8C9, 0x180F3B8E7, 0x180F3B91B]
        splash_obj = DATA + 0x3000
        main_obj = DATA + 0x3400

        # Case 1: stuck MainPage while init_completed == 0 & init_in_progress == 0 -> recover!
        emu = Emu()
        emu.set_u64(main_obj, 0x180099990)
        emu.set_u32(sp.INITIAL_HELPER_INIT_FLAG, 1)
        emu.set_state(sp.OFF_INIT_RETRIES, 8)
        emu.uc.reg_write(UC_X86_REG_RAX, main_obj)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        dst = emu.run(0x180F3B8C4, stops)
        self.assertEqual(dst, 0x180F3B810)
        self.assertEqual(emu.u32(sp.INITIAL_HELPER_INIT_FLAG), 0)
        self.assertEqual(emu.state(sp.OFF_INIT_RETRIES), 0)
        self.assertEqual(emu.state(sp.OFF_EXISTING_FRAME_RECOVER_COUNT), 1)

        # Case 2: empty frame (rax == 0) while init_completed == 0 -> recover to ExtendedSplash!
        emu = Emu()
        emu.uc.reg_write(UC_X86_REG_RAX, 0)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        dst = emu.run(0x180F3B8C4, stops)
        self.assertEqual(dst, 0x180F3B810)
        self.assertEqual(emu.state(sp.OFF_EXISTING_FRAME_RECOVER_COUNT), 1)

        # Case 3: already displaying ExtendedSplash -> Activate only (no loop!)
        emu = Emu()
        emu.set_u64(splash_obj, sp.EXTENDED_SPLASH_EETYPE)
        emu.uc.reg_write(UC_X86_REG_RAX, splash_obj)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        dst = emu.run(0x180F3B8C4, stops)
        self.assertEqual(dst, 0x180F3B91B)
        self.assertEqual(emu.state(sp.OFF_EXISTING_FRAME_RECOVER_COUNT), 0)

        # Case 4: init_in_progress == 1 -> do NOT reset _initFlag, just Activate!
        emu = Emu()
        emu.set_u64(main_obj, 0x180099990)
        emu.set_u32(sp.INITIAL_HELPER_INIT_FLAG, 1)
        emu.set_state(sp.OFF_INIT_IN_PROGRESS, 1)
        emu.uc.reg_write(UC_X86_REG_RAX, main_obj)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        dst = emu.run(0x180F3B8C4, stops)
        self.assertEqual(dst, 0x180F3B91B)
        self.assertEqual(emu.u32(sp.INITIAL_HELPER_INIT_FLAG), 1)
        self.assertEqual(emu.state(sp.OFF_EXISTING_FRAME_RECOVER_COUNT), 0)

        # Case 5: init_completed == 1 -> exact original behavior (non-null -> 0x180F3B8E7, null -> 0x180F3B8C9)
        for rax_val, expected in [(main_obj, 0x180F3B8E7), (0, 0x180F3B8C9)]:
            emu = Emu()
            emu.set_state(sp.OFF_INIT_COMPLETED, 1)
            emu.uc.reg_write(UC_X86_REG_RAX, rax_val)
            emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
            self.assertEqual(emu.run(0x180F3B8C4, stops), expected)

    def test_initialize_async_claim_catch_retry_and_success(self):
        emu = Emu()
        # 1. Atomic claim 0 -> 1
        emu.uc.reg_write(UC_X86_REG_RAX, sp.INITIAL_HELPER_INIT_FLAG)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        dst = emu.run(0x180F836E8, [0x180F836FF, 0x180F8377F])
        self.assertEqual(dst, 0x180F836FF)
        self.assertEqual(emu.u32(sp.INITIAL_HELPER_INIT_FLAG), 1)
        self.assertEqual(emu.state(sp.OFF_INIT_IN_PROGRESS), 1)

        # 2. Overlapping second claim sees 1 -> skips without incrementing to 2
        emu.uc.reg_write(UC_X86_REG_RAX, sp.INITIAL_HELPER_INIT_FLAG)
        dst = emu.run(0x180F836E8, [0x180F836FF, 0x180F8377F])
        self.assertEqual(dst, 0x180F8377F)
        self.assertEqual(emu.u32(sp.INITIAL_HELPER_INIT_FLAG), 1)
        self.assertEqual(emu.state(sp.OFF_INIT_IN_PROGRESS), 1)

        # 3. Catch funclet runs on exception -> clears _initFlag & init_in_progress, preserves rcx & rdx
        sm = DATA + 0x4000
        exc = DATA + 0x4400
        emu.set_u32(sm, 0)
        emu.uc.reg_write(UC_X86_REG_RCX, sm)
        emu.uc.reg_write(UC_X86_REG_RDX, exc)
        dst = emu.run(0x180F837AB, [0x180F837B1])
        self.assertEqual(dst, 0x180F837B1)
        self.assertEqual(emu.u32(sm), 0xFFFFFFFE)
        self.assertEqual(emu.u32(sp.INITIAL_HELPER_INIT_FLAG), 0)
        self.assertEqual(emu.state(sp.OFF_INIT_IN_PROGRESS), 0)
        self.assertEqual(emu.state(sp.OFF_INIT_FAULT_COUNT), 1)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RCX), sm)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RDX), exc)

        # 4. Retry claim now succeeds again!
        emu.uc.reg_write(UC_X86_REG_RAX, sp.INITIAL_HELPER_INIT_FLAG)
        dst = emu.run(0x180F836E8, [0x180F836FF, 0x180F8377F])
        self.assertEqual(dst, 0x180F836FF)
        self.assertEqual(emu.u32(sp.INITIAL_HELPER_INIT_FLAG), 1)
        self.assertEqual(emu.state(sp.OFF_INIT_IN_PROGRESS), 1)

        # 5. Success site marks init_completed = 1, clears init_in_progress = 0, defers InitializeDelay
        dst = emu.run(0x180F83779, [0x180F8377E, sp.INITIAL_HELPER_INIT_DELAY])
        self.assertEqual(dst, 0x180F8377E)
        self.assertEqual(emu.state(sp.OFF_INIT_COMPLETED), 1)
        self.assertEqual(emu.state(sp.OFF_INIT_IN_PROGRESS), 0)

    def test_continue_with_retry_overlap_exhaustion_and_deferred_delay(self):
        wrapper_va = int(
            next(b for b in REPORT["startup"] if int(b["site_va"], 16) == sp.CONTINUE_WITH_LEA_VA)["block_va"],
            16,
        )
        splash = DATA + 0x5000
        task = DATA + 0x5400
        entry_rsp = STACK_TOP - 8

        # 1. Overlapping completion while active init is running -> returns immediately without retry or nav
        emu = Emu()
        emu.set_state(sp.OFF_INIT_IN_PROGRESS, 1)
        emu.set_u32(sp.INITIAL_HELPER_INIT_FLAG, 1)
        emu.set_u64(entry_rsp, END)
        emu.uc.reg_write(UC_X86_REG_RSP, entry_rsp)
        emu.uc.reg_write(UC_X86_REG_RCX, splash)
        emu.uc.reg_write(UC_X86_REG_RDX, task)
        emu.uc.reg_write(UC_X86_REG_RBX, 0x5555)
        dst = emu.run(wrapper_va, [END, sp.EXTENDED_SPLASH_LOADED, sp.EXTENDED_SPLASH_CONTINUE_WITH])
        self.assertEqual(dst, END)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp + 8)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0x5555)
        self.assertEqual(emu.u32(sp.INITIAL_HELPER_INIT_FLAG), 1)
        self.assertEqual(emu.state(sp.OFF_INIT_RETRIES), 0)

        # 2. Faulted completions retry up to MAX_INIT_RETRIES via ExtendedSplash_Loaded(splash)
        emu = Emu()
        for attempt in range(1, sp.MAX_INIT_RETRIES + 1):
            emu.set_u32(sp.INITIAL_HELPER_INIT_FLAG, 1)
            emu.set_u64(entry_rsp, END)
            emu.uc.reg_write(UC_X86_REG_RSP, entry_rsp)
            emu.uc.reg_write(UC_X86_REG_RCX, splash)
            emu.uc.reg_write(UC_X86_REG_RDX, task)
            emu.uc.reg_write(UC_X86_REG_RBX, 0x7777)
            dst = emu.run(wrapper_va, [END, sp.EXTENDED_SPLASH_LOADED, sp.EXTENDED_SPLASH_CONTINUE_WITH])
            self.assertEqual(dst, sp.EXTENDED_SPLASH_LOADED)
            self.assertEqual(emu.uc.reg_read(UC_X86_REG_RCX), splash)
            self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp)
            self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0x7777)
            self.assertEqual(emu.u32(sp.INITIAL_HELPER_INIT_FLAG), 0)
            self.assertEqual(emu.state(sp.OFF_INIT_RETRIES), attempt)

        # 3. Retry budget exhausted -> tail-jumps to original ExtendedSplash_ContinueWith (0x180F82920),
        #    and epilogue does NOT start InitializeDelay while init_completed == 0!
        emu.set_u64(entry_rsp, END)
        emu.uc.reg_write(UC_X86_REG_RSP, entry_rsp)
        emu.uc.reg_write(UC_X86_REG_RCX, splash)
        emu.uc.reg_write(UC_X86_REG_RBX, 0x7777)
        dst = emu.run(wrapper_va, [sp.EXTENDED_SPLASH_CONTINUE_WITH])
        self.assertEqual(dst, sp.EXTENDED_SPLASH_CONTINUE_WITH)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RCX), splash)
        # Run original prologue through 0x180F82925, then jump to epilogue 0x180F82935
        self.assertEqual(emu.run(sp.EXTENDED_SPLASH_CONTINUE_WITH, [0x180F82925]), 0x180F82925)
        dst = emu.run(0x180F82935, [END, sp.INITIAL_HELPER_INIT_DELAY])
        self.assertEqual(dst, END)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp + 8)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0x7777)
        self.assertEqual(emu.state(sp.OFF_DELAY_STARTED), 0)

        # 4. Success path -> tail-jumps to 0x180F82920, then epilogue tail-calls InitializeDelay ONCE!
        emu = Emu()
        emu.set_state(sp.OFF_INIT_COMPLETED, 1)
        emu.set_u64(entry_rsp, END)
        emu.uc.reg_write(UC_X86_REG_RSP, entry_rsp)
        emu.uc.reg_write(UC_X86_REG_RCX, splash)
        emu.uc.reg_write(UC_X86_REG_RBX, 0x8888)
        dst = emu.run(wrapper_va, [sp.EXTENDED_SPLASH_CONTINUE_WITH])
        self.assertEqual(dst, sp.EXTENDED_SPLASH_CONTINUE_WITH)
        self.assertEqual(emu.run(sp.EXTENDED_SPLASH_CONTINUE_WITH, [0x180F82925]), 0x180F82925)
        dst = emu.run(0x180F82935, [END, sp.INITIAL_HELPER_INIT_DELAY])
        self.assertEqual(dst, sp.INITIAL_HELPER_INIT_DELAY)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0x8888)
        self.assertEqual(emu.state(sp.OFF_DELAY_STARTED), 1)

        # Second invocation of epilogue does NOT call InitializeDelay again
        emu.uc.reg_write(UC_X86_REG_RSP, entry_rsp - 0x28)
        emu.uc.reg_write(UC_X86_REG_RBX, 0x1234)
        dst = emu.run(0x180F82935, [END, sp.INITIAL_HELPER_INIT_DELAY])
        self.assertEqual(dst, END)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp + 8)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0x8888)

    def test_send_init_msg2_and_sidebar_replay(self):
        emu = Emu()
        entry_rsp = STACK_TOP - 8
        sidebar_this = DATA + 0x6000

        # 1. SideBar constructed BEFORE SendInitMsg2_UI -> returns cleanly without replay
        emu.set_u64(entry_rsp, END)
        emu.set_u64(entry_rsp - 8, 0x111)
        emu.set_u64(entry_rsp - 16, 0x222)
        emu.set_u64(entry_rsp - 24, 0x333)
        emu.uc.reg_write(UC_X86_REG_RSP, entry_rsp - 0x38)
        emu.uc.reg_write(UC_X86_REG_RDI, sidebar_this)
        dst = emu.run(0x180EE8A2E, [END, sp.SIDEBAR_INIT_MSG2_UI_ACTION])
        self.assertEqual(dst, END)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp + 8)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RDI), 0x333)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSI), 0x222)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0x111)
        self.assertEqual(emu.state(sp.OFF_SIDEBAR_REPLAY_COUNT), 0)

        # 2. SendInitMsg2_UI epilogue sets init_msg2_sent = 1 and restores rdi/rbx/rsp
        emu.set_u64(entry_rsp, END)
        emu.set_u64(entry_rsp - 8, 0x444)
        emu.set_u64(entry_rsp - 16, 0x555)
        emu.uc.reg_write(UC_X86_REG_RSP, entry_rsp - 0x38)
        dst = emu.run(0x180F9FD1E, [END])
        self.assertEqual(dst, END)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp + 8)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0x444)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RDI), 0x555)
        self.assertEqual(emu.state(sp.OFF_INIT_MSG2_SENT), 1)

        # 3. SideBar constructed AFTER SendInitMsg2_UI -> tail-calls SideBar_InitMsg2_UI_Action(this)!
        emu.set_u64(entry_rsp, END)
        emu.set_u64(entry_rsp - 8, 0x111)
        emu.set_u64(entry_rsp - 16, 0x222)
        emu.set_u64(entry_rsp - 24, 0x333)
        emu.uc.reg_write(UC_X86_REG_RSP, entry_rsp - 0x38)
        emu.uc.reg_write(UC_X86_REG_RDI, sidebar_this)
        dst = emu.run(0x180EE8A2E, [END, sp.SIDEBAR_INIT_MSG2_UI_ACTION])
        self.assertEqual(dst, sp.SIDEBAR_INIT_MSG2_UI_ACTION)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RCX), sidebar_this)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSP), entry_rsp)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RDI), 0x333)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RSI), 0x222)
        self.assertEqual(emu.uc.reg_read(UC_X86_REG_RBX), 0x111)
        self.assertEqual(emu.state(sp.OFF_SIDEBAR_REPLAY_COUNT), 1)

    def test_playback_service_init_wait_nopped(self):
        off = PATCHED_PE.offset(sp.PLAYBACK_WAIT_VA)
        self.assertEqual(PATCHED_BYTES[off : off + 12], b"\x90" * 12)
        # Execute across 0x180F9EB10..0x180F9EB23 with rax == 0 (would have crashed with NRE before!)
        emu = Emu()
        svc = DATA + 0x7000
        emu.uc.reg_write(UC_X86_REG_RAX, 0)
        emu.uc.reg_write(UC_X86_REG_RDI, svc)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        dst = emu.run(sp.PLAYBACK_WAIT_VA, [0x180F9EB23])
        self.assertEqual(dst, 0x180F9EB23)
        self.assertEqual(emu.u8(svc + 0x90), 1)

    def test_reduce_memory_usage_keeps_window_content(self):
        off = PATCHED_PE.offset(sp.REDUCE_MEM_VA)
        self.assertEqual(PATCHED_BYTES[off : off + 6], sp.REDUCE_MEM_AFTER)
        emu = Emu()
        app_this = DATA + 0x7200
        emu.set_u8(app_this + 0x58, 1)  # _isInBackgroundMode == true
        emu.uc.reg_write(UC_X86_REG_RCX, app_this)
        emu.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 0x40)
        # Must jump directly to GC.Collect at 0x180F3B4B8 without touching Window.Current.Content
        dst = emu.run(0x180F3B420, [0x180F3B4B8, 0x180F3B42F])
        self.assertEqual(dst, 0x180F3B4B8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
