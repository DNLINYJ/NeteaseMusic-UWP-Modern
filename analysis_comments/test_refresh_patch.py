"""Exercise the patched UWP instructions with two resources and grouped rows."""

import struct
import sys
import unittest
from pathlib import Path

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8,
    UC_X86_REG_R13,
    UC_X86_REG_R15,
    UC_X86_REG_RBP,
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
import refresh_patch as patch

from native_hook import add_dispatch_import
from patchlib import verified_baseline

BASE = 0x180000000
DATA = 0x3000000
VM, ARGS, STATE, CLOSURE, OUTER, GL, GA, GROUP, LIST, ARR, ROW1, ROW2, RESULT, MODEL, THR = (
    DATA + n * 0x400 for n in range(15)
)
SP = DATA + 0x13000
END = DATA + 0x15000
RID = 0x100123456
CID = 0x312345678
ORIGINAL = (ROOT / "baseline-x64/NeteaseMusic.dll").read_bytes()
PE = verified_baseline(ORIGINAL)
blocks = patch.like_thread_blocks(PE) + patch.refresh_blocks(PE)
patch.patch_refresh_call(PE)
add_dispatch_import(PE, include_filter=True, comment_ui_blocks=blocks)


class Run:
    def __init__(self, patched=True):
        self.u = Uc(UC_ARCH_X86, UC_MODE_64)
        pe = pefile.PE(data=bytes(PE.data) if patched else ORIGINAL, fast_load=True)
        self.u.mem_map(BASE, (pe.OPTIONAL_HEADER.SizeOfImage + 4095) & ~4095)
        for s in pe.sections:
            if s.Name.startswith((b".text", b".ncmc")):
                self.u.mem_write(BASE + s.VirtualAddress, s.get_data())
        self.u.mem_map(DATA, 0x16000)
        self.u.mem_write(END, b"\xc3")
        self.log = []
        self.stop = set()
        self.u.hook_add(UC_HOOK_CODE, self.hook)
        self.q(VM + 0x80, ARGS)
        self.q(VM + 0x58, OUTER)
        self.b(VM + 0x50, 1)
        self.b(VM + 185, 1)
        self.d(VM + 84, 99)
        self.b(VM + 0x63, 0)
        self.d(ARGS + 24, 1)
        self.q(ARGS + 32, RID)
        self.q(ARGS + 16, THR)
        self.d(THR + 8, 11)
        self.q(STATE + 0x38, CLOSURE)
        self.q(STATE + 0x18, ROW1)
        self.q(CLOSURE, patch.CLOSURE)
        self.b(CLOSURE + 16, 1)
        self.q(CLOSURE + 24, VM)
        self.q(CLOSURE + 8, RESULT)
        self.q(RESULT + 0x30, MODEL)
        self.q(OUTER + 8, GL)
        self.q(GL, patch.GROUP_LIST)
        self.q(GL + 8, GA)
        self.d(GL + 16, 1)
        self.q(GA, patch.GROUP_ARRAY)
        self.q(GA + 8, 1)
        self.q(GA + 16, GROUP)
        self.q(GROUP, patch.GROUP)
        self.q(GROUP + 8, LIST)
        self.q(LIST, patch.ROW_LIST)
        self.q(LIST + 8, ARR)
        self.d(LIST + 16, 2)
        self.q(ARR, patch.ROW_ARRAY)
        self.q(ARR + 8, 2)
        self.q(ARR + 16, ROW1)
        self.q(ARR + 24, ROW2)
        for row in [ROW1, ROW2]:
            self.q(row, patch.ROW)
            self.q(row + 0x78, THR)
            self.d(row + 40, 1)
            self.q(row + 128, RID)
            self.q(row + 32, CID)

    def b(self, a, v):
        self.u.mem_write(a, bytes([v]))

    def d(self, a, v):
        self.u.mem_write(a, struct.pack("<I", v))

    def q(self, a, v):
        self.u.mem_write(a, struct.pack("<Q", v))

    def number(self, a, n=8):
        return int.from_bytes(self.u.mem_read(a, n), "little")

    def reg(self, k):
        return self.u.reg_read(k)

    def set(self, k, v):
        self.u.reg_write(k, v)

    def return_from(self):
        rsp = self.reg(UC_X86_REG_RSP)
        ret = self.number(rsp)
        self.set(UC_X86_REG_RSP, rsp + 8)
        self.set(UC_X86_REG_RIP, ret)
        return ret

    def hook(self, uc, addr, size, data):
        if addr in self.stop:
            self.stopped = addr
            uc.emu_stop()
            return
        if addr == 0x1812141A0:
            self.b(self.reg(UC_X86_REG_RCX) + 185, self.reg(UC_X86_REG_RDX) & 255)
            self.return_from()
        if addr == patch.CLEAR:
            vm = self.reg(UC_X86_REG_RCX)
            flag = self.reg(UC_X86_REG_RDX) & 255
            self.d(GL + 16, 0)
            if flag:
                self.b(vm + 80, 0)
                self.d(vm + 84, 0)
            self.log.append(("clear", flag, self.return_from()))
        if addr == patch.APPLY:
            self.log.append(("apply", self.reg(UC_X86_REG_R8) & 255, self.return_from()))
            self.d(GL + 16, 1)
        if addr == 0x180E45620:
            self.log.append(("notify", self.reg(UC_X86_REG_RDX), self.return_from()))

    def run(self, addr, stop):
        self.stop = set(stop)
        self.stopped = None
        self.u.emu_start(addr, END + 4, count=20000)
        if self.stopped not in stop:
            raise AssertionError(("no stop", self.stopped, self.reg(UC_X86_REG_RIP)))

    def begin(self):
        self.set(UC_X86_REG_R13, VM)
        self.set(UC_X86_REG_R15, STATE)
        self.set(UC_X86_REG_RSP, SP)
        self.run(0x18129907F, [0x1812990BA])

    def apply(self):
        self.set(UC_X86_REG_RCX, CLOSURE)
        self.set(UC_X86_REG_RBX, 0x123456)
        self.q(SP, END)
        self.set(UC_X86_REG_RSP, SP)
        self.run(0x181213980, [END])
        if self.reg(UC_X86_REG_RSP) != SP + 8 or self.reg(UC_X86_REG_RBX) != 0x123456:
            raise AssertionError("broken callback frame")

    def cursor(self, alt):
        self.set(UC_X86_REG_R13, VM)
        self.set(UC_X86_REG_R15, STATE)
        self.set(UC_X86_REG_RBP, SP - 512)
        out = SP - 512 + (0x70 if alt else 0xA0)
        self.u.mem_write(out, b"\x44" * 16)
        site, continuation = (0x181299143, 0x18129914F) if alt else (0x1812992A1, 0x1812992B0)
        self.run(site, [continuation, 0x181299FC0])
        return self.stopped, bytes(self.u.mem_read(out, 16))


class CommentsTests(unittest.TestCase):
    def test_failed_refresh_retains_old_rows_count_and_has_more(self):
        original = Run(False)
        original.begin()
        self.assertEqual((original.number(GL + 16, 4), original.number(VM + 185, 1)), (0, 0))
        trial = Run()
        trial.begin()
        self.assertEqual((trial.number(GL + 16, 4), trial.number(VM + 185, 1), trial.number(VM + 84, 4)), (1, 1, 99))
        self.assertEqual(trial.number(CLOSURE + 17, 1), 2)
        self.assertEqual(trial.number(CLOSURE + 18, 6), RID)
        self.assertEqual(trial.log, [])
        for alt in (True, False):
            where, data = trial.cursor(alt)
            self.assertNotEqual(where, 0x181299FC0)
            self.assertEqual(data, bytes(16))

    def test_success_replaces_then_applies_once_at_existing_safe_point(self):
        trial = Run()
        trial.begin()
        trial.apply()
        self.assertEqual(trial.log, [("clear", 0, 0x18121399E), ("apply", 1, END)])

    def test_stale_async_completion_cannot_apply_old_resource(self):
        trial = Run()
        trial.begin()
        trial.q(ARGS + 32, RID + 1)
        trial.apply()
        self.assertEqual(trial.log, [])

    def test_unknown_layout_cross_resource_empty_and_paging_use_original_reset(self):
        for where, value, n in [
            (ROW2 + 128, RID + 1, 8),
            (ROW2 + 0x78, THR + 0x300, 8),
            (ROW2 + 40, 3, 4),
            (LIST, 0xDEAD, 8),
            (GA + 8, 0, 8),
            (GL + 16, 0, 4),
            (VM + 0x63, 1, 1),
            (VM + 0x50, 0, 1),
        ]:
            with self.subTest(where=where):
                trial = Run()
                trial.u.mem_write(where, value.to_bytes(n, "little"))
                trial.begin()
                self.assertEqual(trial.number(CLOSURE + 17, 1), 0)
                self.assertEqual(trial.log, [("clear", 1, 0x181299093)])
                self.assertEqual(trial.cursor(True)[0], 0x181299FC0)

    def test_append_and_initial_load_keep_legacy_apply_and_notification(self):
        trial = Run()
        trial.b(CLOSURE + 16, 0)
        trial.apply()
        self.assertEqual(trial.log, [("apply", 0, 0x18121399E)])
        trial = Run()
        trial.b(VM + 0x50, 0)
        trial.begin()
        trial.apply()
        self.assertEqual([event[0] for event in trial.log], ["clear", "apply", "notify"])
        self.assertEqual(trial.number(VM + 80, 1), 1)

    def test_selected_thread_and_64bit_target_for_like_and_unlike(self):
        for site, send, cancel in [(0x180FB6382, 0x180FB6398, 0x180FB63E8), (0x180FB5A22, 0x180FB5A38, 0x180FB5A88)]:
            trial = Run()
            trial.set(UC_X86_REG_RDI, STATE)
            trial.set(UC_X86_REG_RSI, VM)
            trial.set(UC_X86_REG_RBX, MODEL)
            trial.q(ARGS + 16, THR + 0x200)
            trial.run(site, [send, cancel])
            self.assertEqual((trial.stopped, trial.reg(UC_X86_REG_RDX), trial.reg(UC_X86_REG_R8)), (send, THR, CID))
            trial.q(ROW1 + 0x78, 0)
            trial.run(site, [send, cancel])
            self.assertEqual((trial.stopped, trial.reg(UC_X86_REG_RDX)), (send, THR + 0x200))
            trial.q(ARGS + 32, RID + 1)
            trial.b(ROW1 + 0x70, 1)
            trial.run(site, [send, cancel])
            self.assertEqual((trial.stopped, trial.number(ROW1 + 0x70, 1)), (cancel, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
