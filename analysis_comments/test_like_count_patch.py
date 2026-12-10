"""Exercise the original x64 UI callback with in-memory comment collections."""

import struct
import sys
import unittest
from pathlib import Path

from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn import x86_const as x

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analysis_comments.like_count_patch import SITES, like_count_blocks
from native_hook import add_dispatch_import
from patchlib import verified_baseline

ORIGINAL = (ROOT / "baseline-x64" / "NeteaseMusic.dll").read_bytes()
BASE = 0x180000000
CALLBACK = 0x180FB5B60
COUNT_SETTER = 0x180FB5D90
LIKED_SETTER = 0x180FB5DB0
NOTIFY = 0x180E45620


def execute(pe, blocks, groups, models, target_id, action, relocated=0):
    """Run all native loops and setters. Only managed collection/notification calls are fixtures."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    ret = 0x400700
    dispatch = 0x400800
    heap = 0x200000
    stack = 0x310008
    uc.mem_map(heap, 0x10000)
    uc.mem_map(0x300000, 0x20000)
    uc.mem_map(0x400000, 0x1000)
    uc.mem_write(dispatch, b"\xc3")
    uc.mem_write(ret, b"\x90")

    def qword(address, value):
        uc.mem_write(address, struct.pack("<Q", value))

    # The original success callback and the actual two property setters.
    native_page = CALLBACK & ~0xFFF
    uc.mem_map(native_page + relocated, 0x1000)
    uc.mem_write(native_page + relocated, bytes(pe.data[pe.offset(native_page) : pe.offset(native_page) + 0x1000]))
    uc.mem_map((NOTIFY & ~0xFFF) + relocated, 0x1000)
    uc.mem_write(NOTIFY + relocated, b"\xc3")
    if blocks:
        uc.mem_map(int(blocks[0]["block_va"], 16) // 4096 * 4096 + relocated, 0x1000)
        for block in blocks:
            uc.mem_write(int(block["block_va"], 16) + relocated, bytes.fromhex(block["stub_bytes"]))

    # R10 identifies the original managed dispatch cell at each call site.
    uc.mem_map(0x180C55000 + relocated, 0x1000)
    for cell in range(0x180C55590, 0x180C55681, 0x10):
        qword(cell + relocated, dispatch)
    source = heap
    collection_wrapper = heap + 0x100
    group_vector = heap + 0x200
    target = heap + 0x300
    qword(source + 0x58, collection_wrapper)
    qword(collection_wrapper + 8, group_vector)
    qword(target + 0x20, target_id)
    qword(stack, ret)

    def group(i):
        return heap + 0x1000 + 0x100 * i

    def vector(i):
        return heap + 0x2000 + 0x100 * i

    def row(i):
        return heap + 0x3000 + 0x100 * i

    for i in range(len(groups)):
        qword(group(i) + 8, vector(i))
    for i, (identifier, liked, count) in enumerate(models):
        qword(row(i) + 0x20, identifier)
        uc.mem_write(row(i) + 0x58, bytes([liked]))
        uc.mem_write(row(i) + 0x5C, struct.pack("<i", count))
    calls = []

    def hook(cpu, address, size, _data):
        if address == dispatch:
            cell = (cpu.reg_read(x.UC_X86_REG_R10) - relocated - 0x180C55590) // 16 % 8
            self = cpu.reg_read(x.UC_X86_REG_RCX)
            index = cpu.reg_read(x.UC_X86_REG_EDX)
            if cell in (0, 7):
                assert self == group_vector
                value = len(groups)
            elif cell in (1, 3, 5):
                assert self == group_vector
                value = group(index)
            else:
                group_index = (self - vector(0)) // 0x100
                assert self == vector(group_index) and 0 <= group_index < len(groups)
                value = row(groups[group_index][index]) if cell == 4 else len(groups[group_index])
            cpu.reg_write(x.UC_X86_REG_RAX, value)
        elif address - relocated in (LIKED_SETTER, COUNT_SETTER):
            calls.append(address - relocated)

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.reg_write(x.UC_X86_REG_RSP, stack)
    uc.reg_write(x.UC_X86_REG_RCX, source)
    uc.reg_write(x.UC_X86_REG_EDX, action)
    uc.reg_write(x.UC_X86_REG_R8, target)
    uc.emu_start(CALLBACK + relocated, ret, count=10000)
    assert uc.reg_read(x.UC_X86_REG_RIP) == ret and uc.reg_read(x.UC_X86_REG_RSP) == stack + 8
    result = [
        (uc.mem_read(row(i) + 0x58, 1)[0], struct.unpack("<i", uc.mem_read(row(i) + 0x5C, 4))[0])
        for i in range(len(models))
    ]
    return result, calls


class LikeCountPatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = verified_baseline(ORIGINAL)
        cls.new = verified_baseline(ORIGINAL)
        cls.report = add_dispatch_import(cls.new, include_filter=True, comment_ui_blocks=like_count_blocks(cls.new))
        cls.blocks = cls.report["comment_ui"]

    def test_refresh_and_success_callback_converge(self):
        key = (3 << 32) + 125
        for delta in (0, 0x1000000):
            for action, liked, count in [(0, 1, 21), (1, 0, 0)]:
                models = [(key, liked, count)]
                old, old_calls = execute(self.old, [], [[0]], models, key, action, delta)
                current, calls = execute(self.new, self.blocks, [[0]], models, key, action, delta)
                self.assertEqual(old, [(liked, count + (1 if action == 0 else -1))])
                self.assertEqual(old_calls, [LIKED_SETTER, COUNT_SETTER])
                self.assertEqual(current, [(liked, count)])
                self.assertEqual(calls, [])

    def test_shared_and_distinct_rows_and_full_id_matching(self):
        key = (3 << 32) + 125
        other = (1 << 32) + 125  # An identical low dword is not a match.
        groups = [[0, 1], [1], [2], [3]]
        for action, old_liked, new_liked, change in [(0, 0, 1, 1), (1, 1, 0, -1)]:
            models = [(other, old_liked, 9), (key, old_liked, 17), (key, old_liked, 24), (key, new_liked, 34)]
            result, calls = execute(self.new, self.blocks, groups, models, key, action)
            self.assertEqual(
                result, [(old_liked, 9), (new_liked, 17 + change), (new_liked, 24 + change), (new_liked, 34)]
            )
            self.assertEqual(calls, [LIKED_SETTER, COUNT_SETTER] * 2)
            for unhandled in (2, 3):
                result, calls = execute(self.new, self.blocks, groups, models, key, unhandled)
                self.assertEqual(result, [(v[1], v[2]) for v in models])
                self.assertEqual(calls, [])

    def test_original_managed_calls_and_chained_unwind(self):
        # All four call/return addresses used for GC remain unchanged.
        for site, setup, next_group, _desired, _name in SITES:
            start, end = self.old.offset(site + len(setup)), self.old.offset(next_group)
            self.assertEqual(self.new.data[start:end], self.old.data[start:end])
        self.assertEqual(len(self.blocks), 2)
        section = next(s for s in self.report["sections"] if s["name"] == ".ncmu")
        entry_len = self.new.u32(self.new.opt + 112 + 3 * 8 + 4)
        table = list(struct.iter_unpack("<III", self.new.data[section["raw"] : section["raw"] + entry_len]))
        self.assertEqual(table, sorted(table))
        for block in self.blocks:
            start = int(block["block_va"], 16) - BASE
            row = next(e for e in table if e[0] == start)
            self.assertEqual(row[1], start + 20)
            info = section["raw"] + row[2] - section["rva"]
            self.assertEqual(self.new.data[info], 0x21)
            parent = struct.unpack_from("<III", self.new.data, info + 4)
            self.assertEqual(parent[0], CALLBACK - BASE)
            self.assertEqual(list(parent), block["chained_unwind"])

    def test_rejects_layout_drift(self):
        pe = verified_baseline(ORIGINAL)
        pe.data[pe.offset(0x180FB5DB4)] ^= 1
        with self.assertRaises(ValueError):
            like_count_blocks(pe)


if __name__ == "__main__":
    unittest.main(verbosity=2)
