"""Execute the original/patched native window helper in Unicorn; audit patch bounds."""

import hashlib
import json
import random
import struct
import unittest
from pathlib import Path

import capstone
import pefile
from playlist_patch import apply_playlist_patches
from unicorn import UC_ARCH_X86, UC_MODE_64, Uc
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RDX,
    UC_X86_REG_RSP,
)

ROOT = Path(__file__).resolve().parents[1]
ORIG = (ROOT / "baseline-x64" / "NeteaseMusic.dll").read_bytes()
PE = pefile.PE(data=ORIG)
IB = PE.OPTIONAL_HEADER.ImageBase
PLAN = json.loads(Path(__file__).with_name("playlist-patches.json").read_text())
PATCHED = bytearray(ORIG)
REPORT = apply_playlist_patches(PATCHED)
HELPER = 0x18138DB40


def native_window(blob, index, total):
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(HELPER & ~4095, 4096)
    uc.mem_write(HELPER, bytes(blob[PE.get_offset_from_rva(HELPER - IB) : PE.get_offset_from_rva(HELPER - IB) + 0x41]))
    uc.mem_map(0x100000, 0x3000)
    uc.mem_write(0x101FF8, struct.pack("<Q", 0x102000))
    uc.reg_write(UC_X86_REG_RSP, 0x101FF8)
    uc.reg_write(UC_X86_REG_RDX, index)
    uc.reg_write(UC_X86_REG_R8, total)
    uc.reg_write(UC_X86_REG_R9, 0x100000)
    uc.emu_start(HELPER, 0x102000, count=100)
    return struct.unpack("<I", uc.mem_read(0x100000, 4))[0], uc.reg_read(UC_X86_REG_EAX)


class PlaylistPatchTests(unittest.TestCase):
    def test_source_identity(self):
        self.assertEqual(hashlib.sha256(ORIG).hexdigest(), PLAN["baseline_sha256"])

    def test_only_reviewed_four_byte_ranges_change(self):
        allowed = {i for r in REPORT for i in range(r["file_offset"], r["file_offset"] + 4)}
        actual = {i for i, (a, b) in enumerate(zip(ORIG, PATCHED, strict=True)) if a != b}
        self.assertTrue(actual)
        self.assertTrue(actual <= allowed)
        self.assertEqual(len(ORIG), len(PATCHED))
        self.assertEqual(len(REPORT), 70)

    def test_original_1000_truncation_and_new_full_windows(self):
        for total in [1001, 1500, 9214, 10000, 99999, 100000]:
            with self.subTest(total=total):
                self.assertEqual(native_window(ORIG, 0, total), (0, 1000))
                self.assertEqual(native_window(PATCHED, 0, total), (0, total))
                self.assertEqual(native_window(PATCHED, total - 1, total), (0, total))

    def test_small_lists_unchanged(self):
        for total in [0, 1, 10, 999, 1000]:
            self.assertEqual(native_window(ORIG, 0, total), native_window(PATCHED, 0, total))

    def test_native_window_stays_in_bounds(self):
        rng = random.Random(1410)
        for _ in range(200):
            total = rng.randrange(1, 250000)
            index = rng.randrange(total)
            start, count = native_window(PATCHED, index, total)
            self.assertGreaterEqual(start, 0)
            self.assertLessEqual(start + count, total)
            self.assertLessEqual(count, 100000)
            self.assertTrue(start <= index < start + count)

    def test_api_batches_not_enlarged(self):
        for addr in PLAN["preserved_batch_instructions"]:
            off = PE.get_offset_from_rva(int(addr, 16) - IB)
            self.assertEqual(PATCHED[off : off + 8], ORIG[off : off + 8])

    def test_opcode_and_instruction_width_unchanged(self):
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        for r in REPORT:
            addr = int(r["instruction_va"], 16)
            off = PE.get_offset_from_rva(addr - IB)
            original = next(md.disasm(ORIG[off : off + 15], addr))
            patched = next(md.disasm(bytes(PATCHED[off : off + 15]), addr))
            self.assertEqual(original.size, patched.size)
            self.assertEqual(original.mnemonic, patched.mnemonic)

    def test_wrong_or_double_patch_rejected_without_mutation(self):
        bad = bytearray(PATCHED)
        before = bytes(bad)
        with self.assertRaises(ValueError):
            apply_playlist_patches(bad)
        self.assertEqual(bytes(bad), before)

    def test_queue_overflow_budget_uses_same_limit(self):
        for r in REPORT:
            if r["group"] == "queue_capacity":
                self.assertEqual(struct.unpack_from("<i", PATCHED, r["file_offset"])[0], 100000 * r["scale"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
