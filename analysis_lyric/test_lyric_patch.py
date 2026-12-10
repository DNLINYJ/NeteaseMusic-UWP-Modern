"""Unit & Unicorn CPU emulation tests for analysis_lyric/lyric_patch.py."""

import struct
import sys
import unittest
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from unicorn import UC_ARCH_X86, UC_MODE_64, Uc
from unicorn.x86_const import (
    UC_X86_REG_EFLAGS,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analysis_lyric.lyric_patch import (  # noqa: E402
    ENTRY_OFF_ARTIST,
    ENTRY_OFF_NAME,
    ENTRY_OFF_SONG_ID,
    ENTRY_OFF_SUBNAMES,
    ENTRY_OFF_TYPE,
    PVM_OFF_ENTRY,
    SNAP_OFF_ARTIST,
    SNAP_OFF_ARTIST_LEN,
    SNAP_OFF_ENTRY_TYPE,
    SNAP_OFF_SEQ,
    SNAP_OFF_SONG_ID,
    SNAP_OFF_TITLE,
    SNAP_OFF_TITLE_LEN,
    TRACK_CHANGED_RESUME,
    TRACK_CHANGED_SITE,
    lyric_blocks,
)
from native_hook import add_dispatch_import  # noqa: E402
from patchlib import verified_baseline  # noqa: E402

BASELINE = (ROOT / "baseline-x64" / "NeteaseMusic.dll").read_bytes()


def _make_dotnet_str(text: str) -> bytes:
    raw = text.encode("utf-16-le")
    return struct.pack("<QI", 0x18007E058, len(text)) + raw + b"\x00\x00"


class LyricPatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pe = verified_baseline(BASELINE)
        cls.blocks = lyric_blocks(cls.pe)
        cls.report = add_dispatch_import(cls.pe, include_filter=True, lyric_blocks=cls.blocks)

    def test_zero_calls_in_ncmc(self):
        ncmc = next(s for s in self.report["sections"] if s["name"] == ".ncmc")
        code = bytes(self.pe.data[ncmc["raw"] : ncmc["raw"] + ncmc["size"]])
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        calls = [ins for ins in md.disasm(code, self.pe.base + ncmc["rva"]) if ins.mnemonic == "call"]
        self.assertEqual(calls, [], f"GC-unsafe call instructions found in .ncmc: {calls}")

    def test_chained_unwind_covers_track_changed_func(self):
        entry = self.report["lyric"][0]
        begin_rva, end_rva, _ = entry["chained_unwind"]
        site_rva = TRACK_CHANGED_SITE - self.pe.base
        self.assertLessEqual(begin_rva, site_rva)
        self.assertLess(site_rva, end_rva)

    def _run_emulation(
        self,
        *,
        song_id=186016,
        entry_type=0,
        title="晴天",
        subnames="周杰伦",
        artist="Jay Chou",
        delegate_val=0x12345678,
        null_entry=False,
    ):
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        # Map patched site page + .ncmc + .ncmi + synthetic heap & stack
        site_page = TRACK_CHANGED_SITE & ~0xFFF
        mu.mem_map(site_page, 0x2000)
        off = self.pe.offset(site_page)
        mu.mem_write(site_page, bytes(self.pe.data[off : off + 0x2000]))

        for sec_name in (".ncmi", ".ncmc"):
            sec = next(s for s in self.report["sections"] if s["name"] == sec_name)
            sec_va = self.pe.base + sec["rva"]
            sec_len = (sec["rawsize"] + 0xFFF) & ~0xFFF
            mu.mem_map(sec_va, sec_len)
            mu.mem_write(sec_va, bytes(self.pe.data[sec["raw"] : sec["raw"] + sec["rawsize"]]))

        heap = 0x20000000
        mu.mem_map(heap, 0x10000)
        stack = 0x30000000
        mu.mem_map(stack, 0x4000)

        snap_va = heap + 0x1000
        closure_va = heap + 0x2000
        pvm_va = heap + 0x2200
        entry_va = heap + 0x2400
        title_va = heap + 0x3000
        sub_va = heap + 0x3800
        art_va = heap + 0x4000

        # Resolve IAT pointer to snap_va
        iat_va = int(self.report["lyric_snapshot_iat_va"], 16)
        mu.mem_write(iat_va, struct.pack("<Q", snap_va))

        # Populate synthetic objects
        mu.mem_write(closure_va + 0x10, struct.pack("<Q", pvm_va))
        mu.mem_write(pvm_va + 0x20, struct.pack("<Q", delegate_val))
        mu.mem_write(pvm_va + PVM_OFF_ENTRY, struct.pack("<Q", 0 if null_entry else entry_va))

        if not null_entry:
            mu.mem_write(entry_va + ENTRY_OFF_SONG_ID, struct.pack("<q", song_id))
            mu.mem_write(entry_va + ENTRY_OFF_TYPE, struct.pack("<I", entry_type))
            if title is not None:
                mu.mem_write(title_va, _make_dotnet_str(title))
                mu.mem_write(entry_va + ENTRY_OFF_NAME, struct.pack("<Q", title_va))
            if subnames is not None:
                mu.mem_write(sub_va, _make_dotnet_str(subnames))
                mu.mem_write(entry_va + ENTRY_OFF_SUBNAMES, struct.pack("<Q", sub_va))
            if artist is not None:
                mu.mem_write(art_va, _make_dotnet_str(artist))
                mu.mem_write(entry_va + ENTRY_OFF_ARTIST, struct.pack("<Q", art_va))

        mu.reg_write(UC_X86_REG_RSI, closure_va)
        mu.reg_write(UC_X86_REG_RBX, 0xCAFEBABE)
        mu.reg_write(UC_X86_REG_RDI, 0xDEADBEEF)
        mu.reg_write(UC_X86_REG_RBP, stack + 0x2000)
        mu.reg_write(UC_X86_REG_RSP, stack + 0x1F80)

        mu.emu_start(TRACK_CHANGED_SITE, TRACK_CHANGED_RESUME, count=5000)

        # Verify callee-saved registers & original state restoration
        self.assertEqual(mu.reg_read(UC_X86_REG_RSI), closure_va)
        self.assertEqual(mu.reg_read(UC_X86_REG_RBX), 0xCAFEBABE)
        self.assertEqual(mu.reg_read(UC_X86_REG_RDI), 0xDEADBEEF)
        self.assertEqual(mu.reg_read(UC_X86_REG_RSP), stack + 0x1F80)
        self.assertEqual(mu.reg_read(UC_X86_REG_RCX), pvm_va)
        self.assertEqual(mu.reg_read(UC_X86_REG_RAX), delegate_val)
        zf = (mu.reg_read(UC_X86_REG_EFLAGS) >> 6) & 1
        self.assertEqual(zf, 1 if delegate_val == 0 else 0)

        raw = bytes(mu.mem_read(snap_va, 0x220))
        seq = struct.unpack_from("<Q", raw, SNAP_OFF_SEQ)[0]
        got_sid = struct.unpack_from("<q", raw, SNAP_OFF_SONG_ID)[0]
        got_type = struct.unpack_from("<I", raw, SNAP_OFF_ENTRY_TYPE)[0]
        tlen = struct.unpack_from("<I", raw, SNAP_OFF_TITLE_LEN)[0]
        alen = struct.unpack_from("<I", raw, SNAP_OFF_ARTIST_LEN)[0]
        got_title = raw[SNAP_OFF_TITLE : SNAP_OFF_TITLE + tlen * 2].decode("utf-16-le")
        got_artist = raw[SNAP_OFF_ARTIST : SNAP_OFF_ARTIST + alen * 2].decode("utf-16-le")
        return seq, got_sid, got_type, got_title, got_artist

    def test_copies_song_and_metadata(self):
        seq, sid, etype, title, artist = self._run_emulation(
            song_id=2104850753, entry_type=0, title="Letters to me", subnames="長谷川育美", delegate_val=0
        )
        self.assertEqual(seq, 2)
        self.assertEqual(sid, 2104850753)
        self.assertEqual(etype, 0)
        self.assertEqual(title, "Letters to me")
        self.assertEqual(artist, "長谷川育美")

    def test_artist_fallback_and_length_clamping(self):
        long_title = "歌" * 200
        seq, sid, etype, title, artist = self._run_emulation(
            song_id=42, entry_type=1, title=long_title, subnames="", artist="Fallback Artist"
        )
        self.assertEqual(seq, 2)
        self.assertEqual(sid, 42)
        self.assertEqual(etype, 1)
        self.assertEqual(len(title), 127)
        self.assertEqual(artist, "Fallback Artist")

    def test_null_entry_is_noop(self):
        seq, sid, etype, title, artist = self._run_emulation(null_entry=True)
        self.assertEqual(seq, 0)
        self.assertEqual(sid, 0)
        self.assertEqual(title, "")
        self.assertEqual(artist, "")


if __name__ == "__main__":
    unittest.main()
