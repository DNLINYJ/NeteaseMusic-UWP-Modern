"""Offline verification for NeteaseMusic.dll double-click single-song play-mode patches."""

import io
import struct
import sys
import zipfile
from pathlib import Path

import capstone
import pefile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analysis_playmode.playmode_patch import (
    ADD_QUEUE_EXISTING_SITE,
    ADD_QUEUE_NEW_SHUFFLE_SITE,
    ADD_QUEUE_NO_NEW_EXIT_SITE,
    APP_SETTINGS_INIT_EPILOGUE_SITE,
    PLAY_SONG_EPILOGUE_SITE,
    PLAY_SONG_VA,
    PLAY_SONGS_SITE,
    PLAYER_SET_QUEUE_DISPATCH_SITE,
    playmode_blocks,
)
from analysis_playmode.playmode_patch import (
    STATE_SIZE as PLAYMODE_STATE_SIZE,
)
from native_hook import add_dispatch_import
from patchlib import verified_baseline


def main():
    bundle = zipfile.ZipFile(ROOT.parent / "Cloud.Music.UWP.Repacked-1.4.1.0_universal.appxbundle")
    appx = zipfile.ZipFile(io.BytesIO(bundle.read("NeteaseMusic_1.4.1.0_x64.appx")))
    pe = verified_baseline(appx.read("NeteaseMusic.dll"))
    pm = playmode_blocks(pe)
    report = add_dispatch_import(
        pe,
        include_filter=True,
        playmode_blocks=pm,
        playmode_state_size=PLAYMODE_STATE_SIZE,
    )

    assert "playmode" in report and len(report["playmode"]) == 7, report.keys()
    mode_iat = int(report["playmode_mode_iat_va"], 16)
    counters_iat = int(report["playmode_counters_iat_va"], 16)
    state_va = int(report["playmode_state_va"], 16)
    assert mode_iat > pe.base and counters_iat == mode_iat + 8 and state_va > pe.base

    parsed = pefile.PE(data=bytes(pe.data))
    ib = parsed.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    # Verify PE imports include NcmSinglePlayMode and NcmPlayModeCounters from NcmModern.dll
    ncm_imp = next(e for e in parsed.DIRECTORY_ENTRY_IMPORT if e.dll == b"NcmModern.dll")
    imp_names = {i.name.decode(): i.address for i in ncm_imp.imports}
    assert imp_names["NcmSinglePlayMode"] == mode_iat
    assert imp_names["NcmPlayModeCounters"] == counters_iat

    # Verify each patched site jumps cleanly to its .ncmc block and disassembles validly
    expected_sites = [
        PLAY_SONGS_SITE,
        PLAY_SONG_EPILOGUE_SITE,
        PLAYER_SET_QUEUE_DISPATCH_SITE,
        ADD_QUEUE_EXISTING_SITE,
        ADD_QUEUE_NO_NEW_EXIT_SITE,
        ADD_QUEUE_NEW_SHUFFLE_SITE,
        APP_SETTINGS_INIT_EPILOGUE_SITE,
    ]
    pdata_entries = list(
        (ib + e.struct.BeginAddress, ib + e.struct.EndAddress, ib + e.struct.UnwindData)
        for e in parsed.DIRECTORY_ENTRY_EXCEPTION
    )
    assert pdata_entries == sorted(pdata_entries), ".pdata not sorted!"

    for idx, (entry, site) in enumerate(zip(report["playmode"], expected_sites, strict=True)):
        assert int(entry["site_va"], 16) == site
        block_va = int(entry["block_va"], 16)
        stub = bytes.fromhex(entry["stub_bytes"])

        # Check site jump instruction
        site_off = pe.offset(site)
        assert pe.data[site_off] == 0xE9
        disp = struct.unpack_from("<i", pe.data, site_off + 1)[0]
        assert site + 5 + disp == block_va

        # Check .pdata has exact entry with chained unwind (0x21)
        pd = next((row for row in pdata_entries if row[0] == block_va and row[1] == block_va + len(stub)), None)
        assert pd is not None, f"Missing .pdata for block {idx} @ {block_va:#x}"
        uw_off = parsed.get_offset_from_rva(pd[2] - ib)
        assert pe.data[uw_off] == 0x21, f"Expected chained unwind 0x21, got {pe.data[uw_off]:#x}"

        # Disassemble full block and verify zero invalid bytes and zero hardcoded image-base VAs (ASLR!)
        insns = list(md.disasm_lite(stub, block_va))
        assert sum(n for _, n, _, _ in insns) == len(stub), f"Incomplete disasm for block {idx}"
        for _, _, m, o in insns:
            assert not (m == "movabs" and "gs:" not in o), f"ASLR hazard in block {idx}: {m} {o}"
            assert m != "call", f".NET Native GC stack-walk hazard: 'call' inside .ncmc block {idx}: {m} {o}"
        if idx == 0:
            # Verify gs:[0x48] TID read, RIP-relative IAT/state access, and GC-safe tail-jmp to PlaySong (0x180F6B300)
            asm_text = "\n".join(f"{m} {o}" for _, _, m, o in insns)
            assert "gs:[0x48]" in asm_text, asm_text
            assert f"jmp {PLAY_SONG_VA:#x}" in asm_text, asm_text
            assert "lea rax, [rip -" in asm_text or "lea rax, [rip +" in asm_text, asm_text

    print(
        f"PASS: playmode_patch verified ({len(report['playmode'])} blocks, "
        f"NcmSinglePlayMode IAT={mode_iat:#x}, NcmPlayModeCounters IAT={counters_iat:#x}, "
        f"sorted .pdata={len(pdata_entries)} entries)"
    )


if __name__ == "__main__":
    main()
