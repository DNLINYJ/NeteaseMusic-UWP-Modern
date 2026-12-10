"""Checked x64 track-change observation patch for NeteaseMusic.dll (1.4.1.0 baseline).

Observes foreground PlayerViewModel.OnCurrentTrackChanged convergence point (0x180F46040)
right after Entry.UpdateFromTrack completes and before EntryChanged fires:
- Reads PlayerViewModel.Entry ([[rsi + 0x10] + 0x38]) in pure x64 scalar assembly.
- Copies songId (+0x108), entryType (+0xF8), Name (+0x38), and SubNames (+0x50,
  falling back to ArtistName +0x58) into NcmModern.dll's exported NcmLyricTrackSnapshot
  using a lock-free seqlock.
- Preserves .NET Native GC safe-point invariants: ZERO call instructions, no stack
  modifications, all non-volatile registers untouched, and chained Win64 unwind metadata.
"""

from keystone import KS_ARCH_X86, KS_MODE_64, Ks

TRACK_CHANGED_SITE = 0x180F46040
TRACK_CHANGED_RESUME = 0x180F4604B
TRACK_CHANGED_ORIGINAL = "488b4e10 488b4120 4885c0"

# Field offsets verified against desktop_lyric/lyric_ipc.h static_asserts.
SNAP_OFF_SEQ = 0x000
SNAP_OFF_SONG_ID = 0x008
SNAP_OFF_ENTRY_TYPE = 0x010
SNAP_OFF_TITLE_LEN = 0x014
SNAP_OFF_ARTIST_LEN = 0x018
SNAP_OFF_TITLE = 0x020
SNAP_OFF_ARTIST = 0x120
SNAP_MAX_CHARS = 127

# NeteaseMusic.dll PlayerViewModel / PlayerEntryViewModel / System.String offsets.
PVM_OFF_ENTRY = 0x38
ENTRY_OFF_NAME = 0x38
ENTRY_OFF_SUBNAMES = 0x50
ENTRY_OFF_ARTIST = 0x58
ENTRY_OFF_TYPE = 0xF8
ENTRY_OFF_SONG_ID = 0x108
STR_OFF_LEN = 0x08
STR_OFF_CHARS = 0x0C


def asm(source, address):
    encoding, _ = Ks(KS_ARCH_X86, KS_MODE_64).asm(source, address)
    if not encoding:
        raise ValueError(f"Keystone returned empty encoding at {address:#x}")
    return bytes(encoding)


def _guard(pe, va, raw):
    expected = bytes.fromhex(raw) if isinstance(raw, str) else raw
    off = pe.offset(va)
    if bytes(pe.data[off : off + len(expected)]) != expected:
        raise ValueError(f"Lyric patch baseline mismatch at {va:#x}")


def check_lyric_baseline(pe):
    """Verify target site and surrounding Entry field writes in baseline NeteaseMusic.dll."""
    windows = (
        # PlayerViewModel.OnCurrentTrackChanged convergence site + je 0x180f46073
        (TRACK_CHANGED_SITE, TRACK_CHANGED_ORIGINAL + " 7426"),
        # Entry.UpdateFromTrack writes SongId (+0x108) and EntryType (+0xF8)
        (0x180F43D55, "48898e08010000 c786f800000001000000"),
        (0x180F440CF, "48898608010000 899ef8000000"),
        # Entry.UpdateFromTrack clears Name (+0x38), SubNames (+0x50), ArtistName (+0x58)
        (0x180F43547, "488b4938"),
        (0x180F435C0, "488b4e50"),
        (0x180F435FC, "488b4e58"),
    )
    for va, expected in windows:
        _guard(pe, va, expected)


def _emit_track_observer(block_va, iat_snapshot_va):
    source = f"""
        mov  rcx, qword ptr [rsi + 0x10]
        test rcx, rcx
        jz   restore_and_resume
        mov  r8, qword ptr [rcx + {PVM_OFF_ENTRY:#x}]
        test r8, r8
        jz   restore_and_resume

        lea  r9, [{iat_snapshot_va:#x}]
        mov  r9, qword ptr [r9]
        test r9, r9
        jz   restore_and_resume

        lock add qword ptr [r9 + {SNAP_OFF_SEQ:#x}], 1

        mov  rax, qword ptr [r8 + {ENTRY_OFF_SONG_ID:#x}]
        mov  qword ptr [r9 + {SNAP_OFF_SONG_ID:#x}], rax
        mov  eax, dword ptr [r8 + {ENTRY_OFF_TYPE:#x}]
        mov  dword ptr [r9 + {SNAP_OFF_ENTRY_TYPE:#x}], eax

        xor  edx, edx
        mov  r10, qword ptr [r8 + {ENTRY_OFF_NAME:#x}]
        test r10, r10
        jz   title_done
        mov  edx, dword ptr [r10 + {STR_OFF_LEN:#x}]
        cmp  edx, {SNAP_MAX_CHARS}
        jbe  title_len_ok
        mov  edx, {SNAP_MAX_CHARS}
    title_len_ok:
        xor  ecx, ecx
    title_loop:
        cmp  ecx, edx
        jae  title_done
        mov  ax, word ptr [r10 + rcx*2 + {STR_OFF_CHARS:#x}]
        mov  word ptr [r9 + rcx*2 + {SNAP_OFF_TITLE:#x}], ax
        inc  ecx
        jmp  title_loop
    title_done:
        mov  dword ptr [r9 + {SNAP_OFF_TITLE_LEN:#x}], edx
        mov  word ptr [r9 + rdx*2 + {SNAP_OFF_TITLE:#x}], 0

        xor  edx, edx
        mov  r10, qword ptr [r8 + {ENTRY_OFF_SUBNAMES:#x}]
        test r10, r10
        jz   try_artist_fallback
        cmp  dword ptr [r10 + {STR_OFF_LEN:#x}], 0
        jne  have_artist_str
    try_artist_fallback:
        mov  r10, qword ptr [r8 + {ENTRY_OFF_ARTIST:#x}]
        test r10, r10
        jz   artist_done
    have_artist_str:
        mov  edx, dword ptr [r10 + {STR_OFF_LEN:#x}]
        cmp  edx, {SNAP_MAX_CHARS}
        jbe  artist_len_ok
        mov  edx, {SNAP_MAX_CHARS}
    artist_len_ok:
        xor  ecx, ecx
    artist_loop:
        cmp  ecx, edx
        jae  artist_done
        mov  ax, word ptr [r10 + rcx*2 + {STR_OFF_CHARS:#x}]
        mov  word ptr [r9 + rcx*2 + {SNAP_OFF_ARTIST:#x}], ax
        inc  ecx
        jmp  artist_loop
    artist_done:
        mov  dword ptr [r9 + {SNAP_OFF_ARTIST_LEN:#x}], edx
        mov  word ptr [r9 + rdx*2 + {SNAP_OFF_ARTIST:#x}], 0

        lock add qword ptr [r9 + {SNAP_OFF_SEQ:#x}], 1

    restore_and_resume:
        mov  rcx, qword ptr [rsi + 0x10]
        mov  rax, qword ptr [rcx + 0x20]
        test rax, rax
        jmp  {TRACK_CHANGED_RESUME:#x}
    """
    return asm(source, block_va)


def lyric_blocks(pe):
    """Return lyric track-observer .ncmc block descriptors after baseline verification."""
    check_lyric_baseline(pe)
    return (
        (
            TRACK_CHANGED_SITE,
            bytes.fromhex(TRACK_CHANGED_ORIGINAL),
            _emit_track_observer,
            "Observe foreground PlayerViewModel current track snapshot for desktop lyrics",
        ),
    )
