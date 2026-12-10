"""Checked x64 playback-mode patches for NeteaseMusic.dll (1.4.1.0 baseline).

Implements PC-style double-click single-song playback with a live Settings toggle:
- When NcmSinglePlayMode == 1 (default):
  * Double-clicking / clicking a song in any of the 15 song-list views
    (PlaySongs with startSong != null && replaceQueue == 1) routes through
    PlaySong (0x180F6B300) and upgrades the async PlaySongs state machine to
    mode 2 (InsertNextAndPlay):
      - If the song is ALREADY in the current play queue: leaves the queue order
        untouched, switches CurrentPlayQueueId to the song's existing position,
        and starts playing immediately.
      - If the song is NOT in the current play queue: inserts ONLY that single
        song right after the currently playing track (ordered + shuffle queues),
        updates CurrentPlayQueueId to it, and starts playing immediately.
  * Clicking "播放全部" / playlist-card play (startSong == null) stays untouched
    and still replaces the entire play queue.
  * Right-click "立即播放" (mode 0) and "下一首播放" (isPlayNext=1) stay untouched.
- When NcmSinglePlayMode == 0:
  * Original UWP replace-entire-queue behavior runs unmodified.
- AppSettingsView.InitializeComponent epilogue increments NcmPlayModeCounters[3]
  (pure scalar) so NcmDispatch2 triggers native Settings ToggleSwitch attachment
  with zero idle polling.

All .ncmc blocks preserve .NET Native GC safe-point invariants: zero native C++
calls from managed cooperative mode, pure scalar IAT data reads/increments, and
exact chained Win64 unwind metadata.
"""

from keystone import KS_ARCH_X86, KS_MODE_64, Ks

PLAY_SONG_VA = 0x180F6B300
PLAY_SONG_EPILOGUE_SITE = 0x180F6B38B
PLAY_SONGS_VA = 0x180F6B4C0
PLAY_SONGS_SITE = 0x180F6B4CC
PLAY_SONGS_RESUME = 0x180F6B4D9

PLAYER_SET_QUEUE_DISPATCH_SITE = 0x180F49D18
ADD_QUEUE_EXISTING_SITE = 0x180F4BD22
ADD_QUEUE_NEW_SHUFFLE_SITE = 0x180F4C8C3
ADD_QUEUE_NO_NEW_EXIT_SITE = 0x180F4C97D
APP_SETTINGS_INIT_EPILOGUE_SITE = 0x1812896DA

STATE_SIZE = 16
OFF_UPGRADE_TID = 0x00


def asm(source, address):
    encoding, _ = Ks(KS_ARCH_X86, KS_MODE_64).asm(source, address)
    if not encoding:
        raise ValueError(f"Keystone returned empty encoding at {address:#x}")
    return bytes(encoding)


def _guard(pe, va, raw):
    expected = bytes.fromhex(raw) if isinstance(raw, str) else raw
    off = pe.offset(va)
    if bytes(pe.data[off : off + len(expected)]) != expected:
        raise ValueError(f"PlayMode baseline mismatch at {va:#x}")


def check_playmode_baseline(pe):
    """Verify every target site and surrounding invariants against baseline NeteaseMusic.dll."""
    windows = (
        # PlaySong (0x180F6B300) prologue & epilogue
        (PLAY_SONG_VA, "53 56 57 4154 4155 4156 4157 4883ec30"),
        (PLAY_SONG_EPILOGUE_SITE, "90 4883c430 415f 415e 415d 415c 5f 5e 5b c3"),
        # PlaySongs (0x180F6B4C0) prologue, patch site, arg5 offset, epilogue
        (PLAY_SONGS_VA, "53 56 57 4156 4881ecb8000000"),
        (PLAY_SONGS_SITE, "410fb6d9 498bf8 488bf2 4c8bf1"),
        (0x180F6B51B, "0fb7842400010000"),
        (0x180F6B586, "4881c4b8000000 415e 5f 5e 5b c3"),
        # sub_180F49C00 queue dispatch (ReplacePlayQueue vs AddToPlayQueue)
        (PLAYER_SET_QUEUE_DISPATCH_SITE, "4084f6 740a 803800 e84b320000 eb11 803800 440fb68c2490000000 e8e80e0000"),
        # sub_180F4AC20 already-in-queue check & LABEL_376 target
        (ADD_QUEUE_EXISTING_SITE, "488b5d08 807d0000 0f84f6060000"),
        (0x180F4C5A9, "488b5d18 4c8b7538 4c8b7d48"),
        # sub_180F4AC20 new-song-inserted before sub_180F42670
        (ADD_QUEUE_NEW_SHUFFLE_SITE, "488b4d60 48894c2420 440fb64d03 4c8b7d08 4d8bc7 488bd3 e8905dffff"),
        # sub_180F4AC20 v275.Count == 0 exit path
        (ADD_QUEUE_NO_NEW_EXIT_SITE, "0fb65d00 84db 7430"),
        # AppSettingsView.InitializeComponent call + epilogue
        (0x1812896D5, "e8f6c4bfff 90 4883c428 5f 5b c3"),
    )
    for va, expected in windows:
        _guard(pe, va, expected)


def _chained(site_va, original_hex, build_source, name):
    original = bytes.fromhex(original_hex)
    return (
        site_va,
        original,
        lambda block_va, state_va, iat_mode_va, iat_counters_va: asm(
            build_source(state_va, iat_mode_va, iat_counters_va), block_va
        ),
        name,
    )


def playmode_blocks(pe):
    """Return play-mode .ncmc block descriptors after checking baseline invariants.

    Each descriptor is (site_va, original_bytes, emit(block_va, state_va, iat_mode_va, iat_counters_va) -> bytes, name).
    """
    check_playmode_baseline(pe)
    return (
        _chained(
            PLAY_SONGS_SITE,
            "410fb6d9 498bf8 488bf2 4c8bf1",
            lambda state_va, iat_mode_va, iat_counters_va: (
                f"""
             test r8, r8
             jz   check_reentry
             cmp  r9b, 1
             jne  normal_entry
             lea  rax, [{iat_mode_va:#x}]
             mov  rax, qword ptr [rax]
             cmp  dword ptr [rax], 0
             je   normal_entry
             mov  eax, dword ptr gs:[0x48]
             lea  r10, [{state_va:#x}]
             mov  dword ptr [r10 + {OFF_UPGRADE_TID:#x}], eax
             mov  rdx, r8
             movzx r8d, word ptr [rsp + 0x100]
             xor  r9d, r9d
             add  rsp, 0xB8
             pop  r14
             pop  rdi
             pop  rsi
             pop  rbx
             jmp  {PLAY_SONG_VA:#x}
            check_reentry:
             test r9b, r9b
             jnz  normal_entry
             mov  eax, dword ptr gs:[0x48]
             lea  r10, [{state_va:#x}]
             cmp  dword ptr [r10 + {OFF_UPGRADE_TID:#x}], eax
             jne  normal_entry
             mov  dword ptr [r10 + {OFF_UPGRADE_TID:#x}], 0
             mov  r9b, 2
             lea  rax, [{iat_counters_va:#x}]
             mov  rax, qword ptr [rax]
             lock inc qword ptr [rax]
            normal_entry:
             movzx ebx, r9b
             mov   rdi, r8
             mov   rsi, rdx
             mov   r14, rcx
             jmp   {PLAY_SONGS_RESUME:#x}
            """
            ),
            "Route double-click PlaySongs through PlaySong in InsertNextAndPlay mode",
        ),
        _chained(
            PLAY_SONG_EPILOGUE_SITE,
            "90 4883c430 415f 415e 415d 415c 5f 5e 5b c3",
            lambda state_va, _iat_mode_va, _iat_counters_va: (
                f"""
             mov  eax, dword ptr gs:[0x48]
             lea  r10, [{state_va:#x}]
             xor  ecx, ecx
             lock cmpxchg dword ptr [r10 + {OFF_UPGRADE_TID:#x}], ecx
             add  rsp, 0x30
             pop  r15
             pop  r14
             pop  r13
             pop  r12
             pop  rdi
             pop  rsi
             pop  rbx
             ret
            """
            ),
            "Clear upgrade thread marker on PlaySong early exit without managed call frame in .ncmc",
        ),
        _chained(
            PLAYER_SET_QUEUE_DISPATCH_SITE,
            "4084f6 740a",
            lambda _state_va, _iat_mode_va, _iat_counters_va: (
                """
             cmp  sil, 2
             je   insert_next
             test sil, sil
             je   0x180F49D27
             jmp  0x180F49D1D
            insert_next:
             cmp  byte ptr [rax], 0
             mov  r9d, 2
             jmp  0x180F49D33
            """
            ),
            "Dispatch InsertNextAndPlay mode (2) to AddToPlayQueue without replacing queue",
        ),
        _chained(
            ADD_QUEUE_EXISTING_SITE,
            "488b5d08 807d0000 0f84f6060000",
            lambda _state_va, _iat_mode_va, iat_counters_va: (
                f"""
             cmp  byte ptr [rbp], 2
             je   keep_existing
             mov  rbx, qword ptr [rbp + 8]
             cmp  byte ptr [rbp], 0
             je   0x180F4C426
             jmp  0x180F4BD30
            keep_existing:
             mov  rax, qword ptr [r12 + 8]
             mov  qword ptr [rbp + 8], rax
             lea  rax, [{iat_counters_va:#x}]
             mov  rax, qword ptr [rax]
             lock inc qword ptr [rax + 8]
             jmp  0x180F4C5A9
            """
            ),
            "Keep already-queued song at its existing position and jump to it in mode 2",
        ),
        _chained(
            ADD_QUEUE_NO_NEW_EXIT_SITE,
            "0fb65d00 84db",
            lambda _state_va, _iat_mode_va, _iat_counters_va: (
                """
             movzx ebx, byte ptr [rbp]
             cmp   bl, 2
             jne   normal_exit
             xor   ebx, ebx
            normal_exit:
             test  bl, bl
             jmp   0x180F4C983
            """
            ),
            "Normalize mode 2 already-queued exit to jump CurrentPlayQueueId and play immediately",
        ),
        _chained(
            ADD_QUEUE_NEW_SHUFFLE_SITE,
            "488b4d60 48894c2420",
            lambda _state_va, _iat_mode_va, iat_counters_va: (
                f"""
             mov  rcx, qword ptr [rbp + 0x60]
             cmp  byte ptr [rbp], 2
             jne  original_store
             test rcx, rcx
             jz   original_store
             cmp  dword ptr [rcx + 0x10], 0
             jle  original_store
             mov  rax, qword ptr [rcx + 8]
             test rax, rax
             jz   original_store
             cmp  qword ptr [rax + 8], 0
             jbe  original_store
             mov  rax, qword ptr [rax + 0x10]
             test rax, rax
             jz   original_store
             mov  qword ptr [rbp + 8], rax
             xor  ecx, ecx
             lea  rax, [{iat_counters_va:#x}]
             mov  rax, qword ptr [rax]
             lock inc qword ptr [rax + 0x10]
            original_store:
             mov  qword ptr [rsp + 0x20], rcx
             jmp  0x180F4C8CC
            """
            ),
            "Switch CurrentPlayQueueId to newly inserted next track and play immediately in mode 2",
        ),
        _chained(
            APP_SETTINGS_INIT_EPILOGUE_SITE,
            "90 4883c428 5f 5b c3",
            lambda _state_va, _iat_mode_va, iat_counters_va: (
                f"""
             lea  rax, [{iat_counters_va:#x}]
             mov  rax, qword ptr [rax]
             lock inc qword ptr [rax + 0x18]
             add  rsp, 0x28
             pop  rdi
             pop  rbx
             ret
            """
            ),
            "Signal AppSettingsView initialization for Settings UI toggle attachment",
        ),
    )
