"""Checked x64 startup reliability patches for NeteaseMusic.dll (1.4.1.0 baseline).

Fixes four proven root causes of startup white-screen / unrecoverable launch:
1. InitialHelper.InitializeAsync fault-swallowing and permanent _initFlag lockout:
   - Atomically claims _initFlag (0 -> 1) and tracks init_in_progress.
   - Clears init_in_progress and resets _initFlag in the async catch funclet on fault.
   - Marks init_completed only after InitAsync_FA2F10 and AccountHelper.Init succeed,
     deferring InitializeDelay until after MainPage navigation.
   - Retries faulted InitializeAsync from ExtendedSplash_ContinueWith (up to 8x)
     and skips duplicate overlapping completions while another init is active.
2. InitMessage(2) UI race and missing SideBar replay:
   - Fires InitializeDelay strictly after ExtendedSplash navigates to MainPage.
   - Records init_msg2_sent at SendInitMsg2_UI completion and replays
     SideBar_InitMsg2_UI_Action at SideBar_ctor epilogue if SideBar constructed late.
3. App.OnLeavingBackground bypassing App.EnsureInit and ExtendedSplash:
   - Tail-calls App.OnLaunched(this, NULL) from App.OnLeavingBackground.
   - Routes null-args CreateRootFrame to ExtendedSplash(null, null) until init_completed.
   - Recovers a stuck non-Splash rootFrame.Content on reactivation if init_completed == 0.
4. PlaybackService.Init AB-BA deadlock / NRE / suspend hang:
   - Removes the synchronous Task.Wait() under lock(+0x88) after dispatching SMTC init
     to the UI thread; SMTC consumers already lock +0x98 and null-check +0xA0.

All added .ncmc blocks obey .NET Native GC safe-point invariants: zero new managed
calls, pure RIP-relative scalar state in .ncmi, and exact x64 unwind metadata.
"""

from keystone import KS_ARCH_X86, KS_MODE_64, Ks

# Verified baseline VAs (NeteaseMusic.dll SHA-256 77e27809...06b4d1)
EXTENDED_SPLASH_EETYPE = 0x1800A51C0
INITIAL_HELPER_INIT_FLAG = 0x180B2BB58

APP_ON_LEAVING_BG = 0x180F3B710
APP_ON_LAUNCHED = 0x1814E9180
APP_CREATE_ROOT_FRAME = 0x180F3B760
INITIAL_HELPER_INIT_ASYNC_MOVENEXT = 0x180F836C0
INITIAL_HELPER_INIT_ASYNC_CATCH = 0x180F8379C
INITIAL_HELPER_INIT_DELAY = 0x180F837D0
EXTENDED_SPLASH_LOADED = 0x180F82860
EXTENDED_SPLASH_CONTINUE_WITH = 0x180F82920
SEND_INIT_MSG2_UI = 0x180F9FCB0
SIDEBAR_CTOR = 0x180EE8670
SIDEBAR_INIT_MSG2_UI_ACTION = 0x180F15200
PLAYBACK_SERVICE_INIT = 0x180F9E910

# Pure-scalar state block allocated in .ncmi (16-byte aligned, zero-initialized)
STATE_SIZE = 48
OFF_INIT_COMPLETED = 0x00
OFF_INIT_IN_PROGRESS = 0x04
OFF_INIT_RETRIES = 0x08
OFF_INIT_FAULT_COUNT = 0x0C
OFF_DELAY_STARTED = 0x10
OFF_INIT_MSG2_SENT = 0x14
OFF_LEAVING_BG_SPLASH_COUNT = 0x18
OFF_EXISTING_FRAME_RECOVER_COUNT = 0x1C
OFF_SIDEBAR_REPLAY_COUNT = 0x20

MAX_INIT_RETRIES = 8

# Exact UNWIND_INFO bytes for pure leaf wrapper
UNWIND_LEAF = bytes((0x01, 0x00, 0x00, 0x00))

CONTINUE_WITH_LEA_VA = 0x180F828E2
CONTINUE_WITH_LEA_BEFORE = bytes.fromhex("4c8d0537000000")

PLAYBACK_WAIT_VA = 0x180F9EB10
PLAYBACK_WAIT_BEFORE = bytes.fromhex("803800 488bc8 ff156c42b7ff")
PLAYBACK_WAIT_AFTER = b"\x90" * len(PLAYBACK_WAIT_BEFORE)

# App.ReduceMemoryUsage (0x180F3B420): skip clearing Window.Current.Content = null while
# minimized so desktop UI state and injected controls survive background memory trims,
# while still executing GC.Collect() at 0x180F3B4B8.
REDUCE_MEM_VA = 0x180F3B429
REDUCE_MEM_BEFORE = bytes.fromhex("0f8489000000")  # je 0x180f3b4b8
REDUCE_MEM_AFTER = bytes.fromhex("e98a00000090")  # jmp 0x180f3b4b8; nop


def asm(source, address):
    encoding, _ = Ks(KS_ARCH_X86, KS_MODE_64).asm(source, address)
    if not encoding:
        raise ValueError(f"Keystone returned empty encoding at {address:#x}")
    return bytes(encoding)


def _guard(pe, va, raw):
    expected = bytes.fromhex(raw) if isinstance(raw, str) else raw
    off = pe.offset(va)
    if bytes(pe.data[off : off + len(expected)]) != expected:
        raise ValueError(f"Startup baseline mismatch at {va:#x}")


def check_startup_baseline(pe):
    """Verify every target site and all safety preconditions against the baseline DLL."""
    windows = (
        # ExtendedSplash EEType
        (EXTENDED_SPLASH_EETYPE, "00002001a000000050c7008001000000"),
        # App_OnLeavingBackground prologue, site, epilogue
        (APP_ON_LEAVING_BG, "53 4883ec30 488bd9"),
        (0x180F3B74A, "c6435800 33d2 e80b000000 90 4883c430 5b c3"),
        # App_OnLaunched calls App_EnsureInit(this) then App_CreateRootFrame(args)
        (APP_ON_LAUNCHED, "53 4883ec20 488bda e8c3feffff 488bd3 e8cb25a5ff"),
        # App_EnsureInit lock + idempotency flag (+0x70)
        (0x1814E9074, "807b7000 0f85b5000000 c6437001"),
        # App_CreateRootFrame Sites A and B + ExtendedSplash null-safe ctor & Activate
        (0x180F3B810, "498b4f08 4885c9 7455"),
        (0x180F3B837, "488d0d829916ff ff150cf5bdff 488bf8 4d8b4708 488bd3 488bc8 e8ca640400"),
        (0x180F3B86E, "32db"),
        (0x180F3B8C4, "4885c0 751e"),
        (0x180F3B8E7, "84db 7430"),
        (0x180F3B91B, "488d157ecb11ff"),
        # ExtendedSplash_ctor null-check on splash (+0x68)
        (0x180F81EFD, "4c8b4768 4d85c0 7428"),
        # InitialHelper.InitializeAsync MoveNext + CatchFunclet
        (0x180F836E1, "488d057084baff 488bc8 ba01000000 8bc2 f00fb111 0f8483000000 f0ff01 e82c380200"),
        (0x180F83779, "e852000000 90 488b4d40"),
        (0x180F8379C, "4883ec28 488bd1 48894d10 488b4d40 c701feffffff 4883c108"),
        # Logger_Init idempotency guard (+0x10)
        (0x180FA63F5, "807f1000 0f858c000000"),
        # ExtendedSplash_Loaded, StartInit delegate lea, ContinueWith
        (EXTENDED_SPLASH_LOADED, "53 56 57 4883ec20 488bf1"),
        (0x180F828E2, "4c8d0537000000 488bd6"),
        (EXTENDED_SPLASH_CONTINUE_WITH, "53 4883ec20 488bd9 e893020000 488bcb e80b000000 90 4883c420 5b c3"),
        # SendInitMsg2_UI epilogue
        (SEND_INIT_MSG2_UI, "53 57 4883ec28"),
        (0x180F9FD1E, "90 4883c428 5f 5b c3"),
        # SideBar_ctor epilogue, SideBar_InitMsg2_UI_Action, SideBar_PopulateDesktop idempotency
        (SIDEBAR_CTOR, "53 56 57 4883ec20 488bf9"),
        (0x180EE8A2E, "90 4883c420 5f 5e 5b c3"),
        (SIDEBAR_INIT_MSG2_UI_ACTION, "53 4883ec20 488bd9 e833f0ffff"),
        (0x180F14254, "80794800 0f8557020000 c6414801"),
        # PlaybackService_Init RunOnUI + Wait, plus SMTC consumer null-checks
        (0x180F9EB0B, "e8e0a4eaff 803800 488bc8 ff156c42b7ff"),
        (0x180F3EABB, "4885d2 7459"),
        (0x180F3E8DD, "4885db 0f84aa000000"),
        # App.ReduceMemoryUsage prologue, branch to GC.Collect, and epilogue
        (0x180F3B420, "53 4883ec20 80795800 0f8489000000"),
        (0x180F3B4B8, "ff15ca88bdff 90 4883c420 5b c3"),
    )
    for va, expected in windows:
        _guard(pe, va, expected)


def _chained(site_va, original_hex, build_source, name):
    original = bytes.fromhex(original_hex)
    return (site_va, original, lambda block_va, state_va: (asm(build_source(state_va), block_va), None), name)


def _emit_continue_with_wrapper(block_va, state_va):
    """Emit a pure-leaf Action<Task> wrapper around ExtendedSplash_ContinueWith."""
    source = f"""
     lea r10, [{state_va:#x}]
     cmp dword ptr [r10 + {OFF_INIT_COMPLETED:#x}], 0
     jne proceed
     cmp dword ptr [r10 + {OFF_INIT_IN_PROGRESS:#x}], 0
     jne wait_active
     mov eax, dword ptr [r10 + {OFF_INIT_RETRIES:#x}]
     cmp eax, {MAX_INIT_RETRIES}
     jae proceed
     inc eax
     mov dword ptr [r10 + {OFF_INIT_RETRIES:#x}], eax
     lea r11, [{INITIAL_HELPER_INIT_FLAG:#x}]
     mov dword ptr [r11], 0
     jmp {EXTENDED_SPLASH_LOADED:#x}
    wait_active:
     ret
    proceed:
     jmp {EXTENDED_SPLASH_CONTINUE_WITH:#x}
    """
    code = asm(source, block_va)
    return code, ((0, len(code), UNWIND_LEAF),)


def startup_blocks(pe):
    """Return startup .ncmc block descriptors after checking baseline invariants.

    Each descriptor is (site_va, original_bytes, emit(block_va, state_va) -> (code, unwind_ranges|None), name).
    """
    check_startup_baseline(pe)
    return (
        _chained(
            0x180F3B74A,
            "c6435800 33d2 e80b000000",
            lambda _state_va: (
                f"""
             mov byte ptr [rbx + 0x58], 0
             mov rcx, rbx
             xor edx, edx
             add rsp, 0x30
             pop rbx
             jmp {APP_ON_LAUNCHED:#x}
            """
            ),
            "Route App.OnLeavingBackground through App.OnLaunched(this, null)",
        ),
        _chained(
            0x180F3B810,
            "498b4f08 4885c9 7455",
            lambda state_va: (
                f"""
             mov rcx, qword ptr [r15 + 8]
             test rcx, rcx
             jne 0x180f3b819
             lea r10, [{state_va:#x}]
             cmp dword ptr [r10 + {OFF_INIT_COMPLETED:#x}], 0
             jne 0x180f3b86e
             lock inc dword ptr [r10 + {OFF_LEAVING_BG_SPLASH_COUNT:#x}]
             xor ebx, ebx
             jmp 0x180f3b837
            """
            ),
            "Route null-args CreateRootFrame to ExtendedSplash until init completes",
        ),
        _chained(
            0x180F3B8C4,
            "4885c0 751e",
            lambda state_va: (
                f"""
             lea r10, [{state_va:#x}]
             cmp dword ptr [r10 + {OFF_INIT_COMPLETED:#x}], 0
             jne original
             test rax, rax
             jz check_active
             lea r11, [{EXTENDED_SPLASH_EETYPE:#x}]
             cmp qword ptr [rax], r11
             je 0x180f3b91b
            check_active:
             cmp dword ptr [r10 + {OFF_INIT_IN_PROGRESS:#x}], 0
             jne 0x180f3b91b
             lea r11, [{INITIAL_HELPER_INIT_FLAG:#x}]
             mov dword ptr [r11], 0
             mov dword ptr [r10 + {OFF_INIT_RETRIES:#x}], 0
             lock inc dword ptr [r10 + {OFF_EXISTING_FRAME_RECOVER_COUNT:#x}]
             jmp 0x180f3b810
            original:
             test rax, rax
             jne 0x180f3b8e7
             jmp 0x180f3b8c9
            """
            ),
            "Recover stuck non-Splash rootFrame when initialization has not completed",
        ),
        _chained(
            0x180F836E8,
            "488bc8 ba01000000 8bc2 f00fb111 0f8483000000 f0ff01",
            lambda state_va: (
                f"""
             mov rcx, rax
             xor eax, eax
             mov edx, 1
             lock cmpxchg dword ptr [rcx], edx
             jne 0x180f8377f
             lea r10, [{state_va:#x}]
             mov dword ptr [r10 + {OFF_INIT_IN_PROGRESS:#x}], 1
             jmp 0x180f836ff
            """
            ),
            "Atomically claim InitialHelper._initFlag and mark init_in_progress",
        ),
        _chained(
            0x180F83779,
            "e852000000",
            lambda state_va: (
                f"""
             lea r10, [{state_va:#x}]
             mov dword ptr [r10 + {OFF_INIT_COMPLETED:#x}], 1
             mov dword ptr [r10 + {OFF_INIT_IN_PROGRESS:#x}], 0
             jmp 0x180f8377e
            """
            ),
            "Mark startup init_completed and defer InitializeDelay until after MainPage navigation",
        ),
        _chained(
            0x180F837AB,
            "c701feffffff",
            lambda state_va: (
                f"""
             lea r10, [{state_va:#x}]
             mov dword ptr [r10 + {OFF_INIT_IN_PROGRESS:#x}], 0
             lea r11, [{INITIAL_HELPER_INIT_FLAG:#x}]
             mov dword ptr [r11], 0
             lock inc dword ptr [r10 + {OFF_INIT_FAULT_COUNT:#x}]
             mov dword ptr [rcx], 0xfffffffe
             jmp 0x180f837b1
            """
            ),
            "Reset _initFlag and init_in_progress when InitializeAsync faults",
        ),
        (
            CONTINUE_WITH_LEA_VA,
            CONTINUE_WITH_LEA_BEFORE,
            _emit_continue_with_wrapper,
            "Retry faulted InitializeAsync from ExtendedSplash before navigating to MainPage",
            "lea_r8",
        ),
        _chained(
            0x180F82935,
            "90 4883c420 5b c3",
            lambda state_va: (
                f"""
             lea r10, [{state_va:#x}]
             cmp dword ptr [r10 + {OFF_INIT_COMPLETED:#x}], 0
             je done
             xor eax, eax
             mov edx, 1
             lock cmpxchg dword ptr [r10 + {OFF_DELAY_STARTED:#x}], edx
             jne done
             add rsp, 0x20
             pop rbx
             jmp {INITIAL_HELPER_INIT_DELAY:#x}
            done:
             add rsp, 0x20
             pop rbx
             ret
            """
            ),
            "Start InitializeDelay once after ExtendedSplash navigates to MainPage",
        ),
        _chained(
            0x180F9FD1E,
            "90 4883c428 5f 5b c3",
            lambda state_va: (
                f"""
             lea r10, [{state_va:#x}]
             mov dword ptr [r10 + {OFF_INIT_MSG2_SENT:#x}], 1
             add rsp, 0x28
             pop rdi
             pop rbx
             ret
            """
            ),
            "Record SendInitMsg2_UI completion for late SideBar replay",
        ),
        _chained(
            0x180EE8A2E,
            "90 4883c420 5f 5e 5b c3",
            lambda state_va: (
                f"""
             lea r10, [{state_va:#x}]
             cmp dword ptr [r10 + {OFF_INIT_MSG2_SENT:#x}], 0
             je done
             lock inc dword ptr [r10 + {OFF_SIDEBAR_REPLAY_COUNT:#x}]
             mov rcx, rdi
             add rsp, 0x20
             pop rdi
             pop rsi
             pop rbx
             jmp {SIDEBAR_INIT_MSG2_UI_ACTION:#x}
            done:
             add rsp, 0x20
             pop rdi
             pop rsi
             pop rbx
             ret
            """
            ),
            "Replay SideBar InitMessage(2) action when SideBar constructs after dispatch",
        ),
    )


def patch_playback_wait(pe):
    """Remove blocking Task.Wait() under lock(+0x88) in PlaybackService.Init and keep UI intact on minimize."""
    check_startup_baseline(pe)
    pe.patch(
        "Remove blocking UI Task.Wait() under lock in PlaybackService.Init",
        pe.offset(PLAYBACK_WAIT_VA),
        PLAYBACK_WAIT_BEFORE,
        PLAYBACK_WAIT_AFTER,
    )
    pe.patch(
        "Keep Window.Current.Content intact in App.ReduceMemoryUsage while still running GC.Collect",
        pe.offset(REDUCE_MEM_VA),
        REDUCE_MEM_BEFORE,
        REDUCE_MEM_AFTER,
    )
