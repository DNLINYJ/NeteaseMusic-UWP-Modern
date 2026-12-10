"""Checked x64 patch for NeteaseMusicNative.dll (1.4.1.0 baseline).

Fixes a proven startup crash (0xC0000005 inside NeteaseMusicNative.dll ->
.NET Native FailFast 0x00001007 / RhFailFastReason=7 at SharedLibrary.dll+0x495b2f)
in NeteaseMusicNative::FileMappingWrapper::InitFile (RVA 0x5a50..0x5b9a):

When a memory-mapped log/bilog file (MyBilogFileMappingObject / MyLoggingFileMappingObject)
is non-empty on disk and consists entirely of 0x00 or 0x20 bytes (e.g., extended by
CreateFileMappingFromApp by 0x4000 zero bytes and never truncated due to a hang/kill/exit),
the trailing-whitespace trim loop at RVA 0x5b42..0x5b52 decrements unsigned ecx past 0
without a lower-bound check:

  BEFORE (18 bytes at RVA 0x5b42..0x5b54):
    0x5b42: 42 0f b6 14 31   movzx edx, byte ptr [rcx + r14]
    0x5b47: 8b c1            mov   eax, ecx                 ; dead store
    0x5b49: f6 c2 df         test  dl, 0xdf                 ; 0x00 or 0x20?
    0x5b4c: 75 06            jne   0x180005b54
    0x5b4e: 8b d9            mov   ebx, ecx
    0x5b50: ff c9            dec   ecx                      ; 0 -> 0xFFFFFFFF!
    0x5b52: eb ee            jmp   0x180005b42              ; reads [r14 + 0xFFFFFFFF] -> AV!

  AFTER (18 bytes at RVA 0x5b42..0x5b54):
    0x5b42: 42 0f b6 14 31   movzx edx, byte ptr [rcx + r14]
    0x5b47: f6 c2 df         test  dl, 0xdf                 ; 0x00 or 0x20?
    0x5b4a: 75 08            jne   0x180005b54
    0x5b4c: 8b d9            mov   ebx, ecx                 ; trimmed length = ecx
    0x5b4e: 83 e9 01         sub   ecx, 1                   ; CF=1 iff previous ecx == 0
    0x5b51: 73 ef            jae   0x180005b42              ; continue while no borrow
    0x5b53: 90               nop

Preserves all .pdata / chained UNWIND_INFO metadata ([0x5b42..0x5b66) has prolog=0)
and safely truncates an all-zero/all-space file to 0 bytes via SetFileSize(hFile, 0).
"""

import hashlib

import pefile

NATIVE_BASELINE_SHA256 = "1352182e079db97955869a049d056a401991c31def6da8daa2a0a2f7d5490e77"

INITFILE_LOOP_RVA = 0x5B42
INITFILE_LOOP_BEFORE = bytes.fromhex(
    "420fb61431"  # movzx edx, byte ptr [rcx + r14]
    "8bc1"  # mov eax, ecx
    "f6c2df"  # test dl, 0xdf
    "7506"  # jne +6 (0x5b54)
    "8bd9"  # mov ebx, ecx
    "ffc9"  # dec ecx
    "ebee"  # jmp -18 (0x5b42)
)
INITFILE_LOOP_AFTER = bytes.fromhex(
    "420fb61431"  # movzx edx, byte ptr [rcx + r14]
    "f6c2df"  # test dl, 0xdf
    "7508"  # jne +8 (0x5b54)
    "8bd9"  # mov ebx, ecx
    "83e901"  # sub ecx, 1
    "73ef"  # jae -17 (0x5b42)
    "90"  # nop
)
assert len(INITFILE_LOOP_BEFORE) == 18 and len(INITFILE_LOOP_AFTER) == 18

INITFILE_CONTEXT_BEFORE_RVA = 0x5B38
INITFILE_CONTEXT_BEFORE = bytes.fromhex(
    "488b7c2458"  # mov rdi, qword ptr [rsp + 0x58]
    "8d4dff"  # lea ecx, [rbp - 1]
    "8bdd"  # mov ebx, ebp
)
INITFILE_CONTEXT_AFTER_RVA = 0x5B54
INITFILE_CONTEXT_AFTER = bytes.fromhex(
    "498bce"  # mov rcx, r14
    "ff15e3680600"  # call [free]
    "4c8b742450"  # mov r14, qword ptr [rsp + 0x50]
    "3bdd"  # cmp ebx, ebp
    "730b"  # jae 0x5b71
)


def patch_native_filemapping(dll_bytes: bytes) -> tuple[bytes, dict]:
    """Verify baseline NeteaseMusicNative.dll and apply the InitFile underflow fix."""
    actual_sha = hashlib.sha256(dll_bytes).hexdigest()
    if actual_sha != NATIVE_BASELINE_SHA256:
        raise ValueError(f"NeteaseMusicNative.dll baseline hash mismatch: {actual_sha} != {NATIVE_BASELINE_SHA256}")
    pe = pefile.PE(data=dll_bytes, fast_load=True)
    off_ctx_before = pe.get_offset_from_rva(INITFILE_CONTEXT_BEFORE_RVA)
    off_loop = pe.get_offset_from_rva(INITFILE_LOOP_RVA)
    off_ctx_after = pe.get_offset_from_rva(INITFILE_CONTEXT_AFTER_RVA)
    if dll_bytes[off_ctx_before : off_ctx_before + len(INITFILE_CONTEXT_BEFORE)] != INITFILE_CONTEXT_BEFORE:
        raise ValueError("InitFile pre-loop context bytes mismatch")
    if dll_bytes[off_loop : off_loop + len(INITFILE_LOOP_BEFORE)] != INITFILE_LOOP_BEFORE:
        raise ValueError("InitFile trim loop bytes mismatch")
    if dll_bytes[off_ctx_after : off_ctx_after + len(INITFILE_CONTEXT_AFTER)] != INITFILE_CONTEXT_AFTER:
        raise ValueError("InitFile post-loop context bytes mismatch")

    out = bytearray(dll_bytes)
    out[off_loop : off_loop + len(INITFILE_LOOP_AFTER)] = INITFILE_LOOP_AFTER
    patched = bytes(out)
    return patched, {
        "file": "NeteaseMusicNative.dll",
        "baseline_sha256": actual_sha,
        "patched_sha256": hashlib.sha256(patched).hexdigest(),
        "rva": hex(INITFILE_LOOP_RVA),
        "offset": hex(off_loop),
        "before": INITFILE_LOOP_BEFORE.hex(),
        "after": INITFILE_LOOP_AFTER.hex(),
        "description": "Fix unsigned ecx underflow in FileMappingWrapper::InitFile trailing-zero trim loop",
    }
