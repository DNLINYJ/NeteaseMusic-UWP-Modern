"""Verify and live-execute the NeteaseMusicNative.dll FileMappingWrapper::InitFile fix.

Proves two things directly on real WinRT execution against isolated temp files:
1. Baseline NeteaseMusicNative.dll crashes with 0xC0000005 (STATUS_ACCESS_VIOLATION)
   when InitFile() runs on a non-empty all-zero (16KB or 1-byte) file.
2. Patched NeteaseMusicNative.dll returns S_OK / true without crashing and trims all
   7 edge cases accurately, with intact x64 RtlVirtualUnwind metadata.
"""

import ctypes
import os
import struct
import subprocess
import sys
import tempfile
import uuid
from ctypes import wintypes
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analysis_startup.native_filemapping_patch import (
    INITFILE_LOOP_AFTER,
    INITFILE_LOOP_RVA,
    patch_native_filemapping,
)

VCLIBS_DIR = r"C:\Program Files\WindowsApps\Microsoft.VCLibs.140.00_14.0.33519.0_x64__8wekyb3d8bbwe"
FACTORY_IID = uuid.UUID("b4cccc90-4cb7-32cb-921e-6d79b210f995")
PUBLIC_IID = uuid.UUID("138a6820-6533-36c4-aa63-3859595baf39")


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_uuid(cls, u: uuid.UUID):
        b = u.bytes_le
        d1, d2, d3 = struct.unpack_from("<IHH", b, 0)
        return cls(d1, d2, d3, (ctypes.c_ubyte * 8)(*b[8:]))


def _run_initfile_worker(dll_path: str, file_path: str):
    """Child-process worker: instantiate FileMappingWrapper via WinRT and call InitFile + GetLength."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    combase = ctypes.WinDLL("combase", use_last_error=True)

    # Suppress WER/error dialog if baseline crashes as expected.
    kernel32.SetErrorMode(0x0001 | 0x0002 | 0x8000)

    kernel32.SetDllDirectoryW.argtypes = [wintypes.LPCWSTR]
    kernel32.SetDllDirectoryW.restype = wintypes.BOOL
    assert kernel32.SetDllDirectoryW(VCLIBS_DIR), "SetDllDirectoryW failed"

    combase.RoInitialize.argtypes = [ctypes.c_int]
    combase.RoInitialize.restype = ctypes.c_long
    hr = combase.RoInitialize(1)  # RO_INIT_MULTITHREADED
    assert hr in (0, 1), f"RoInitialize failed: {hr:#x}"

    combase.WindowsCreateString.argtypes = [wintypes.LPCWSTR, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p)]
    combase.WindowsCreateString.restype = ctypes.c_long
    combase.WindowsDeleteString.argtypes = [ctypes.c_void_p]
    combase.WindowsDeleteString.restype = ctypes.c_long

    def mk_hstring(text: str):
        hs = ctypes.c_void_p()
        res = combase.WindowsCreateString(text, len(text), ctypes.byref(hs))
        assert res == 0, f"WindowsCreateString failed: {res:#x}"
        return hs

    mod = ctypes.WinDLL(dll_path)
    get_factory = mod.DllGetActivationFactory
    get_factory.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    get_factory.restype = ctypes.c_long

    class_hs = mk_hstring("NeteaseMusicNative.FileMappingWrapper")
    af_ptr = ctypes.c_void_p()
    hr = get_factory(class_hs, ctypes.byref(af_ptr))
    assert hr == 0 and af_ptr.value, f"DllGetActivationFactory failed: {hr:#x}"

    # QI for __IFileMappingWrapperFactory
    qi_fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p))
    rel_fn = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)

    def vtable_at(obj_ptr, index):
        vt = ctypes.c_void_p.from_address(obj_ptr.value).value
        return ctypes.c_void_p.from_address(vt + index * 8).value

    factory_ptr = ctypes.c_void_p()
    iid_factory = GUID.from_uuid(FACTORY_IID)
    hr = qi_fn(vtable_at(af_ptr, 0))(af_ptr, ctypes.byref(iid_factory), ctypes.byref(factory_ptr))
    assert hr == 0 and factory_ptr.value, f"QI Factory failed: {hr:#x}"

    # CreateInstance(HSTRING filePath, HSTRING szName, uint32 createExtendLength, void** outObj) -> slot 6
    create_fn = ctypes.WINFUNCTYPE(
        ctypes.c_long,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    )
    path_hs = mk_hstring(file_path)
    name_hs = mk_hstring(f"NcmPatchTest_{os.getpid()}")
    obj_ptr = ctypes.c_void_p()
    hr = create_fn(vtable_at(factory_ptr, 6))(factory_ptr, path_hs, name_hs, 0x4000, ctypes.byref(obj_ptr))
    assert hr == 0 and obj_ptr.value, f"CreateInstance failed: {hr:#x}"

    # QI for __IFileMappingWrapperPublicNonVirtuals
    pub_ptr = ctypes.c_void_p()
    iid_pub = GUID.from_uuid(PUBLIC_IID)
    hr = qi_fn(vtable_at(obj_ptr, 0))(obj_ptr, ctypes.byref(iid_pub), ctypes.byref(pub_ptr))
    assert hr == 0 and pub_ptr.value, f"QI Public failed: {hr:#x}"

    # Slot 8: InitFile(boolean* outOk)
    init_fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte))
    ok = ctypes.c_ubyte(0)
    hr = init_fn(vtable_at(pub_ptr, 8))(pub_ptr, ctypes.byref(ok))
    assert hr == 0, f"InitFile HR failed: {hr:#x}"

    # Slot 9: GetLength(int64* outLen)
    len_fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int64))
    length = ctypes.c_int64(-1)
    hr = len_fn(vtable_at(pub_ptr, 9))(pub_ptr, ctypes.byref(length))
    assert hr == 0, f"GetLength HR failed: {hr:#x}"

    rel_fn(vtable_at(pub_ptr, 2))(pub_ptr)
    rel_fn(vtable_at(obj_ptr, 2))(obj_ptr)
    rel_fn(vtable_at(factory_ptr, 2))(factory_ptr)
    rel_fn(vtable_at(af_ptr, 2))(af_ptr)
    combase.WindowsDeleteString(name_hs)
    combase.WindowsDeleteString(path_hs)
    combase.WindowsDeleteString(class_hs)
    print(f"OK ok={ok.value} length={length.value}")


def test_disassembly_and_unwind(patched: bytes):
    pe = pefile.PE(data=patched, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    off = pe.get_offset_from_rva(INITFILE_LOOP_RVA)
    assert patched[off : off + len(INITFILE_LOOP_AFTER)] == INITFILE_LOOP_AFTER
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = [
        (ins.address - ib, ins.mnemonic, ins.op_str) for ins in md.disasm(INITFILE_LOOP_AFTER, ib + INITFILE_LOOP_RVA)
    ]
    expected = [
        (0x5B42, "movzx", "edx, byte ptr [rcx + r14]"),
        (0x5B47, "test", "dl, 0xdf"),
        (0x5B4A, "jne", "0x180005b54"),
        (0x5B4C, "mov", "ebx, ecx"),
        (0x5B4E, "sub", "ecx, 1"),
        (0x5B51, "jae", "0x180005b42"),
        (0x5B53, "nop", ""),
    ]
    assert insns == expected, f"Disassembly mismatch:\n  got:      {insns}\n  expected: {expected}"

    # Verify .pdata entry [0x5b42..0x5b66) still encloses the patched loop intact.
    pdata = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    poff = pe.get_offset_from_rva(pdata.VirtualAddress)
    found = None
    for j in range(0, pdata.Size, 12):
        b, e, u = struct.unpack_from("<III", patched, poff + j)
        if b <= INITFILE_LOOP_RVA < e:
            found = (b, e, u)
            break
    assert found == (0x5B42, 0x5B66, 0x8BBD0), f"Unexpected .pdata entry: {found}"
    print("PASS: disassembly and .pdata invariants verified")


def run_worker(dll_path: Path, target_file: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--worker", str(dll_path), str(target_file)],
        capture_output=True,
        text=True,
        timeout=15,
    )


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        _run_initfile_worker(sys.argv[2], sys.argv[3])
        return

    baseline_path = ROOT / "baseline-x64" / "NeteaseMusicNative.dll"
    baseline_bytes = baseline_path.read_bytes()
    patched_bytes, report = patch_native_filemapping(baseline_bytes)
    print("Patch report:", report)
    test_disassembly_and_unwind(patched_bytes)

    with tempfile.TemporaryDirectory(prefix="ncm_fm_test_") as td:
        tdir = Path(td)
        patched_dll = tdir / "NeteaseMusicNative.dll"
        patched_dll.write_bytes(patched_bytes)

        # 1. Prove baseline CRASHES with STATUS_ACCESS_VIOLATION (caught by ctypes SEH or raw 0xC0000005)
        for label, payload in [("16KB_all_zeros", b"\x00" * 0x4000), ("1byte_zero", b"\x00")]:
            f = tdir / f"base_{label}.log"
            f.write_bytes(payload)
            res = run_worker(baseline_path, f)
            code_u32 = res.returncode & 0xFFFFFFFF
            is_av = (code_u32 == 0xC0000005) or (res.returncode != 0 and "access violation reading" in res.stderr)
            assert is_av, (
                f"Expected baseline access violation on {label}, got {code_u32:#x} stdout={res.stdout!r} stderr={res.stderr!r}"
            )
            print(
                f"PASS: baseline reproduced exact access violation on {label} ({res.stderr.splitlines()[-1] if res.stderr else hex(code_u32)})"
            )

        # 2. Prove patched DLL succeeds cleanly on all 7 edge cases
        cases = [
            ("empty_0bytes", b"", b""),
            ("1byte_zero", b"\x00", b""),
            ("1byte_space", b" ", b""),
            ("16KB_all_zeros", b"\x00" * 0x4000, b""),
            ("16KB_mixed_zeros", b"hello" + b"\x00" * (0x4000 - 5), b"hello"),
            ("no_trailing_trim", b"hello", b"hello"),
            ("trailing_spaces_and_zeros", b"a   \x00\x00  \x00", b"a"),
        ]
        for label, before, expected_after in cases:
            f = tdir / f"patched_{label}.log"
            f.write_bytes(before)
            res = run_worker(patched_dll, f)
            assert res.returncode == 0, (
                f"Patched failed on {label}: rc={res.returncode:#x} stdout={res.stdout!r} stderr={res.stderr!r}"
            )
            expected_out = f"OK ok=1 length={len(expected_after)}"
            assert res.stdout.strip() == expected_out, (
                f"Unexpected output on {label}: {res.stdout!r} != {expected_out!r}"
            )
            actual = f.read_bytes()
            assert actual == expected_after, (
                f"File content mismatch on {label}: {len(actual)} bytes != {len(expected_after)}"
            )
            print(f"PASS: patched {label} -> ok=1, trimmed {len(before)} -> {len(actual)} bytes")

    print("ALL NATIVE FILEMAPPING TESTS PASSED")


if __name__ == "__main__":
    main()
