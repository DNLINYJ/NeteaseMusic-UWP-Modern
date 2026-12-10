"""Use the Windows unwinder on the packaged callback epilogue, without executing its code."""

import argparse
import ctypes as ct
import json
import struct
import sys
from pathlib import Path
from zipfile import ZipFile

from capstone import CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM, Cs
from capstone.x86 import X86_REG_RIP

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from patchlib import PE


def audit(path):
    report = json.loads(path.with_suffix(".report.json").read_text(encoding="utf-8"))["native_hook"]
    with ZipFile(path) as z:
        dll = z.read("NeteaseMusic.dll")
    pe = PE(dll)
    size = pe.u32(pe.opt + 56)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ntdll = ct.WinDLL("ntdll")
    unwind = ntdll.RtlVirtualUnwind
    unwind.argtypes = [
        ct.c_ulong,
        ct.c_uint64,
        ct.c_uint64,
        ct.c_void_p,
        ct.c_void_p,
        ct.POINTER(ct.c_void_p),
        ct.POINTER(ct.c_uint64),
        ct.c_void_p,
    ]
    unwind.restype = ct.c_void_p
    for delta in [0, 0x41410000]:
        expected_targets = {
            0x180FB6382: {0x18001AD80},
            0x180FB5A22: {0x18001AD80},
            0x18129907F: {0x180232BC8, 0x1803F4AD8, 0x18001AFA8, 0x1801AC310, 0x1803EC5B0, 0x18001AD80, 0x1800B5860},
            0x181213988: {0x180FB4490, 0x1812139C0},
        }
        for block in report["comment_ui"]:
            va = int(block["block_va"], 16)
            data = bytes.fromhex(block["stub_bytes"])
            actual_targets = set()
            for i in md.disasm(data, va + delta):
                for op in i.operands:
                    if op.type == CS_OP_MEM and op.mem.base == X86_REG_RIP:
                        target = i.address + i.size + op.mem.disp
                        assert pe.base + delta <= target < pe.base + delta + size
                        actual_targets.add(target - delta)
                    elif op.type == CS_OP_MEM and not op.mem.base and not op.mem.index:
                        raise AssertionError(f"Absolute memory access: {i.mnemonic} {i.op_str}")
                    elif i.group(1) and op.type == CS_OP_IMM:
                        assert pe.base + delta <= op.imm < pe.base + delta + size
            assert actual_targets == expected_targets.get(int(block["site_va"], 16), set())
    call = pe.offset(0x181213999)
    assert dll[call : call + 5] == bytes.fromhex("909090ffd0")
    # Allocate a read-only-in-practice in-memory image; no code is executed.
    image = ct.create_string_buffer(size)
    base = ct.addressof(image)
    for s in pe.sections:
        ct.memmove(base + s["rva"], dll[s["raw"] : s["raw"] + s["rawsize"]], s["rawsize"])
    exc = pe.opt + 112 + 3 * 8
    pdata, sz = pe.u32(exc), pe.u32(exc + 4)
    table = ct.string_at(base + pdata, sz)
    entry_by_rva = {row[0]: base + pdata + 12 * k for k, row in enumerate(struct.iter_unpack("<III", table))}
    block = next(x for x in report["comment_ui"] if int(x["site_va"], 16) == 0x18121399E)
    rva = int(block["block_va"], 16) - pe.base
    instructions = list(md.disasm(bytes.fromhex(block["stub_bytes"]), rva))
    ep = next(i for i, ins in enumerate(instructions) if ins.mnemonic == "add" and ins.op_str == "rsp, 0x20")
    assert instructions[ep + 1].mnemonic == "pop" and instructions[ep + 1].op_str == "rbx"
    assert instructions[ep + 2].mnemonic == "jmp"
    stack = ct.create_string_buffer(0x800)
    stack0 = (ct.addressof(stack) + 0x300) & ~15
    entry = stack0 + 8
    sentinel = base + 0x1000
    caller_rbx = 0x1234567
    ct.c_uint64.from_address(entry).value = sentinel
    ct.c_uint64.from_address(entry - 8).value = caller_rbx
    results = []
    for pc, sp, rbx in [
        (instructions[0].address, entry - 0x28, 0xABC),
        (instructions[ep].address, entry - 0x28, 0xABC),
        (instructions[ep + 1].address, entry - 8, 0xABC),
        (instructions[ep + 2].address, entry, caller_rbx),
    ]:
        raw = ct.create_string_buffer(0x600)
        ctx = (ct.addressof(raw) + 15) & ~15

        def field(o, base_ctx=ctx):
            return ct.c_uint64.from_address(base_ctx + o)

        ct.c_uint32.from_address(ctx + 0x30).value = 0x100003
        field(0x98).value = sp
        field(0x90).value = rbx
        field(0xF8).value = base + pc
        est = ct.c_uint64()
        hd = ct.c_void_p()
        unwind(0, base, base + pc, entry_by_rva[rva], ctx, ct.byref(hd), ct.byref(est), None)
        result = (
            pc - rva,
            field(0xF8).value == sentinel,
            field(0x98).value == entry + 8,
            field(0x90).value == caller_rbx,
        )
        results.append(result)
    print("Win64 virtual unwind (block offset, restored RIP/RSP/RBX):", results)
    assert all(all(row[1:]) for row in results), "Unsafe tail-epilogue unwind"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("appx", type=Path)
    audit(ap.parse_args().appx)
