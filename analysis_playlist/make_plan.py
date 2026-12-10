import hashlib
import json
import struct
from collections import Counter
from pathlib import Path

import capstone
import pefile

ROOT = Path(__file__).resolve().parents[1]
src = ROOT / "baseline-x64" / "NeteaseMusic.dll"
b = src.read_bytes()
pe = pefile.PE(data=b)
ib = pe.OPTIONAL_HEADER.ImageBase
assert hashlib.sha256(b).hexdigest() == "77e278099fd7ecbcce0acc3578d60ec28a2879e84d0bfd47797261f9d306b4d1"
funcs = {ib + e.struct.BeginAddress: ib + e.struct.EndAddress for e in pe.DIRECTORY_ENTRY_EXCEPTION}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
windows = [
    0x1811C8240,
    0x1811C9460,
    0x1811A3590,
    0x1811E6DE0,
    0x1811EA830,
    0x1811F0000,
    0x1811F10F0,
    0x1811FA060,
    0x1811FABB0,
    0x181201930,
    0x18120BEA0,
    0x18120DC80,
    0x181210B50,
    0x18121D490,
    0x181224020,
    0x181306430,
    0x181312A90,
    0x18137F7E0,
    0x18137FB40,
    0x18138D020,
    0x18138D4B0,
    0x18138DB40,
    0x18138DBE0,
    0x18138DE30,
    0x18138E0B0,
    0x18138EA90,
    0x18138ECE0,
    0x18138EF60,
    0x18138F890,
    0x181401E90,
]
# These functions end in playback/append dispatch. The +/-1000 constants choose
# a bounded song window around the selected index, rather than API batch size.
records = []


def add_ins(ins, group, function):
    fields = []
    if ins.imm_size == 4:
        val = struct.unpack_from("<i", ins.bytes, ins.imm_offset)[0]
        if abs(val) == 1000:
            fields.append((ins.imm_offset, val))
    if ins.disp_size == 4:
        val = struct.unpack_from("<i", ins.bytes, ins.disp_offset)[0]
        if val == -1000:
            fields.append((ins.disp_offset, val))
    for off, val in fields:
        records.append(
            dict(
                group=group,
                function=hex(function),
                instruction_va=hex(ins.address),
                instruction=ins.mnemonic + " " + ins.op_str,
                original_instruction=bytes(ins.bytes).hex(),
                patch_va=hex(ins.address + off),
                file_offset=pe.get_offset_from_rva(ins.address + off - ib),
                old_value=val,
                scale=1 if val > 0 else -1,
                old_bytes=bytes(ins.bytes[off : off + 4]).hex(),
            )
        )


for a in [0x180F4AC20, 0x180F4CF70]:
    for ins in md.disasm(pe.get_data(a - ib, funcs[a] - a), a):
        add_ins(ins, "queue_capacity", a)
for a in windows:
    c = Path(__file__).with_name(hex(a)[2:] + ".c").read_text(encoding="utf-8")
    assert any(x in c for x in ["sub_180F6B4C0", "sub_180F68B80", "sub_181152000"]) or a == 0x18138DB40, hex(a)
    n = len(records)
    for ins in md.disasm(pe.get_data(a - ib, funcs[a] - a), a):
        add_ins(ins, "playback_window", a)
    assert len(records) > n, hex(a)
selected = {
    "selection_resolver": [0x180F7D085],
    "play_all_load_target": [0x1812018C0, 0x1812018CA, 0x181204CD8, 0x181204CE2],
    "playlist_request_n": [0x181230548, 0x1813E1155, 0x1813E202E, 0x1813E2246],
    "playlist_cache_window": [0x1812049DC, 0x18120880C, 0x1813E13BC],
}
for group, addrs in selected.items():
    for a in addrs:
        ins = next(md.disasm(pe.get_data(a - ib, 16), a))
        add_ins(ins, group, max(x for x in funcs if x <= a))
assert len({r["patch_va"] for r in records}) == len(records)
plan = dict(
    baseline_sha256=hashlib.sha256(b).hexdigest(),
    image_base=hex(ib),
    default_limit=100000,
    records=records,
    preserved_batch_instructions=[
        "0x18120061a",
        "0x18120062e",
        "0x181200a7b",
        "0x181200a94",
        "0x181231121",
        "0x181231486",
        "0x18123148f",
        "0x1812315b2",
    ],
)
Path(__file__).with_name("playlist-patches.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")

print(len(records), dict(Counter(x["group"] for x in records)))
for r in records:
    print(r["group"], r["instruction_va"], r["instruction"], r["old_bytes"])
