import bisect
import json
import re
import sys
from pathlib import Path

import capstone
import pefile

base = Path(r"F:\tmp\网易云音乐UWP分析")
b = (base / "NeteaseMusic.dll.bak.original").read_bytes()
pe = pefile.PE(data=b)
ib = pe.OPTIONAL_HEADER.ImageBase
funcs = sorted((ib + e.struct.BeginAddress, ib + e.struct.EndAddress) for e in pe.DIRECTORY_ENTRY_EXCEPTION)


def owner(addr):
    i = bisect.bisect_right(funcs, (addr, 2**64)) - 1
    return funcs[i] if i >= 0 and addr < funcs[i][1] else (addr, addr + 64)


ss = {
    ib + pe.get_rva_from_offset(m.start()) - 12: m.group().decode("utf-16-le")
    for m in re.finditer(rb"(?:[ -~]\x00){1,}", b)
}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def dump(addr):
    a, e = owner(addr)
    print("FUNCTION", hex(a), hex(e))
    for x, n, m, o in md.disasm_lite(pe.get_data(a - ib, e - a), a):
        comment = ""
        mm = re.search(r"rip ([+-]) (0x[0-9a-f]+)", o)
        if mm:
            target = x + n + (1 if mm[1] == "+" else -1) * int(mm[2], 16)
            if target in ss:
                comment = " ; " + ss[target]
        print(f"{x:#x} {m} {o}{comment}")


if len(sys.argv) > 1:
    for a in sys.argv[1:]:
        dump(int(a, 16))
else:
    textsec = next(s for s in pe.sections if s.Name.startswith(b".text"))
    found = []
    for a, n, m, o in md.disasm_lite(textsec.get_data(), ib + textsec.VirtualAddress):
        if m == "lea" and "rip" in o:
            mm = re.search(r"rip ([+-]) (0x[0-9a-f]+)", o)
            if mm:
                target = a + n + (1 if mm[1] == "+" else -1) * int(mm[2], 16)
                if target in ss and any(
                    x in ss[target].lower() for x in ["playlist", "song/detail", "trackids", "limit"]
                ):
                    found.append(
                        {
                            "address": hex(a),
                            "asm": m + " " + o,
                            "target": hex(target),
                            "string": ss[target],
                            "function": list(map(hex, owner(a))),
                        }
                    )
        elif re.search(r"\b0x3e8\b", o):
            found.append({"address": hex(a), "asm": m + " " + o, "function": list(map(hex, owner(a)))})
    Path(__file__).with_name("xrefs.json").write_text(json.dumps(found, ensure_ascii=False, indent=2), encoding="utf-8")
    print("found", len(found))
    print("\n".join(str(x) for x in found if "detail" in x.get("string", "")))
