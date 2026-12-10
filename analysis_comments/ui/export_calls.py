import os
import shutil
import sys
from pathlib import Path

os.environ["IDADIR"] = r"D:\Program Files\IDA Professional 9.3"
import ida_funcs
import ida_hexrays
import idapro
import idautils

root = Path(__file__).resolve().parent
db = root / "clean.i64"
if not db.is_file():
    shutil.copyfile(root.parent.parent / "analysis.i64", db)
rc = idapro.open_database(str(db), False)
print("open", rc, flush=True)
if rc:
    raise SystemExit(rc)
seen = set()


def visit(ea, depth):
    f = ida_funcs.get_func(ea)
    if not f or f.start_ea in seen:
        return
    a = f.start_ea
    seen.add(a)
    xr = list(idautils.XrefsTo(a))
    sc = []
    for x in xr:
        cf = ida_funcs.get_func(x.frm)
        if cf:
            sc.append(cf.start_ea)
    try:
        data = str(ida_hexrays.decompile(a))
        (root / f"{a:x}.c").write_text(data, encoding="utf8")
    except Exception:
        pass
    print(f"{a:x}", [hex(x) for x in sc][:15], flush=True)
    if depth:
        for x in sc[:10]:
            visit(x, depth - 1)


for a, d in (
    [(int(arg, 16), 0) for arg in sys.argv[1:]]
    if len(sys.argv) > 1
    else [
        (0x180FB6690, 3),
        (0x180FB5FB0, 3),
        (0x180FB68F0, 3),
        (0x180FB6210, 2),
        (0x180E80550, 0),
        (0x18129A4E0, 1),
        (0x18129A0C0, 1),
    ]
):
    visit(a, d)
idapro.close_database(False)
