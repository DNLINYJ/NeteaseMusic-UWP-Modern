"""Inspect the original startup state machine in a private IDA database."""

import os
import shutil
import sys
from pathlib import Path

os.environ["IDADIR"] = r"D:\Program Files\IDA Professional 9.3"
import ida_funcs
import ida_hexrays
import idapro
import idautils

ROOT = Path(__file__).resolve().parent
database = ROOT / "startup.i64"
if not database.exists():
    shutil.copyfile(ROOT.parent / "analysis.i64", database)
status = idapro.open_database(str(database), False)
if status:
    raise RuntimeError(status)

try:
    targets = [int(x, 16) for x in sys.argv[1:]] or [0x180B6DD10, 0x180B6DDE8]
    found = set()
    for target in targets:
        function = ida_funcs.get_func(target)
        if function:
            found.add(function.start_ea)
        references = []
        for ref in idautils.XrefsTo(target):
            function = ida_funcs.get_func(ref.frm)
            references.append((hex(ref.frm), hex(function.start_ea) if function else None))
            if function:
                found.add(function.start_ea)
        print(hex(target), references, flush=True)
    for address in sorted(found):
        try:
            source = str(ida_hexrays.decompile(address))
            (ROOT / f"{address:x}.c").write_text(source, encoding="utf-8")
            print(hex(address), len(source), flush=True)
        except Exception as error:
            print(hex(address), type(error).__name__, flush=True)
finally:
    idapro.close_database(False)
