"""Read original frozen UWP strings/xrefs and decompile selected functions."""

import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

os.environ["IDADIR"] = r"D:\Program Files\IDA Professional 9.3"
import ida_funcs
import ida_hexrays
import idapro
import idautils
import pefile

root = Path(__file__).resolve().parent
pe = pefile.PE(str(root.parent / "baseline-x64" / "NeteaseMusic.dll"), fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
work = tempfile.TemporaryDirectory(prefix="ida-comments-", dir=root)
temp_root = Path(work.name).resolve()
if temp_root.parent != root or not temp_root.name.startswith("ida-comments-"):
    raise RuntimeError("Unexpected temporary IDA directory")
database = temp_root / "analysis.i64"
shutil.copyfile(root.parent / "analysis.i64", database)
rc = idapro.open_database(str(database), False)
if rc != 0:
    raise RuntimeError(rc)


def containing(ea):
    f = ida_funcs.get_func(ea)
    return f.start_ea if f else None


def refs(ea):
    return [(hex(x.frm), hex(containing(x.frm)) if containing(x.frm) else None) for x in idautils.XrefsTo(ea)]


def decomp(ea):
    f = containing(ea)
    if not f:
        return
    try:
        c = ida_hexrays.decompile(f)
        (root / f"{f:x}.c").write_text(str(c), encoding="utf-8")
    except Exception as e:
        print("decompile failed", hex(f), e)


try:
    if len(sys.argv) > 1:
        for s in sys.argv[1:]:
            ea = int(s, 16)
            print(hex(ea), refs(ea))
            decomp(ea)
    else:
        b = bytes(pe.__data__)
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){2,}", b):
            s = m.group().decode("utf-16le")
            if s in (
                "/eapi/v1/comment/like",
                "/eapi/v1/comment/unlike",
                "/eapi/v1/resource/comments",
                "/eapi/v1/resource/comments/get",
                "threadId",
                "commentId",
                "HasMoreComment",
                "/eapi/v1/resource/commentInfo",
                "LoadingComment",
                "LoadedComment",
                "beforeTime",
            ):
                ea = base + pe.get_rva_from_offset(m.start()) - 12
                print(s, hex(ea), refs(ea))
                for x in idautils.XrefsTo(ea):
                    decomp(x.frm)
finally:
    idapro.close_database(False)
    work.cleanup()
