"""Check every registered comment UI block against the actual packed x64 DLL."""

import argparse
import hashlib
import itertools
import json
import struct
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analysis_comments.like_count_patch import SITES
from patchlib import PE


def verify(package):
    report = json.loads(package.with_suffix(".report.json").read_text(encoding="utf-8"))
    with ZipFile(package) as archive:
        dll = archive.read("NeteaseMusic.dll")
    assert hashlib.sha256(dll).hexdigest() == report["patched_dll_sha256"]
    pe = PE(dll)
    blocks = report["native_hook"]["comment_ui"]
    directories = pe.opt + 112
    exc_rva = pe.u32(directories + 3 * 8)
    exc_size = pe.u32(directories + 3 * 8 + 4)
    start = pe.offset(pe.base + exc_rva)
    rows = list(struct.iter_unpack("<III", dll[start : start + exc_size]))
    assert rows == sorted(rows)
    assert all(a[1] <= b[0] for a, b in itertools.pairwise(rows))
    by_rva = {row[0]: row for row in rows}
    intervals = []
    for block in blocks:
        site = int(block["site_va"], 16)
        target = int(block["block_va"], 16)
        expected = bytes.fromhex(block["stub_bytes"])
        site_off = pe.offset(site)
        assert dll[site_off] == 0xE9
        assert site + 5 + struct.unpack_from("<i", dll, site_off + 1)[0] == target
        target_off = pe.offset(target)
        assert dll[target_off : target_off + len(expected)] == expected
        row = by_rva[target - pe.base]
        assert row[1] - row[0] == len(expected)
        unwind = pe.offset(pe.base + row[2])
        assert dll[unwind] == 0x21
        parent = struct.unpack_from("<III", dll, unwind + 4)
        assert list(parent) == block["chained_unwind"]
        assert parent[0] <= site - pe.base < parent[1]
        assert by_rva[parent[0]] == parent
        intervals.append((target, target + len(expected)))
    assert sorted(intervals) == intervals
    assert all(a[1] <= b[0] for a, b in itertools.pairwise(intervals))
    assert {site for site, *_ in SITES} <= {int(b["site_va"], 16) for b in blocks}
    print(
        f"PASS: {package.name}, {len(blocks)} comment blocks, exact branch destinations/bytes, "
        "ordered exception table and original unwind parents"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("appx", type=Path)
    verify(parser.parse_args().appx)
