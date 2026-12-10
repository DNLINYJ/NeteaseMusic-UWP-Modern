"""Guarded x64 playlist/queue patch for the original 1.4.1.0 DLL.

Only reviewed constants are modified. API song-detail batches stay at 1000.
This module has no runtime dependencies beyond Python's standard library.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

PLAN_PATH = Path(__file__).with_name("playlist-patches.json")
DEFAULT_LIMIT = 100_000


def apply_playlist_patches(data, limit=DEFAULT_LIMIT, groups=None):
    """Mutate a bytearray and return an auditable list of applied patches.

    Checks every complete original instruction before changing any bytes.
    The caller must verify the source bundle/DLL fingerprint before composing
    this with other patches. Independently used CLI enforces that fingerprint.
    """
    if not isinstance(data, bytearray):
        raise TypeError("data must be a bytearray")
    if not 1001 <= limit <= 100_000:
        raise ValueError("limit must be between 1001 and 100000")
    plan = json.loads(PLAN_PATH.read_text(encoding="utf-8"))
    known = {r["group"] for r in plan["records"]}
    if groups is not None and set(groups) - known:
        raise ValueError("Unknown patch groups: " + str(set(groups) - known))
    rows = [r for r in plan["records"] if groups is None or r["group"] in groups]
    for r in rows:
        delta = int(r["patch_va"], 16) - int(r["instruction_va"], 16)
        start = r["file_offset"] - delta
        expected = bytes.fromhex(r["original_instruction"])
        if bytes(data[start : start + len(expected)]) != expected:
            raise ValueError("Original instruction mismatch at " + r["instruction_va"])
    applied = []
    for r in rows:
        off = r["file_offset"]
        new = struct.pack("<i", limit * r["scale"])
        data[off : off + 4] = new
        applied.append(dict(r, new_value=limit * r["scale"], new_bytes=new.hex()))
    return applied


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    args = ap.parse_args()
    if args.source.resolve() == args.output.resolve():
        raise ValueError("Use a separate output file; source must remain pristine")
    data = bytearray(args.source.read_bytes())
    plan = json.loads(PLAN_PATH.read_text(encoding="utf-8"))
    if hashlib.sha256(data).hexdigest() != plan["baseline_sha256"]:
        raise ValueError("Source is not the verified original x64 DLL")
    report = apply_playlist_patches(data, args.limit)
    args.output.write_bytes(data)
    args.output.with_suffix(".playlist-report.json").write_text(
        json.dumps(dict(limit=args.limit, sha256=hashlib.sha256(data).hexdigest(), patches=report), indent=2),
        encoding="utf-8",
    )
    print(f"Applied {len(report)} checked constants; limit={args.limit}; song-detail batch=1000")


if __name__ == "__main__":
    main()
