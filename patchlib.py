"""Small checked PE patching primitives. All offsets refer to the pristine x64 DLL."""

import hashlib
import struct
from dataclasses import asdict, dataclass

BASELINE_SHA256 = "77e278099fd7ecbcce0acc3578d60ec28a2879e84d0bfd47797261f9d306b4d1"
BUNDLE_SHA256 = "769344a900cf88ee2c6fa7cdea2c5794d34c0e3963cec969ae2b60efdf76ab7a"


@dataclass
class Change:
    name: str
    offset: int
    before: str
    after: str


class PE:
    def __init__(self, data):
        self.data = bytearray(data)
        self.changes = []
        if self.data[:2] != b"MZ":
            raise ValueError("Not a PE file")
        self.nt = self.u32(0x3C)
        if self.data[self.nt : self.nt + 4] != b"PE\0\0":
            raise ValueError("Invalid PE header")
        self.opt = self.nt + 24
        if self.u16(self.opt) != 0x20B:
            raise ValueError("Only the verified x64 PE32+ baseline is supported")
        self.base = struct.unpack_from("<Q", self.data, self.opt + 24)[0]
        self.section_table = self.opt + self.u16(self.nt + 20)
        self.sections = []
        for i in range(self.u16(self.nt + 6)):
            h = self.section_table + 40 * i
            self.sections.append(
                dict(
                    header=h,
                    name=bytes(self.data[h : h + 8]).rstrip(b"\0").decode(),
                    vsize=self.u32(h + 8),
                    rva=self.u32(h + 12),
                    rawsize=self.u32(h + 16),
                    raw=self.u32(h + 20),
                )
            )

    def u16(self, offset):
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset):
        return struct.unpack_from("<I", self.data, offset)[0]

    def offset(self, va):
        rva = va - self.base
        for s in self.sections:
            if s["rva"] <= rva < s["rva"] + s["rawsize"]:
                return s["raw"] + rva - s["rva"]
        raise ValueError(f"VA {va:#x} is not backed by file bytes")

    def patch(self, name, offset, before, after):
        if len(before) != len(after):
            raise ValueError("In-place patches must preserve byte count")
        actual = bytes(self.data[offset : offset + len(before)])
        if actual != before:
            raise ValueError(f"{name}: baseline mismatch at {offset:#x}: {actual.hex()}")
        if before == after:
            return
        for c in self.changes:
            if max(c.offset, offset) < min(c.offset + len(bytes.fromhex(c.after)), offset + len(after)):
                raise ValueError(f"Overlapping patches: {name} / {c.name}")
        self.data[offset : offset + len(after)] = after
        self.changes.append(Change(name, offset, before.hex(), after.hex()))

    def frozen_string(self, name, va, old, new):
        """Extend only into verified zero bytes after a frozen UTF-16 string."""
        start = self.offset(va)
        old_bytes = old.encode("utf-16le")
        new_bytes = new.encode("utf-16le")
        count = max(len(old_bytes), len(new_bytes)) + 2
        expected = old_bytes + bytes(count - len(old_bytes))
        replacement = new_bytes + bytes(count - len(new_bytes))
        self.patch(
            name + " length", start + 8, struct.pack("<I", len(old_bytes) // 2), struct.pack("<I", len(new_bytes) // 2)
        )
        self.patch(name + " UTF16", start + 12, expected, replacement)

    def report(self):
        return [asdict(c) for c in self.changes]


def verified_baseline(data):
    actual = hashlib.sha256(data).hexdigest()
    if actual != BASELINE_SHA256:
        raise ValueError(f"Wrong DLL baseline: {actual}")
    return PE(data)


def patch_https(pe):
    # These are real endpoint strings. XML namespaces and diagnostic messages are not URLs to rewrite.
    for name, va, old in [
        ("API base HTTPS", 0x180B42780, "http://music.163.com"),
        ("Image host p3 HTTPS", 0x180B427C0, "http://p3.music.126.net"),
        ("Image host p4 HTTPS", 0x180B42808, "http://p4.music.126.net"),
        ("Password recovery HTTPS", 0x180B81D80, "http://reg.163.com/getpasswd/RetakePassword.jsp"),
        (
            "QQ share HTTPS",
            0x180BC9E30,
            "http://connect.qq.com/widget/shareqq/index.html?site={0}&title={1}&summary={2}&pics={3}&url={4}&&from=qq",
        ),
    ]:
        pe.frozen_string(name, va, old, old.replace("http://", "https://", 1))
