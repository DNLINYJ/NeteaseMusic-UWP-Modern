"""Make the original comment model update idempotent on server-confirmed likes.

The .NET Native callback scans each visible comment group, including groups
that may share an instance. A refreshed row may already contain the target
state. In both cases applying the same result twice must preserve its count.
"""

import struct
from functools import partial

# The existing machine code compares the full comment ID; these guards run
# only on its matched edge. They never make calls or change the stack.
SITES = (
    (0x180FB5C40, bytes.fromhex("33d2 488bc8"), 0x180FB5C58, 0, "Comment unlike UI state"),
    (0x180FB5D34, bytes.fromhex("b201 488bc8"), 0x180FB5D4C, 1, "Comment like UI state"),
)


def _guard(block_va, *, site, setup, next_group, desired):
    # rax holds the matching comment object. When the model already matches,
    # skip both setters and continue with the next visible group.
    code = bytearray((0x80, 0x78, 0x58, desired))  # cmp byte ptr [rax+58h], desired
    code += b"\x0f\x84" + struct.pack("<i", next_group - (block_va + 10))
    code += setup
    code += b"\xe9" + struct.pack("<i", site + len(setup) - (block_va + len(code) + 5))
    return bytes(code)


def like_count_blocks(pe):
    # Guard against drift in object layout, the ID-match branch, property
    # setters and the next-group branch before emitting a single patch.
    windows = (
        (0x180FB5C03, "4c8bf0 498b4f20 48394820 7430 ffc7"),
        (0x180FB5CF7, "4c8bf0 498b4f20 48394820 7430 ffc7"),
        (0x180FB5C40, "33d2 488bc8 e866010000 418b565c ffca 498bce e838010000 ffc6"),
        (0x180FB5D34, "b201 488bc8 e872000000 418b565c ffc2 498bce e844000000 ffc6"),
        (0x180FB5D90, "4883ec28 39515c 740f 89515c"),
        (0x180FB5DB0, "4883ec28 385158 740f 885158"),
    )
    for address, hex_bytes in windows:
        offset = pe.offset(address)
        expected = bytes.fromhex(hex_bytes)
        if pe.data[offset : offset + len(expected)] != expected:
            raise ValueError(f"Comment update baseline mismatch at {address:#x}")
    return tuple(
        (site, setup, partial(_guard, site=site, setup=setup, next_group=next_group, desired=desired), description)
        for site, setup, next_group, desired, description in SITES
    )
