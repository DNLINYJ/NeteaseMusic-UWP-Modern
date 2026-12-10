"""Inject a native COM dispatcher while preserving the original .NET Native P/Invoke boundary.

The managed thunk still calls at E45523 and returns to E45525. The additional
block performs register moves only; it never calls native code in GC cooperative mode.
"""

import struct


def align(n, alignment):
    return (n + alignment - 1) & -alignment


FILTER_SETUP = 0x180E45E0B
FILTER_CONTINUE = 0x180E45E23
FILTER_SETUP_BYTES = bytes.fromhex("488b10 488b3cfa 4c8b4570 498bd6 488bc8 488bc7 488975c0")
FILTER_TYPE = 0x1800569D8
FILTER_WRAPPER_RETURN = 0x180E7F3F0
FILTER_ADAPTER_RETURN = 0x18159A734


def check_filter_callsite(pe):
    """Check both callers, interface metadata, stack layout, and the runtime's return address."""
    windows = [
        (0x18159A722, bytes.fromhex("488d0d3f63e9fe 41b906000000 e84c4c8eff")),
        (0x180430A70, struct.pack("<Q", FILTER_TYPE)),
        (0x180C071D0, struct.pack("<Q", FILTER_TYPE)),
        (0x180C071E8, bytes.fromhex("d56dcba4 0209 9e43 bfd7e12552b165ce")),
        (0x180E7F380, bytes.fromhex("555356574156 4883ec50 488d6c2430")),
        (
            0x180E7F3CC,
            bytes.fromhex("498b5608 f6c201 7404 488b52ff 488d4d00 48894c2420 4c8bc8 448bc3 488bcf e8e069fcff"),
        ),
        (0x180E45DD0, bytes.fromhex("555356574154415541564157 4881ec88000000 488dac2480000000")),
        (FILTER_SETUP, FILTER_SETUP_BYTES),
        (0x180E45E2E, bytes.fromhex("4c8d1524000000 4c8955a0")),
        (0x180E45E57, bytes.fromhex("ffd0 488b4db0")),
    ]
    for va, expected in windows:
        offset = pe.offset(va)
        if pe.data[offset : offset + len(expected)] != expected:
            raise ValueError(f"IHttpFilter callsite differs from verified baseline at {va:#x}")


def filter_setup_stub(address, iat_va):
    """Select the async sender only for the known HttpClient adapter's filter call."""
    code = bytearray()
    bypass_fixups = []

    def rip(instruction, target):
        code.extend(bytes.fromhex(instruction))
        code.extend(struct.pack("<i", target - (address + len(code) + 4)))

    def skip_unless_equal():
        code.extend(b"\x75\x00")
        bypass_fixups.append(len(code) - 1)

    code.extend(bytes.fromhex("488b10 4c8b14fa"))  # r10 = original vtable[slot]
    code.extend(bytes.fromhex("83ff06"))  # cmp edi,6
    skip_unless_equal()
    rip("4c8d1d", FILTER_TYPE)
    code.extend(bytes.fromhex("4c39db"))  # cmp rbx,r11
    skip_unless_equal()
    rip("4c8d1d", FILTER_WRAPPER_RETURN)
    code.extend(bytes.fromhex("4c395d48"))  # cmp [rbp+48h],r11
    skip_unless_equal()
    # Only after checking the wrapper's return address inspect its caller.
    # The original wrapper allocates 78h; the inner thunk's rbp is 48h
    # below its entry stack pointer. The outer return is at rbp+48h+80h.
    rip("4c8d1d", FILTER_ADAPTER_RETURN)
    code.extend(bytes.fromhex("4c399dc8000000"))  # cmp [rbp+C8h],r11
    skip_unless_equal()
    code.extend(bytes.fromhex("4c89d7 4d89d1"))  # rdi and r9 = original native function
    rip("4c8b15", iat_va)  # r10 = NcmSendWithRecovery
    code.extend(bytes.fromhex("eb03"))
    bypass = len(code)
    code.extend(bytes.fromhex("4c89d7"))  # non-intercepted calls preserve r9
    for offset in bypass_fixups:
        code[offset] = bypass - (offset + 1)
    # Same self, request, out parameter and saved GC reference as the original.
    code.extend(bytes.fromhex("4c8b4570 498bd6 488bc8 4c89d0 488975c0"))
    rip("e9", FILTER_CONTINUE)
    return bytes(code)


def add_dispatch_import(
    pe,
    dll="NcmModern.dll",
    symbol="NcmDispatch2",
    *,
    include_filter=False,
    comment_ui_blocks=(),
    startup_blocks=(),
    startup_state_size=0,
    playmode_blocks=(),
    playmode_state_size=0,
    lyric_blocks=(),
):
    data = pe.data
    if include_filter:
        check_filter_callsite(pe)
    file_alignment = pe.u32(pe.opt + 36)
    section_alignment = pe.u32(pe.opt + 32)
    count = pe.u16(pe.nt + 6)
    if pe.section_table + (count + 3) * 40 > min(s["raw"] for s in pe.sections):
        raise ValueError("No space for new section headers")
    extra_headers = pe.section_table + count * 40
    if any(data[extra_headers : extra_headers + 120]):
        raise ValueError("New section headers would overwrite existing data")
    new_rva = align(max(s["rva"] + max(s["vsize"], s["rawsize"]) for s in pe.sections), section_alignment)
    # Duplicate the original descriptor list unchanged, adding one local helper DLL.
    import_dir = pe.opt + 112 + 8
    imp = pe.offset(pe.base + pe.u32(import_dir))
    descriptors = bytearray()
    while any(data[imp : imp + 20]):
        descriptors += data[imp : imp + 20]
        imp += 20
    descriptor_size = len(descriptors) + 40
    rw = bytearray(descriptors + bytes(40))
    while len(rw) % 8:
        rw += b"\0"
    ilt = len(rw)
    symbols = [symbol, "NcmSendWithRecovery"] if include_filter else [symbol]
    playmode_mode_iat_index = None
    playmode_counters_iat_index = None
    if playmode_blocks:
        playmode_mode_iat_index = len(symbols)
        symbols.append("NcmSinglePlayMode")
        playmode_counters_iat_index = len(symbols)
        symbols.append("NcmPlayModeCounters")
    lyric_snapshot_iat_index = None
    if lyric_blocks:
        lyric_snapshot_iat_index = len(symbols)
        symbols.append("NcmLyricTrackSnapshot")
    table_size = 8 * (len(symbols) + 1)
    rw += bytes(table_size)
    iat = len(rw)
    rw += bytes(table_size)
    dll_offset = len(rw)
    rw += dll.encode("ascii") + b"\0"
    struct.pack_into("<IIIII", rw, len(descriptors), new_rva + ilt, 0, 0, new_rva + dll_offset, new_rva + iat)
    for index, imported in enumerate(symbols):
        if len(rw) % 2:
            rw += b"\0"
        name_offset = len(rw)
        rw += b"\0\0" + imported.encode("ascii") + b"\0"
        struct.pack_into("<Q", rw, ilt + 8 * index, new_rva + name_offset)
        struct.pack_into("<Q", rw, iat + 8 * index, new_rva + name_offset)
    startup_state_va = None
    if startup_state_size:
        while len(rw) % 16:
            rw += b"\0"
        startup_state_va = pe.base + new_rva + len(rw)
        rw += bytes(startup_state_size)
    playmode_state_va = None
    if playmode_state_size:
        while len(rw) % 16:
            rw += b"\0"
        playmode_state_va = pe.base + new_rva + len(rw)
        rw += bytes(playmode_state_size)
    code_rva = align(new_rva + len(rw), section_alignment)
    code_va = pe.base + code_rva
    # rdi still contains the slot at this point. Original native function goes in r8.
    stub = bytearray.fromhex("448bcf 488b10 4c8b04fa 498bd6 488bc8")
    stub += b"\x48\x8b\x05" + struct.pack("<i", pe.base + new_rva + iat - (code_va + len(stub) + 7))
    stub += bytes.fromhex("488975c0")
    stub += b"\xe9" + struct.pack("<i", 0x180E454EF - (code_va + len(stub) + 5))
    # Give the out-of-line body chained unwind metadata for its existing frame.
    exception_dir = pe.opt + 112 + 3 * 8
    pdata_offset = pe.offset(pe.base + pe.u32(exception_dir))
    pdata_size = pe.u32(exception_dir + 4)
    pdata = bytearray(data[pdata_offset : pdata_offset + pdata_size])
    site = 0x180E454DB
    expected = bytes.fromhex("488b10 488b3cfa 498bd6 488bc8 488bc7 488975c0")
    blocks = [(site, expected, code_va, bytes(stub), "COM dispatcher register setup", None, "jmp")]
    code = bytearray(stub)
    if include_filter:
        code.extend(b"\xcc" * (align(len(code), 16) - len(code)))
        filter_va = code_va + len(code)
        filter_iat = pe.base + new_rva + iat + 8
        filter_stub = filter_setup_stub(filter_va, filter_iat)
        blocks.append(
            (
                FILTER_SETUP,
                FILTER_SETUP_BYTES,
                filter_va,
                filter_stub,
                "IHttpFilter async send register setup",
                None,
                "jmp",
            )
        )
        code.extend(filter_stub)
    comment_start = len(blocks)
    for site_va, original, emit, description in comment_ui_blocks:
        if len(original) < 5 or data[pe.offset(site_va) : pe.offset(site_va) + len(original)] != original:
            raise ValueError(f"Comment UI patch differs from the original code at {site_va:#x}")
        code.extend(b"\xcc" * (align(len(code), 16) - len(code)))
        block_va = code_va + len(code)
        block = emit(block_va)
        if not block:
            raise ValueError(f"Empty comment UI block for {site_va:#x}")
        blocks.append((site_va, original, block_va, block, description, None, "jmp"))
        code.extend(block)
    startup_start = len(blocks)
    if startup_blocks and startup_state_va is None:
        raise ValueError("startup_blocks requires startup_state_size > 0")
    for entry in startup_blocks:
        if len(entry) == 4:
            site_va, original, emit, description = entry
            patch_kind = "jmp"
        else:
            site_va, original, emit, description, patch_kind = entry
        min_len = 7 if patch_kind == "lea_r8" else 5
        if len(original) < min_len or data[pe.offset(site_va) : pe.offset(site_va) + len(original)] != original:
            raise ValueError(f"Startup patch differs from the original code at {site_va:#x}")
        code.extend(b"\xcc" * (align(len(code), 16) - len(code)))
        block_va = code_va + len(code)
        block, unwind_ranges = emit(block_va, startup_state_va)
        if not block:
            raise ValueError(f"Empty startup block for {site_va:#x}")
        if unwind_ranges is not None:
            cursor = 0
            for sub_start, sub_end, uw_bytes in unwind_ranges:
                if sub_start != cursor or sub_end <= sub_start or sub_end > len(block):
                    raise ValueError(f"Invalid unwind sub-range ({sub_start}, {sub_end}) for {site_va:#x}")
                if not uw_bytes or len(uw_bytes) % 4 != 0 or (uw_bytes[0] & 7) != 1:
                    raise ValueError(f"Invalid custom UNWIND_INFO for {site_va:#x}")
                cursor = sub_end
            if cursor != len(block):
                raise ValueError(f"Unwind sub-ranges do not cover full block for {site_va:#x}")
        blocks.append((site_va, original, block_va, block, description, unwind_ranges, patch_kind))
        code.extend(block)
    playmode_start = len(blocks)
    playmode_mode_iat = (
        pe.base + new_rva + iat + 8 * playmode_mode_iat_index if playmode_mode_iat_index is not None else None
    )
    playmode_counters_iat = (
        pe.base + new_rva + iat + 8 * playmode_counters_iat_index if playmode_counters_iat_index is not None else None
    )
    if playmode_blocks and playmode_state_va is None:
        raise ValueError("playmode_blocks requires playmode_state_size > 0")
    for site_va, original, emit, description in playmode_blocks:
        if len(original) < 5 or data[pe.offset(site_va) : pe.offset(site_va) + len(original)] != original:
            raise ValueError(f"PlayMode patch differs from the original code at {site_va:#x}")
        code.extend(b"\xcc" * (align(len(code), 16) - len(code)))
        block_va = code_va + len(code)
        block = emit(block_va, playmode_state_va, playmode_mode_iat, playmode_counters_iat)
        if not block:
            raise ValueError(f"Empty playmode block for {site_va:#x}")
        blocks.append((site_va, original, block_va, block, description, None, "jmp"))
        code.extend(block)
    lyric_start = len(blocks)
    lyric_snapshot_iat = (
        pe.base + new_rva + iat + 8 * lyric_snapshot_iat_index if lyric_snapshot_iat_index is not None else None
    )
    for site_va, original, emit, description in lyric_blocks:
        if len(original) < 5 or data[pe.offset(site_va) : pe.offset(site_va) + len(original)] != original:
            raise ValueError(f"Lyric patch differs from the original code at {site_va:#x}")
        code.extend(b"\xcc" * (align(len(code), 16) - len(code)))
        block_va = code_va + len(code)
        block = emit(block_va, lyric_snapshot_iat)
        if not block:
            raise ValueError(f"Empty lyric block for {site_va:#x}")
        blocks.append((site_va, original, block_va, block, description, None, "jmp"))
        code.extend(block)
    ro_rva = align(code_rva + len(code), section_alignment)
    unwinds = bytearray()
    original_entries = list(struct.iter_unpack("<III", pdata))
    total_new_pdata = sum(len(b[5]) if b[5] is not None else 1 for b in blocks)
    unwinds_base_rva = ro_rva + pdata_size + 12 * total_new_pdata
    parents = []
    for site_va, _, block_va, block, _, unwind_ranges, _ in blocks:
        block_rva = block_va - pe.base
        if unwind_ranges is None:
            parent = next((row for row in original_entries if row[0] <= site_va - pe.base < row[1]), None)
            if not parent:
                raise ValueError(f"No original unwind entry for {site_va:#x}")
            parent_unwind = pe.offset(pe.base + parent[2])
            if data[parent_unwind] & 7 != 1:
                raise ValueError("Unsupported original unwind version")
            unwind_rva = unwinds_base_rva + len(unwinds)
            pdata += struct.pack("<III", block_rva, block_rva + len(block), unwind_rva)
            unwinds += bytes((0x21, 0, 0, data[parent_unwind + 3])) + struct.pack("<III", *parent)
            parents.append(parent)
        else:
            range_meta = []
            for sub_start, sub_end, uw_bytes in unwind_ranges:
                unwind_rva = unwinds_base_rva + len(unwinds)
                pdata += struct.pack("<III", block_rva + sub_start, block_rva + sub_end, unwind_rva)
                unwinds += uw_bytes
                range_meta.append([block_rva + sub_start, block_rva + sub_end, unwind_rva])
            parents.append(range_meta)
    all_entries = list(struct.iter_unpack("<III", pdata))
    if all_entries != sorted(all_entries):
        raise ValueError("Generated .pdata table is not sorted by RVA")
    ro = pdata + unwinds
    appended = []
    for name, rva, content, flags in [
        (b".ncmi", new_rva, rw, 0xC0000040),
        (b".ncmc", code_rva, code, 0x60000020),
        (b".ncmu", ro_rva, ro, 0x40000040),
    ]:
        raw = align(len(data), file_alignment)
        rawsize = align(len(content), file_alignment)
        data += bytes(raw - len(data)) + content + bytes(rawsize - len(content))
        header = name.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", len(content), rva, rawsize, raw, 0, 0, 0, 0, flags)
        h = pe.section_table + (count + len(appended)) * 40
        pe.patch(name.decode() + " header", h, bytes(40), header)
        appended.append(dict(name=name.decode(), rva=rva, raw=raw, rawsize=rawsize, size=len(content), flags=flags))

    def value(name, offset, new):
        pe.patch(name, offset, bytes(data[offset : offset + 4]), struct.pack("<I", new))

    pe.patch("PE section count", pe.nt + 6, struct.pack("<H", count), struct.pack("<H", count + 3))
    value("PE SizeOfImage", pe.opt + 56, align(ro_rva + len(ro), section_alignment))
    value("PE SizeOfCode", pe.opt + 4, pe.u32(pe.opt + 4) + appended[1]["rawsize"])
    value("PE SizeOfInitializedData", pe.opt + 8, pe.u32(pe.opt + 8) + appended[0]["rawsize"] + appended[2]["rawsize"])
    value("PE import RVA", import_dir, new_rva)
    value("PE import size", import_dir + 4, descriptor_size)
    value("PE exception RVA", exception_dir, ro_rva)
    value("PE exception size", exception_dir + 4, len(pdata))
    for site_va, original, block_va, _, description, _, patch_kind in blocks:
        if patch_kind == "lea_r8":
            patched = b"\x4c\x8d\x05" + struct.pack("<i", block_va - (site_va + 7)) + b"\x90" * (len(original) - 7)
        elif patch_kind == "jmp":
            patched = b"\xe9" + struct.pack("<i", block_va - (site_va + 5)) + b"\x90" * (len(original) - 5)
        else:
            raise ValueError(f"Unknown patch_kind {patch_kind!r}")
        pe.patch(description, pe.offset(site_va), original, patched)
    # Critical invariant: the managed runtime knows this exact native return address.
    if data[pe.offset(0x180E45523) : pe.offset(0x180E45523) + 6] != bytes.fromhex("ffd0488b4db0"):
        raise ValueError("P/Invoke boundary was changed")
    report = {
        "sections": appended,
        "dispatcher_va": hex(code_va),
        "iat_va": hex(pe.base + new_rva + iat),
        "original_call_va": "0x180e45523",
        "native_return_va": "0x180e45525",
        "stub_bytes": stub.hex(),
        "chained_unwind": list(parents[0]),
    }
    if include_filter:
        report["filter"] = dict(
            dispatcher_va=hex(filter_va),
            iat_va=hex(filter_iat),
            original_call_va="0x180e45e57",
            native_return_va="0x180e45e59",
            wrapper_return_va=hex(FILTER_WRAPPER_RETURN),
            adapter_return_va=hex(FILTER_ADAPTER_RETURN),
            interface_type_va=hex(FILTER_TYPE),
            stub_bytes=filter_stub.hex(),
            chained_unwind=list(parents[1]),
        )
    if startup_start > comment_start:
        report["comment_ui"] = [
            dict(name=b[4], site_va=hex(b[0]), block_va=hex(b[2]), stub_bytes=b[3].hex(), chained_unwind=list(parent))
            for b, parent in zip(blocks[comment_start:startup_start], parents[comment_start:startup_start], strict=True)
        ]
    if playmode_start > startup_start:
        report["startup_state_va"] = hex(startup_state_va)
        report["startup_state_size"] = startup_state_size
        report["startup"] = [
            dict(
                name=b[4],
                site_va=hex(b[0]),
                block_va=hex(b[2]),
                stub_bytes=b[3].hex(),
                **(dict(chained_unwind=list(parent)) if b[5] is None else dict(unwind_ranges=parent)),
            )
            for b, parent in zip(
                blocks[startup_start:playmode_start], parents[startup_start:playmode_start], strict=True
            )
        ]
    if lyric_start > playmode_start:
        report["playmode_state_va"] = hex(playmode_state_va)
        report["playmode_state_size"] = playmode_state_size
        report["playmode_mode_iat_va"] = hex(playmode_mode_iat)
        report["playmode_counters_iat_va"] = hex(playmode_counters_iat)
        report["playmode"] = [
            dict(name=b[4], site_va=hex(b[0]), block_va=hex(b[2]), stub_bytes=b[3].hex(), chained_unwind=list(parent))
            for b, parent in zip(blocks[playmode_start:lyric_start], parents[playmode_start:lyric_start], strict=True)
        ]
    if len(blocks) > lyric_start:
        report["lyric_snapshot_iat_va"] = hex(lyric_snapshot_iat)
        report["lyric"] = [
            dict(name=b[4], site_va=hex(b[0]), block_va=hex(b[2]), stub_bytes=b[3].hex(), chained_unwind=list(parent))
            for b, parent in zip(blocks[lyric_start:], parents[lyric_start:], strict=True)
        ]
    return report
