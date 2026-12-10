"""Checked register-only branches for this x64 comments view model."""

import struct

from keystone import KS_ARCH_X86, KS_MODE_64, Ks

GROUP_LIST = 0x180232BC8
GROUP_ARRAY = 0x1803F4AD8
GROUP = 0x18001AFA8
ROW_LIST = 0x1801AC310
ROW_ARRAY = 0x1803EC5B0
ROW = 0x18001AD80
CLOSURE = 0x1800B5860
CLEAR = 0x180FB4490
APPLY = 0x1812139C0


def asm(code, where):
    return bytes(Ks(KS_ARCH_X86, KS_MODE_64).asm(code, where)[0])


def guard(pe, va, raw):
    data = bytes.fromhex(raw) if isinstance(raw, str) else raw
    off = pe.offset(va)
    if bytes(pe.data[off : off + len(data)]) != data:
        raise ValueError(f"Unexpected comments code at {va:#x}")


def descriptor(va, before, source, name):
    return (va, bytes.fromhex(before), lambda address: asm(source, address), name)


def like_thread_blocks(pe):
    guard(pe, 0x180FB7B5C, "488d4978 498bd0")
    guard(pe, 0x180FB7B69, "448bbc24b0000000 44897f28 4c898f80000000")
    guard(pe, 0x180FB7B8A, "488b4620 48894720")
    sites = ((0x180FB6382, 0x180FB6398, 0x180FB63E8), (0x180FB5A22, 0x180FB5A38, 0x180FB5A88))
    out = []
    for site, send, skip in sites:
        # For this row class the original model builder stored the pair together.
        # For any different class preserve the original projection unchanged.
        source = f"""
         mov rcx,[rdi+0x18]
         lea r10,[{ROW:#x}]
         cmp [rcx],r10
         jne original
         mov rdx,[rcx+0x78]
         test rdx,rdx
         jz fallback
         cmp dword ptr [rdx+8],0
         jne ready
        fallback:
         mov r10,[rsi+0x80]
         test r10,r10
         jz cancel
         mov r11,[rcx+0x80]
         test r11,r11
         jz cancel
         cmp r11,[r10+0x20]
         jne cancel
         mov r11d,[rcx+0x28]
         cmp r11d,[r10+0x18]
         jne cancel
        original:
         mov r10,[rsi+0x80]
         mov rdx,[r10+0x10]
        ready:
         mov r8,[rcx+0x20]
         mov rcx,rbx
         jmp {send:#x}
        cancel:
         mov byte ptr [rcx+0x70],0
         mov byte ptr [rdi+0x30],0
         jmp {skip:#x}
        """
        out.append(
            descriptor(
                site,
                "488b8e80000000 488b5110 488b4f18 4c8b4120 488bcb",
                source,
                "Use selected comment's thread and 64-bit comment id",
            )
        )
    return out


# The caller has explicitly requested a refresh of an already loaded, non-paged
# comment list. RAX is the current resource descriptor. Verify every visible
# comment's original thread, resource number and resource kind. Unknown collection
# representations, empty groups and oversized counts take the old clear path.
def visible_rows_guard(fail):
    return f"""
      mov rcx,[r13+0x58]
      test rcx,rcx
      jz {fail}
      mov rcx,[rcx+8]
      test rcx,rcx
      jz {fail}
      lea r11,[{GROUP_LIST:#x}]
      cmp [rcx],r11
      jne {fail}
      mov edx,[rcx+0x10]
      test edx,edx
      jz {fail}
      cmp edx,16
      ja {fail}
      mov rcx,[rcx+8]
      test rcx,rcx
      jz {fail}
      lea r11,[{GROUP_ARRAY:#x}]
      cmp [rcx],r11
      jne {fail}
      cmp rdx,[rcx+8]
      ja {fail}
     groups:
      dec edx
      mov r8,[rcx+rdx*8+0x10]
      test r8,r8
      jz {fail}
      lea r11,[{GROUP:#x}]
      cmp [r8],r11
      jne {fail}
      mov r8,[r8+8]
      test r8,r8
      jz {fail}
      lea r11,[{ROW_LIST:#x}]
      cmp [r8],r11
      jne {fail}
      mov r9d,[r8+0x10]
      test r9d,r9d
      jz {fail}
      cmp r9d,2048
      ja {fail}
      mov r8,[r8+8]
      test r8,r8
      jz {fail}
      lea r11,[{ROW_ARRAY:#x}]
      cmp [r8],r11
      jne {fail}
      cmp r9,[r8+8]
      ja {fail}
     rows:
      dec r9d
      mov r10,[r8+r9*8+0x10]
      test r10,r10
      jz {fail}
      lea r11,[{ROW:#x}]
      cmp [r10],r11
      jne {fail}
      mov r11,[rax+0x20]
      cmp [r10+0x80],r11
      jne {fail}
      mov r11d,[rax+0x18]
      cmp [r10+0x28],r11d
      jne {fail}
      mov r11,[rax+0x10]
      cmp [r10+0x78],r11
      jne {fail}
      test r9d,r9d
      jnz rows
      test edx,edx
      jnz groups
    """


def refresh_blocks(pe):
    # The closure uses two GC references (+8,+24), a bool (+16) and seven
    # bytes of alignment padding. Use the padding solely for a scalar resource
    # kind+1 and its <=48-bit resource number, never an untracked reference.
    guard(
        pe,
        CLOSURE - 40,
        "e0ffffffffffffff 1800000000000000 e0ffffffffffffff 0800000000000000 0200000000000000 0000240028000000",
    )
    guard(pe, GROUP_LIST, "0000240528000000")
    guard(pe, ROW_LIST, "0000240528000000")
    guard(pe, GROUP_ARRAY, "0800220118000000" + struct.pack("<Q", GROUP).hex())
    guard(pe, ROW_ARRAY, "0800220118000000" + struct.pack("<Q", ROW).hex())
    guard(pe, 0x181299075, "b201 498bcd e8810a0000")
    guard(pe, 0x181299084, "e817b1f7ff b201 498bcd e8fdb3d1ff")
    guard(pe, 0x181213980, "53 4883ec20 488bd9")
    guard(pe, 0x1812139B8, "90 4883c420 5b c3")
    prepare = f"""
     cmp byte ptr [r13+0x50],1
     jne legacy
     cmp byte ptr [r13+0x63],0
     jne legacy
     mov rax,[r13+0x80]
     test rax,rax
     jz legacy
     mov r11,[rax+0x10]
     test r11,r11
     jz legacy
     cmp dword ptr [r11+8],0
     je legacy
     mov r11,[rax+0x20]
     test r11,r11
     jz legacy
     shr r11,48
     jnz legacy
     cmp dword ptr [rax+0x18],253
     ja legacy
     {visible_rows_guard("legacy")}
     mov r10,[r15+0x38]
     lea r11,[{CLOSURE:#x}]
     cmp [r10],r11
     jne legacy
     mov edx,[rax+0x18]
     inc edx
     mov [r10+0x11],dl
     mov rcx,[rax+0x20]
     mov [r10+0x12],ecx
     shr rcx,32
     mov [r10+0x16],cx
     jmp 0x1812990ba
    legacy:
     xor edx,edx
     mov rcx,r13
     jmp 0x181299084
    """
    blocks = [
        descriptor(0x18129907F, "33d2 498bcd", prepare, "Retain matching displayed comments during manual refresh")
    ]
    for va, offset, raw, original, cont in [
        (0x181299143, 0x70, "488d5570 498bcd", 0x18129914A, 0x18129914F),
        (0x1812992A1, 0xA0, "488d95a0000000 498bcd", 0x1812992AB, 0x1812992B0),
    ]:
        cursor = f"""
         lea rdx,[rbp+{offset}]
         mov rcx,r13
         mov rax,[r15+0x38]
         cmp byte ptr [rax+0x11],0
         je {original:#x}
         pxor xmm0,xmm0
         movups [rdx],xmm0
         mov rax,rdx
         jmp {cont:#x}
        """
        blocks.append(descriptor(va, raw, cursor, "Request first page independently of retained rows"))
    same = """mov r10,[rcx+0x80]
     test r10,r10
     jz different
     cmp byte ptr [rcx+0x63],0
     jne different
     cmp byte ptr [rcx+0x50],1
     jne different
     movzx r11d,byte ptr [rbx+0x11]
     dec r11d
     cmp r11d,[r10+0x18]
     jne different
     mov r11d,[rbx+0x12]
     movzx r8d,word ptr [rbx+0x16]
     shl r8,32
     or r11,r8
     cmp r11,[r10+0x20]
     jne different"""
    front = f"""
     mov rdx,[rbx+8]
     mov rdx,[rdx+0x30]
     mov rcx,[rbx+0x18]
     cmp byte ptr [rbx+0x11],0
     je normal
     test rdx,rdx
     jz different
     {same}
     xor edx,edx
     lea rax,[{CLEAR:#x}]
     jmp 0x181213999
    normal:
     movzx r8d,byte ptr [rbx+0x10]
     lea rax,[{APPLY:#x}]
     jmp 0x181213999
    different:
     jmp 0x1812139b8
    """
    blocks.append(
        descriptor(
            0x181213988,
            "488b5108 440fb64110 488b5230 488b4918",
            front,
            "Replace matching comment rows only on successful UI dispatch",
        )
    )
    after = f"""
     mov rcx,[rbx+0x18]
     cmp byte ptr [rbx+0x11],0
     je normal
     {same}
     mov byte ptr [rbx+0x11],0
     movzx r8d,byte ptr [rbx+0x10]
     mov rdx,[rbx+8]
     mov rdx,[rdx+0x30]
     add rsp,0x20
     pop rbx
     jmp {APPLY:#x}
    normal:
     cmp byte ptr [rcx+0x50],1
     jmp 0x1812139a6
    different:
     jmp 0x1812139b8
    """
    blocks.append(
        descriptor(0x18121399E, "488b4b18 80795001", after, "Apply the new comment page after the original cleanup")
    )
    return blocks


def patch_refresh_call(pe):
    # Existing GC safe-point return address remains exactly 0x18121399E.
    pe.patch(
        "Call selected original managed comment method at its original safe point",
        pe.offset(0x181213999),
        bytes.fromhex("e822000000"),
        bytes.fromhex("909090ffd0"),
    )


def patch_comment_add_error_message(pe):
    # ResourceCommentAddResponse.ParseStatus (0x1814D5CA0): preserve AppResponseBase's
    # server refusal message for non-400/407 codes (e.g. 250/-462/301/315/405) instead
    # of overwriting *a4 with hardcoded "评论失败".
    pe.patch(
        "Preserve server refusal message in ResourceCommentAddResponse",
        pe.offset(0x1814D5CE5),
        bytes.fromhex("3d97010000751e"),
        bytes.fromhex("3d97010000752e"),
    )
