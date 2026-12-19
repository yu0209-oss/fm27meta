import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'OUT_DIR', 'ST_DLL')
import os, re, json, struct, shutil
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from keystone import Ks, KS_ARCH_X86, KS_MODE_64

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL
GP_PATCHKIT = cfg.GP_PATCHKIT
OUT_DIR = cfg.OUT_DIR

gp_pe = pefile.PE(GP_PATH, fast_load=True)
st_pe = pefile.PE(ST_PATH, fast_load=True)
gp_raw = open(GP_PATH, 'rb').read()
st_raw = open(ST_PATH, 'rb').read()

def rva_to_off(pe, rva):
    for s in pe.sections:
        va = s.VirtualAddress
        sz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if va <= rva < va + sz:
            return s.PointerToRawData + (rva - va)
    raise ValueError(f"RVA not in sections: {hex(rva)}")

def read_rva(pe, raw, rva, n):
    off = rva_to_off(pe, rva)
    return raw[off:off+n]

md = Cs(CS_ARCH_X86, CS_MODE_64)
ks = Ks(KS_ARCH_X86, KS_MODE_64)

def asm(code_str):
    enc, _ = ks.asm(code_str)
    if enc is None:
        raise RuntimeError(f"Keystone failed on:\n{code_str}")
    return bytes(enc)

with open(GP_PATCHKIT, 'r', encoding='utf-8') as f:
    gp_src = f.read()

gp_codes = {}
for m in re.finditer(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]*)\}', gp_src):
    gp_codes[m.group(1)] = bytes(int(x.strip(), 16) for x in m.group(2).split(',') if x.strip())

gp_sites = {}
gp_site_order = []
for m in re.finditer(r'new Site\s*\{([^\n]+)\},', gp_src):
    body = m.group(1)
    name = re.search(r'Name\s*=\s*"([^"]+)"', body).group(1)
    rva = int(re.search(r'Rva\s*=\s*0x([0-9A-Fa-f]+)', body).group(1), 16)
    back = int(re.search(r'Back\s*=\s*0x([0-9A-Fa-f]+)', body).group(1), 16)
    alt_m = re.search(r'Alt\s*=\s*0x([0-9A-Fa-f]+)', body)
    alt = int(alt_m.group(1), 16) if alt_m else 0
    orig_m = re.search(r'Orig\s*=\s*new byte\[\]\s*\{([^}]*)\}', body)
    orig = bytes(int(x.strip(), 16) for x in orig_m.group(1).split(',') if x.strip())
    code = re.search(r'Code\s*=\s*(\w+)', body).group(1)
    ln = int(re.search(r'Len\s*=\s*(\d+)', body).group(1))
    gp_sites[name] = {'name': name, 'rva': rva, 'back': back, 'alt': alt, 'orig': orig, 'code': code, 'len': ln}
    gp_site_order.append(name)

# ==============================================================================
# FULL SAVE-FRAME REGISTER ADAPTER COMPILER
# ==============================================================================
# Frame layout (FRAME_SIZE = 0x180, 16-byte aligned! Preserves rsp mod 16 for any `call` inside GP cave!):
#   0x00..0x70: 15 GPRs (rax, rbx, rcx, rdx, rsi, rdi, rbp, r8..r15)
#   0x78:       saved RFLAGS
#   0x80..0x170: 16 XMMs (xmm0..xmm15)
#   host_rsp = rsp + 0x180
FRAME_SIZE = 0x180
GPR_LIST = ['rax','rbx','rcx','rdx','rsi','rdi','rbp','r8','r9','r10','r11','r12','r13','r14','r15']
GPR_OFF = {r: i * 8 for i, r in enumerate(GPR_LIST)}
FLAGS_OFF = 0x78
XMM_OFF = {f'xmm{i}': 0x80 + i * 16 for i in range(16)}

REG32_TO_64 = {
    'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi','ebp':'rbp',
    'r8d':'r8','r9d':'r9','r10d':'r10','r11d':'r11','r12d':'r12','r13d':'r13','r14d':'r14','r15d':'r15',
}
REG8_TO_64 = {
    'al':'rax','bl':'rbx','cl':'rcx','dl':'rdx','sil':'rsi','dil':'rdi','bpl':'rbp',
    'r8b':'r8','r9b':'r9','r10b':'r10','r11b':'r11','r12b':'r12','r13b':'r13','r14b':'r14','r15b':'r15',
}

def emit_save_frame(preserve_flags=True):
    # Note: `lea rsp, [rsp - 0x180]` does NOT modify RFLAGS!
    lines = [f"lea rsp, [rsp - {hex(FRAME_SIZE)}]"]
    for r in GPR_LIST:
        lines.append(f"mov [rsp + {hex(GPR_OFF[r])}], {r}")
    if preserve_flags:
        lines.append("pushfq")
        lines.append(f"pop qword ptr [rsp + {hex(FLAGS_OFF)}]")
    for i in range(16):
        lines.append(f"movdqu [rsp + {hex(XMM_OFF[f'xmm{i}'])}], xmm{i}")
    return asm('\n'.join(lines))

def emit_load_inputs(reg_in=None, xmm_in=None):
    # All loads read from the immutable snapshot at [rsp + ...] or host_rsp = [rsp + FRAME_SIZE + ...]!
    # So arbitrary register permutations (e.g., rsi <-> rdi) have ZERO conflicts!
    lines = []
    # Load XMM inputs first (doesn't touch GPRs)
    for gp_x, st_src in (xmm_in or {}).items():
        if st_src in XMM_OFF:
            lines.append(f"movdqu {gp_x}, [rsp + {hex(XMM_OFF[st_src])}]")
        else:
            raise ValueError(f"Unsupported xmm_in source: {st_src}")
    # Load GPR inputs: use rax only if rax isn't needed? We read ALL sources from [rsp+...], so order doesn't matter!
    # For memory-indirect sources like "[host_rsp+0x50]", load directly into gp_r!
    for gp_r, st_src in (reg_in or {}).items():
        if st_src in GPR_OFF:
            lines.append(f"mov {gp_r}, [rsp + {hex(GPR_OFF[st_src])}]")
        elif st_src.startswith('imm:'):
            val = int(st_src[4:], 0)
            if val == 0:
                lines.append(f"xor {gp_r}, {gp_r}")
            else:
                lines.append(f"mov {gp_r}, {hex(val)}")
        elif st_src.startswith('host_rsp:'):
            off = int(st_src[9:], 0)
            lines.append(f"mov {gp_r}, [rsp + {hex(FRAME_SIZE + off)}]")
        elif st_src.startswith('lea_host_rsp:'):
            off = int(st_src[13:], 0)
            lines.append(f"lea {gp_r}, [rsp + {hex(FRAME_SIZE + off)}]")
        else:
            raise ValueError(f"Unsupported reg_in source: {st_src}")
    return asm('\n'.join(lines)) if lines else b''

def emit_epilogue(reg_out=None, xmm_out=None, preserve_flags=True, capture_flags=False):
    # Write GP outputs into the saved Steam slots in [rsp+...], then restore ALL Steam regs & unwind FRAME_SIZE!
    # IMPORTANT: If capture_flags=True, we save GP cave's RFLAGS into [rsp+FLAGS_OFF] BEFORE writing outputs (mov doesn't modify flags anyway, but pushfq first is even safer!).
    lines = []
    if capture_flags:
        lines.append("pushfq")
        lines.append(f"pop qword ptr [rsp + {hex(FLAGS_OFF)}]")
    for st_r, gp_r in (reg_out or {}).items():
        if st_r in GPR_OFF and gp_r in GPR_OFF:
            lines.append(f"mov [rsp + {hex(GPR_OFF[st_r])}], {gp_r}")
        elif st_r in REG32_TO_64 and gp_r in REG32_TO_64:
            # 32-bit zero-extended store (writes full 64-bit slot cleanly by zero-extending into 32-bit dword + zeroing upper 32 bits)
            lines.append(f"mov dword ptr [rsp + {hex(GPR_OFF[REG32_TO_64[st_r]])}], {gp_r}")
            lines.append(f"mov dword ptr [rsp + {hex(GPR_OFF[REG32_TO_64[st_r]] + 4)}], 0")
        elif st_r in REG8_TO_64 and gp_r in REG8_TO_64:
            lines.append(f"mov byte ptr [rsp + {hex(GPR_OFF[REG8_TO_64[st_r]])}], {gp_r}")
        else:
            raise ValueError(f"Unsupported reg_out: {st_r} <- {gp_r}")
    for st_x, gp_x in (xmm_out or {}).items():
        lines.append(f"movdqu [rsp + {hex(XMM_OFF[st_x])}], {gp_x}")
    for i in range(16):
        lines.append(f"movdqu xmm{i}, [rsp + {hex(XMM_OFF[f'xmm{i}'])}]")
    if preserve_flags or capture_flags:
        lines.append(f"push qword ptr [rsp + {hex(FLAGS_OFF)}]")
        lines.append("popfq")
    for r in GPR_LIST:
        lines.append(f"mov {r}, [rsp + {hex(GPR_OFF[r])}]")
    lines.append(f"lea rsp, [rsp + {hex(FRAME_SIZE)}]")
    return asm('\n'.join(lines))

JMP_BACK = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x3333333333333333)
JMP_ALT  = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x2222222222222222)

def patch_disp32(buf, off, old_val, new_val):
    buf = bytearray(buf)
    cur = struct.unpack_from('<i', buf, off)[0]
    assert cur == old_val, f"disp32 mismatch at +0x{off:X}: got 0x{cur:X}, expected 0x{old_val:X}"
    struct.pack_into('<i', buf, off, new_val)
    return bytes(buf)

def patch_bytes(buf, off, old_b, new_b):
    buf = bytearray(buf)
    assert len(old_b) == len(new_b)
    assert bytes(buf[off:off+len(old_b)]) == old_b, f"bytes mismatch at +0x{off:X}: got {buf[off:off+len(old_b)].hex()}, expected {old_b.hex()}"
    buf[off:off+len(old_b)] = new_b
    return bytes(buf)

def strip_gp_tail(gp_code, tail_len):
    """Verify gp_code ends with `tail_len` bytes + 14-byte JMP_BACK, and return gp_code[:-(tail_len+14)]."""
    assert gp_code.endswith(JMP_BACK), "GP cave does not end with JMP_BACK"
    return gp_code[:-(tail_len + 14)]

def wrap_gp_cave(gp_code, tail_len, reg_in=None, reg_out=None, xmm_in=None, xmm_out=None,
                 preserve_flags=True, capture_flags=False, steam_tail=b'',
                 disp_patches=None, byte_patches_list=None, body_override=None,
                 pre_body=b'', strip_head=0):
    """Wrap GP cave body in full save-frame register adapter."""
    if body_override is not None:
        body = bytearray(body_override)
    else:
        body = bytearray(strip_gp_tail(gp_code, tail_len))
        if strip_head:
            body = body[strip_head:]
    for off, old_v, new_v in (disp_patches or []):
        body = bytearray(patch_disp32(body, off, old_v, new_v))
    for off, old_b, new_b in (byte_patches_list or []):
        body = bytearray(patch_bytes(body, off, old_b, new_b))

    pro = emit_save_frame(preserve_flags=preserve_flags) + emit_load_inputs(reg_in, xmm_in) + pre_body
    epi = emit_epilogue(reg_out, xmm_out, preserve_flags=preserve_flags, capture_flags=capture_flags)
    return pro + bytes(body) + epi + steam_tail + JMP_BACK

def wrap_dual_exit_cave(gp_code, back_tail_len, alt_tail_len, reg_in=None, reg_out=None, xmm_in=None, xmm_out=None,
                        preserve_flags=True, steam_tail_back=b'', steam_tail_alt=b'',
                        disp_patches=None, byte_patches_list=None, custom_branch_asm=None):
    """For caves ending with conditional branch to JMP_BACK / JMP_ALT (like P4R, P12Q1, P6S1/2, SMF).
    Strips the last `back_tail_len + 14 + 14` bytes if standard dual-exit, OR uses custom branch."""
    # Standard dual-exit layout in GP:
    #   ...body...
    #   <cond_branch to +alt_jmp>
    #   JMP_BACK (14 B)
    #   JMP_ALT  (14 B)
    assert gp_code[-14:] == JMP_ALT and gp_code[-28:-14] == JMP_BACK, "Not standard dual-exit GP cave"
    body = bytearray(gp_code[:-(28 + back_tail_len)])
    for off, old_v, new_v in (disp_patches or []):
        body = bytearray(patch_disp32(body, off, old_v, new_v))
    for off, old_b, new_b in (byte_patches_list or []):
        body = bytearray(patch_bytes(body, off, old_b, new_b))

    pro = emit_save_frame(preserve_flags=preserve_flags) + emit_load_inputs(reg_in, xmm_in)
    epi = emit_epilogue(reg_out, xmm_out, preserve_flags=preserve_flags)
    # Emit: pro + body + epi + custom_branch (jumps to JMP_ALT or falls through to JMP_BACK)
    # Wait: if body itself has jumps to the GP tail (like `je 0x255` -> tail), we MUST preserve body's internal jump targets!
    # Check if body's jumps target the offset right after `body` (i.e. `len(body)`): YES, `epi` starts right at `len(body)`!
    # So internal jumps to `len(body)` land right on `epi`, which restores all Steam regs and runs `custom_branch_asm`!
    branch_code = asm(custom_branch_asm) if custom_branch_asm else b''
    return pro + bytes(body) + epi + branch_code

# ==============================================================================
# SPECIAL DIRECT STEAM GENERATORS (PD1, PD2, RAB, ST1, ST4, BZ, TS, FW1..12)
# ==============================================================================
def make_pd1_steam():
    # Hook at ST 0x01AA8F8 (12 B): movss xmm0, [rcx+0xa4]; mulss xmm0, xmm2 -> Back 0x01AA904 (`jmp 0x1aa249`)
    # At 0x01AA8F8: xmm3 = [rcx+0xa0]*xmm2, xmm2 = dist, [rsp+0x98] = parry launch speed (GP xmm12).
    # First execute stolen: movss xmm0, [rcx+0xa4]; mulss xmm0, xmm2
    # Then scale xmm3, xmm0, xmm2 by [cfg+0x4904] and [rsp+0x98] by [cfg+0x4908] (and increment [cfg+0x4940] if [cfg+0x4930]!=0).
    code = asm("""
        movss xmm0, dword ptr [rcx + 0xa4]
        mulss xmm0, xmm2
        push r8
        movabs r8, 0x1111111111111111
        cmp dword ptr [r8 + 0x4930], 0
        je skip_cnt
        lock inc qword ptr [r8 + 0x4940]
    skip_cnt:
        cmp dword ptr [r8 + 0x4900], 0
        je done
        mulss xmm3, dword ptr [r8 + 0x4904]
        mulss xmm0, dword ptr [r8 + 0x4904]
        mulss xmm2, dword ptr [r8 + 0x4904]
        sub rsp, 0x10
        movdqu [rsp], xmm1
        movss xmm1, dword ptr [rsp + 0xb0]
        mulss xmm1, dword ptr [r8 + 0x4908]
        movss dword ptr [rsp + 0xb0], xmm1
        movdqu xmm1, [rsp]
        add rsp, 0x10
    done:
        pop r8
    """)
    # Check rsp offset: push r8 (+8) + sub rsp, 0x10 (+0x10) = +0x18 -> host [rsp+0x98] is at [rsp+0x98+0x18] = [rsp+0xB0]! Verified!
    return code + JMP_BACK

def make_pd2_steam():
    # Hook at ST 0x01AB105 (9 B): movaps xmm11, [rsp+0x170] -> Back 0x01AB10E
    # Right after `call 0x498d300`, [rsp+0x1b0] = x, [rsp+0x1b4] = y, xmm14 = dist, [rsp+0x98] = parry launch speed.
    # Inside cave after push r8 (+8) + sub rsp, 0x10 (+0x10) = +0x18:
    #   host [rsp+0x1b0] -> [rsp+0x1c8], [rsp+0x1b4] -> [rsp+0x1cc], [rsp+0x98] -> [rsp+0xb0]
    code = asm("""
        push r8
        movabs r8, 0x1111111111111111
        cmp dword ptr [r8 + 0x4930], 0
        je skip_cnt
        lock inc qword ptr [r8 + 0x4948]
    skip_cnt:
        cmp dword ptr [r8 + 0x4900], 0
        je done
        sub rsp, 0x10
        movdqu [rsp], xmm0
        movss xmm0, dword ptr [rsp + 0x1c8]
        mulss xmm0, dword ptr [r8 + 0x4904]
        movss dword ptr [rsp + 0x1c8], xmm0
        movss xmm0, dword ptr [rsp + 0x1cc]
        mulss xmm0, dword ptr [r8 + 0x4904]
        movss dword ptr [rsp + 0x1cc], xmm0
        mulss xmm14, dword ptr [r8 + 0x4904]
        movss xmm0, dword ptr [rsp + 0xb0]
        mulss xmm0, dword ptr [r8 + 0x4908]
        movss dword ptr [rsp + 0xb0], xmm0
        movdqu xmm0, [rsp]
        add rsp, 0x10
    done:
        pop r8
        movaps xmm11, xmmword ptr [rsp + 0x170]
    """)
    return code + JMP_BACK

def make_rab_steam():
    code = asm("""
        movabs r8, 0x1111111111111111
        mov r8d, dword ptr [r8 + 0xdf00]
        mov r11d, 0x41
    """)
    return code + JMP_BACK

def make_st1_steam():
    code = asm("""
        push rax
        movabs rax, 0x1111111111111111
        ucomiss xmm14, dword ptr [rax + 0x2d40]
        pop rax
    """)
    return code + JMP_BACK

def make_st4_steam():
    # Identical to GP ST4Code, replacing xmm12 -> xmm14!
    # Verify GP ST4Code's 3 `comiss xmm12, [rax + ...]` bytes: 44 0F 2F A0 -> `comiss xmm14, [rax + ...]` is 44 0F 2F B0!
    b = bytearray(gp_codes['ST4Code'])
    cnt = 0
    for i in range(len(b)-3):
        if b[i:i+4] == b'\x44\x0f\x2f\xa0':
            b[i+3] = 0xb0
            cnt += 1
    assert cnt == 3, f"Expected 3 comiss xmm12 in ST4Code, found {cnt}"
    return bytes(b)

def make_ts_steam():
    # Identical to GP TopSpeedCode, replacing rdi -> rsi!
    code = asm("""
        push rax
        push rdx
        movabs rax, 0x1111111111111111
        mov rdx, qword ptr [rsi + 0x288]
        test rdx, rdx
        je normal
        cmp dword ptr [rdx + 0x718], 0
        mov edx, dword ptr [rsi + 0x1350]
        jne chk
        mov edx, dword ptr [rsi + 0x1278]
    chk:
        test edx, 0x10
        je normal
        mulss xmm0, dword ptr [rax + 0xdf18]
        jmp done
    normal:
        mulss xmm0, dword ptr [rax + 0x2e74]
    done:
        pop rdx
        pop rax
        movss dword ptr [rsi + 0x2b0], xmm0
    """)
    return code + JMP_BACK

def make_bz_steam():
    # Steam BZ at 0x000FF28 (15 B):
    #   subss xmm10, xmm5 ; ucomiss xmm10, xmm11 ; movaps xmm10, xmm13 ; jbe 0xff48 (Alt) ; fallthrough -> Back 0x000FF37 (negates xmm5)
    # Note: In GP, Back=0xbc48 (keep xmm13) and Alt=0xbc4e (negate xmm6).
    # In Steam, Back=0x000FF37 (negate xmm5) and Alt=0x000FF48 (keep xmm10=xmm13).
    # When enabled (cfg+0xfa00 != 0) AND xmm10 > xmm11:
    #   roll PCG on (r12, r11, r15); if roll < [cfg+0xfa08], negate xmm5, insertps xmm13, xmm5, 0x20!
    #   Then ALWAYS set xmm10 = xmm13 and jump to Alt (0x000FF48)! (Matching GP where BzCode ALWAYS jumped to Back=0xbc48!)
    # When disabled (cfg+0xfa00 == 0):
    #   ucomiss xmm10, xmm11; movaps xmm10, xmm13; jbe -> Alt (0x000FF48); else -> Back (0x000FF37)!
    code = asm("""
        subss xmm10, xmm5
        push rax
        push rcx
        push rdx
        push r8
        movabs r8, 0x1111111111111111
        cmp dword ptr [r8 + 0xfa00], 0
        je disabled
        ucomiss xmm10, xmm11
        jbe done_keep
        mov rcx, r12
        imul rcx, r11
        add rcx, r15
        mov rax, rcx
        shr rax, 0x2d
        mov rdx, rcx
        shr rdx, 0x1b
        xor eax, edx
        shr rcx, 0x3b
        ror eax, cl
        mov eax, eax
        imul rax, rax, 0x3e8
        shr rax, 0x20
        cmp eax, dword ptr [r8 + 0xfa08]
        jae done_keep
        movd eax, xmm5
        xor eax, 0x80000000
        movd xmm5, eax
        insertps xmm13, xmm5, 0x20
    done_keep:
        pop r8
        pop rdx
        pop rcx
        pop rax
        movaps xmm10, xmm13
        jmp to_alt
    disabled:
        pop r8
        pop rdx
        pop rcx
        pop rax
        ucomiss xmm10, xmm11
        movaps xmm10, xmm13
        jbe to_alt
        jmp to_back
    to_back:
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
    to_alt:
        nop
    """)
    # Cleaner: assemble branches explicitly with exact 14-byte JMP_BACK / JMP_ALT at the end!
    body = asm("""
        subss xmm10, xmm5
        push rax
        push rcx
        push rdx
        push r8
        movabs r8, 0x1111111111111111
        cmp dword ptr [r8 + 0xfa00], 0
        je disabled
        ucomiss xmm10, xmm11
        jbe done_keep
        mov rcx, r12
        imul rcx, r11
        add rcx, r15
        mov rax, rcx
        shr rax, 0x2d
        mov rdx, rcx
        shr rdx, 0x1b
        xor eax, edx
        shr rcx, 0x3b
        ror eax, cl
        mov eax, eax
        imul rax, rax, 0x3e8
        shr rax, 0x20
        cmp eax, dword ptr [r8 + 0xfa08]
        jae done_keep
        movd eax, xmm5
        xor eax, 0x80000000
        movd xmm5, eax
        insertps xmm13, xmm5, 0x20
    done_keep:
        pop r8
        pop rdx
        pop rcx
        pop rax
        movaps xmm10, xmm13
        jmp 0x200
    disabled:
        pop r8
        pop rdx
        pop rcx
        pop rax
        ucomiss xmm10, xmm11
        movaps xmm10, xmm13
        jbe 0x200
    """)
    # Fix up the two jumps to `0x200` -> point to JMP_ALT (which is right after JMP_BACK)!
    # Let's build exact offsets with a tiny helper!
    p1 = asm("""
        subss xmm10, xmm5
        push rax
        push rcx
        push rdx
        push r8
        movabs r8, 0x1111111111111111
        cmp dword ptr [r8 + 0xfa00], 0
        je disabled
        ucomiss xmm10, xmm11
        jbe done_keep
        mov rcx, r12
        imul rcx, r11
        add rcx, r15
        mov rax, rcx
        shr rax, 0x2d
        mov rdx, rcx
        shr rdx, 0x1b
        xor eax, edx
        shr rcx, 0x3b
        ror eax, cl
        mov eax, eax
        imul rax, rax, 0x3e8
        shr rax, 0x20
        cmp eax, dword ptr [r8 + 0xfa08]
        jae done_keep
        movd eax, xmm5
        xor eax, 0x80000000
        movd xmm5, eax
        insertps xmm13, xmm5, 0x20
    done_keep:
        pop r8
        pop rdx
        pop rcx
        pop rax
        movaps xmm10, xmm13
        jmp exit_alt
    disabled:
        pop r8
        pop rdx
        pop rcx
        pop rax
        ucomiss xmm10, xmm11
        movaps xmm10, xmm13
        jbe exit_alt
        .byte 0xff, 0x25, 0x00, 0x00, 0x00, 0x00
        .quad 0x3333333333333333
    exit_alt:
        .byte 0xff, 0x25, 0x00, 0x00, 0x00, 0x00
        .quad 0x2222222222222222
    """)
    return p1

def make_fw_steam(mp_reg, f1_reg, f2_reg, pre_asm, dst_reg, post_asm='', has_dec=True):
    """Exact GP FW1..FW12 formula with full register + EFLAGS preservation (`pushfq`/`popfq`).
    CRITICAL: Steam schedules `jg` RIGHT AFTER `lea`, reading EFLAGS from before `lea`, so `pushfq`/`popfq` is mandatory!"""
    # Note: we save all scratch regs we touch (rax, rcx, rdx, rsi) + EFLAGS via a small stack frame,
    # read f1_reg, f2_reg, mp_reg from the saved snapshot so NO register conflict is possible with ANY mp/f1/f2/dst!
    # Wait: even simpler! Run `pre_asm` FIRST (e.g. `mov ecx, [rcx+0x1e34]; lea esi, [rcx+rdi-0xa]` — wait: for FW1, `mov ecx, [rcx+0x1e34]` clobbers `rcx` (`mp`)!
    # So save `mp_reg`, `f1_reg`, `f2_reg` BEFORE `pre_asm`!
    # Actually: pushfq FIRST (neither `mov` nor `lea` modifies flags!), then run `pre_asm`?
    # Better: save ALL 15 GPRs? No, just pushfq + 4 scratch regs? Using our clean 6-slot mini-frame (or full save-frame without XMMs) is 40 bytes and 100% conflict-free!
    # Let's check: FW NEVER touches XMMs! So save ONLY 15 GPRs + RFLAGS (0x80 bytes!), read mp/f1/f2 from saved frame, compute bonus into r11d, add r11d to saved dst_reg slot after running pre_asm!
    # Even simpler:
    #   1. Run `pre_asm` ONLY IF `mp_reg` is NOT clobbered by `pre_asm`! Or:
    #      Save 15 GPRs + RFLAGS (`lea rsp, [rsp-0x80]`).
    #      Now load `r11d = f1 - f2`, `rax = mp` from the saved frame!
    #      Compute `bonus` in `r11d` (using `r10`, `rcx`, `rsi`, `r11`, `rax` freely!).
    #      Save `bonus` into `[rsp - 8]` (or `r11d`? We restore GPRs, then add!).
    #      Wait: just restore GPRs + RFLAGS, execute `pre_asm` (which computes `dst_reg`), then:
    #      Actually, `add dst_reg, bonus` WOULD modify RFLAGS!!
    #      SO we MUST do `pre_asm` + `add dst_reg, bonus` BEFORE `popfq`!!
    # YES!! Look how clean that order is:
    #   lea rsp, [rsp - 0x88]
    #   save all 15 GPRs into [rsp+0x00..0x70]
    #   pushfq; pop [rsp+0x78]
    #   -- Now execute `pre_asm` (using live regs, which are still intact!) -> updates `dst_reg` in CPU register!
    #   -- Save updated `dst_reg` (and any other reg modified by `pre_asm`, like `ecx` in FW1/FW2 or `esi` in FW8) into [rsp+slot]!
    #   -- Load `r11d = saved[f1]`, `sub r11d, saved[f2]`, `rax = saved[mp]`!
    #   -- Compute `bonus` in `r11d` (exact GP FW formula)!
    #   -- Add `r11d` to `dword ptr [rsp + slot(dst_reg)]` (and zero upper 32 bits)!
    #   -- If `post_asm` (like FW6 `mov [rsp+0x40], r8d`), execute it AFTER restoring GPRs and `popfq` (since `mov` doesn't modify flags)!
    #   -- Restore `popfq` from [rsp+0x78], restore all 15 GPRs from [rsp+0x00..0x70], `lea rsp, [rsp+0x88]`!
    #   -- Execute `post_asm` (mov only, no flag change), JMP_BACK!
    # WAIT A SECOND! That handles FW1 (`mov ecx,[rcx+0x1e34]` clobbering `rcx`), FW2, FW6 (`mov [rsp+0x40], r8d`), FW8 (`mov esi,[r15+0x1e34]`), AND preserves EFLAGS 100%!!
    f1_64 = REG32_TO_64[f1_reg]
    f2_64 = REG32_TO_64[f2_reg]
    dst_64 = REG32_TO_64[dst_reg]

    lines = [f"lea rsp, [rsp - 0x80]"]
    for r in GPR_LIST:
        lines.append(f"mov [rsp + {hex(GPR_OFF[r])}], {r}")
    lines.append("pushfq")
    lines.append(f"pop qword ptr [rsp + {hex(FLAGS_OFF)}]")
    # Execute pre_asm (e.g., `mov ecx, [rcx+0x1e34]; lea esi, [rcx+rdi-0xa]`)
    # Note: pre_asm doesn't read [rsp+...] in any FW1..12!
    for stmt in pre_asm.split(';'):
        stmt = stmt.strip()
        if stmt:
            lines.append(stmt)
    # Write back ANY register modified by pre_asm! (Specifically dst_64, plus if pre_asm has `mov X, [...]` write X back too!)
    modified_regs = {dst_64}
    for stmt in pre_asm.split(';'):
        m = re.match(r'\s*(?:mov|lea)\s+(\w+),', stmt)
        if m:
            rn = m.group(1)
            modified_regs.add(REG32_TO_64.get(rn, rn))
    for r in sorted(modified_regs):
        lines.append(f"mov [rsp + {hex(GPR_OFF[r])}], {r}")

    # Now compute bonus in r11d using saved mp/f1/f2 (so even if pre_asm clobbered mp_reg like FW1, saved[mp_reg] is intact!)
    lines.append("movabs r10, 0x1111111111111111")
    lines.append("cmp dword ptr [r10 + 0x7f50], 0")
    lines.append("je fw_done")
    lines.append(f"mov r11d, dword ptr [rsp + {hex(GPR_OFF[f1_64])}]")
    lines.append(f"sub r11d, dword ptr [rsp + {hex(GPR_OFF[f2_64])}]")
    lines.append("jns fw_pos")
    lines.append("neg r11d")
    lines.append("fw_pos:")
    lines.append("imul r11d, dword ptr [r10 + 0x7f54]")
    lines.append("mov ecx, dword ptr [r10 + 0x7f58]")
    lines.append("cmp r11d, ecx")
    lines.append("cmovg r11d, ecx")
    if has_dec:
        lines.append("cmp dword ptr [r10 + 0x7f7c], 0")
        lines.append("je fw_add")
        lines.append(f"mov rax, qword ptr [rsp + {hex(GPR_OFF[mp_reg])}]")
        lines.append("movzx ecx, byte ptr [rax + 0x4a1]")
        lines.append("lea esi, [rcx - 1]")
        lines.append("cmp esi, 0x63")
        lines.append("jbe fw_ok")
        lines.append("mov esi, 0x31")
        lines.append("lock inc qword ptr [r10 + 0xffd8]")
        lines.append("fw_ok:")
        lines.append("imul esi, esi, 0x25")
        lines.append("add esi, 0x538")
        lines.append("imul rsi, rsi, 0x295fad5")
        lines.append("shr rsi, 0x20")
        lines.append("mov ecx, esi")
        lines.append("sub ecx, 0x1f")
        lines.append("imul ecx, dword ptr [r10 + 0x7f70]")
        lines.append("add ecx, dword ptr [r10 + 0x7f5c]")
        lines.append("mov esi, dword ptr [r10 + 0x7f74]")
        lines.append("cmp ecx, esi")
        lines.append("cmovl ecx, esi")
        lines.append("mov esi, dword ptr [r10 + 0x7f78]")
        lines.append("cmp ecx, esi")
        lines.append("cmovg ecx, esi")
        lines.append("movsxd r11, r11d")
        lines.append("movsxd rcx, ecx")
        lines.append("imul r11, rcx")
        lines.append("mov rcx, r11")
        lines.append("sar rcx, 0x3f")
        lines.append("mov rsi, 0x51eb851f")
        lines.append("imul r11, rsi")
        lines.append("sar r11, 0x25")
        lines.append("sub r11, rcx")  # WAIT! Let's verify exact division sign trick from GP FW1Code!
    lines.append("fw_add:")
    lines.append(f"mov eax, dword ptr [rsp + {hex(GPR_OFF[dst_64])}]")
    lines.append("add eax, r11d")
    lines.append(f"mov qword ptr [rsp + {hex(GPR_OFF[dst_64])}], rax")
    lines.append("fw_done:")
    lines.append(f"push qword ptr [rsp + {hex(FLAGS_OFF)}]")
    lines.append("popfq")
    for r in GPR_LIST:
        lines.append(f"mov {r}, [rsp + {hex(GPR_OFF[r])}]")
    lines.append("lea rsp, [rsp + 0x80]")
    if post_asm:
        for stmt in post_asm.split(';'):
            if stmt.strip():
                lines.append(stmt.strip())
    return asm('\n'.join(lines)) + JMP_BACK

# Quick check of GP FW1Code's exact `/100` rounding sequence before we finalize `make_fw_steam`!
print("Verifying GP FW1Code /100 tail:")
for ins in md.disasm(gp_codes['FW1Code'][0xAD:], 0xAD):
    print(f"  +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}")
    if ins.mnemonic == 'jmp' and 'rip' in ins.op_str: break
