import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'ST_DLL')
import struct, re, json
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL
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
    raise ValueError(hex(rva))

def read_rva(pe, raw, rva, n):
    off = rva_to_off(pe, rva)
    return raw[off:off+n]

def get_pdata(pe, raw):
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    off = rva_to_off(pe, dd.VirtualAddress)
    d = raw[off:off+dd.Size]
    fns = []
    for i in range(0, len(d)-11, 12):
        b, e, u = struct.unpack_from('<III', d, i)
        if b == 0 and e == 0: continue
        fns.append((b, e))
    fns.sort()
    return fns

gp_fns = get_pdata(gp_pe, gp_raw)
st_fns = get_pdata(st_pe, st_raw)
def find_fn(fns, rva):
    lo, hi = 0, len(fns)-1
    while lo <= hi:
        m = (lo+hi)//2
        if fns[m][0] <= rva < fns[m][1]: return fns[m]
        if rva < fns[m][0]: hi = m-1
        else: lo = m+1
    return None

md = Cs(CS_ARCH_X86, CS_MODE_64)

with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()
code_arrays = {}
for m in re.finditer(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]*)\}', src):
    code_arrays[m.group(1)] = bytes(int(x.strip(), 16) for x in m.group(2).split(',') if x.strip())

def dis_cave_all(bs):
    skip = set()
    for p in (b'\x11'*8, b'\x22'*8, b'\x33'*8, b'\x44'*8, b'\x55'*8, b'\x66'*8):
        i = 0
        while True:
            k = bs.find(p, i)
            if k < 0: break
            if k >= 2 and (bs[k-2:k] == b'\xeb\x08' or bs[k-6:k] == b'\xff\x25\x00\x00\x00\x00'):
                for j in range(k, k+8): skip.add(j)
            i = k + 8
    insns = []
    i = 0
    while i < len(bs):
        if i in skip: i += 1; continue
        j = i
        while j < len(bs) and j not in skip: j += 1
        insns.extend(md.disasm(bs[i:j], i))
        i = j
    return insns

with open(cfg.work('deep_final.txt'), 'w', encoding='utf-8') as out:
    # 0. GLOBAL SCAN of ALL 76 code arrays for binary-specific constants: `0xffff`, `[rip`, `0x33333333` loaded into reg
    out.write("=== 0. GLOBAL SCAN OF ALL 76 CAVES FOR BINARY-SPECIFIC CONSTANTS ===\n")
    for cname, bs in code_arrays.items():
        insns = dis_cave_all(bs)
        for ins in insns:
            if ('0xffff' in ins.op_str and ins.mnemonic == 'and') or ('rip' in ins.op_str and ins.mnemonic not in ('jmp', 'call')):
                out.write(f"  {cname:18s} +0x{ins.address:04X}: {ins.mnemonic} {ins.op_str}\n")

    # 1. LA_dec caller lo16 in GP vs Steam
    out.write("\n=== 1. LA_dec callers of GP 0xAC660 vs ST 0xC4860 ===\n")
    gp_sec = gp_pe.sections[0]; gp_code = gp_raw[gp_sec.PointerToRawData:gp_sec.PointerToRawData+gp_sec.SizeOfRawData]; gp_va = gp_sec.VirtualAddress
    st_sec = st_pe.sections[0]; st_code = st_raw[st_sec.PointerToRawData:st_sec.PointerToRawData+st_sec.SizeOfRawData]; st_va = st_sec.VirtualAddress
    for i in range(len(gp_code)-5):
        if gp_code[i] == 0xE8:
            rel = struct.unpack_from('<i', gp_code, i+1)[0]
            if gp_va + i + 5 + rel == 0x00AC660:
                ret_rva = gp_va + i + 5
                fn = find_fn(gp_fns, gp_va + i)
                out.write(f"  GP call 0x{gp_va+i:07X} ret=0x{ret_rva:07X} (lo16=0x{ret_rva&0xFFFF:04X}) in fn 0x{fn[0]:07X}..0x{fn[1]:07X}\n")
    for i in range(len(st_code)-5):
        if st_code[i] == 0xE8:
            rel = struct.unpack_from('<i', st_code, i+1)[0]
            if st_va + i + 5 + rel == 0x00C4860:
                ret_rva = st_va + i + 5
                fn = find_fn(st_fns, st_va + i)
                out.write(f"  ST call 0x{st_va+i:07X} ret=0x{ret_rva:07X} (lo16=0x{ret_rva&0xFFFF:04X}) in fn 0x{fn[0]:07X}..0x{fn[1]:07X}\n")

    # 2. G3A GP fn prologue vs ST fn prologue (0x4820300)
    out.write("\n=== 2. G3A GP vs ST prologues ===\n")
    gp_g3a_fn = find_fn(gp_fns, 0x44DD422)
    out.write(f"GP G3A fn: 0x{gp_g3a_fn[0]:07X}..0x{gp_g3a_fn[1]:07X}\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, gp_g3a_fn[0], 0x90), gp_g3a_fn[0]):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write(f"ST G3A fn: 0x4820300\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x4820300, 0x90), 0x4820300):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    # Also check what GP G3ACode reads at [rsp+0x1b8] (inside G3ACode: push rax, rdx, sub 0x80 -> 0x90 -> host+0x128! Check caller of GP G3A & ST G3A!)
    out.write("--- GP P12Q0 calling G3A (0x449606E..0x44960C0) ---\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x449606E, 0x55), 0x449606E):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST P12Q0 calling G3A (0x489320B..0x4893255) ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x489320B, 0x50), 0x489320B):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 3. SHA: GP 0x43AB168 (exit block!) & SHACode tail +0x170..+0x2AE
    out.write("\n=== 3. SHA exit block & SHACode tail ===\n")
    out.write("--- SHACode +0x170..end ---\n")
    for ins in dis_cave_all(code_arrays['SHACode']):
        if ins.address >= 0x170:
            out.write(f"  +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- GP 0x43AB150..0x43AB1B0 (exit target 0x43AB168) ---\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x43AB150, 0x60), 0x43AB150):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    # Find matching epilogue in Steam 0x47E44C0..0x47F1E6C (`add rsp, 0x1b8`)
    fb_st_ex = read_rva(st_pe, st_raw, 0x47E44C0, 0x47F1E6C-0x47E44C0)
    out.write("--- ST 0x47E44C0 epilogues (add rsp, 0x1b8) ---\n")
    ins_ex = list(md.disasm(fb_st_ex, 0x47E44C0))
    for i, ins in enumerate(ins_ex):
        if ins.mnemonic == 'add' and 'rsp, 0x1b8' in ins.op_str:
            for w in ins_ex[max(0,i-15):min(len(ins_ex),i+10)]:
                out.write(f"  0x{w.address:07X}: {w.mnemonic} {w.op_str}\n")
            out.write("  ---\n")

    # 4. P4R: Find loop index (GP rbp) & defender array (GP [rsp+0xa8]) in Steam 0x4790F00..0x47912DD
    out.write("\n=== 4. P4R loop index & defender array ===\n")
    out.write("--- GP 0x4358D00..0x4358DF0 (look for shl 5 / +0xa8) ---\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x4358BD0, 0x260), 0x4358BD0):
        if any(k in ins.op_str for k in ('0xa8', 'rbp', '0x10]', '0x58]', 'shl')):
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST 0x4790FA0..0x47912DD (look for shl 5 / +0x10]) ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x4790FA0, 0x340), 0x4790FA0):
        if any(k in ins.op_str for k in ('shl', '0x10]', '0x18]', '0x58]', '0x60]', '0x68]', '0x70]', '0x78]', '0x80]', '0xa8]', '0xb0]', '0xb8]', '0xc0]', '0xc8]', '0xd0]', '0xd8]', '0xe0]', '0xe8]', '0xf0]', '0xf8]', '0x100]', '0x108]', '0x110]', '0x118]', '0x120]')):
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 5. P11R MidhCode: check ALL instructions referencing rsp or rbp or r15 or r8 or r14 or r12 or r13 or rbx or rsi or rdi BEFORE first push/sub
    out.write("\n=== 5. P11R MidhCode check ALL base regs used for memory deref (non-cfg, non-rsp) ===\n")
    mh_ins = dis_cave_all(code_arrays['MidhCode'])
    # Check any `[rsp + disp]` where disp >= 0x80
    big_rsp = [ins for ins in mh_ins if '[rsp' in ins.op_str and any(h in ins.op_str for h in ('0x8', '0x9', '0xa', '0xb', '0xc', '0xd', '0xe', '0xf', '0x1', '0x2'))]
    out.write(f"MidhCode [rsp + >=0x80] count: {len(big_rsp)}\n")
    for ins in big_rsp[:20]:
        out.write(f"  +0x{ins.address:04X}: {ins.mnemonic} {ins.op_str}\n")
    # Check all uses of r15, r8, rbp, r14 in MidhCode
    r14_uses = [ins for ins in mh_ins if 'r14' in ins.op_str]
    out.write(f"MidhCode r14 uses: {len(r14_uses)}\n")
    r15_uses = [ins for ins in mh_ins if 'r15' in ins.op_str]
    out.write(f"MidhCode r15 uses ({len(r15_uses)}), sample:\n")
    for ins in r15_uses[:10]:
        out.write(f"  +0x{ins.address:04X}: {ins.mnemonic} {ins.op_str}\n")

    # 6. ReactProbeCode: where is rdi used?
    out.write("\n=== 6. ReactProbeCode rdi uses ===\n")
    for ins in dis_cave_all(code_arrays['ReactProbeCode']):
        if 'rdi' in ins.op_str or 'edi' in ins.op_str:
            out.write(f"  +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}\n")
    # Check what holds GP rdi (ball/actor) at ST RCT1 (0x4705FFF) and ST RCT2 (0x47D2524)
    out.write("--- ST RCT1 (0x4705F50..0x4706000) +0x2f4/+0x170/+0x168 ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x4705E00, 0x200), 0x4705E00):
        if any(k in ins.op_str for k in ('0x170]', '0x2f4]', '0x168]', 'rdi', 'r8')):
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST RCT2 (0x47D2350..0x47D2524) +0x2f4/+0x170/+0x168 ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x47D2350, 0x1E0), 0x47D2350):
        if any(k in ins.op_str for k in ('0x170]', '0x2f4]', '0x168]', 'rdi', 'r8')):
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 7. SA: where is r9 (+0x6dd8) in ST 0x000F340..0x000FA08?
    out.write("\n=== 7. SA: r9 / +0x6dd8 in ST 0x000F340..0x000FA08 ===\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x000F340, 0x000FA08-0x000F340), 0x000F340):
        if '0x6d' in ins.op_str or 'r9' in ins.op_str and 'mov' in ins.mnemonic and 'rsp' in ins.op_str:
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 8. P18E / P18V / P18B0 mp reg
    out.write("\n=== 8. P18E / P18V / P18B0 mp reg (+0x217c / +0x280 / +0x288) ===\n")
    for name, a, b in [("ST P18E", 0x47B8320, 0x47B8760), ("ST P18V", 0x478C900, 0x478CB10), ("ST P18B0", 0x0009180, 0x0009265)]:
        out.write(f"--- {name} ---\n")
        for ins in md.disasm(read_rva(st_pe, st_raw, a, b-a), a):
            if any(k in ins.op_str for k in ('0x280]', '0x288]', '0x217c]', '0x2180]', '0x228c]', '0x1eb8]', '0x2174]')):
                out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 9. GKKC: GP [rsp+0xD4] (inside GKKCCode: [rsp+0x11c] after push r9; sub 0x40 = 0x48 -> host+0xD4!) vs Steam 0x4799140
    out.write("\n=== 9. GKKC: GP host+0xD4 (float) vs Steam 0x4799140 ===\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x43EB680, 0x43EBBD8-0x43EB680), 0x43EB680):
        if 'rsp + 0xd4]' in ins.op_str:
            out.write(f"  GP 0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    # Check float writes near 0x43EBB00..0x43EBBD8 vs ST 0x4799500..0x4799707
    out.write("--- GP 0x43EB900..0x43EBA20 (where [rsp+0xd4] is written) ---\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x43EB680, 0x43EBBD8-0x43EB680), 0x43EB680):
        if 'movss' in ins.mnemonic and 'rsp' in ins.op_str:
            out.write(f"  GP 0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST 0x4799140..0x4799707 movss to rsp ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x4799140, 0x4799707-0x4799140), 0x4799140):
        if 'movss' in ins.mnemonic and 'rsp' in ins.op_str:
            out.write(f"  ST 0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 10. AW1/AW2: check GP rsi & xmm10 vs ST at 0x48B0D13 & 0x48AFF75
    out.write("\n=== 10. AW1/AW2: check rsi & xmm10 in ST 0x48AEE90 ===\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x48AEF05, 0x80), 0x48AEF05):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    for name, addr in [("ST AW2 0x48AFEA0", 0x48AFEA0), ("ST AW1 0x48B0C40", 0x48B0C40)]:
        out.write(f"--- {name} ---\n")
        for ins in md.disasm(read_rva(st_pe, st_raw, addr, 0xA0), addr):
            if any(k in ins.op_str for k in ('0x140]', '0x280]', '0x228]', '0x220]', 'xmm10', 'xmm11', 'xmm12', 'xmm7', '0x54]', '0x4c]')):
                out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 11. AP1 (0x47505F9): check mp reg (GP rbx) & AL1 (0x48C82E1): check mp reg/slot (GP [rsp+0x58])
    out.write("\n=== 11. AP1 & AL1 mp reg/slot ===\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x4750500, 0x100), 0x4750500):
        if any(k in ins.op_str for k in ('0x280]', '0x288]', '0x1e', '0x21', '0x22', '0x50]')):
            out.write(f"  ST AP1 0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x44FC3D0, 0x80), 0x44FC3D0):
        if '0x58]' in ins.op_str or 'rcx' in ins.op_str:
            out.write(f"  GP AL1 0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 12. FLSEL (0x4785F61): check GP rdx (bt rdx, 0x31) in ST 0x4785EE0..0x4785F61
    out.write("\n=== 12. FLSEL bt 0x31 / strong-foot bit ===\n")
    out.write("--- GP 0x434B050..0x434B0D2 ---\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x434B050, 0x85), 0x434B050):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST 0x4785EE0..0x4785F69 ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x4785EE0, 0x89), 0x4785EE0):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 13. SMVCode r13 uses & P3B ST [rsp+0x128] check & CSEL r14 check
    out.write("\n=== 13. SMVCode r13 uses & CSEL r14 check ===\n")
    for ins in dis_cave_all(code_arrays['SMVCode']):
        if 'r13' in ins.op_str or 'r14' in ins.op_str:
            out.write(f"  SMV +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST CSEL 0x474D6A0..0x474D765 ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x474D6A0, 0xC5), 0x474D6A0):
        if 'r14' in ins.op_str or '0x50]' in ins.op_str or 'r15' in ins.op_str:
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

print("Wrote deep_final.txt")
