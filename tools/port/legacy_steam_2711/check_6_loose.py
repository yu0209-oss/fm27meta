import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'ST_DLL')
import struct, re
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

md = Cs(CS_ARCH_X86, CS_MODE_64)

with open(cfg.work('loose6.txt'), 'w', encoding='utf-8') as out:
    # 1. SHA: find Steam equivalent of GP 0x43AB168 (mov byte ptr [rsp+0x30], 0; call ...; jmp epilogue)
    out.write("=== 1. SHA: GP 0x43AB168 equivalent in ST 0x47E44C0..0x47F1E6C & r13(ball) at 0x47E9D4B ===\n")
    fb = read_rva(st_pe, st_raw, 0x47E44C0, 0x47F1E6C-0x47E44C0)
    insns = list(md.disasm(fb, 0x47E44C0))
    for i, ins in enumerate(insns):
        if ins.mnemonic == 'mov' and '[rsp + 0x30], 0' in ins.op_str:
            out.write(f"  Candidate around 0x{ins.address:07X}:\n")
            for w in insns[max(0,i-4):min(len(insns),i+10)]:
                out.write(f"    0x{w.address:07X}: {w.mnemonic} {w.op_str}\n")
    # Also check what GP 0x15EF60 is (and its Steam counterpart) and what jumps to 0x47E9D4B
    out.write("--- ST jumps to 0x47E9D4B & prologue r8/r9 ---\n")
    for i, ins in enumerate(insns):
        if '0x47e9d4b' in ins.op_str:
            out.write(f"  jmp to 0x47E9D4B at 0x{ins.address:07X}:\n")
            for w in insns[max(0,i-10):min(len(insns),i+3)]:
                out.write(f"    0x{w.address:07X}: {w.mnemonic} {w.op_str}\n")
    # Check where r9 (4th arg = ball) is saved in ST 0x47E44C0..0x47E4600
    out.write("--- ST 0x47E4520..0x47E4600 ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x47E4520, 0xE0), 0x47E4520):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 2. P4R: find shl ..., 5 / +0x10] near GP 0x4358F3A and ST 0x47912DD
    out.write("\n=== 2. P4R: find defender loop in GP 0x4356200..0x4356450 vs ST 0x478E600..0x478E850 ===\n")
    out.write("--- GP 0x43562B0..0x4356380 ---\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x43562B0, 0xD0), 0x43562B0):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST 0x478E680..0x478E770 ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x478E680, 0xF0), 0x478E680):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 3. SA: check [rsp+0x48] in ST 0x000F700..0x000FA20
    out.write("\n=== 3. SA: check [rsp+0x48] in ST 0x000F340..0x000FA30 ===\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x000F340, 0x000FA30-0x000F340), 0x000F340):
        if 'rsp + 0x48]' in ins.op_str:
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 4. P18E / P18V / P18B0: trace arg1 (rcx = mp) in ST 0x47B8320, 0x478A780, 0x0009180
    out.write("\n=== 4. P18E / P18V / P18B0 mp reg ===\n")
    out.write("--- ST P18E 0x47B8320..0x47B8728 accesses to rcx / 0x217c / 0x228c / 0x280 ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x47B8320, 0x47B8728-0x47B8320), 0x47B8320):
        if 'rcx' in ins.op_str or '0x280]' in ins.op_str or '0x288]' in ins.op_str:
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST P18B0 0x0009180..0x0009265 accesses to rcx ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x0009180, 0x0009265-0x0009180), 0x0009180):
        if 'rcx' in ins.op_str or 'ecx' in ins.op_str:
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 5. AW1 / AW2: compare GP 0x44F2900..0x44F29A9 & 0x44F3450..0x44F34FC vs ST 0x48AFED0..0x48AFF7E & 0x48B0C70..0x48B0D1C for xmm10 (dist)
    out.write("\n=== 5. AW1 / AW2 xmm10 (distance) in GP vs ST ===\n")
    for label, pe, raw, a, n in [
        ("GP AW2", gp_pe, gp_raw, 0x44F28E0, 0xD0),
        ("ST AW2", st_pe, st_raw, 0x48AFEB0, 0xD0),
        ("GP AW1", gp_pe, gp_raw, 0x44F3420, 0xE0),
        ("ST AW1", st_pe, st_raw, 0x48B0C50, 0xD0),
    ]:
        out.write(f"--- {label} ---\n")
        for ins in md.disasm(read_rva(pe, raw, a, n), a):
            if any(m in ins.mnemonic for m in ('sqrtss', 'ucomiss', 'movss', 'movaps', 'addss', 'subss', 'mulss')):
                out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 6. SMV GP r13 ([r13] = float/int) vs ST 0x496F840..0x496FE70
    out.write("\n=== 6. SMV GP r13 vs ST 0x496F840 ===\n")
    out.write("--- GP 0x44B8560 prologue ---\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x44B8560, 0x70), 0x44B8560):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST 0x496F840 prologue ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x496F840, 0x70), 0x496F840):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    # Also check ST 0x474D290 (SMF/CSEL/LSA) for [rsp+0x50] and r14
    out.write("\n--- ST 0x474D290..0x474D420 (r14, [rsp+0x50], r15) ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x474D2FB, 0x100), 0x474D2FB):
        if any(k in ins.op_str for k in ('r14', 'r15', '0x50]', 'rcx', 'rdx', 'r8', 'r9')):
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    # Also check GP P3B [rsp+0x118] vs ST P3B [rsp+0x128]
    out.write("\n--- GP 0x186090 vs ST 0x14B490 stack arg offsets ---\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x186090, 0x500), 0x186090):
        if any(k in ins.op_str for k in ('0x108]', '0x110]', '0x118]', '0x120]', '0xf0]', '0xf8]', '0x100]')):
            out.write(f"  GP 0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x14B490, 0x500), 0x14B490):
        if any(k in ins.op_str for k in ('0x108]', '0x110]', '0x118]', '0x120]', '0x128]', '0x130]', '0xf0]', '0xf8]', '0x100]')):
            out.write(f"  ST 0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

print("Wrote loose6.txt")
