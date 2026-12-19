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

md = Cs(CS_ARCH_X86, CS_MODE_64)

with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()
code_arrays = {}
for m in re.finditer(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]*)\}', src):
    code_arrays[m.group(1)] = bytes(int(x.strip(), 16) for x in m.group(2).split(',') if x.strip())

def dis_cave(name, limit=65):
    bs = code_arrays[name]
    out = [f"--- CAVE {name} ({len(bs)}B) ---"]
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
    for ins in insns[:limit]:
        out.append(f"  +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}")
    if len(insns) > limit:
        out.append(f"  ... ({len(insns)-limit} more, last 12):")
        for ins in insns[-12:]:
            out.append(f"  +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}")
    return '\n'.join(out)

def dis_fn_pro(pe, raw, rva, n=0xA0):
    return '\n'.join(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}" for ins in md.disasm(read_rva(pe, raw, rva, n), rva))

with open(cfg.work('deep2.txt'), 'w', encoding='utf-8') as out:
    # 10. P12Q1 check [rsp+0x20] before 0x48E7088
    out.write("=== 10. P12Q1 before 0x48E7088 ===\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x48E7030, 0x60), 0x48E7030):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 11. P18E, P18V, P18B0, P18X: prologues & clamp block ends
    out.write("\n=== 11. P18E / P18V / P18B0 / P18X ===\n")
    out.write("--- ST P18E fn 0x47B8320 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x47B8320, 0x70) + "\n")
    out.write("--- ST P18E clamp 0x47B8728..0x47B8770 ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x47B8728, 0x48), 0x47B8728):
        out.write(f"  0x{ins.address:07X}: {ins.bytes.hex():20s} {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST P18V fn 0x478A780 mp reg & clamp 0x478CAD1..0x478CB18 ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x478CAD1, 0x48), 0x478CAD1):
        out.write(f"  0x{ins.address:07X}: {ins.bytes.hex():20s} {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST P18B0 fn 0x0009180 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x0009180, 0x70) + "\n")
    out.write(dis_cave('KickDiffExecCode', 40) + "\n")

    # 12. P6S1/P6S2 ScanCode & DistCode
    out.write("\n=== 12. P6S1/P6S2 ScanCode & DistCode ===\n")
    out.write(dis_cave('ScanCode', 60) + "\n")
    out.write(dis_cave('DistCode', 40) + "\n")
    out.write("--- ST P6S1 before 0x475447F ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x4754440, 0x60), 0x4754440):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 13. PY2, SMB, SMC, SMV, SMF caves
    out.write("\n=== 13. PY2, SMB, SMC, SMV, SMF ===\n")
    out.write(dis_cave('PY2Code', 55) + "\n")
    out.write(dis_cave('SMBCode', 40) + "\n")
    out.write(dis_cave('SMCCode', 40) + "\n")
    out.write("--- ST SMB/SMC fn 0x0007760 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x0007760, 0x70) + "\n")
    out.write(dis_cave('SMVCode', 45) + "\n")
    out.write(dis_cave('SMFCode', 50) + "\n")
    out.write("--- GP SMF fn 0x430FDA0 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x430FDA0, 0x70) + "\n")
    out.write("--- ST SMF/LSA/CSEL fn 0x474D290 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x474D290, 0x70) + "\n")

    # 14. GKKC: GKKCCode + GP 0x43EB680 vs ST 0x4799140 prologues
    out.write("\n=== 14. GKKC ===\n")
    out.write(dis_cave('GKKCCode', 65) + "\n")
    out.write("--- GP 0x43EB680 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x43EB680, 0x80) + "\n")
    out.write("--- ST 0x4799140 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x4799140, 0x80) + "\n")

    # 15. SHA: SHACode + GP 0x43A1710 vs ST 0x47E44C0 prologues
    out.write("\n=== 15. SHA ===\n")
    out.write(dis_cave('SHACode', 65) + "\n")
    out.write("--- GP 0x43A1710 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x43A1710, 0x80) + "\n")
    out.write("--- ST 0x47E44C0 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x47E44C0, 0x80) + "\n")

    # 16. AW1/AW2, AP1, AL1
    out.write("\n=== 16. AW1/AW2, AP1, AL1 ===\n")
    out.write(dis_cave('AW1Code', 45) + "\n")
    out.write("--- GP AW fn 0x44F0A10 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x44F0A10, 0x80) + "\n")
    out.write("--- ST AW fn 0x48AEE90 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x48AEE90, 0x80) + "\n")
    out.write(dis_cave('AP1Code', 45) + "\n")
    out.write(dis_cave('AL1Code', 60) + "\n")
    out.write("--- GP AL1 fn 0x44FC370 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x44FC370, 0x80) + "\n")
    out.write("--- ST AL1 fn 0x48C7810 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x48C7810, 0x80) + "\n")

    # 17. LSA, CSEL
    out.write("\n=== 17. LSA & CSEL ===\n")
    out.write(dis_cave('LSACode', 45) + "\n")
    out.write(dis_cave('BpxSelCode', 55) + "\n")

    # 18. FLSEL, FLEXE, LA_dec, G3A
    out.write("\n=== 18. FLSEL, FLEXE, LA_dec, G3A ===\n")
    out.write(dis_cave('FootSelCode', 55) + "\n")
    out.write("--- GP FLSEL fn 0x434A230 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x434A230, 0x70) + "\n")
    out.write("--- ST FLSEL fn 0x4785150 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x4785150, 0x70) + "\n")
    out.write(dis_cave('FootExeCode', 55) + "\n")
    out.write(dis_cave('LA_decCode', 55) + "\n")
    out.write("--- GP LA_dec fn 0x00AC660 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x00AC660, 0x80) + "\n")
    out.write("--- ST LA_dec fn 0x00C4860 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x00C4860, 0x80) + "\n")
    out.write(dis_cave('G3ACode', 65) + "\n")
    out.write("--- GP G3A fn 0x44DCA70? Let's find GP G3A & ST G3A prologues ---\n")
    out.write("--- ST G3A fn 0x4820300 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x4820300, 0x90) + "\n")

print("Wrote deep2.txt")
