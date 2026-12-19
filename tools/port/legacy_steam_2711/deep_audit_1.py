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

def dis_cave(name, limit=80):
    bs = code_arrays[name]
    out = [f"--- CAVE {name} ({len(bs)}B) ---"]
    # skip 8-byte data after ff 25 00 00 00 00 or eb 08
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

def dis_fn_pro(pe, raw, rva, n=0xB0):
    return '\n'.join(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}" for ins in md.disasm(read_rva(pe, raw, rva, n), rva))

with open(cfg.work('deep1.txt'), 'w', encoding='utf-8') as out:
    # 1. P2L check rbx in Steam 0x000A2C0..0x000A5E5
    out.write("=== 1. P2L rbx writes in Steam 0x000A2C0..0x000A5E5 ===\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x000A2C0, 0x000A5E5-0x000A2C0), 0x000A2C0):
        if any(r in ins.op_str for r in ('rbx', 'ebx', 'bx', 'bl')):
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 2. P3R & P3B: prologues of GP 0x186090 and Steam 0x14B490
    out.write("\n=== 2. P3R/P3B prologues ===\n")
    out.write("--- GP 0x186090 ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x186090, 0x90) + "\n")
    out.write("--- ST 0x14B490 ---\n" + dis_fn_pro(st_pe, st_raw, 0x14B490, 0xA0) + "\n")
    # Also check how GP 0x18656B accesses [rsp+0x28] and [rsp+0x118]
    out.write(dis_cave('BounceCode', 70) + "\n")
    # Find writes to rsp in ST 0x14B490..0x14B959
    out.write("--- ST 0x14B490..0x14B560 & rsp stores ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x14B490, 0x14B959-0x14B490), 0x14B490):
        if ('rsp' in ins.op_str and 'mov' in ins.mnemonic) or '0x2ec]' in ins.op_str:
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 3. P3T prologue GP 0x3E93C40 vs ST 0x42D80A0
    out.write("\n=== 3. P3T prologues ===\n")
    out.write("--- GP 0x3E93C40 ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x3E93C40, 0x70) + "\n")
    out.write("--- ST 0x42D80A0 ---\n" + dis_fn_pro(st_pe, st_raw, 0x42D80A0, 0x70) + "\n")

    # 4. P4R: CurveRiskCode + GP 0x434FEF0 vs ST 0x478A780 prologues & [rsp+0x58]/[rsp+0xa8]
    out.write("\n=== 4. P4R CurveRiskCode & prologues ===\n")
    out.write(dis_cave('CurveRiskCode', 55) + "\n")
    out.write("--- GP 0x434FEF0 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x434FEF0, 0xD0) + "\n")
    out.write("--- ST 0x478A780 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x478A780, 0xD0) + "\n")
    out.write("--- GP 0x4358E60..0x4358F3A ---\n")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x4358E60, 0xE0), 0x4358E60):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")
    out.write("--- ST 0x4791200..0x47912DD ---\n")
    for ins in md.disasm(read_rva(st_pe, st_raw, 0x4791200, 0xE0), 0x4791200):
        out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 5. P5E: EvCode + GP 0x4310700 vs ST 0x4748AD0 prologues
    out.write("\n=== 5. P5E EvCode & prologues ===\n")
    out.write(dis_cave('EvCode', 55) + "\n")
    out.write("--- GP 0x4310700 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x4310700, 0xA0) + "\n")
    out.write("--- ST 0x4748AD0 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x4748AD0, 0xA0) + "\n")

    # 6. P11R: MidhCode first 60 insns + GP 0x4446110 vs ST 0x4850710 prologues
    out.write("\n=== 6. P11R MidhCode & prologues ===\n")
    out.write(dis_cave('MidhCode', 60) + "\n")
    out.write("--- GP 0x4446110 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x4446110, 0x90) + "\n")
    out.write("--- ST 0x4850710 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x4850710, 0x90) + "\n")

    # 7. V1vCode & ReactProbeCode + GP vs ST rdi/r8 check
    out.write("\n=== 7. V1vCode & ReactProbeCode ===\n")
    out.write(dis_cave('V1vCode', 50) + "\n")
    out.write(dis_cave('ReactProbeCode', 50) + "\n")
    out.write("--- ST 0x4704AD0 (V1R1/2, RCT1) prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x4704AD0, 0x80) + "\n")
    out.write("--- ST 0x47D1180 (V1T1/2, RCT2) prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x47D1180, 0x80) + "\n")

    # 8. PD1/PD2 [rsp+0x98] uses in Steam 0x1A87E0
    out.write("\n=== 8. PD1/PD2 [rsp+0x98] uses in Steam 0x1A87E0 ===\n")
    fb = read_rva(st_pe, st_raw, 0x1A87E0, 0x1AC0D9-0x1A87E0)
    for ins in md.disasm(fb, 0x1A87E0):
        if 'rsp + 0x98]' in ins.op_str:
            out.write(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}\n")

    # 9. SA & BZ: caves + GP 0x000B020 vs ST 0x000F340 prologues & [rsp+0x208]
    out.write("\n=== 9. SA & BZ caves & prologues ===\n")
    out.write(dis_cave('SACode', 55) + "\n")
    out.write(dis_cave('BzCode', 55) + "\n")
    out.write("--- GP 0x000B020 prologue ---\n" + dis_fn_pro(gp_pe, gp_raw, 0x000B020, 0xC0) + "\n")
    out.write("--- ST 0x000F340 prologue ---\n" + dis_fn_pro(st_pe, st_raw, 0x000F340, 0xC0) + "\n")

print("Wrote deep1.txt")
