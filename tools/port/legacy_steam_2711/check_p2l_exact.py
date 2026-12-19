import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'ST_DLL')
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

print("=== 1. P2L: Compare GP 0x433AC25 & 0x433CC93 context with Steam 0x000A2C0 & 0x001FBB0 ===")
print("--- GP before 0x433CC93 (0x433CB80..0x433CC93) ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x433CB80, 0x120), 0x433CB80):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- GP before 0x433AC25 (0x433AB20..0x433AC25) ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x433AB20, 0x110), 0x433AB20):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam 0x000A2C0 (0x000A500..0x000A5F0) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x000A500, 0xF0), 0x000A500):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam 0x001FBB0 (0x0020060..0x0020149) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x0020060, 0xE9), 0x0020060):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

# Also check what GP 0x433CC93's callers/blocks are (which register holds mp in Steam 0x000A2C0)
print("--- Steam 0x000A2C0 full prologue + body up to 0xA3A0 ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x000A2C0, 0xE0), 0x000A2C0):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 2. PD1 & PD2: Find where xmm12 is set/used in GP 0x164400..0x165000 vs Steam 0x1AA000..0x1AB500 ===")
for name, start, end in [("GP PD1 area", 0x164380, 0x164800), ("GP PD2 area", 0x164C00, 0x165100)]:
    print(f"--- {name} xmm12 uses ---")
    for ins in md.disasm(read_rva(gp_pe, gp_raw, start, end-start), start):
        if 'xmm12' in ins.op_str:
            print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

for name, start, end in [("Steam PD1 area", 0x1AA050, 0x1AA500), ("Steam PD2 area", 0x1AAF50, 0x1AB400)]:
    print(f"--- {name} mulss/divss/movss around parry speed ---")
    for ins in md.disasm(read_rva(st_pe, st_raw, start, end-start), start):
        if '0x1e4' in ins.op_str or '0x1bc' in ins.op_str or '0x188' in ins.op_str or '0x18c' in ins.op_str or '0x160' in ins.op_str or '0x150' in ins.op_str or '0x170' in ins.op_str or '0x180' in ins.op_str or '0x190' in ins.op_str or '0x1b0' in ins.op_str:
            print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 3. URGA: Check GP UrgExecCode vs CarrierCode & Steam 0x58 handler ===")
with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()
for cname in ('CarrierCode', 'UrgExecCode'):
    m = re.search(rf'static readonly byte\[\] {cname}\s*=\s*\{{([^}}]*)\}}', src)
    bs = bytes(int(x.strip(), 16) for x in m.group(1).split(',') if x.strip())
    insns = list(md.disasm(bs, 0))
    print(f"{cname}: {len(bs)} B, {len(insns)} insns, first 12:")
    for ins in insns[:12]:
        print(f"  +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}")
    print(f"  last 8:")
    for ins in insns[-8:]:
        print(f"  +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}")
