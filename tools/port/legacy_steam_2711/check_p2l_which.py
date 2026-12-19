import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'ST_DLL')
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

# Compare GP 0x433A800..0x433AC25 and GP 0x433C700..0x433CC93 for the signature `0x25990` (from 0x000A37B) and `mov byte ptr [..+0xb4], 2` (from 0x001FC45)
fb = read_rva(gp_pe, gp_raw, 0x43361F0, 0x433E55D - 0x43361F0)
insns = list(md.disasm(fb, 0x43361F0))
print("=== GP 0x43361F0 landmarks ===")
for ins in insns:
    if '0x25990]' in ins.op_str or ('0xb4]' in ins.op_str and ins.mnemonic == 'mov') or '0x433ac25' in hex(ins.address) or '0x433cc93' in hex(ins.address) or ins.address in (0x433AC1D, 0x433CC93):
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

# Check Steam 0x001FBB0 for 0x25990 too
print("\n=== Steam 0x001FBB0 & 0x000A2C0 landmarks ===")
for name, b, e in [("0x000A2C0", 0x000A2C0, 0x000A979), ("0x001FBB0", 0x001FBB0, 0x00207FC)]:
    f = read_rva(st_pe, st_raw, b, e-b)
    print(f"--- {name} ---")
    for ins in md.disasm(f, b):
        if '0x25990]' in ins.op_str or '0xb4]' in ins.op_str or '0x84]' in ins.op_str or '0x18]' in ins.op_str:
            if '0x25990' in ins.op_str or '0xb4]' in ins.op_str or '0x84]' in ins.op_str:
                print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

# Check GP 0x433C300..0x433C900 (what jumps to 0x433CC93? Check test [..+0x78], 0x400 or similar)
print("\n=== GP 0x433C700..0x433CC93 key ops (0x400 / 0x2000000 / 0x25990 / 0xb4) ===")
for ins in insns:
    if 0x433A000 <= ins.address <= 0x433D000:
        if any(k in ins.op_str for k in ('0x400', '0x2000000', '0x25990', '0xb4]', '0x718]')):
            print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

# Also check Steam PD1/PD2: where does xmm0 come from at 0x1AA83E and 0x1AB30D?
print("\n=== Steam PD1/PD2: check [rsp+0x20] source (GP xmm12) ===")
for addr in (0x1AA800, 0x1AB2C0):
    print(f"--- Steam around 0x{addr:07X} ---")
    for ins in md.disasm(read_rva(st_pe, st_raw, addr, 0x60), addr):
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
