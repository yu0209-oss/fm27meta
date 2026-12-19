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

print("=== 1. P2L: Steam 0x000A530..0x000A5F0 vs 0x0020060..0x0020149 ===")
print("--- Steam 0x000A530..0x000A5ED ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x000A530, 0xBD), 0x000A530):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam 0x0020050..0x0020149 ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x0020050, 0xF9), 0x0020050):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 2. PD1 & PD2: Find Steam equivalent of GP xmm12 ===")
print("--- GP before PD1 (0x164480..0x164505) ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x164480, 0x85), 0x164480):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam before PD1 (0x1AA180..0x1AA240) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x1AA180, 0xC0), 0x1AA180):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- GP before PD2 (0x164CE0..0x164D6A) ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x164CE0, 0x8A), 0x164CE0):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam before PD2 (0x1AB070..0x1AB105) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x1AB070, 0x95), 0x1AB070):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam after PD1/PD2 looking for movss [rsp+0x20], xmm* ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x1AA270, 0x1300), 0x1AA270):
    if '[rsp + 0x20]' in ins.op_str and 'xmm' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 3. URGA: Check all [reg+0xcc] writes in Steam player executor 0x47E44C0..0x47F1E6C ===")
fb = read_rva(st_pe, st_raw, 0x47E44C0, 0x47F1E6C - 0x47E44C0)
for ins in md.disasm(fb, 0x47E44C0):
    if '0xcc]' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
