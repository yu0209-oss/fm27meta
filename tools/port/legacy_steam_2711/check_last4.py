import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'ST_DLL')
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
    return raw[rva_to_off(pe, rva):rva_to_off(pe, rva)+n]

md = Cs(CS_ARCH_X86, CS_MODE_64)

print("=== 1. P4R loop continue: GP 0x4356360 vs ST 0x478E740 ===")
print("--- GP 0x4356360..0x43563C0 ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x4356360, 0x60), 0x4356360):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- ST 0x478E740..0x478E7B0 ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x478E740, 0x70), 0x478E740):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 2. P18E (0x47B8320..0x47B8728) where is rcx(mp) saved? ===")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x47B8320, 0x47B8728-0x47B8320), 0x47B8320):
    if ('rcx' in ins.op_str and 'mov' in ins.mnemonic) or ('rsp' in ins.op_str and 'mov' in ins.mnemonic):
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- ST P18V check rdi near 0x478C9E0..0x478CB10 ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x478C9E0, 0x130), 0x478C9E0):
    if 'rdi' in ins.op_str or '0x280]' in ins.op_str or '0x288]' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 3. AW2: ST 0x48AFEB0..0x48AFF75 (xmm10?) ===")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x48AFEA0, 0xD5), 0x48AFEA0):
    if 'xmm' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 4. SMV: ST 0x496F8AB..0x496F930 (5th stack arg = [rsp+0x250]?) ===")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x496F8AB, 0x85), 0x496F8AB):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
