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

print("=== 1. P2L: Compare GP 0x433AC25 & 0x433CC93 vs Steam 0x000A2C0 & 0x001FBB0 ===")
print("--- GP 0x433AC00..0x433AC50 ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x433ABFE, 90), 0x433ABFE):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam 0x4772390..0x47723F0 (caller of 0x000A2C0) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x4772390, 96), 0x4772390):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam 0x4772B90..0x4772BF0 (caller of 0x001FBB0) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x4772B90, 96), 0x4772B90):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

# Check what GP LoopCode accesses!
with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()
m = re.search(r'static readonly byte\[\] LoopCode\s*=\s*\{([^}]*)\}', src)
bs = bytes(int(x.strip(), 16) for x in m.group(1).split(',') if x.strip())
print("\n--- GP LoopCode disassembly ---")
for ins in md.disasm(bs, 0):
    print(f"  +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}")

# Check Steam 0x001FBB0 around 0x0020141 (where is mp/rbx and cand/rax?)
print("\n--- Steam 0x001FBB0: all uses of rbx, rdi, rsi, rbp, r12..r15 in first 0x100 bytes ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x001FBB0, 0xE0), 0x001FBB0):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam 0x001FBB0 around 0x20100..0x20160 ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x0020100, 96), 0x0020100):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n--- Steam 0x000A2C0 first 0xC0 bytes ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x000A2C0, 0xC0), 0x000A2C0):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam 0x000A2C0 around 0x000A5B0..0x000A600 ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x000A5B0, 80), 0x000A5B0):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 2. PD1 & PD2: Trace xmm12 (GP) vs Steam in 0x1A87E0 ===")
print("--- GP after PD1 (0x164550..0x164620) looking for xmm12 & xmm2 ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x164550, 220), 0x164550):
    if 'xmm12' in ins.op_str or 'xmm2' in ins.op_str or 'xmm5' in ins.op_str or 'mulss' in ins.mnemonic or 'addss' in ins.mnemonic:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam after PD1 (0x1AA270..0x1AA380) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x1AA270, 260), 0x1AA270):
    if 'xmm' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- GP after PD2 (0x164DD0..0x164EC0) ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x164DD0, 240), 0x164DD0):
    if 'xmm' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam after PD2 (0x1AB120..0x1AB250) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x1AB120, 280), 0x1AB120):
    if 'xmm' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- Steam 0x498D300 (helper called by PD2) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x498D300, 140), 0x498D300):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
    if ins.mnemonic == 'ret': break

print("\n=== 3. URGA & P23 ===")
print("--- Steam P23 fn 0x47F33C0 prologue & site ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x47F33C0, 90), 0x47F33C0):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- GP P23 fn 0x43B2100? Let's check GP P23 prologue ---")
# Find GP P23 fn start
dd = gp_pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
off = rva_to_off(gp_pe, dd.VirtualAddress)
d = gp_raw[off:off+dd.Size]
for i in range(0, len(d)-11, 12):
    b, e, u = struct.unpack_from('<III', d, i)
    if b <= 0x43B23D7 < e:
        print(f"GP P23 fn: 0x{b:07X}..0x{e:07X}")
        for ins in md.disasm(read_rva(gp_pe, gp_raw, b, 90), b):
            print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
        break
