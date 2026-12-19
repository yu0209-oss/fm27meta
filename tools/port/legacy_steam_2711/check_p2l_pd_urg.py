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
        if fns[m][0] <= rva < fns[m][1]:
            return fns[m]
        if rva < fns[m][0]: hi = m-1
        else: lo = m+1
    return None

print("=== 1. P2L: Check GP global occurrences of loop vs Steam 0x000A2C0 & 0x001FBB0 ===")
# Check callers of 0x000A2C0 and 0x001FBB0 in Steam
st_sec = st_pe.sections[0]
st_code = st_raw[st_sec.PointerToRawData:st_sec.PointerToRawData+st_sec.SizeOfRawData]
st_va = st_sec.VirtualAddress
for target in (0x000A2C0, 0x001FBB0):
    callers = []
    for i in range(len(st_code)-5):
        if st_code[i] == 0xE8:
            rel = struct.unpack_from('<i', st_code, i+1)[0]
            if st_va + i + 5 + rel == target:
                fn = find_fn(st_fns, st_va + i)
                callers.append((st_va + i, fn[0] if fn else 0))
    print(f"Steam callers of 0x{target:07X}: {[(hex(a), hex(f)) for a, f in callers]}")

# Also check GP global occurrences of movss xmm,[reg+0x84] + divss + maxss
gp_sec = gp_pe.sections[0]
gp_code = gp_raw[gp_sec.PointerToRawData:gp_sec.PointerToRawData+gp_sec.SizeOfRawData]
gp_va = gp_sec.VirtualAddress
pat = re.compile(rb'\xf3[\x40-\x4f]?\x0f\x10[\x80-\xbf]\x84\x00\x00\x00.{0,24}?\xf3[\x40-\x4f]?\x0f\x5e', re.DOTALL)
for m in pat.finditer(gp_code):
    rva = gp_va + m.start()
    win = gp_code[m.start():m.start()+100]
    insns = list(md.disasm(win, rva))
    if any(x.mnemonic == 'maxss' for x in insns):
        fn = find_fn(gp_fns, rva)
        print(f"GP P2L-like hit: 0x{rva:07X} in fn 0x{fn[0]:07X}..0x{fn[1]:07X}")

# Inspect Steam 0x000A2C0 and 0x001FBB0 prologues & around P2L to see what registers hold player/cand/etc.
for fn_rva, site_rva in [(0x000A2C0, 0x000A5E5), (0x001FBB0, 0x0020141)]:
    print(f"\n--- Steam fn 0x{fn_rva:07X} prologue ---")
    for ins in md.disasm(read_rva(st_pe, st_raw, fn_rva, 70), fn_rva):
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
    print(f"--- Steam fn 0x{fn_rva:07X} before 0x{site_rva:07X} ---")
    for ins in md.disasm(read_rva(st_pe, st_raw, site_rva - 60, 80), site_rva - 60):
        print(f"  0x{ins.address:07X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")

print("\n=== 2. PD1 & PD2 in GP and Steam ===")
print("--- GP PD2 around 0x164D60..0x164DD0 ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x164D58, 120), 0x164D58):
    mark = '>>>' if ins.address == 0x164D84 else '   '
    print(f"{mark} 0x{ins.address:07X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")

print("--- Steam 0x1AA8EC (PD1 >0x63 branch!) ---")
for ins in md.disasm(read_rva(st_pe, st_raw, 0x1AA8EC, 110), 0x1AA8EC):
    print(f"  0x{ins.address:07X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")

# Find ALL `[rcx+0xa0]` or `+0xa0]` float loads in Steam 0x1A87E0..0x1AC0D9!
st_gk_fn = find_fn(st_fns, 0x1AA249)
print(f"\nSteam GK parry fn: 0x{st_gk_fn[0]:07X}..0x{st_gk_fn[1]:07X}")
fb_gk = read_rva(st_pe, st_raw, st_gk_fn[0], st_gk_fn[1]-st_gk_fn[0])
ins_gk = list(md.disasm(fb_gk, st_gk_fn[0]))
print("All `0xa0]` or `0xa4]` or `0x498d300` in Steam 0x1A87E0:")
for i, ins in enumerate(ins_gk):
    if '0xa0]' in ins.op_str or '0xa4]' in ins.op_str or '0x498d300' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
        if '0xa0]' in ins.op_str:
            for j in range(max(0, i-4), min(len(ins_gk), i+14)):
                print(f"      0x{ins_gk[j].address:07X}: {ins_gk[j].bytes.hex():24s} {ins_gk[j].mnemonic} {ins_gk[j].op_str}")
