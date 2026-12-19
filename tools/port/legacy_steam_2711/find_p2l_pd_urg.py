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

print("=== 1. GLOBAL SEARCH FOR P2L IN STEAM (.xtext) ===")
# Pattern: F3 [40-4F]? 0F 10 [80-BF] 84 00 00 00 (movss xmm, [reg+0x84]) followed within 24 bytes by F3 [40-4F]? 0F 5E (divss)
sec = st_pe.sections[0]
code = st_raw[sec.PointerToRawData:sec.PointerToRawData+sec.SizeOfRawData]
base_va = sec.VirtualAddress
pat = re.compile(rb'\xf3[\x40-\x4f]?\x0f\x10[\x80-\xbf]\x84\x00\x00\x00.{0,24}?\xf3[\x40-\x4f]?\x0f\x5e', re.DOTALL)
hits = list(pat.finditer(code))
print(f"Found {len(hits)} hits for movss xmm,[reg+0x84] + divss in Steam .xtext:")
for m in hits:
    rva = base_va + m.start()
    fn = find_fn(st_fns, rva)
    fn_s = f"0x{fn[0]:07X}..0x{fn[1]:07X} (sz 0x{fn[1]-fn[0]:X})" if fn else "no_pdata"
    # Check if ucomiss & maxss nearby (like GP P2L)
    win = code[max(0, m.start()-20):m.start()+100]
    insns = list(md.disasm(win, rva - 20))
    mnems = [x.mnemonic for x in insns]
    has_maxss = 'maxss' in mnems
    if has_maxss or (fn and 0x4750000 <= fn[0] <= 0x47A0000):
        print(f"\n  HIT 0x{rva:07X} in {fn_s} (has_maxss={has_maxss}):")
        for ins in insns:
            print(f"    0x{ins.address:07X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")

print("\n=== 2. PD1 & PD2 COMPARISON ===")
print("--- GP PD1 (0x16451A) ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x1644E0, 120), 0x1644E0):
    mark = '>>>' if ins.address == 0x16451A else '   '
    print(f"{mark} 0x{ins.address:07X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")
print("--- GP PD2 (0x164D84) ---")
for ins in md.disasm(read_rva(gp_pe, gp_raw, 0x164D50, 120), 0x164D50):
    mark = '>>>' if ins.address == 0x164D84 else '   '
    print(f"{mark} 0x{ins.address:07X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")

# Disassemble GP PD1Code and PD2Code
with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()
for cname in ('PD1Code', 'PD2Code'):
    m = re.search(rf'static readonly byte\[\] {cname}\s*=\s*\{{([^}}]*)\}}', src)
    bs = bytes(int(x.strip(), 16) for x in m.group(1).split(',') if x.strip())
    print(f"--- GP {cname} ({len(bs)} B) ---")
    for ins in md.disasm(bs, 0):
        print(f"  +0x{ins.address:03X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")

print("\n--- Steam 0x1A87E0 parry sites (0x1AA249, 0x1AAD3E, 0x1AB100) ---")
for addr in (0x1AA210, 0x1AAD10, 0x1AB0D0):
    print(f"--- Steam around 0x{addr:07X} ---")
    for ins in md.disasm(read_rva(st_pe, st_raw, addr, 130), addr):
        print(f"  0x{ins.address:07X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")
