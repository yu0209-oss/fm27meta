import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'ST_DLL')
import struct, json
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

def dis_around(pe, raw, rva, before=40, after=80):
    b = read_rva(pe, raw, rva - before, before + after)
    out = []
    for ins in md.disasm(b, rva - before):
        mark = '>>>' if ins.address == rva else '   '
        out.append(f"{mark} 0x{ins.address:07X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")
    return '\n'.join(out)

print("=== 1. SEARCH P2L (movss xmm, [reg+0x84] + divss + ucomiss) in Steam cand_builder & neighbors ===")
# Also check GP 0x43361F0 vs Steam 0x4769EB0 neighbors!
for fn_rva in [0x4767BE0, 0x4769EB0, 0x4774360, 0x47797E0]:
    fn = find_fn(st_fns, fn_rva)
    fb = read_rva(st_pe, st_raw, fn[0], fn[1]-fn[0])
    insns = list(md.disasm(fb, fn[0]))
    for idx, ins in enumerate(insns):
        if ins.mnemonic == 'movss' and '0x84]' in ins.op_str:
            # look ahead 8 instructions for divss
            win = insns[max(0, idx-3):min(len(insns), idx+12)]
            if any(w.mnemonic == 'divss' for w in win):
                print(f"\nMATCH in 0x{fn[0]:07X}..0x{fn[1]:07X} at 0x{ins.address:07X}:")
                for w in insns[max(0, idx-8):min(len(insns), idx+18)]:
                    print(f"  0x{w.address:07X}: {w.bytes.hex():24s} {w.mnemonic} {w.op_str}")

print("\n=== 2. FW4 & FW5 in GP 0x4302590 vs Steam 0x473C7C0 ===")
gp_fn45 = find_fn(gp_fns, 0x4304243)
print("GP FW4/5 fn:", hex(gp_fn45[0]), hex(gp_fn45[1]))
fb_gp45 = read_rva(gp_pe, gp_raw, gp_fn45[0], gp_fn45[1]-gp_fn45[0])
ins_gp45 = list(md.disasm(fb_gp45, gp_fn45[0]))
print("All `lea ..., [... - 0xa]` in GP 0x4302590:")
for i, ins in enumerate(ins_gp45):
    if ins.mnemonic == 'lea' and '- 0xa]' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str} | next: {ins_gp45[i+1].mnemonic} {ins_gp45[i+1].op_str} | next2: {ins_gp45[i+2].mnemonic} {ins_gp45[i+2].op_str} | prev: {ins_gp45[i-1].mnemonic} {ins_gp45[i-1].op_str}")

st_fn45 = find_fn(st_fns, 0x473C7C0)
print("Steam FW4/5 fn:", hex(st_fn45[0]), hex(st_fn45[1]))
fb_st45 = read_rva(st_pe, st_raw, st_fn45[0], st_fn45[1]-st_fn45[0])
ins_st45 = list(md.disasm(fb_st45, st_fn45[0]))
print("All `lea ..., [... - 0xa]` in Steam 0x473C7C0:")
for i, ins in enumerate(ins_st45):
    if ins.mnemonic == 'lea' and '- 0xa]' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str} | next: {ins_st45[i+1].mnemonic} {ins_st45[i+1].op_str} | next2: {ins_st45[i+2].mnemonic} {ins_st45[i+2].op_str} | prev: {ins_st45[i-1].mnemonic} {ins_st45[i-1].op_str}")

print("\n=== 3. FW8, FW9, FW10 in GP 0x4316AC0 vs Steam 0x474F370 ===")
gp_fn89 = find_fn(gp_fns, 0x4317C95)
print("GP FW8/9/10 fn:", hex(gp_fn89[0]), hex(gp_fn89[1]))
fb_gp89 = read_rva(gp_pe, gp_raw, gp_fn89[0], gp_fn89[1]-gp_fn89[0])
ins_gp89 = list(md.disasm(fb_gp89, gp_fn89[0]))
print("All `lea ..., [... - 0xa]` in GP 0x4316AC0:")
for i, ins in enumerate(ins_gp89):
    if ins.mnemonic == 'lea' and '- 0xa]' in ins.op_str:
        ctx = ' ; '.join(f"{ins_gp89[j].mnemonic} {ins_gp89[j].op_str}" for j in range(max(0,i-2), min(len(ins_gp89), i+4)))
        print(f"  0x{ins.address:07X}: {ctx}")

st_fn89 = find_fn(st_fns, 0x474F370)
print("Steam FW8/9/10 fn:", hex(st_fn89[0]), hex(st_fn89[1]))
fb_st89 = read_rva(st_pe, st_raw, st_fn89[0], st_fn89[1]-st_fn89[0])
ins_st89 = list(md.disasm(fb_st89, st_fn89[0]))
print("All `lea ..., [... - 0xa]` in Steam 0x474F370:")
for i, ins in enumerate(ins_st89):
    if ins.mnemonic == 'lea' and '- 0xa]' in ins.op_str:
        ctx = ' ; '.join(f"{ins_st89[j].mnemonic} {ins_st89[j].op_str}" for j in range(max(0,i-2), min(len(ins_st89), i+4)))
        print(f"  0x{ins.address:07X}: {ctx}")
