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

def load_raw(path):
    with open(path, 'rb') as f:
        return f.read()

gp_raw = load_raw(GP_PATH)
st_raw = load_raw(ST_PATH)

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

def dis(pe, raw, rva, n=80, max_ins=25):
    b = read_rva(pe, raw, rva, n)
    out = []
    for i, ins in enumerate(md.disasm(b, rva)):
        out.append(f"0x{ins.address:07X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")
        if i + 1 >= max_ins:
            break
    return '\n'.join(out)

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

print("=== 1. P2L ===")
gp_p2l_fn = find_fn(gp_fns, 0x433CC93)
print("GP P2L fn:", hex(gp_p2l_fn[0]), hex(gp_p2l_fn[1]), "size:", hex(gp_p2l_fn[1]-gp_p2l_fn[0]))
print(dis(gp_pe, gp_raw, 0x433CC70, 120, 30))

# Search Steam 0x04769EB0 (cand_builder) for +0x84 or +0x80 or +0xb4 accesses
st_cb_fn = find_fn(st_fns, 0x04769EB0)
print("\nSteam cand_builder fn:", hex(st_cb_fn[0]), hex(st_cb_fn[1]), "size:", hex(st_cb_fn[1]-st_cb_fn[0]))
cb_bytes = read_rva(st_pe, st_raw, st_cb_fn[0], st_cb_fn[1]-st_cb_fn[0])
hits = []
for ins in md.disasm(cb_bytes, st_cb_fn[0]):
    if '0x84]' in ins.op_str or '0x80]' in ins.op_str:
        if any(m in ins.mnemonic for m in ('movss', 'addss', 'subss', 'mulss', 'divss', 'comiss', 'ucomiss', 'mov')):
            hits.append((ins.address, f"{ins.mnemonic} {ins.op_str}"))
print(f"Steam cand_builder +0x80/+0x84 hits: {len(hits)}")
for a, s in hits[:40]:
    print(f"  0x{a:07X}: {s}")

# Also search for 0x433CC93 pattern: GP has mov rax, [rsp+0x11b0] (cand ptr) then loop? Let's check callers/neighborhood in Steam cb_fn for [reg+0xb4] or float 0.9 or calls
print("\nSteam cand_builder hits with +0xb4]:")
for ins in md.disasm(cb_bytes, st_cb_fn[0]):
    if '0xb4]' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

# Check if Steam cand_builder calls another function that has +0x84] and +0xb4]
calls = set()
for ins in md.disasm(cb_bytes, st_cb_fn[0]):
    if ins.mnemonic == 'call' and ins.op_str.startswith('0x'):
        calls.add(int(ins.op_str, 16))
print(f"\nSteam cand_builder direct callees ({len(calls)}):")
for c in sorted(calls):
    fn = find_fn(st_fns, c)
    if not fn: continue
    fb = read_rva(st_pe, st_raw, fn[0], fn[1]-fn[0])
    h84 = sum(1 for ins in md.disasm(fb, fn[0]) if '0x84]' in ins.op_str)
    hb4 = sum(1 for ins in md.disasm(fb, fn[0]) if '0xb4]' in ins.op_str)
    if h84 or hb4:
        print(f"  callee 0x{fn[0]:07X}..0x{fn[1]:07X} (sz 0x{fn[1]-fn[0]:X}): +0x84={h84}, +0xb4={hb4}")
