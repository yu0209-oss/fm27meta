import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'ST_DLL')
import re, struct, json, bisect, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL

gp_pe = pefile.PE(GP_PATH, fast_load=True)
st_pe = pefile.PE(ST_PATH, fast_load=True)
gp_buf = open(GP_PATH, 'rb').read()
st_buf = open(ST_PATH, 'rb').read()
gp_code = gp_buf[gp_pe.sections[0].PointerToRawData : gp_pe.sections[0].PointerToRawData + gp_pe.sections[0].SizeOfRawData]
st_code = st_buf[st_pe.sections[0].PointerToRawData : st_pe.sections[0].PointerToRawData + st_pe.sections[0].SizeOfRawData]
GP_VA0, ST_VA0 = gp_pe.sections[0].VirtualAddress, st_pe.sections[0].VirtualAddress

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def dis(code, va0, start, end):
    return list(md.disasm(code[start - va0 : end - va0], start))

def dump_ctx(label, insns, target_rva, w=8):
    idx = next((i for i, x in enumerate(insns) if x.address == target_rva), None)
    if idx is None:
        print(f"  [{label}] target 0x{target_rva:X} not found")
        return
    print(f"--- {label} @ 0x{target_rva:08X} ---")
    for k in range(max(0, idx-w), min(len(insns), idx+w+1)):
        ins = insns[k]
        mark = ">>>" if k == idx else "   "
        print(f"  {mark} 0x{ins.address:08X}: {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}")

# 1. PD1 / PD2 in GP 0x162A60..0x166180 -> ST 0x1A87E0..0x1AC0D9
print("=== 1. PD1 / PD2 ===")
gp_pd = dis(gp_code, GP_VA0, 0x162A60, 0x166180)
st_pd = dis(st_code, ST_VA0, 0x1A87E0, 0x1AC0D9)
dump_ctx("GP PD1", gp_pd, 0x16451A, 5)
dump_ctx("GP PD2", gp_pd, 0x164D84, 5)
print("  Steam blendps/shufps/unpcklps in 0x1A87E0..0x1AC0D9:")
for i, x in enumerate(st_pd):
    if x.mnemonic in ('blendps', 'insertps', 'movlhps') or (x.mnemonic == 'shufps' and '0x' in x.op_str):
        if x.mnemonic == 'blendps':
            print(f"    0x{x.address:08X}: {x.bytes.hex():20s} {x.mnemonic} {x.op_str}")

# 2. P18X in GP 0x6760..0x6AAA -> ST 0x7E60..0x81B0
print("\n=== 2. P18X ===")
gp_18x = dis(gp_code, GP_VA0, 0x6760, 0x6AAA)
st_18x = dis(st_code, ST_VA0, 0x7E60, 0x81B0)
dump_ctx("GP P18X", gp_18x, 0x6830, 5)
print("  Steam 0x42c80000 (100.0f) in 0x7E60..0x81B0:")
for x in st_18x:
    if '42c80000' in x.op_str.lower() or '0x42c80000' in x.op_str.lower() or '100' in x.op_str or '0x4c' in x.op_str:
        print(f"    0x{x.address:08X}: {x.bytes.hex():20s} {x.mnemonic} {x.op_str}")
# dump around 0x7EC0..0x7F50
for x in st_18x:
    if 0x7EC0 <= x.address <= 0x7F50:
        print(f"    0x{x.address:08X}: {x.bytes.hex():20s} {x.mnemonic} {x.op_str}")

# 3. URGA & SHA in GP 0x43A1710..0x43B0F25 -> ST 0x47E44C0..0x47F1E6C
print("\n=== 3. URGA & SHA ===")
gp_urg = dis(gp_code, GP_VA0, 0x43A1F80, 0x43A2060)
dump_ctx("GP URGA", gp_urg, 0x43A1FE4, 8)
st_exec = dis(st_code, ST_VA0, 0x47E44C0, 0x47F1E6C)
print("  Steam writes to [+0xcc] in 0x47E44C0..0x47E6000:")
for idx, x in enumerate(st_exec):
    if x.address > 0x47E6000: break
    if '0xcc]' in x.op_str:
        print(f"    0x{x.address:08X}: {x.bytes.hex():20s} {x.mnemonic} {x.op_str}")

# SHA: calls 0x1780E0 in GP -> calls 0x1AE980 in ST!
print("  Steam calls to 0x001AE980 (SHA_Alt) in 0x47E44C0..0x47F1E6C:")
for idx, x in enumerate(st_exec):
    if x.mnemonic == 'call' and x.operands and x.operands[0].type == X86_OP_IMM and x.operands[0].imm == 0x001AE980:
        dump_ctx("ST call SHA_Alt", st_exec, x.address, 10)
gp_sha = dis(gp_code, GP_VA0, 0x43A8B60, 0x43A8C10)
dump_ctx("GP SHA", gp_sha, 0x43A8BA8, 10)

# 4. P2L in GP 0x433CC60..0x433CCD0 -> ST 0x4769EB0..0x477435D
print("\n=== 4. P2L ===")
gp_p2l = dis(gp_code, GP_VA0, 0x433CC60, 0x433CCD0)
dump_ctx("GP P2L", gp_p2l, 0x433CC93, 8)
st_p2l = dis(st_code, ST_VA0, 0x4769EB0, 0x477435D)
# Search for distinctive instructions around GP P2L (e.g. offset 0x84 or 0x120 or 0x496)
print("  Searching ST P2L for distinctive offsets near GP P2L...")
gp_p2l_wide = dis(gp_code, GP_VA0, 0x433CC00, 0x433CD40)
for x in gp_p2l_wide:
    if '0x84]' in x.op_str or '0x80]' in x.op_str or '0x496' in x.op_str or '0xb4]' in x.op_str:
        print(f"    GP ref 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

# 5. P18V in GP 0x43523C0..0x4352460 -> ST 0x478A780..0x479913D
print("\n=== 5. P18V ===")
gp_18v = dis(gp_code, GP_VA0, 0x43523E0, 0x4352450)
dump_ctx("GP P18V", gp_18v, 0x43523FA, 8)
st_18v = dis(st_code, ST_VA0, 0x478A780, 0x479913D)
print("  Steam 'cmp ..., -0x11' (0xEF) in 0x478A780..0x479913D:")
for idx, x in enumerate(st_18v):
    if x.mnemonic == 'cmp' and '-0x11' in x.op_str:
        dump_ctx("ST P18V cand", st_18v, x.address, 6)

# 6. SC in GP 0xC052 -> ST 0xF340..0x11004
print("\n=== 6. SC ===")
gp_sc = dis(gp_code, GP_VA0, 0xC020, 0xC070)
dump_ctx("GP SC", gp_sc, 0xC052, 8)
st_sc = dis(st_code, ST_VA0, 0xF340, 0x11004)
print("  Steam 'ja' near 0x10200..0x10600:")
for idx, x in enumerate(st_sc):
    if x.mnemonic == 'ja' and x.size == 6 and 0x10100 <= x.address <= 0x10800:
        tgt = x.operands[0].imm
        if tgt - x.address > 0x300:
            dump_ctx("ST SC cand", st_sc, x.address, 6)

# 7. SetAddrs: 0x540E710 (AWARE global) and 0x336E8 (helper ret)
print("\n=== 7. SetAddrs ===")
# Check GP 0x44F34F3 (AW1 function) or xrefs to 0x540E710 in GP code!
# In GP, find a RIP-relative instruction targeting 0x540E710!
# Scan GP AW1 fn (0x44F0A10..0x44F52F9) or nearby for 0x540E710
for fname, fb, fe, sfb, sfe in [
    ('AW_fn', 0x44F0A10, 0x44F52F9, 0x48AEE90, 0x48B2CC4),
]:
    gi = dis(gp_code, GP_VA0, fb, fe)
    for x in gi:
        if x.disp_offset and x.disp_size == 4:
            for op in x.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    t = x.address + x.size + op.mem.disp
                    if t == 0x540E710:
                        print(f"  GP ref to 0x540E710 at 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
# Also scan GP 0x4300000..0x4500000 for lea/mov referencing 0x540E710 (fast scan!)
# Actually just check AW1Code / gen_aware.py or scan GP 0x42D0000..0x45D0000 via byte search? Wait: disp32 varies with addr.
# Check GP Set_336E8 (0x33590..0x3390E) -> ST 0x45730..0x45ABF
gp_336 = dis(gp_code, GP_VA0, 0x33590, 0x3390E)
st_336 = dis(st_code, ST_VA0, 0x45730, 0x45ABF)
dump_ctx("GP 0x336E8", gp_336, 0x336E8, 6)
print("  Steam calls in 0x45730..0x45ABF:")
for idx, x in enumerate(st_336):
    if x.mnemonic == 'call':
        tgt = x.operands[0].imm if x.operands and x.operands[0].type == X86_OP_IMM else 0
        print(f"    0x{x.address:08X} (ret 0x{x.address+x.size:08X}) -> call 0x{tgt:08X}")
