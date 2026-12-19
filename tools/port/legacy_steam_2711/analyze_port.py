import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'ST1_DLL', 'ST_DLL')
import re, struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL
ST1_PATH = cfg.ST1_DLL
PK_PATH = cfg.GP_PATCHKIT

print("Loading DLLs...")
gp_pe = pefile.PE(GP_PATH, fast_load=True)
st_pe = pefile.PE(ST_PATH, fast_load=True)

def load_sections(pe):
    # return list of (va, raw, rsize, data) and full code/rdata bytes
    with open(pe.__data__ if isinstance(pe.__data__, str) else GP_PATH, 'rb') as _:
        pass

gp_buf = open(GP_PATH, 'rb').read()
st_buf = open(ST_PATH, 'rb').read()

# Check diff between game_plugin.dll and game_plugin.dll1 quickly
st1_buf = open(ST1_PATH, 'rb').read()
if len(st_buf) == len(st1_buf):
    diffs = []
    # sample chunk diffs
    chunk = 0x100000
    for off in range(0, len(st_buf), chunk):
        if st_buf[off:off+chunk] != st1_buf[off:off+chunk]:
            for i in range(off, min(off+chunk, len(st_buf))):
                if st_buf[i] != st1_buf[i]:
                    diffs.append(i)
                    if len(diffs) >= 20:
                        break
        if len(diffs) >= 20:
            break
    print(f"STEAM vs STEAM1 diff sample count (>=20 capped): {len(diffs)}, first offsets: {[hex(x) for x in diffs[:10]]}")
del st1_buf

def rva_to_off(pe, rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def read_rva(pe, buf, rva, n):
    off = rva_to_off(pe, rva)
    if off is None:
        return None
    return buf[off:off+n]

# Parse PatchKit.cs
pk_src = open(PK_PATH, 'r', encoding='utf-8').read()

# Parse code arrays
arrays = {}
for m in re.finditer(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]*)\};', pk_src):
    name = m.group(1)
    bs = bytes(int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]{2})', m.group(2)))
    arrays[name] = bs

print(f"Parsed {len(arrays)} code arrays.")

# Parse Sites
sites = []
site_pat = re.compile(
    r'new Site\s*\{\s*Name\s*=\s*"([^"]+)",\s*Rva\s*=\s*0x([0-9A-Fa-f]+),\s*Back\s*=\s*0x([0-9A-Fa-f]+),'
    r'(?:\s*Alt\s*=\s*0x([0-9A-Fa-f]+),)?\s*Orig\s*=\s*new byte\[\]\s*\{([^}]*)\},\s*Code\s*=\s*(\w+),\s*Len\s*=\s*(\d+)\s*\}'
)
for m in site_pat.finditer(pk_src):
    name = m.group(1)
    rva = int(m.group(2), 16)
    back = int(m.group(3), 16)
    alt = int(m.group(4), 16) if m.group(4) else 0
    orig = bytes(int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]{2})', m.group(5)))
    code_name = m.group(6)
    length = int(m.group(7))
    sites.append({
        'name': name, 'rva': rva, 'back': back, 'alt': alt,
        'orig': orig, 'code_name': code_name, 'len': length
    })

print(f"Parsed {len(sites)} sites.")

# Verify GP Orig bytes
bad_gp = []
for s in sites:
    actual = read_rva(gp_pe, gp_buf, s['rva'], len(s['orig']))
    if actual != s['orig']:
        bad_gp.append(s['name'])
print(f"GP Orig verification: {len(sites) - len(bad_gp)}/{len(sites)} OK (bad: {bad_gp})")

# Inspect ALL code arrays for:
# 1) occurrences of 0x3333.. (back) or 0x2222.. (alt) NOT preceded by FF 25 00 00 00 00
# 2) any suspicious 16-bit/32-bit return address checks or RIP-relative instructions
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

print("\n=== CODE ARRAY AUDIT (back/alt non-jmp uses, RIP-rel, special checks) ===")
used_arrays = set(s['code_name'] for s in sites) | {'MbGetCode', 'MbFindQCode'}
for name in sorted(used_arrays):
    bs = arrays[name]
    # Check 0x3333... and 0x2222...
    for marker_val, mlabel in [(b'\x33'*8, 'BACK'), (b'\x22'*8, 'ALT')]:
        pos = 0
        while True:
            idx = bs.find(marker_val, pos)
            if idx == -1:
                break
            is_jmp = (idx >= 6 and bs[idx-6:idx] == b'\xFF\x25\x00\x00\x00\x00')
            if not is_jmp:
                print(f"  [NON-JMP {mlabel}] {name} at +0x{idx:X}, prev bytes={bs[max(0,idx-10):idx].hex()}")
            pos = idx + 8
    # Disassemble and check for RIP-relative (other than FF 25 00 00 00 00 and FF 15 02 00 00 00)
    # and check for cmp with 16-bit/32-bit hex patterns like 0x60A6
    for insn in md.disasm(bs, 0):
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                raw = bytes(insn.bytes)
                if raw not in (b'\xFF\x25\x00\x00\x00\x00', b'\xFF\x15\x02\x00\x00\x00'):
                    print(f"  [RIP-REL] {name}+0x{insn.address:X}: {insn.mnemonic} {insn.op_str} ({raw.hex()})")
        if insn.mnemonic == 'cmp' and ('0x60a6' in insn.op_str.lower() or '0xffff' in insn.op_str.lower()):
            print(f"  [RET-CHECK?] {name}+0x{insn.address:X}: {insn.mnemonic} {insn.op_str}")
        if 'rsp' in insn.op_str and ('mov' in insn.mnemonic or 'cmp' in insn.mnemonic):
            # check if reading return address from stack ([rsp] or high offset)
            pass

# Also specifically disassemble Orig of every site to see which Orig instructions have RIP-relative or rel branches!
print("\n=== SITE ORIG DISASSEMBLY (showing sites with RIP-rel, rel-branch, or non-standard Back) ===")
for s in sites:
    insns = list(md.disasm(s['orig'], s['rva']))
    has_rip = any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for i in insns for op in i.operands)
    has_branch = any(i.mnemonic.startswith('j') or i.mnemonic == 'call' for i in insns)
    odd_back = (s['back'] != s['rva'] + s['len'])
    if has_rip or has_branch or odd_back or s['alt']:
        desc = " ; ".join(f"{i.mnemonic} {i.op_str}" for i in insns)
        print(f"  {s['name']:6s} RVA=0x{s['rva']:X} Back=0x{s['back']:X}(+{s['back']-s['rva']}) Alt=0x{s['alt']:X} Len={s['len']} | {desc}")
