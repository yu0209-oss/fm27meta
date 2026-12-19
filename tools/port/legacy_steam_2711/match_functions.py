import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'ST_DLL')
import re, struct, json, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP, X86_REG_RBP

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL
PK_PATH = cfg.GP_PATCHKIT

gp_pe = pefile.PE(GP_PATH, fast_load=True)
st_pe = pefile.PE(ST_PATH, fast_load=True)
gp_buf = open(GP_PATH, 'rb').read()
st_buf = open(ST_PATH, 'rb').read()

gp_sec0 = gp_pe.sections[0]
st_sec0 = st_pe.sections[0]
gp_code = gp_buf[gp_sec0.PointerToRawData : gp_sec0.PointerToRawData + gp_sec0.SizeOfRawData]
st_code = st_buf[st_sec0.PointerToRawData : st_sec0.PointerToRawData + st_sec0.SizeOfRawData]
GP_VA0 = gp_sec0.VirtualAddress
ST_VA0 = st_sec0.VirtualAddress

# Read .pdata (exception directory) to get exact function boundaries in BOTH DLLs!
def load_pdata(pe, buf):
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3] # IMAGE_DIRECTORY_ENTRY_EXCEPTION
    if dd.VirtualAddress == 0:
        return []
    # find section
    off = None
    for s in pe.sections:
        if s.VirtualAddress <= dd.VirtualAddress < s.VirtualAddress + s.SizeOfRawData:
            off = s.PointerToRawData + (dd.VirtualAddress - s.VirtualAddress)
            break
    if off is None:
        return []
    raw = buf[off : off + dd.Size]
    funcs = []
    for i in range(0, len(raw) - 11, 12):
        b, e, u = struct.unpack_from('<III', raw, i)
        if b == 0 and e == 0:
            break
        funcs.append((b, e))
    funcs.sort()
    return funcs

gp_funcs = load_pdata(gp_pe, gp_buf)
st_funcs = load_pdata(st_pe, st_buf)
print(f"GP functions in .pdata: {len(gp_funcs)}, ST functions in .pdata: {len(st_funcs)}")

import bisect
def find_func(funcs, rva):
    idx = bisect.bisect_right(funcs, (rva, 0xFFFFFFFF)) - 1
    if idx >= 0 and funcs[idx][0] <= rva < funcs[idx][1]:
        return funcs[idx]
    return None

# Parse 81 sites from PatchKit.cs
pk_src = open(PK_PATH, 'r', encoding='utf-8').read()
site_pat = re.compile(
    r'new Site\s*\{\s*Name\s*=\s*"([^"]+)",\s*Rva\s*=\s*0x([0-9A-Fa-f]+),\s*Back\s*=\s*0x([0-9A-Fa-f]+),'
    r'(?:\s*Alt\s*=\s*0x([0-9A-Fa-f]+),)?\s*Orig\s*=\s*new byte\[\]\s*\{([^}]*)\},\s*Code\s*=\s*(\w+),\s*Len\s*=\s*(\d+)\s*\}'
)
sites = []
for m in site_pat.finditer(pk_src):
    sites.append({
        'name': m.group(1),
        'rva': int(m.group(2), 16),
        'back': int(m.group(3), 16),
        'alt': int(m.group(4), 16) if m.group(4) else 0,
        'orig': bytes(int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]{2})', m.group(5))),
        'code_name': m.group(6),
        'len': int(m.group(7)),
    })

# Group GP sites by containing function
func_sites = {}
for s in sites:
    fn = find_func(gp_funcs, s['rva'])
    func_sites.setdefault(fn, []).append(s)

print(f"81 sites span {len(func_sites)} unique GP functions:")
for fn, slist in sorted(func_sites.items(), key=lambda x: x[0][0] if x[0] else 0):
    names = [x['name'] for x in slist]
    if fn:
        print(f"  GP fn 0x{fn[0]:08X}..0x{fn[1]:08X} (size 0x{fn[1]-fn[0]:X}): {names}")
    else:
        print(f"  GP fn NONE: {names}")

# Check how to match each GP function in Steam!
# Extract distinctive 32-bit struct offsets (>= 0x80 and < 0x30000, not stack) & imm32 constants in a GP function,
# search Steam code for those byte sequences, and rank Steam functions!
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def extract_anchors(code_slice, start_rva):
    """Return list of distinctive 4-byte little-endian struct displacements / imm32 constants."""
    anchors = []
    for insn in md.disasm(code_slice, start_rva):
        # check non-RIP, non-RSP memory disp32 >= 0x80
        if insn.disp_offset and insn.disp_size == 4:
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.base not in (X86_REG_RIP, X86_REG_RSP, 0):
                    d = op.mem.disp
                    if 0x80 <= d <= 0x40000:
                        anchors.append(('disp', d, struct.pack('<i', d), insn.address - start_rva))
        if insn.imm_offset and insn.imm_size == 4 and not insn.mnemonic.startswith('j') and insn.mnemonic != 'call':
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    v = op.imm & 0xFFFFFFFF
                    if v not in (0, 1, 2, 3, 4, 0xFFFFFFFF) and v >= 0x100:
                        anchors.append(('imm', v, struct.pack('<I', v), insn.address - start_rva))
    return anchors

print("\n=== MATCHING GP FUNCTIONS TO STEAM FUNCTIONS ===")
fn_map = {}
for fn, slist in sorted(func_sites.items(), key=lambda x: x[0][0] if x[0] else 0):
    if not fn:
        continue
    fb, fe = fn
    fsize = fe - fb
    fbytes = gp_code[fb - GP_VA0 : fe - GP_VA0]
    anchors = extract_anchors(fbytes, fb)
    # Count frequency of each 4-byte anchor in Steam code, pick rarest anchors!
    unique_vals = {}
    for kind, val, b4, roff in anchors:
        if b4 not in unique_vals:
            unique_vals[b4] = (kind, val, roff)
    # Score Steam functions that contain rare anchors and have similar size (within +-40% or +-0x200)
    cand_scores = {}
    used_anchors = 0
    # sort anchors by rarity? First quickly count occurrences (cap at 50)
    anchor_hits = []
    for b4, (kind, val, roff) in unique_vals.items():
        # sample up to 60 hits
        hits = []
        pos = 0
        while len(hits) < 60:
            idx = st_code.find(b4, pos)
            if idx == -1:
                break
            hits.append(idx)
            pos = idx + 1
        if 0 < len(hits) < 60:
            anchor_hits.append((len(hits), kind, val, b4, hits))
    anchor_hits.sort(key=lambda x: x[0])
    # Use top 12 rarest anchors to vote for Steam functions
    for cnt, kind, val, b4, hits in anchor_hits[:15]:
        w = 1.0 / cnt
        seen_fns = set()
        for h in hits:
            sfn = find_func(st_funcs, ST_VA0 + h)
            if sfn and sfn not in seen_fns:
                seen_fns.add(sfn)
                cand_scores[sfn] = cand_scores.get(sfn, 0.0) + w
    # Filter/rank by score + size similarity
    ranked = []
    for sfn, sc in cand_scores.items():
        ssize = sfn[1] - sfn[0]
        size_ratio = min(fsize, ssize) / max(fsize, ssize)
        ranked.append((sc * (0.5 + 0.5 * size_ratio), sc, size_ratio, sfn))
    ranked.sort(reverse=True)
    names = [x['name'] for x in slist]
    if ranked:
        top = ranked[0]
        sec_sc = ranked[1][0] if len(ranked) > 1 else 0
        sfn = top[3]
        ssize = sfn[1] - sfn[0]
        print(f"  GP 0x{fb:08X}(0x{fsize:X}) -> ST 0x{sfn[0]:08X}(0x{ssize:X}, ratio={top[2]:.2f}) score={top[0]:.2f} (2nd={sec_sc:.2f}) | {names}")
        fn_map[f"0x{fb:08X}"] = {'gp': [fb, fe], 'st': [sfn[0], sfn[1]], 'sites': names, 'score': top[0], 'second': sec_sc}
    else:
        print(f"  FAIL GP 0x{fb:08X}(0x{fsize:X}) | {names}")

with open(cfg.work('fn_map.json'), 'w') as f:
    json.dump(fn_map, f, indent=2)
