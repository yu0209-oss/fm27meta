import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'ST_DLL')
import re, struct, json, bisect, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL
PK_PATH = cfg.GP_PATCHKIT

gp_pe = pefile.PE(GP_PATH, fast_load=True)
st_pe = pefile.PE(ST_PATH, fast_load=True)
gp_buf = open(GP_PATH, 'rb').read()
st_buf = open(ST_PATH, 'rb').read()

gp_sec0, st_sec0 = gp_pe.sections[0], st_pe.sections[0]
gp_code = gp_buf[gp_sec0.PointerToRawData : gp_sec0.PointerToRawData + gp_sec0.SizeOfRawData]
st_code = st_buf[st_sec0.PointerToRawData : st_sec0.PointerToRawData + st_sec0.SizeOfRawData]
GP_VA0, ST_VA0 = gp_sec0.VirtualAddress, st_sec0.VirtualAddress

def load_pdata(pe, buf):
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    for s in pe.sections:
        if s.VirtualAddress <= dd.VirtualAddress < s.VirtualAddress + s.SizeOfRawData:
            off = s.PointerToRawData + (dd.VirtualAddress - s.VirtualAddress)
            raw = buf[off : off + dd.Size]
            funcs = []
            for i in range(0, len(raw) - 11, 12):
                b, e, _ = struct.unpack_from('<III', raw, i)
                if b == 0 and e == 0: break
                funcs.append((b, e))
            funcs.sort()
            return funcs
    return []

gp_funcs = load_pdata(gp_pe, gp_buf)
st_funcs = load_pdata(st_pe, st_buf)

def find_func(funcs, rva):
    idx = bisect.bisect_right(funcs, (rva, 0xFFFFFFFF)) - 1
    if idx >= 0 and funcs[idx][0] <= rva < funcs[idx][1]:
        return funcs[idx]
    return None

def rva_to_off(pe, rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def read_f32(pe, buf, rva):
    off = rva_to_off(pe, rva)
    if off is not None and off + 4 <= len(buf):
        return struct.unpack_from('<f', buf, off)[0]
    return None

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

# Load fn_map and apply corrected entries from locate_all_44
fn_map = json.load(open(cfg.work('fn_map.json')))
overrides = {
    '0x000060D0': 0x00007760,  # SMB/SMC
    '0x042D6650': 0x04704AD0,  # V1R1/V1R2/RCT1
    '0x043B1FC0': 0x047F33C0,  # P23
    '0x04446110': 0x04850710,  # P11R (also check 0x04853D20/0x04856010)
    '0x04495F50': 0x048930D0,  # P12Q0
    '0x044DCDD0': 0x04820300,  # G3A
    '0x04364AD0': 0x047A3040,  # FW12
}
for k, st_start in overrides.items():
    sfn = find_func(st_funcs, st_start)
    assert sfn is not None, f"No st_fn for {k} -> 0x{st_start:X}"
    if k not in fn_map:
        gfn = find_func(gp_funcs, int(k, 16))
        fn_map[k] = {'gp': list(gfn), 'st': list(sfn)}
    else:
        fn_map[k]['st'] = list(sfn)

# Parse sites from PatchKit.cs
pk_src = open(PK_PATH, 'r', encoding='utf-8').read()
site_pat = re.compile(
    r'new Site\s*\{\s*Name\s*=\s*"([^"]+)",\s*Rva\s*=\s*0x([0-9A-Fa-f]+),\s*Back\s*=\s*0x([0-9A-Fa-f]+),'
    r'(?:\s*Alt\s*=\s*0x([0-9A-Fa-f]+),)?\s*Orig\s*=\s*new byte\[\]\s*\{([^}]*)\},\s*Code\s*=\s*(\w+),\s*Len\s*=\s*(\d+)\s*\}'
)
sites = []
for m in site_pat.finditer(pk_src):
    sites.append({
        'name': m.group(1), 'rva': int(m.group(2), 16), 'back': int(m.group(3), 16),
        'alt': int(m.group(4), 16) if m.group(4) else 0,
        'orig': bytes(int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]{2})', m.group(5))),
        'code_name': m.group(6), 'len': int(m.group(7)),
    })

def norm_insn(insn, pe, buf):
    parts = []
    for op in insn.operands:
        if op.type == X86_OP_REG:
            rname = insn.reg_name(op.reg)
            if rname.startswith('xmm'): parts.append('XMM')
            elif rname in ('rsp', 'rbp'): parts.append('SP' if rname == 'rsp' else 'R')
            else: parts.append('R')
        elif op.type == X86_OP_IMM:
            if insn.mnemonic == 'call' or insn.mnemonic.startswith('j'):
                parts.append('REL')
            else:
                parts.append(f'I:{op.imm & 0xFFFFFFFF:x}')
        elif op.type == X86_OP_MEM:
            if op.mem.base == X86_REG_RIP:
                target = insn.address + insn.size + op.mem.disp
                fv = read_f32(pe, buf, target)
                if fv is not None and insn.mnemonic in ('movss','mulss','divss','addss','subss','ucomiss','comiss','minss','maxss'):
                    parts.append(f'RF:{fv:.5g}')
                else:
                    parts.append('RIP')
            elif op.mem.base == X86_REG_RSP:
                parts.append('STK')
            else:
                parts.append(f'M:{op.mem.disp:x}')
    return (insn.mnemonic, tuple(parts))

def disasm_fn(code, va0, pe, buf, fb, fe):
    insns = list(md.disasm(code[fb - va0 : fe - va0], fb))
    norms = [norm_insn(i, pe, buf) for i in insns]
    return insns, norms

cache_gp, cache_st = {}, {}

def match_site_in_fn(s, gp_fn, st_fn):
    if gp_fn not in cache_gp:
        cache_gp[gp_fn] = disasm_fn(gp_code, GP_VA0, gp_pe, gp_buf, gp_fn[0], gp_fn[1])
    if st_fn not in cache_st:
        cache_st[st_fn] = disasm_fn(st_code, ST_VA0, st_pe, st_buf, st_fn[0], st_fn[1])
    gp_insns, gp_norms = cache_gp[gp_fn]
    st_insns, st_norms = cache_st[st_fn]
    gidx = next((i for i, x in enumerate(gp_insns) if x.address == s['rva']), None)
    assert gidx is not None

    # Use sequence alignment / bag-of-normalized-insns window around gidx (robust to instruction reordering!)
    W = 16
    gp_win = gp_norms[max(0, gidx - W) : min(len(gp_norms), gidx + W + 1)]
    gp_set = {}
    for x in gp_win:
        gp_set[x] = gp_set.get(x, 0) + 1
    g_target = gp_norms[gidx]
    # First search exact target norm, then relaxed mnemonic match if needed
    scored = []
    for j, sn in enumerate(st_norms):
        if sn != g_target:
            # Allow cmp/test or movss from reg vs rip fallback ONLY if mnemonic matches
            continue
        # Bag overlap + ordered offset overlap
        st_win = st_norms[max(0, j - W) : min(len(st_norms), j + W + 1)]
        st_cnt = {}
        for x in st_win:
            st_cnt[x] = st_cnt.get(x, 0) + 1
        bag = sum(min(c, st_cnt.get(k, 0)) for k, c in gp_set.items())
        exact = sum(1 for d in range(-10, 11)
                    if 0 <= gidx+d < len(gp_norms) and 0 <= j+d < len(st_norms) and gp_norms[gidx+d] == st_norms[j+d])
        scored.append((bag + 2 * exact, bag, exact, j))
    scored.sort(reverse=True)
    return scored[:3], gp_insns, gidx, st_insns

# First check P11R across its 3 candidate Steam functions (0x04850710, 0x04853D20, 0x04856010)
p11r_site = next(s for s in sites if s['name'] == 'P11R')
gp_p11r_fn = find_func(gp_funcs, p11r_site['rva'])
print("=== Checking P11R candidate Steam functions ===")
for cand_rva in [0x04850710, 0x04853D20, 0x04856010]:
    sfn = find_func(st_funcs, cand_rva)
    sc, _, _, sti = match_site_in_fn(p11r_site, gp_p11r_fn, sfn)
    print(f"  P11R in 0x{sfn[0]:08X}(sz=0x{sfn[1]-sfn[0]:X}): {[(x[0], x[1], x[2], hex(sti[x[3]].address)) for x in sc[:2]]}")

# Also check G3A across its candidate Steam functions + P12Q0's call target!
p12q0_fn_st = find_func(st_funcs, 0x048930D0)
p12q0_insns, _ = disasm_fn(st_code, ST_VA0, st_pe, st_buf, p12q0_fn_st[0], p12q0_fn_st[1])
print("=== Calls inside Steam P12Q0 (0x048930D0) ===")
for ins in p12q0_insns:
    if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == X86_OP_IMM:
        tgt = ins.operands[0].imm
        tfn = find_func(st_funcs, tgt)
        sz = (tfn[1]-tfn[0]) if tfn else 0
        print(f"  0x{ins.address:08X} (ret 0x{ins.address+ins.size:08X}, lo16=0x{(ins.address+ins.size)&0xFFFF:04X}) -> call 0x{tgt:08X} (fn sz=0x{sz:X})")

# Now run all 81 sites!
print("\n=== ALL 81 SITES MATCHING ===")
out = {}
misses = []
for s in sites:
    gfn = find_func(gp_funcs, s['rva'])
    k = f"0x{gfn[0]:08X}"
    sfn = tuple(fn_map[k]['st'])
    sc, gpi, gidx, sti = match_site_in_fn(s, gfn, sfn)
    if not sc or sc[0][0] < 10:
        misses.append((s['name'], hex(s['rva']), hex(gfn[0]), hex(sfn[0]), sc[:2]))
        print(f"  MISS  {s['name']:6s} GP=0x{s['rva']:08X} (fn 0x{gfn[0]:08X} -> 0x{sfn[0]:08X}) top={sc[:2]}")
        continue
    best = sc[0]
    sec = sc[1][0] if len(sc) > 1 else 0
    j = best[3]
    st_rva = sti[j].address
    n_orig = len(list(md.disasm(s['orig'], s['rva'])))
    gp_o = gpi[gidx : gidx + n_orig]
    st_o = sti[j : j + n_orig]
    def fmt(lst):
        return ' ; '.join(f"{x.mnemonic} {re.sub(r'rip [+-] 0x[0-9a-f]+','rip+D', x.op_str) if not (x.mnemonic.startswith('j') or x.mnemonic=='call') else 'REL'}" for x in lst)
    gtxt, stxt = fmt(gp_o), fmt(st_o)
    same = (gtxt == stxt)
    flag = "SAME" if same else "DIFF"
    # Check duplicate/ambiguous
    amb = " AMB!" if sec >= best[0] - 4 and sec > 0 else ""
    print(f"  {flag:4s}{amb:5s} {s['name']:6s} GP=0x{s['rva']:08X} -> ST=0x{st_rva:08X} sc={best[0]:2d}(2nd={sec:2d}) | {'' if same else f'GP[{gtxt}] vs ST[{stxt}]'}")
    out[s['name']] = {
        'gp_fn': list(gfn), 'st_fn': list(sfn),
        'gp_rva': s['rva'], 'st_rva': st_rva,
        'gp_back': s['back'], 'gp_alt': s['alt'],
        'code_name': s['code_name'], 'len': s['len'],
        'same_orig_regs': same, 'score': best[0], 'second': sec,
        'gp_orig_txt': gtxt, 'st_orig_txt': stxt,
    }

print(f"\nMATCHED: {len(out)}/81, MISSES: {len(misses)}")
for m in misses:
    print("  MISS DETAIL:", m)

json.dump(out, open(cfg.work('sites_81_pass2.json'), 'w'), indent=2)
