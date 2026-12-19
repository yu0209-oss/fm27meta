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

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def rva_to_rdata_f32(pe, buf, rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData:
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            if off + 4 <= len(buf):
                return struct.unpack_from('<f', buf, off)[0]
    return None

def norm_insn(insn, pe, buf):
    """Normalize an instruction to (mnemonic, shape_tuple) ignoring register names & rip/branch addresses."""
    parts = []
    for op in insn.operands:
        if op.type == X86_OP_REG:
            rname = insn.reg_name(op.reg)
            if rname.startswith('xmm'): parts.append('XMM')
            elif rname in ('rsp', 'rbp'): parts.append(rname)
            else: parts.append('R')
        elif op.type == X86_OP_IMM:
            if insn.mnemonic == 'call' or insn.mnemonic.startswith('j'):
                parts.append('REL')
            else:
                parts.append(f'I:{op.imm & 0xFFFFFFFF:x}')
        elif op.type == X86_OP_MEM:
            if op.mem.base == X86_REG_RIP:
                target = insn.address + insn.size + op.mem.disp
                fv = rva_to_rdata_f32(pe, buf, target)
                if fv is not None and insn.mnemonic in ('movss','mulss','divss','addss','subss','ucomiss','comiss','minss','maxss'):
                    parts.append(f'RF:{fv:.5g}')
                else:
                    parts.append('RIP')
            elif op.mem.base == X86_REG_RSP:
                parts.append('STK')
            else:
                parts.append(f'M:{op.mem.disp:x}')
    return (insn.mnemonic, tuple(parts))

def disasm_func_norm(code_buf, va0, pe, full_buf, fb, fe):
    insns = list(md.disasm(code_buf[fb - va0 : fe - va0], fb))
    norms = [norm_insn(i, pe, full_buf) for i in insns]
    return insns, norms

# Load fn_map from earlier run
fn_map = json.load(open(cfg.work('fn_map.json')))

# Parse sites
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

# Fix obviously wrong fn_map entries by checking local similarity + known twin functions
# First let's check all 44 functions by matching site windows inside the mapped Steam function!
exact_reg_ok = 0
diff_reg = 0
not_found = 0

report = []
func_cache_gp = {}
func_cache_st = {}

for s in sites:
    gp_fn = find_func(gp_funcs, s['rva'])
    key = f"0x{gp_fn[0]:08X}"
    if key not in fn_map:
        not_found += 1
        report.append((s['name'], 'NO_FN', None, None, ''))
        continue
    st_fn = tuple(fn_map[key]['st'])
    if gp_fn not in func_cache_gp:
        func_cache_gp[gp_fn] = disasm_func_norm(gp_code, GP_VA0, gp_pe, gp_buf, gp_fn[0], gp_fn[1])
    if st_fn not in func_cache_st:
        func_cache_st[st_fn] = disasm_func_norm(st_code, ST_VA0, st_pe, st_buf, st_fn[0], st_fn[1])

    gp_insns, gp_norms = func_cache_gp[gp_fn]
    st_insns, st_norms = func_cache_st[st_fn]

    # find index of s['rva'] in gp_insns
    gidx = None
    for idx, ins in enumerate(gp_insns):
        if ins.address == s['rva']:
            gidx = idx
            break
    if gidx is None:
        not_found += 1
        report.append((s['name'], 'NO_GIDX', None, None, ''))
        continue

    # Score every position in st_norms around gidx window [-10..+10]
    W = 12
    best_sc, best_j, sec_sc = -1, -1, -1
    g_target = gp_norms[gidx]
    for j in range(len(st_norms)):
        if st_norms[j] != g_target:
            continue
        sc = 0
        for d in range(-W, W + 1):
            gi, sj = gidx + d, j + d
            if 0 <= gi < len(gp_norms) and 0 <= sj < len(st_norms) and gp_norms[gi] == st_norms[sj]:
                sc += 1
        if sc > best_sc:
            sec_sc = best_sc
            best_sc = sc
            best_j = j
        elif sc > sec_sc:
            sec_sc = sc

    if best_j == -1 or best_sc < 5:
        not_found += 1
        report.append((s['name'], f'MISS(sc={best_sc})', gp_fn[0], st_fn[0], f"{gp_insns[gidx].mnemonic} {gp_insns[gidx].op_str}"))
        continue

    st_rva = st_insns[best_j].address
    # Check how many instructions make up s['orig']
    n_orig_insns = len(list(md.disasm(s['orig'], s['rva'])))
    gp_slice = gp_insns[gidx : gidx + n_orig_insns]
    st_slice = st_insns[best_j : best_j + n_orig_insns]

    # Compare registers & op_str (ignoring RIP/branch hex)
    def strip_rip_branch(ins):
        op = ins.op_str
        if ins.mnemonic.startswith('j') or ins.mnemonic == 'call':
            return ins.mnemonic + ' REL'
        op = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip+DISP', op)
        return ins.mnemonic + ' ' + op

    gp_txt = ' ; '.join(strip_rip_branch(x) for x in gp_slice)
    st_txt = ' ; '.join(strip_rip_branch(x) for x in st_slice)
    same_regs = (gp_txt == st_txt)
    if same_regs:
        exact_reg_ok += 1
        tag = 'SAME_REG'
    else:
        diff_reg += 1
        tag = 'DIFF_REG'
    report.append((s['name'], tag, st_rva, best_sc, f"GP=[{gp_txt}] vs ST=[{st_txt}]" if not same_regs else f"sc={best_sc}/{2*W+1} (2nd={sec_sc})"))

print(f"\n=== 81-SITE CLASSIFICATION (initial pass) ===")
print(f"  SAME_REG (Orig registers match): {exact_reg_ok}")
print(f"  DIFF_REG (Orig registers differ): {diff_reg}")
print(f"  MISS/NO_FN (need better fn match): {not_found}")
print("\n--- Details ---")
for name, tag, st_rva, sc, detail in report:
    rstr = f"0x{st_rva:08X}" if st_rva else "----------"
    print(f"  {tag:14s} {name:6s} ST={rstr} | {detail}")
