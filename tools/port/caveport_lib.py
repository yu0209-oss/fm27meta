"""caveport_lib.py - per-cave struct-offset decisions (a band of the player struct shifted by SL.SHIFT_DELTA for old disp in [SL.SHIFT_LO, SL.SHIFT_HI)) with evidence from the site's engine window.
Import after sitemap_lib.load(). The 27.2 -> 27.2.1 values were delta 0x20, band 0xE28..0x2400; for another build get them from s3_census.py first."""
import sys, json, re, collections, pickle
import sitemap_lib as SL
align = lambda fi: SL.align(fi)
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP
FAM = {}
for i, r in enumerate(['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi']):
    FAM[r] = r; FAM['e'+r[1:]] = r; FAM[r[1:]] = r
for r in ['rax','rcx','rdx','rbx']:
    FAM[r[1]+'l'] = r; FAM[r[1]+'h'] = r
for r in ['rsi','rdi','rbp','rsp']:
    FAM[r[1:]+'l'] = r
for n in range(8, 16):
    for suf in ('', 'd', 'w', 'b'): FAM['r%d%s' % (n, suf)] = 'r%d' % n
def fam(n): return FAM.get(n, n)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); cs.detail = True
def decode_cave(code):
    ins = {}; work = [0]
    while work:
        o = work.pop()
        while 0 <= o < len(code) and o not in ins:
            l = list(cs.disasm(code[o:o + 15], o))
            if not l: break
            i = l[0]; ins[o] = i; m = i.mnemonic; nxt = o + i.size
            if m == 'ret': break
            if m == 'jmp':
                op = i.operands[0]
                if op.type == X86_OP_IMM: work.append(op.imm)
                break
            if m.startswith('j') and i.operands and i.operands[0].type == X86_OP_IMM: work.append(i.operands[0].imm)
            o = nxt
    return ins
def writes(i):
    try: rr, rw = i.regs_access()
    except Exception: return set()
    return {fam(i.reg_name(r)) for r in rw}
PHCFG = '0x1111111111111111'
def cave_ops(code, all_ops=False):
    """CFG dataflow over the cave: returns in-band (or all) non-rsp, non-rip memory operands whose base is not a cfg pointer on every path.
    each: dict(off, text, base, disp, entry (register never written on any path to here), size, cfgmay (cfg on some path))"""
    ins = decode_cave(code)
    order = sorted(ins)
    # state: (cfg_must frozenset, written_may frozenset, stack tuple)
    st = {}
    def join(a, b):
        return (a[0] & b[0], a[1] | b[1], a[2] if len(a[2]) >= len(b[2]) else b[2], a[3] | b[3])
    # st[o] = (cfg_must, written_may, stack, cfg_may)
    work = [0]; st[0] = (frozenset(), frozenset(), (), frozenset())
    def transfer(i, s):
        cfg, wr, stack, cmay = s
        m = i.mnemonic
        if m == 'movabs' and i.op_str.endswith(PHCFG):
            r = fam(i.op_str.split(',')[0].strip()); return (cfg | {r}, wr | {r}, stack, cmay | {r})
        if m == 'push' and i.operands and i.operands[0].type == X86_OP_REG:
            r = fam(i.reg_name(i.operands[0].reg)); return (cfg, wr, stack + ((r, r in cfg, r in wr, r in cmay),), cmay)
        if m == 'pop' and i.operands and i.operands[0].type == X86_OP_REG:
            r = fam(i.reg_name(i.operands[0].reg))
            if stack and stack[-1][0] == r:
                _, c, w, cm = stack[-1]; stack = stack[:-1]
                cfg = (cfg | {r}) if c else (cfg - {r}); wr = (wr | {r}) if w else (wr - {r}); cmay = (cmay | {r}) if cm else (cmay - {r})
                return (cfg, wr, stack, cmay)
            return (cfg - {r}, wr | {r}, stack, cmay - {r})
        w = {r for r in writes(i) if r != 'rsp'}
        newcfg = set(); 
        if m in ('lea', 'mov') and i.operands and i.operands[0].type == X86_OP_REG and len(i.operands) > 1:
            o1 = i.operands[1]
            if m == 'lea' and o1.type == X86_OP_MEM and o1.mem.base not in (0, X86_REG_RIP) and fam(i.reg_name(o1.mem.base)) in cfg: newcfg.add(fam(i.reg_name(i.operands[0].reg)))
            if m == 'mov' and o1.type == X86_OP_REG and fam(i.reg_name(o1.reg)) in cfg and i.operands[0].size == 8: newcfg.add(fam(i.reg_name(i.operands[0].reg)))
        if m == 'add' and i.operands and i.operands[0].type == X86_OP_REG and fam(i.reg_name(i.operands[0].reg)) in cfg and len(i.operands) > 1 and i.operands[1].type == X86_OP_IMM:
            return (cfg, wr | w, stack, cmay)      # still a cfg pointer
        return ((cfg - w) | newcfg, wr | w, stack, (cmay - w) | newcfg)
    seen_iter = 0
    while work:
        o = work.pop()
        while o in ins:
            i = ins[o]; s0 = st[o]; s1 = transfer(i, s0); m = i.mnemonic; nxt = o + i.size
            succs = []
            if m == 'ret': break
            if m == 'jmp':
                if i.operands[0].type == X86_OP_IMM: succs.append(i.operands[0].imm)
                for t in succs:
                    if t in st:
                        j = join(st[t], s1)
                        if j != st[t]: st[t] = j; work.append(t)
                    else: st[t] = s1; work.append(t)
                break
            if m.startswith('j') and i.operands and i.operands[0].type == X86_OP_IMM: succs.append(i.operands[0].imm)
            succs.append(nxt)
            for t in succs:
                if t in st:
                    j = join(st[t], s1)
                    if j != st[t]: st[t] = j; work.append(t) if t != nxt else None
                else:
                    st[t] = s1
                    if t != nxt: work.append(t)
            if nxt in st and st[nxt] is not s1 and False: pass
            o = nxt
            if o not in ins: break
            if st[o] != join(st[o], s1): pass
    out = []
    for o in order:
        if o not in st: continue
        i = ins[o]; cfg, wr, stack, cmay = st[o]
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base not in (0, X86_REG_RIP, X86_REG_RSP):
                b = fam(i.reg_name(op.mem.base)); d = op.mem.disp
                if b in cfg: continue
                if all_ops or SL.SHIFT_LO <= d < SL.SHIFT_HI + 0x100:
                    out.append(dict(off=o, text=i.mnemonic + ' ' + i.op_str, base=b, disp=d, entry=(b not in wr), size=i.size, cfgmay=(b in cmay)))
    return out

# ------------------------------------------------------------------ evidence from the engine window of the site
def memops_of(i):
    out = []
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base not in (0, X86_REG_RIP, X86_REG_RSP):
            out.append((fam(i.reg_name(op.mem.base)), op.mem.disp))
    return out
def inst_status(a_ins, b_ins):
    """for the memory operands of an aligned pair: list of (base, dispA, 'shift'/'same'/'other')"""
    res = []
    for oa, ob in zip(a_ins.operands, b_ins.operands):
        if oa.type == X86_OP_MEM and ob.type == X86_OP_MEM and oa.mem.base not in (0, X86_REG_RIP, X86_REG_RSP):
            da, db = oa.mem.disp, ob.mem.disp
            res.append((fam(a_ins.reg_name(oa.mem.base)), da, 'same' if da == db else ('shift' if SL.SHIFT_DELTA and db == da - SL.SHIFT_DELTA else 'other')))
    return res
def evidence(fi, k0, reg, lim=120):
    a, b, amap, ratio = align(fi)
    ev = []
    for direction in (-1, 1):
        k = k0 - 1 if direction < 0 else k0
        n = 0
        while 0 <= k < len(a['insns']) and n < lim:
            x = a['insns'][k]
            y = amap.get(x.address)
            if y is not None and x.mnemonic != '.byte':
                for (bs, da, st) in inst_status(x, b['insns'][y.__class__ is int and y or y]):
                    if bs == reg and SL.SHIFT_LO <= da < SL.SHIFT_HI + 0x100: ev.append((hex(x.address), da, st))
            if direction < 0 and reg in writes(x): break    # backwards: stop at the write that defines the value
            if direction > 0 and reg in writes(x) and k > k0: break
            k += direction; n += 1
    return ev

# ------------------------------------------------------------------ rsp delta dataflow: engine-frame slots read/written by a cave
def rsp_ops(code):
    ins = decode_cave(code); delta = {0: 0}; work = [0]; unk = False
    def step(i, dl):
        m = i.mnemonic; ops = i.operands
        if m in ('push', 'pushfq'): return dl + 8
        if m in ('pop', 'popfq'): return dl - 8
        if m == 'sub' and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_RSP and ops[1].type == X86_OP_IMM: return dl + ops[1].imm
        if m == 'add' and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_RSP and ops[1].type == X86_OP_IMM: return dl - ops[1].imm
        if m == 'lea' and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_RSP and ops[1].type == X86_OP_MEM and ops[1].mem.base == X86_REG_RSP: return dl - ops[1].mem.disp
        return dl
    while work:
        o = work.pop()
        while o in ins:
            i = ins[o]; dl = delta[o]; n = step(i, dl); m = i.mnemonic; nxt = o + i.size; succ = []
            if m == 'ret': break
            if m == 'jmp':
                if i.operands[0].type == X86_OP_IMM: succ.append(i.operands[0].imm)
                for t in succ:
                    if t not in delta: delta[t] = n; work.append(t)
                break
            if m.startswith('j') and i.operands and i.operands[0].type == X86_OP_IMM: succ.append(i.operands[0].imm)
            for t in succ:
                if t not in delta: delta[t] = n; work.append(t)
            if nxt in delta: break
            delta[nxt] = n; o = nxt
    out = []
    for o in sorted(ins):
        if o not in delta: continue
        i = ins[o]
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and op.mem.index == 0 and i.mnemonic != 'lea':
                eng = op.mem.disp - delta[o]
                out.append(dict(off=o, text=i.mnemonic + ' ' + i.op_str, disp=op.mem.disp, delta=delta[o], eng=eng, size=i.size))
        if i.mnemonic == 'lea':
            op = i.operands[1]
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and op.mem.index == 0 and not (i.operands[0].type == X86_OP_REG and i.operands[0].reg == X86_REG_RSP):
                out.append(dict(off=o, text=i.mnemonic + ' ' + i.op_str, disp=op.mem.disp, delta=delta[o], eng=op.mem.disp - delta[o], size=i.size))
    return out
