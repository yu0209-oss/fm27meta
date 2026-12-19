"""sitemap_lib.py - state and helpers of the site mapper: load(), function alignment (align), masked instruction text, window checks.
Call load(old_dll, new_dll, s1_old, s1_new, s2, sites_json, shift_delta, shift_lo, shift_hi) first, then export(globals()) if you want the names (IA, IB, pa, pb, ma, mb, d, align, mtext, shiftA, ...)."""
import sys, json, re, pickle, difflib, collections, struct
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP, X86_REG_RSP
d = pa = pb = ma = mb = IA = IB = None
SHIFT_DELTA, SHIFT_LO, SHIFT_HI = 0, 0xE28, 0x2400


def load(old_dll, new_dll, s1_old, s1_new, s2, sites_json, shift_delta=0, shift_lo=0xE28, shift_hi=0x2400):
    global d, pa, pb, ma, mb, IA, IB, SHIFT_DELTA, SHIFT_LO, SHIFT_HI
    SHIFT_DELTA, SHIFT_LO, SHIFT_HI = shift_delta, shift_lo, shift_hi
    d = json.load(open(sites_json, encoding='utf-8'))
    S2 = pickle.load(open(s2, 'rb')); pa, pb = S2['pa'], S2['pb']
    A = pickle.load(open(s1_old, 'rb')); B = pickle.load(open(s1_new, 'rb'))
    ma, mb = A['meta'], B['meta']; del A, B
    IA = L.Img(old_dll); IB = L.Img(new_dll)
    cache.clear(); stkmap.clear()


def export(g):
    for k, v in globals().items():
        if not k.startswith('__') and k not in ('load', 'export'): g[k] = v
    g['SL'] = sys.modules[__name__]


RIPRE = re.compile(r'\[rip [+-] 0x[0-9a-f]+\]')
def isbr(i): return (i.mnemonic == 'call' or i.mnemonic[0] == 'j' or i.mnemonic.startswith('loop')) and i.operands and i.operands[0].type == X86_OP_IMM
def mtext(i):
    if i.mnemonic == '.byte': return '.byte'
    if isbr(i): return i.mnemonic + ' T'
    return i.mnemonic + ' ' + RIPRE.sub('[rip]', i.op_str)
BRK = re.compile(r'\[[^\]]*\]')
HEX = re.compile(r'0x([0-9a-f]+)')
def shiftA(t):
    def fix(m):
        br = m.group(0)
        if 'rsp' in br or 'rip' in br: return br
        def h(mm):
            v = int(mm.group(1), 16)
            return '0x%x' % (v - SHIFT_DELTA) if SHIFT_DELTA and SHIFT_LO <= v < SHIFT_HI and (br.find('+ ' + mm.group(0)) >= 0) else mm.group(0)
        return HEX.sub(h, br)
    return BRK.sub(fix, t)
def ripdata(img, i):
    out = []
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            t = i.address + i.size + op.mem.disp
            out.append((t, bytes(img.read(t, 16) or b'')))
    return out
cache = {}; stkmap = {}
def align(fi):
    if fi in cache: return cache[fi]
    j = pa[fi]
    a = L.analyze(IA, *IA.funcs[fi], True); b = L.analyze(IB, *IB.funcs[j], True)
    sm = difflib.SequenceMatcher(None, a['crcs_nj'], b['crcs_nj'], autojunk=False)
    amap = {}; ops = sm.get_opcodes()
    for tag, i1, i2, j1, j2 in ops:
        if tag == 'equal' or (tag == 'replace' and i2 - i1 == j2 - j1):
            for x, y in zip(range(i1, i2), range(j1, j2)):
                if tag == 'equal' or a['insns'][x].mnemonic == b['insns'][y].mnemonic:
                    amap[a['insns'][x].address] = y
    cache[fi] = (a, b, amap, sm.ratio())
    stk = collections.Counter()
    for x in a['insns']:
        y = amap.get(x.address)
        if y is None: continue
        bi = b['insns'][y]
        if x.mnemonic == '.byte' or bi.mnemonic == '.byte': continue
        for oa, ob in zip(x.operands, bi.operands):
            if oa.type == X86_OP_MEM and ob.type == X86_OP_MEM and oa.mem.base == X86_REG_RSP and ob.mem.base == X86_REG_RSP:
                stk[(oa.mem.disp, ob.mem.disp)] += 1
    stkmap[fi] = stk
    return cache[fi]
