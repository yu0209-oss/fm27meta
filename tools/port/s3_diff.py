"""s3_diff.py - stage 3: instruction-level diff of every paired function (displacement / immediate / constant / register changes, call retargets).
usage: python s3_diff.py --old-dll OLD --new-dll NEW --s2 s2_match.pkl --out s3_diff.pkl [--procs 12]
"""
import pickle, sys, time, difflib, collections, argparse, os
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L

_g = {}
def init(old, new, pa):
    _g['IA'] = L.Img(old); _g['IB'] = L.Img(new); _g['pa'] = pa

def split_ops(txt):
    m, _, rest = txt.partition(' ')
    return m, (rest.split(',') if rest else [])

def classify(po, pn):
    if po == pn: return None
    if po.startswith('M') and pn.startswith('M'):
        # M{size}:{disp}[*scale]
        a = po.split(':'); b = pn.split(':')
        if a[0] == b[0]:
            return ('disp', a[1], b[1])
        return ('mem', po, pn)
    if po.startswith('I:') and pn.startswith('I:'): return ('imm', po[2:], pn[2:])
    for pre, k in (('F:', 'f32'), ('DBL:', 'f64'), ('F2:', 'f32x2'), ('F4:', 'f32x4'), ('D2:', 'f64x2'), ('Q:', 'q'), ('D:', 'd'), ('X16:', 'x16')):
        if po.startswith(pre) and pn.startswith(pre): return (k, po[len(pre):], pn[len(pre):])
    return ('op', po, pn)

def diff_pair(args):
    i, j = args
    IA, IB, pa = _g['IA'], _g['IB'], _g['pa']
    a = L.analyze(IA, *IA.funcs[i], True); b = L.analyze(IB, *IB.funcs[j], True)
    na, nb = len(a['crcs']), len(b['crcs'])
    if a['crcs'] == b['crcs']:
        # identical incl branch deltas: only callee check
        ops = [('equal', 0, na, 0, nb)]
        sm = None; ratio = 1.0
    else:
        if na * nb > 2_000_000_000:
            ops = [('replace', 0, na, 0, nb)]; ratio = 0.0
        else:
            sm = difflib.SequenceMatcher(None, a['crcs_nj'], b['crcs_nj'], autojunk=False)
            ops = sm.get_opcodes(); ratio = sm.ratio()
    items = []; changed = 0; lines = []
    rem_c = collections.Counter(); add_c = collections.Counter()
    callchg = []
    jchg = 0
    addcalls = []; rmcalls = []
    for tag, i1, i2, j1, j2 in ops:
        if tag == 'equal':
            for x, y in zip(range(i1, i2), range(j1, j2)):
                ta, tb = a['texts'][x], b['texts'][y]
                if ta != tb: jchg += 1
                if ta.startswith('call REL') or (ta.startswith('jmp REL')):
                    pass
            continue
        changed += max(i2 - i1, j2 - j1)
        if tag == 'replace' and (i2 - i1) == (j2 - j1):
            for x, y in zip(range(i1, i2), range(j1, j2)):
                ma_, oa = split_ops(a['texts'][x]); mb_, ob = split_ops(b['texts'][y])
                if ma_ == mb_ and len(oa) == len(ob):
                    for po, pn in zip(oa, ob):
                        c = classify(po, pn)
                        if c:
                            k0 = c[0]
                            if k0 == 'imm' and ma_ in ('sub', 'add') and oa[0] == 'SP': k0 = 'frame'
                            if k0 == 'op' and po[0] in 'RXS' and pn[0] in 'RXS' and not po.startswith('RIP') and not pn.startswith('RIP'): k0 = 'regalloc'
                            items.append((k0, c[1], c[2], ma_, a['insns'][x].address, b['insns'][y].address))
                else:
                    items.append(('insn', a['texts'][x], b['texts'][y], '', a['insns'][x].address, b['insns'][y].address))
        else:
            for x in range(i1, i2):
                items.append(('del', a['texts'][x], '', '', a['insns'][x].address, 0))
                for c in a['cinfo'][x]: rem_c[(c[0], c[1])] += 1
            for y in range(j1, j2):
                items.append(('ins', '', b['texts'][y], '', 0, b['insns'][y].address))
                for c in b['cinfo'][y]: add_c[(c[0], c[1])] += 1
    # call retarget check on aligned equal lines
    for tag, i1, i2, j1, j2 in ops:
        if tag != 'equal': continue
        for x, y in zip(range(i1, i2), range(j1, j2)):
            ta = a['texts'][x]
            if ta.startswith('call REL') or ta.startswith('jmp REL'):
                ia_ = a['insns'][x]; ib_ = b['insns'][y]
                ta_ = IA.find_func(ia_.operands[0].imm); tb_ = IB.find_func(ib_.operands[0].imm)
                if ta_ >= 0 and tb_ >= 0:
                    if pa[ta_] != tb_:
                        callchg.append((ia_.address, ia_.operands[0].imm, ib_.operands[0].imm, ta_, tb_, pa[ta_]))
                elif ta_ != tb_:
                    callchg.append((ia_.address, ia_.operands[0].imm, ib_.operands[0].imm, ta_, tb_, -2))
    # added/removed calls inside non-equal blocks
    for tag, i1, i2, j1, j2 in ops:
        if tag == 'equal': continue
        for x in range(i1, i2):
            if a['texts'][x].startswith('call REL'): rmcalls.append(a['insns'][x].operands[0].imm)
        for y in range(j1, j2):
            if b['texts'][y].startswith('call REL'): addcalls.append(b['insns'][y].operands[0].imm)
    return dict(i=i, j=j, na=na, nb=nb, changed=changed, ratio=ratio, jchg=jchg, items=items[:400], nitems=len(items),
                rem_c=dict(rem_c), add_c=dict(add_c), callchg=callchg, addcalls=addcalls, rmcalls=rmcalls)

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--old-dll', required=True); ap.add_argument('--new-dll', required=True)
    ap.add_argument('--s2', required=True); ap.add_argument('--out', required=True); ap.add_argument('--procs', type=int, default=os.cpu_count() or 4)
    a = ap.parse_args()
    S = pickle.load(open(a.s2, 'rb')); pa = S['pa']
    todo = [(i, pa[i]) for i in range(len(pa)) if pa[i] != -1]
    print('pairs', len(todo))
    t = time.time(); res = {}
    with Pool(a.procs, initializer=init, initargs=(a.old_dll, a.new_dll, pa)) as p:
        for k, r in enumerate(p.imap_unordered(diff_pair, todo, chunksize=50)):
            res[r['i']] = r
            if k % 10000 == 0: print(k, time.time() - t, flush=True)
    pickle.dump(res, open(a.out, 'wb'), protocol=4)
    print('done', time.time() - t)
