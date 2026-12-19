"""s3_census.py - census of memory-operand displacement pairs (old, new) over ALL aligned instruction pairs (changed and unchanged) of all paired functions.
A struct field that moved shows up as one dominant (old, new) pair, e.g. (0x2108, 0x20E8) for a constant -0x20 shift of a band of the player struct.
usage: python s3_census.py --old-dll OLD --new-dll NEW --s2 s2_match.pkl --out s3_census.pkl [--max-disp 0x20000] [--procs 12]
Output: pickle {(old_disp, new_disp): count}; caveport_run2.py and fields_check.py read it.
"""
import pickle, sys, time, difflib, collections, argparse, os
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
_g = {}
def init(old, new, pa, maxd):
    _g['IA'] = L.Img(old); _g['IB'] = L.Img(new); _g['pa'] = pa; _g['maxd'] = maxd
def disps(ins):
    out = []
    if ins.mnemonic == '.byte': return out
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base != X86_REG_RIP:
            out.append((op.mem.disp & 0xffffffff, op.mem.base, op.mem.index))
    return out
def work(args):
    i, j = args
    IA, IB = _g['IA'], _g['IB']
    a = L.analyze(IA, *IA.funcs[i], True); b = L.analyze(IB, *IB.funcs[j], True)
    cnt = collections.Counter()
    if a['crcs'] == b['crcs']:
        pairs = list(zip(range(len(a['insns'])), range(len(b['insns']))))
    else:
        sm = difflib.SequenceMatcher(None, a['crcs_nj'], b['crcs_nj'], autojunk=False)
        pairs = []
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == 'equal' or (tag == 'replace' and i2 - i1 == j2 - j1):
                for x, y in zip(range(i1, i2), range(j1, j2)):
                    if tag == 'equal' or a['insns'][x].mnemonic == b['insns'][y].mnemonic: pairs.append((x, y))
    for x, y in pairs:
        da = disps(a['insns'][x]); db = disps(b['insns'][y])
        if len(da) == len(db):
            for (o, rb, ri), (n, rb2, ri2) in zip(da, db):
                if o <= _g['maxd'] or n <= _g['maxd']: cnt[(o, n)] += 1
    return cnt
if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--old-dll', required=True); ap.add_argument('--new-dll', required=True); ap.add_argument('--s2', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--max-disp', type=lambda x: int(x, 0), default=0x20000); ap.add_argument('--procs', type=int, default=os.cpu_count() or 4)
    a = ap.parse_args()
    S = pickle.load(open(a.s2, 'rb')); pa = S['pa']
    todo = [(i, pa[i]) for i in range(len(pa)) if pa[i] != -1]
    tot = collections.Counter(); t = time.time()
    with Pool(a.procs, initializer=init, initargs=(a.old_dll, a.new_dll, pa, a.max_disp)) as p:
        for k, c in enumerate(p.imap_unordered(work, todo, chunksize=50)):
            tot.update(c)
            if k % 20000 == 0: print(k, time.time() - t, flush=True)
    pickle.dump(tot, open(a.out, 'wb'))
    print('done', time.time() - t, len(tot))
