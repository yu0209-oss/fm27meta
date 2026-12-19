"""funcdiff_summary.py - class counts (identical / layout / const / structural), removed / new functions and changed-pair lists of a pairing.
usage: python funcdiff_summary.py --old-dll OLD --new-dll NEW --work WORK [--sec1 0x48CE000]
reads WORK/s2_match.pkl + s3_diff.pkl, writes WORK/out/*.csv and funcdiff_summary.json.
--sec1: RVA where the first code section (the match engine) ends and the obfuscated second one starts (Game Pass 27.2.1: 0x48CE000; check yours with a PE viewer).
"""
import pickle, collections, sys, json, csv, argparse
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L, common
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument('--sec1', type=lambda x: int(x, 0), default=0x48CE000)
args = common.parse(ap); F = args.files; OUT = F['out']; OUT.mkdir(exist_ok=True)
R = pickle.load(open(F['s3'], 'rb')); S2 = pickle.load(open(F['s2'], 'rb')); pa = S2['pa']; pb = S2['pb']; meth = S2['method']
IA = L.Img(args.old_dll); IB = L.Img(args.new_dll)
SEC1 = args.sec1
NONSTR = {'disp', 'frame', 'regalloc'}; CONSTK = {'imm', 'f32', 'f64', 'f32x2', 'f32x4', 'f64x2', 'q', 'd', 'x16'}
def classify(r):
    ks = set(it[0] for it in r['items'])
    if r['nitems'] == 0 and r['changed'] == 0: return 'identical' if r['jchg'] == 0 and not r['callchg'] else 'callchg/branchdist'
    if ks <= NONSTR: return 'layout'
    if ks <= NONSTR | CONSTK: return 'const'
    return 'structural'
cnt = collections.Counter(); dl = collections.Counter()
for i, r in R.items():
    reg = 'code1(<0x48CE000, match engine)' if IA.funcs[i][0] < SEC1 else 'code2(obfuscated)'
    cnt[(reg, classify(r))] += 1
    dl[IB.funcs[r['j']][0] - IA.funcs[i][0]] += 1
with open(OUT / 'func_removed_old_to_new.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['func_rva_old', 'size', 'region'])
    for i, j in enumerate(pa):
        if j < 0: w.writerow([hex(IA.funcs[i][0]), IA.funcs[i][1] - IA.funcs[i][0], 'code1' if IA.funcs[i][0] < SEC1 else 'code2'])
with open(OUT / 'func_new_old_to_new.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['func_rva_new', 'size', 'region'])
    for j, i in enumerate(pb):
        if i < 0: w.writerow([hex(IB.funcs[j][0]), IB.funcs[j][1] - IB.funcs[j][0], 'code1' if IB.funcs[j][0] < SEC1 else 'code2'])
with open(OUT / 'func_pairs_changed.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['func_A', 'func_B', 'size_A', 'size_B', 'class', 'changed_lines', 'ratio', 'region'])
    for i, r in R.items():
        c = classify(r)
        if c == 'identical': continue
        w.writerow([hex(IA.funcs[i][0]), hex(IB.funcs[r['j']][0]), IA.funcs[i][1] - IA.funcs[i][0], IB.funcs[r['j']][1] - IB.funcs[r['j']][0], c, r['changed'], round(r['ratio'], 3), 'code1' if IA.funcs[i][0] < SEC1 else 'code2'])
# constant changes of the first section that are NOT the player-offset shift
def hx(x):
    try: return int(x, 16)
    except: return None
n = 0
with open(OUT / 'const_changes_code1.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['func_A', 'func_B', 'addr_A', 'kind', 'old', 'new', 'insn'])
    for i, r in R.items():
        if IA.funcs[i][0] >= SEC1: continue
        for it in r['items']:
            if it[0] in CONSTK:
                a, b = hx(it[1]), hx(it[2])
                if it[0] in ('imm',) and args.shift_delta and a is not None and b is not None and a - b == args.shift_delta: continue
                w.writerow([hex(IA.funcs[i][0]), hex(IB.funcs[r['j']][0]), hex(it[4]), it[0], it[1], it[2], it[3]]); n += 1
summ = dict(funcs_A=len(pa), funcs_B=len(pb), paired=sum(1 for x in pa if x >= 0), removed=sum(1 for x in pa if x < 0), new=sum(1 for x in pb if x < 0),
            classes={'%s | %s' % k: v for k, v in sorted(cnt.items())}, rva_delta_top=[(hex(k) if k >= 0 else '-' + hex(-k), v) for k, v in dl.most_common(10)], const_changes_code1_not_shift=n)
json.dump(summ, open(OUT / 'funcdiff_summary.json', 'w'), indent=1)
print(json.dumps(summ, indent=1))
