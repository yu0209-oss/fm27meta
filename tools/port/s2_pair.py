"""s2_pair.py - stage 2: pair the functions of the old and the new dll (exact unique-hash anchors + LIS, exact order in gaps, similarity DP in gaps, global leftovers).
usage: python s2_pair.py --old-dll OLD --new-dll NEW --s1-old s1_old.pkl --s1-new s1_new.pkl --out s2_match.pkl
"""
import pickle, collections, bisect, sys, time, argparse, os
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--old-dll', required=True); ap.add_argument('--new-dll', required=True); ap.add_argument('--s1-old', required=True); ap.add_argument('--s1-new', required=True); ap.add_argument('--out', required=True)
args = ap.parse_args()
t0 = time.time()
A = pickle.load(open(args.s1_old, 'rb')); B = pickle.load(open(args.s1_new, 'rb'))
IA = L.Img(args.old_dll); IB = L.Img(args.new_dll)
ma, mb = A['meta'], B['meta']
na, nb = len(ma), len(mb)
# meta: (n, fh, sh, callees, consts)
pa = [-1] * na; pb = [-1] * nb
method = {}
def link(i, j, m, sc=1.0):
    pa[i] = j; pb[j] = i; method[i] = (m, sc)

# --- A. exact hash anchors (1:1 + LIS)
ha = collections.defaultdict(list); hb = collections.defaultdict(list)
for i, m in enumerate(ma): ha[m[1]].append(i)
for i, m in enumerate(mb): hb[m[1]].append(i)
pairs = sorted((ha[h][0], hb[h][0]) for h in ha if h in hb and len(ha[h]) == 1 and len(hb[h]) == 1)
# LIS with reconstruction
tails = []; tails_idx = []; prev = [-1] * len(pairs)
for k, (a, b) in enumerate(pairs):
    p = bisect.bisect_left(tails, b)
    if p == len(tails): tails.append(b); tails_idx.append(k)
    else: tails[p] = b; tails_idx[p] = k
    prev[k] = tails_idx[p - 1] if p > 0 else -1
k = tails_idx[-1]; lis = []
while k != -1: lis.append(k); k = prev[k]
lis.reverse()
anchors = [pairs[k] for k in lis]
for a, b in anchors: link(a, b, 'exact-unique')
print('anchors', len(anchors), time.time() - t0)

def gaps():
    """yield (a_lo,a_hi,b_lo,b_hi) index ranges (exclusive) between consecutive matched pairs in order"""
    # use current matches that are monotone: rebuild anchors from pa where monotone chain (anchors list + gap-ordered later matches)
    pts = [(-1, -1)] + sorted((i, pa[i]) for i in range(na) if pa[i] != -1 and method[i][0] in ('exact-unique', 'exact-order', 'gap-sim', 'gap-skel')) + [(na, nb)]
    # filter to monotone increasing in b (they should be)
    out = []; last = (-1, -1)
    for a, b in pts:
        if b > last[1] or a == na:
            out.append((a, b)); last = (a, b)
    res = []
    for (a0, b0), (a1, b1) in zip(out, out[1:]):
        res.append((a0 + 1, a1, b0 + 1, b1))
    return res

# --- A2. duplicate-hash groups in order within gaps
cnt = 0
for a_lo, a_hi, b_lo, b_hi in gaps():
    if a_lo >= a_hi or b_lo >= b_hi: continue
    ga = collections.defaultdict(list); gb = collections.defaultdict(list)
    for i in range(a_lo, a_hi):
        if pa[i] == -1: ga[ma[i][1]].append(i)
    for j in range(b_lo, b_hi):
        if pb[j] == -1: gb[mb[j][1]].append(j)
    for h, la in ga.items():
        lb = gb.get(h)
        if lb:
            for i, j in zip(la, lb): link(i, j, 'exact-order'); cnt += 1
print('exact-order in gaps', cnt, time.time() - t0)
# --- A3. global leftover exact (moved) : pair in order
ga = collections.defaultdict(list); gb = collections.defaultdict(list)
for i in range(na):
    if pa[i] == -1: ga[ma[i][1]].append(i)
for j in range(nb):
    if pb[j] == -1: gb[mb[j][1]].append(j)
cnt = 0
for h, la in ga.items():
    lb = gb.get(h)
    if lb:
        for i, j in zip(la, lb): link(i, j, 'exact-moved'); cnt += 1
print('exact-moved global', cnt)
print('unmatched after exact', sum(1 for x in pa if x == -1), sum(1 for x in pb if x == -1))

# --- B. similarity pass
def bagA(i):
    ids = A['ids'][A['off'][i]:A['off'][i + 1]]
    u, c = np.unique(ids, return_counts=True)
    return dict(zip(u.tolist(), c.tolist()))
def bagB(j):
    ids = B['ids'][B['off'][j]:B['off'][j + 1]]
    u, c = np.unique(ids, return_counts=True)
    return dict(zip(u.tolist(), c.tolist()))
def bagsim(x, y):
    if len(x) > len(y): x, y = y, x
    inter = 0
    for k, v in x.items():
        w = y.get(k)
        if w: inter += min(v, w)
    tot = max(sum(x.values()), sum(y.values()))
    return inter / tot if tot else 0.0
def jacc(s, t):
    if not s and not t: return None
    u = len(s | t)
    return len(s & t) / u if u else None

bag_cache_a = {}; bag_cache_b = {}
def getbagA(i):
    if i not in bag_cache_a: bag_cache_a[i] = bagA(i)
    return bag_cache_a[i]
def getbagB(j):
    if j not in bag_cache_b: bag_cache_b[j] = bagB(j)
    return bag_cache_b[j]
def callee_setA(i):
    s = set()
    for c in ma[i][3]:
        k = IA.find_func(c)
        if k >= 0 and pa[k] != -1: s.add(pa[k])
        elif k >= 0: s.add(('u', k))
    return s
def callee_setB(j):
    s = set()
    for c in mb[j][3]:
        k = IB.find_func(c)
        if k >= 0: s.add(k)
    return s
def sim(i, j, csa, csb):
    n1, n2 = ma[i][0], mb[j][0]
    sr = min(n1, n2) / max(n1, n2) if max(n1, n2) else 1.0
    if sr < 0.35: return 0.0
    if ma[i][2] == mb[j][2]: return 0.95 + 0.05 * sr   # skeleton hash equal
    bs = bagsim(getbagA(i), getbagB(j))
    cj = jacc(csa, csb)
    kj = jacc(set(ma[i][4]), set(mb[j][4]))
    w = [0.5, 0.2]; v = [bs, sr]
    if cj is not None: w.append(0.15); v.append(cj)
    if kj is not None: w.append(0.15); v.append(kj)
    return sum(a * b for a, b in zip(w, v)) / sum(w)

THR = 0.62
def run_gap_pass(label):
    cnt = 0; big = 0
    csa_cache = {}; csb_cache = {}
    for a_lo, a_hi, b_lo, b_hi in gaps():
        U1 = [i for i in range(a_lo, a_hi) if pa[i] == -1]
        U2 = [j for j in range(b_lo, b_hi) if pb[j] == -1]
        if not U1 or not U2: continue
        n, m = len(U1), len(U2)
        if n * m > 250000:
            big += 1
            # fallback: skeleton matches only, in order
            gs = collections.defaultdict(list)
            for j in U2: gs[mb[j][2]].append(j)
            for i in U1:
                l = gs.get(ma[i][2])
                if l:
                    j = l.pop(0); link(i, j, 'gap-skel', 0.95); cnt += 1
            continue
        S = np.zeros((n, m))
        for x, i in enumerate(U1):
            if i not in csa_cache: csa_cache[i] = callee_setA(i)
            for y, j in enumerate(U2):
                if j not in csb_cache: csb_cache[j] = callee_setB(j)
                S[x, y] = sim(i, j, csa_cache[i], csb_cache[j])
        # lenient threshold for 1:1 gaps (adjacency evidence)
        thr = 0.45 if (n == 1 and m == 1) else THR
        # DP monotone alignment maximizing sum(S - thr) for S>=thr
        D = np.zeros((n + 1, m + 1)); T = np.zeros((n + 1, m + 1), dtype=np.int8)
        for x in range(1, n + 1):
            for y in range(1, m + 1):
                best = D[x - 1, y]; tb = 1
                if D[x, y - 1] > best: best = D[x, y - 1]; tb = 2
                s = S[x - 1, y - 1]
                if s >= thr and D[x - 1, y - 1] + s - thr + 0.01 > best: best = D[x - 1, y - 1] + s - thr + 0.01; tb = 3
                D[x, y] = best; T[x, y] = tb
        x, y = n, m
        while x > 0 and y > 0:
            tb = T[x, y]
            if tb == 3:
                i, j = U1[x - 1], U2[y - 1]
                link(i, j, 'gap-skel' if ma[i][2] == mb[j][2] else 'gap-sim', float(S[x - 1, y - 1])); cnt += 1; x -= 1; y -= 1
            elif tb == 1: x -= 1
            else: y -= 1
    print(label, 'gap-pass matches', cnt, 'bigfallback gaps', big, time.time() - t0, flush=True)
run_gap_pass('pass1')
print('unmatched', sum(1 for x in pa if x == -1), sum(1 for x in pb if x == -1))
run_gap_pass('pass2')   # callee info improved
print('unmatched', sum(1 for x in pa if x == -1), sum(1 for x in pb if x == -1))


# --- C0. leftover skeleton-hash groups with equal counts on both sides, paired in order
ga = collections.defaultdict(list); gb = collections.defaultdict(list)
for i in range(na):
    if pa[i] == -1: ga[ma[i][2]].append(i)
for j in range(nb):
    if pb[j] == -1: gb[mb[j][2]].append(j)
cnt = 0
for h, la in ga.items():
    lb = gb.get(h)
    if lb and len(la) == len(lb):
        for i, j in zip(la, lb): link(i, j, 'global-skel-order', 0.9); cnt += 1
print('C0 skeleton-group pairs', cnt)
# --- C. global leftover pass (moved / reordered functions), mutual best with margin
U1 = [i for i in range(na) if pa[i] == -1]; U2 = [j for j in range(nb) if pb[j] == -1]
sizesB = np.array([mb[j][0] for j in U2])
def g_sim(i, j):
    return sim(i, j, callee_setA(i), callee_setB(j))
best1 = {}; 
cnt = 0
cand_scores = {}
for i in U1:
    n1 = ma[i][0]
    if n1 < 8: continue
    ok = np.where((sizesB >= 0.5 * n1) & (sizesB <= 2 * n1))[0]
    sc = []
    csa = callee_setA(i)
    for y in ok:
        j = U2[y]
        sc.append((sim(i, j, csa, callee_setB(j)), j))
    sc.sort(reverse=True)
    if sc: best1[i] = sc[:2]
best2 = {}
for i, l in best1.items():
    j = l[0][1]
    if j not in best2 or l[0][0] > best2[j][0]: best2[j] = (l[0][0], i)
for i, l in best1.items():
    s0, j = l[0]; s1 = l[1][0] if len(l) > 1 else 0
    if s0 >= 0.80 and s0 - s1 >= 0.04 and best2[j][1] == i and pa[i] == -1 and pb[j] == -1:
        link(i, j, 'global-skel' if ma[i][2] == mb[j][2] else 'global-sim', s0); cnt += 1
print('global pass', cnt, time.time() - t0)
print('unmatched final', sum(1 for x in pa if x == -1), sum(1 for x in pb if x == -1))
pickle.dump(dict(pa=pa, pb=pb, method=method), open(args.out, 'wb'))
