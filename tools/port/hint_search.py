"""hint_search.py - porter side: locate the sites of the r5c patch spec in a game_plugin.dll you only have one of (no Game Pass dll), using data/site_hints.json.

MIT License - Copyright (c) 2026 FM27Meta contributors

usage:
  python hint_search.py --dll steam/game_plugin.dll --hints data/site_hints.json --out W/hint_candidates.json [--work W] [--procs 12]
  (first run scans all functions of your dll, 1-2 min on 12 cores; --work keeps the scan cache so a second run needs ~1-2 min of searching only)

How it works (see REPORT.md):
 1. every function of your dll gets a feature bag (struct displacements, immediates, rip constants, strings, imports) - the same extractor that made the hints (hint_lib.py, built on pelib.analyze);
 2. per hint function, every function of your dll is scored: weighted Jaccard / recall of the feature bags (IDF weights from your own dll), match of the hinted callees / callers (1 hop,
    2 hops) by func_hash or bag digest, size ratio;
 3. in the best functions the hinted window (16 instructions before / after the site: mnemonic + displacements + immediates + callee identity, registers ignored) is aligned with a gapped
    alignment, which gives the site rva and an alignment score;
 4. every site gets top-3 {func_rva, site_rva, score, margin} and a grade.
Grades (thresholds are constants GRADE_* below; calibrated on the 27.2 <-> 27.2.1 cross test, see REPORT.md):
  CONFIDENT  best candidate clearly separated from the 2nd one and its window aligns well. Still verify with verify_sites.py (original bytes) before use.
  LIKELY     probably right, look at it by hand.
  UNSURE     do not use without independent evidence.
The tool NEVER proves a site: only a verify_sites.py 'original bytes' pass plus emulation of the cave does.
"""
import sys, os, json, argparse, time, math, collections, bisect
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L
import hint_lib as H

# ---------------------------------------------------------------- tunables (documented in REPORT.md)
CAT_W = np.array([1.0, 0.8, 1.5, 2.0, 1.5])          # weight of a feature category: disp, imm, rip const, string, import
W_FEAT, W_CALLEE, W_CALLER1, W_CALLER2, W_SIZE = 0.55, 0.15, 0.12, 0.08, 0.10
ALPHA = 0.60                                          # final score = ALPHA * function score + (1 - ALPHA) * window alignment score
TOPK_ALIGN = 8                                        # functions of the function ranking whose window is aligned
MAX_DUP = 100                                         # a hinted callee / caller whose hash occurs more often than this in your dll is ignored as evidence
GRADE_CONFIDENT = dict(score=0.65, margin=0.10, fscore=0.45, ascore=0.60, local=0.70, pos_margin=0.05)
GRADE_LIKELY = dict(score=0.55, margin=0.05, ascore=0.50, pos_margin=0.02)
SIM_MN, SIM_CLS, GAP = 1.0, 0.3, 0.5

_CLS = {}
for _g, _ms in {'mov': 'mov movzx movsx movsxd movss movsd movaps movups movd movq movdqa movdqu movapd movupd movlps movhps',
                'fp': 'addss subss mulss divss addsd subsd mulsd divsd addps subps mulps divps minss maxss minsd maxsd sqrtss sqrtsd',
                'cmp': 'cmp test ucomiss comiss ucomisd comisd',
                'alu': 'add sub and or xor adc sbb neg not',
                'shift': 'shl shr sar sal rol ror',
                'cvt': 'cvtsi2ss cvtsi2sd cvttss2si cvttsd2si cvtss2sd cvtsd2ss cvtdq2ps cvtps2pd',
                'jmp': 'jmp'}.items():
    for _m in _ms.split(): _CLS[_m] = _g


def mn_norm(m):
    if m[0] == 'j' and m != 'jmp': return 'jcc'
    if m.startswith('cmov'): return 'cmovcc'
    if m.startswith('set'): return 'setcc'
    return m


def mn_class(m): return _CLS.get(m, m)


# ---------------------------------------------------------------- index over the new dll
class Index:
    def __init__(self, tab):
        self.tab = tab; N = tab.N
        self.N = N
        t = tab.tokens
        fid = np.repeat(np.arange(N, dtype=np.int32), np.diff(tab.toff))
        order = np.argsort(t, kind='stable')
        st = t[order]; self.sfunc = fid[order]
        self.utok, self.ustart, self.udf = np.unique(st, return_index=True, return_counts=True)
        self.w = np.log((N + 1.0) / (self.udf + 1.0)) * CAT_W[(self.utok >> 29).astype(np.int64)]
        pos = np.searchsorted(self.utok, t)
        self.Wf = np.bincount(fid, weights=self.w[pos], minlength=N)
        # function hash / digest dictionaries
        self.empty_dg = np.uint64(H.digest_of_tokens(np.zeros(0, dtype=np.uint32)))
        self.fh_order = np.argsort(tab.fh, kind='stable'); self.fh_sorted = tab.fh[self.fh_order]
        self.dg_order = np.argsort(tab.dg, kind='stable'); self.dg_sorted = tab.dg[self.dg_order]
        # reverse call graph (CSR)
        src = np.repeat(np.arange(N, dtype=np.int32), np.diff(tab.coff)); dst = tab.callees
        o = np.argsort(dst, kind='stable'); self.rsrc = src[o]
        self.roff = np.concatenate([[0], np.cumsum(np.bincount(dst, minlength=N))])
        self.wmiss = {c: math.log((N + 1.0) / 2.0) * CAT_W[c] for c in range(5)}

    def by_hash(self, h, d, ntok, mode):
        """indices of functions equal to a hinted callee / caller by func_hash and / or bag digest"""
        tab = self.tab; out = []
        if mode in ('both', 'hash'):
            a = np.searchsorted(self.fh_sorted, np.uint64(h), 'left'); b = np.searchsorted(self.fh_sorted, np.uint64(h), 'right')
            out.append(self.fh_order[a:b])
        if mode in ('both', 'digest') and ntok >= 3 and np.uint64(d) != self.empty_dg:
            a = np.searchsorted(self.dg_sorted, np.uint64(d), 'left'); b = np.searchsorted(self.dg_sorted, np.uint64(d), 'right')
            out.append(self.dg_order[a:b])
        if not out: return np.zeros(0, dtype=np.int64)
        return np.unique(np.concatenate(out))

    def callers_of(self, idx):
        if len(idx) == 0: return np.zeros(0, dtype=np.int64)
        return np.unique(np.concatenate([self.rsrc[self.roff[i]:self.roff[i + 1]] for i in idx]))

    def callees_of(self, idx):
        if len(idx) == 0: return np.zeros(0, dtype=np.int64)
        c = self.tab.callees; o = self.tab.coff
        return np.unique(np.concatenate([c[o[i]:o[i + 1]] for i in idx]))


def shift_hints(hints, delta, lo, hi):
    """struct displacements of the hints in [lo, hi) are moved by delta (use when the player struct of your build is shifted against the hint build, see s3_census.py).
    Default off. Returns a deep-modified copy."""
    import copy
    h = copy.deepcopy(hints)
    def mv(k):                                    # 'd:0x2d0:4' -> shifted
        _, v, sz = k.split(':')
        iv = int(v, 16)
        if lo <= iv < hi: iv += delta
        return 'd:%s:%s' % (hex(iv), sz)
    for f in h['functions'].values():
        d = collections.Counter()
        for k, n in f['feat']['disps'].items(): d[mv('d:' + k)[2:]] += n
        f['feat']['disps'] = dict(d)
    for st in h['sites'].values():
        for part in ('before', 'site', 'after'):
            for r in st.get(part, []):
                for i, x in enumerate(r):
                    if i and x[0] == 'd': r[i] = mv(x)
    return h


def hint_keys(fh):
    """hint function entry -> dict cat -> list of feature keys (token text, d: without size)"""
    f = fh['feat']; out = []
    for k in f['disps']: out.append('d:' + k.rsplit(':', 1)[0])
    out += ['i:' + k for k in f['imms']]; out += ['c:' + k for k in f['consts']]; out += ['s:' + k for k in f['strings']]; out += ['m:' + k for k in f['imports']]
    return out


def rank_functions(ix, fh, mode='both', graph=True):
    """score every function of the new dll against one hint function. returns (total score array, parts dict)"""
    N = ix.N
    keys = sorted(set(hint_keys(fh)))
    toks = [H.tok(H.CAT_OF[k[0]], k) for k in keys]
    Wh = 0.0; inter = np.zeros(N)
    idxs = []; ws = []
    for t in toks:
        c = int(t >> 29)
        p = np.searchsorted(ix.utok, np.uint32(t))
        if p < len(ix.utok) and ix.utok[p] == t:
            w = float(ix.w[p]); Wh += w
            seg = ix.sfunc[ix.ustart[p]:ix.ustart[p] + ix.udf[p]]
            idxs.append(seg); ws.append(np.full(len(seg), w))
        else:
            Wh += ix.wmiss[c]
    if idxs: inter = np.bincount(np.concatenate(idxs), weights=np.concatenate(ws), minlength=N)
    J = inter / np.maximum(Wh + ix.Wf - inter, 1e-9); R = inter / max(Wh, 1e-9)
    feat = 0.6 * J + 0.4 * R
    ratio = np.minimum(ix.tab.size, fh['size']) / np.maximum(ix.tab.size, fh['size'])
    parts = dict(feat=feat, J=J, R=R, size=ratio)
    num = W_FEAT * feat + W_SIZE * ratio; den = W_FEAT + W_SIZE
    if graph:
        for name, wgt in (('callees', W_CALLEE), ('callers1', W_CALLER1), ('callers2', W_CALLER2)):
            ent = fh.get(name) or []
            cred = np.zeros(N); tot = 0.0
            for e in ent:
                R_ = ix.by_hash(int(e['func_hash'], 16), int(e['digest'], 16), e['ntok'], mode)
                if len(R_) == 0: tot += math.log((N + 1.0) / 2.0); continue
                if len(R_) > MAX_DUP: continue
                w = math.log((N + 1.0) / (len(R_) + 1.0)); tot += w
                if name == 'callees': hit = ix.callers_of(R_)
                elif name == 'callers1': hit = ix.callees_of(R_)
                else:
                    x = ix.callees_of(R_)
                    hit = ix.callees_of(x) if len(x) < 5000 else np.zeros(0, dtype=np.int64)
                    if len(x): hit = np.union1d(hit, x)
                cred[hit] += w
            if tot > 0:
                comp = cred / tot; parts[name] = comp
                num = num + wgt * comp; den += wgt
    parts['total'] = num / den
    return parts['total'], parts


# ---------------------------------------------------------------- window alignment
def key_nosize(k):
    return k.rsplit(':', 1)[0] if k[0] == 'd' else k


class Win:
    """hint window as arrays"""
    def __init__(self, site, mode):
        seq = site['before'] + site['site'] + site['after']
        self.nh = len(seq); self.j0 = len(site['before']); self.ns = len(site['site'])
        self.frac = site['insn_index'] / max(1, site['n_func_insn'])          # where in the function the site was (instruction index fraction)
        self.mn = [mn_norm(r[0]) for r in seq]; self.cls = [mn_class(r[0]) for r in seq]
        self.feats = []; self.k = []
        for r in seq:
            f = [key_nosize(x) for x in r[1:] if x[0] != 'k']
            kk = [x for x in r[1:] if x[0] == 'k']
            self.feats.append(f); self.k.append(tuple(kk[0].split(':')[1:]) if kk else None)
        rw = np.ones(self.nh)
        for j in range(self.nh):
            d = 0 if self.j0 <= j < self.j0 + self.ns else (self.j0 - j if j < self.j0 else j - (self.j0 + self.ns) + 1)
            rw[j] = 3.0 if d == 0 else (2.0 if d <= 3 else 1.0)
        self.rw = rw


def cand_records(img, iat, ix, k, cache):
    if k in cache: return cache[k]
    f = H.func_features(img, k, iat, True)
    recs = f['recs']; tab = ix.tab
    L_ = len(recs)
    mn = [mn_norm(r[1]) for r in recs]; cls = [mn_class(r[1]) for r in recs]
    pos = collections.defaultdict(list); kfh = collections.defaultdict(list); kdg = collections.defaultdict(list)
    fc = np.zeros(L_, dtype=np.int32)
    for p, r in enumerate(recs):
        n = 0
        for x in r[2]:
            pos[key_nosize(x)].append(p); n += 1
        if r[3] is not None:
            kfh[int(tab.fh[r[3]])].append(p)
            if tab.dg[r[3]] != ix.empty_dg: kdg[int(tab.dg[r[3]])].append(p)
            n += 1
        fc[p] = n
    out = dict(addr=np.array([r[0] for r in recs], dtype=np.int64), mn=mn, cls=cls, pos=pos, kfh=kfh, kdg=kdg, fc=fc, n=L_)
    if len(cache) > 40: cache.clear()
    cache[k] = out
    return out


def sim_matrix(w, c):
    """similarity of every hint-window instruction (rows) against every instruction of the candidate (columns), in [0, 1]"""
    nh, n = w.nh, c['n']
    mnid = {}
    hm = np.array([mnid.setdefault(m, len(mnid)) for m in w.mn]); cm = np.array([mnid.setdefault(m, len(mnid)) for m in c['mn']])
    cid = {}
    hc = np.array([cid.setdefault(m, len(cid)) for m in w.cls]); cc = np.array([cid.setdefault(m, len(cid)) for m in c['cls']])
    mnsc = np.where(hm[:, None] == cm[None, :], SIM_MN, np.where(hc[:, None] == cc[None, :], SIM_CLS, 0.0))
    ic = np.zeros((nh, n)); hcnt = np.zeros(nh)
    for j in range(nh):
        f = w.feats[j]; hcnt[j] = len(f) + (1 if w.k[j] else 0)
        for x in f:
            for p in c['pos'].get(x, ()): ic[j, p] += 1
        if w.k[j]:
            hit = set(c['kfh'].get(int(w.k[j][0], 16), ()))
            if len(w.k[j]) > 1: hit |= set(c['kdg'].get(int(w.k[j][1], 16), ()))
            for p in hit: ic[j, p] += 1
    fcnt = c['fc'][None, :].astype(float)
    hh = hcnt[:, None]
    jac = ic / np.maximum(hh + fcnt - ic, 1.0)
    both = (hh > 0) & (fcnt > 0)
    one = ((hh > 0) ^ (fcnt > 0))
    S = np.where(both, 0.35 * mnsc + 0.65 * jac, np.where(one, 0.35 * mnsc, mnsc))
    # chance correction: an instruction that matches everywhere in this function (mov, jmp) is no evidence; only the excess over the row's average similarity counts
    chance = S.mean(axis=1, keepdims=True)
    return np.clip((S - chance) / np.maximum(1.0 - chance, 0.05), 0.0, 1.0)


LOCW = 0.5        # weight of the local match (the site and its 4 neighbours) in the alignment score; the rest is the whole-window alignment
PRIOR_DP = 0.15   # weight of the relative-position error when the sites of one function are assigned jointly
PRIOR = 0.05      # tie-break weight of "the site sits at about the same relative position of the function"


def align(w, c, S, seed_cols=5):
    """semi-global alignment of the hint window against the candidate function.
    returns (ascore, local score around the site, column of the first site instruction or None, alt) where alt is the raw alignment score of the best other place (> 2 instructions away)
    in the same function: if alt is close to ascore the window is not unique in the function (repeated code)"""
    nh, n, j0 = w.nh, c['n'], w.j0
    if n == 0 or nh == 0: return 0.0, 0.0, None, 0.0
    tot = float(w.rw.sum())
    D = np.zeros(n); Db = np.zeros(n); Da = np.zeros(n)
    for j in range(nh):
        sh = j - j0                      # column = s + sh
        lo = max(0, -sh); hi = min(n, n - sh)
        if hi <= lo: continue
        seg = S[j, lo + sh:hi + sh] * w.rw[j]
        D[lo:hi] += seg
        (Db if j < j0 else Da)[lo:hi] += seg
    prior = PRIOR * tot * np.abs(np.arange(n) / n - w.frac)
    seeds = []
    for arr, k in ((D - prior, seed_cols + 1), (D, seed_cols), (Db + Da * 0.5, 2), (Da + Db * 0.5, 2)):
        top = np.argpartition(-arr, min(k, n - 1))[:k] if n > k else np.arange(n)
        seeds.extend(int(x) for x in top[np.argsort(-arr[top])])
    seen = []
    for sd in seeds:
        if all(abs(sd - o) > 2 for o in seen): seen.append(sd)
    res = []
    B = 8
    for s in seen[:seed_cols * 3]:
        c0 = max(0, s - j0 - B); c1 = min(n, s - j0 + nh + B)
        if c1 - c0 < 3: continue
        sc, (loc, col) = _nw(w, S, c0, c1)
        if col is not None: res.append((LOCW * loc + (1 - LOCW) * (sc / tot), loc, col, sc / tot))
    res.sort(key=lambda r: -r[0])
    return res                                  # [(raw alignment score, local score, column)], best raw first


def joint_pick(order, pcs, n, fracs):
    """order: site names in hint order; pcs: name -> candidate list from align(); fracs: name -> relative position in the hint function.
    Chooses one candidate (or none) per site so that the columns increase in the hint order, maximising sum(raw - PRIOR_DP * |relative position error|). returns name -> (raw, loc, col, alt) or None"""
    NONE_SCORE = -0.25
    layers = []
    for nm in order:
        opts = [(r[0] - PRIOR_DP * abs(r[2] / max(n, 1) - fracs[nm]), r) for r in pcs[nm][:8]]
        layers.append(opts)
    # dp[i][j] = (best total, back index) for choosing option j (or -1 = none) at layer i; none keeps the last column of the previous choice
    best = []
    for i, opts in enumerate(layers):
        row = {}
        for j, (sc, r) in enumerate(opts + [(NONE_SCORE, None)]):
            col = r[2] if r else None
            if i == 0: row[j] = (sc, None); continue
            cand = None
            for pj, (ptot, _) in best[i - 1].items():
                pr = (layers[i - 1] + [(0, None)])[pj][1]
                pcol = pr[2] if pr else None
                if col is not None and pcol is not None and col <= pcol: continue
                tot = ptot + sc
                if cand is None or tot > cand[0]: cand = (tot, pj)
            if cand is not None: row[j] = cand
        best.append(row)
    # backtrack
    out = {}
    if not best or not best[-1]:
        return {nm: None for nm in order}
    j = max(best[-1], key=lambda x: best[-1][x][0])
    for i in range(len(order) - 1, -1, -1):
        opts = layers[i] + [(0, None)]
        r = opts[j][1]
        if r is None: out[order[i]] = None
        else:
            alts = [x[0] for x in pcs[order[i]] if abs(x[2] - r[2]) > 2]
            out[order[i]] = (r[0], r[1], r[2], max(alts) if alts else 0.0)
        j = best[i][j][1] if i else None
    return out


def _nw(w, S, c0, c1):
    """semi-global NW: all hint rows must be consumed, free start / end in the candidate columns. returns (score, (local score, site column))"""
    nh = w.nh; m = c1 - c0; rw = w.rw
    NEG = -1e9
    prev = [0.0] * (m + 1)                         # row -1: free start in any column
    ptr = []                                       # per row: list of (op) 0 diag, 1 up (hint row skipped), 2 left (column skipped)
    for j in range(nh):
        cur = [NEG] * (m + 1); op = [0] * (m + 1)
        cur[0] = prev[0] - GAP * rw[j]; op[0] = 1
        row = S[j, c0:c1]
        g = GAP * rw[j]
        for p in range(1, m + 1):
            a = prev[p - 1] + float(row[p - 1]) * rw[j]
            b = prev[p] - g
            cc = cur[p - 1] - GAP
            if a >= b and a >= cc: cur[p] = a; op[p] = 0
            elif b >= cc: cur[p] = b; op[p] = 1
            else: cur[p] = cc; op[p] = 2
        ptr.append(op); prev = cur
    p = max(range(m + 1), key=lambda i: prev[i]); score = prev[p]
    j = nh - 1; mapping = {}
    while j >= 0 and p >= 0:
        o = ptr[j][p]
        if p == 0: break
        if o == 0: mapping[j] = p - 1; j -= 1; p -= 1
        elif o == 1: j -= 1
        else: p -= 1
    j0, ns = w.j0, w.ns
    col = None
    for d in range(0, nh):
        for jj in (j0 - d, j0 + d):
            if jj in mapping:
                col = c0 + mapping[jj] - (jj - j0); break
        if col is not None: break
    loc = [S[j, c0 + mapping[j]] * w.rw[j] for j in range(max(0, j0 - 4), min(nh, j0 + ns + 4)) if j in mapping]
    lw = sum(w.rw[j] for j in range(max(0, j0 - 4), min(nh, j0 + ns + 4)))
    return score, (float(sum(loc) / lw) if lw else 0.0, col)


# ---------------------------------------------------------------- grading
def grade(cands, order_ok):
    """CONFIDENT / LIKELY / UNSURE of the best candidate (see GRADE_* for the thresholds). Co-sites of one function that come out in a different order, or in different functions, drop one level."""
    if not cands or cands[0]['site_rva'] is None: return 'UNSURE'
    c1 = cands[0]
    if all(c1[k] >= v for k, v in GRADE_CONFIDENT.items()): r = 'CONFIDENT'
    elif all(c1[k] >= v for k, v in GRADE_LIKELY.items()): r = 'LIKELY'
    else: r = 'UNSURE'
    if not order_ok: r = {'CONFIDENT': 'LIKELY', 'LIKELY': 'UNSURE'}.get(r, r)
    return r


def run(dll, hints, work=None, procs=None, mode='both', graph=True, topk=TOPK_ALIGN, log=print, tab=None, shift=None):
    t0 = time.time()
    if shift: hints = shift_hints(hints, *shift)
    if tab is None:
        cache = None
        if work:
            os.makedirs(work, exist_ok=True); cache = os.path.join(work, 'scan_%d.npz' % os.stat(dll).st_size)
        tab = H.scan(dll, procs, cache, log)
    img = L.Img(dll); iat = H.load_iat(dll)
    ix = Index(tab)
    log('index built %.0fs' % (time.time() - t0))
    ccache = {}
    results = {}
    for fr, fh in hints['functions'].items():
        total, parts = rank_functions(ix, fh, mode, graph)
        total = np.where(tab.ninsn > 0, total, -1)
        top = np.argsort(-total)[:max(topk, 3)]
        order = sorted(fh['sites'], key=lambda n: hints['sites'][n]['insn_index'])
        wins = {n: Win(hints['sites'][n], mode) for n in order}
        fracs = {n: wins[n].frac for n in order}
        cls_ = {n: [] for n in order}
        for k in top[:topk]:
            c = cand_records(img, iat, ix, int(k), ccache)
            pcs = {n: align(wins[n], c, sim_matrix(wins[n], c)) for n in order}
            ch = joint_pick(order, pcs, c['n'], fracs)
            for n in order:
                r = ch[n]; fsc = float(total[k])
                if r is None: asc, loc, rva, pm = 0.0, 0.0, None, 0.0
                else: asc, loc, pm, rva = r[0], r[1], r[0] - r[3], int(c['addr'][r[2]])
                cls_[n].append(dict(func_rva=int(tab.fstart[k]), site_rva=rva, fscore=round(fsc, 4), ascore=round(float(asc), 4), local=round(float(loc), 4), pos_margin=round(float(pm), 4),
                                    score=round(ALPHA * fsc + (1 - ALPHA) * float(asc), 4)))
        for sname in order:
            cl = cls_[sname]
            cl.sort(key=lambda x: -x['score'])
            for i, x in enumerate(cl):
                nxt = cl[i + 1]['score'] if i + 1 < len(cl) else 0.0
                x['margin'] = round(x['score'] - nxt, 4)
            results[sname] = dict(candidates=cl[:3], fn_margin=round(float(total[top[0]] - total[top[1]]), 4))
    # co-site order check
    for sname, r in results.items():
        site = hints['sites'][sname]; ok = True
        if r['candidates']:
            f1 = r['candidates'][0]['func_rva']; me = r['candidates'][0]['site_rva']
            for o in site.get('co_sites', []):
                ro = results.get(o)
                if not ro or not ro['candidates']: continue
                c = ro['candidates'][0]
                if c['func_rva'] != f1: ok = False; break
                if c['site_rva'] is None or me is None: continue
                before = hints['sites'][o]['order_in_func'] < site['order_in_func']
                if (c['site_rva'] < me) != before: ok = False; break
        r['order_ok'] = ok
        r['grade'] = grade(r['candidates'], ok)
    log('searched %d sites in %.0fs' % (len(results), time.time() - t0))
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dll', required=True, help='your (new) game_plugin.dll')
    ap.add_argument('--hints', required=True, help='data/site_hints.json')
    ap.add_argument('--out', required=True)
    ap.add_argument('--work', default=None, help='folder for the scan cache (keep it off the system drive)')
    ap.add_argument('--procs', type=int, default=os.cpu_count() or 4)
    ap.add_argument('--match-by', choices=['both', 'hash', 'digest'], default='both', help='how hinted callees / callers are recognised in your dll')
    ap.add_argument('--no-graph', action='store_true', help='ignore callee / caller hints (ablation)')
    ap.add_argument('--shift-delta', type=lambda x: int(x, 0), default=0, help='move the hinted struct displacements in [shift-lo, shift-hi) by this amount (default 0 = off)')
    ap.add_argument('--shift-lo', type=lambda x: int(x, 0), default=0xE08, help='lowest hinted displacement of the shifted band (GP 27.2.1 coordinates)')
    ap.add_argument('--shift-hi', type=lambda x: int(x, 0), default=0x23E0)
    ap.add_argument('--topk', type=int, default=TOPK_ALIGN, help='functions whose window is aligned per hint function')
    a = ap.parse_args()
    hints = json.load(open(a.hints, encoding='utf-8'))
    if hints.get('schema') != 'fm27_site_hints_v1': sys.exit('unexpected hints schema')
    res = run(a.dll, hints, a.work, a.procs, a.match_by, not a.no_graph, a.topk, shift=(a.shift_delta, a.shift_lo, a.shift_hi) if a.shift_delta else None)
    out = dict(schema='fm27_hint_candidates_v1', grades=dict(collections.Counter(r['grade'] for r in res.values())), thresholds=dict(confident=GRADE_CONFIDENT, likely=GRADE_LIKELY, alpha=ALPHA), sites=res)
    json.dump(out, open(a.out, 'w'), indent=1)
    print('grades:', out['grades'])


if __name__ == '__main__':
    main()
