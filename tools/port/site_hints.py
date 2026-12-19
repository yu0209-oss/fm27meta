"""site_hints.py - generator of site_hints.json: compiler-robust per-site hints for porters who have only a Steam game_plugin.dll (no Game Pass dll).

MIT License - Copyright (c) 2026 FM27Meta contributors

Needs the Game Pass 27.2.1 game_plugin.dll (the dll the site table was written for). The result contains NO code bytes: only RVAs, sizes, counts, hashes, struct displacement numbers,
immediate / constant values, mnemonic names, string literals and import names. hint_search.py (porter side) reads it together with the porter's own dll.

usage:
  python site_hints.py --dll GP_27.2.1/game_plugin.dll --sites data/patch_plugin_r5c.json --out data/site_hints.json [--work WORKDIR] [--procs 12]
  (the first run scans all ~141k functions, ~1-2 min on 12 cores; --work keeps the scan cache so a second run takes seconds)

What is stored per site ("sites") and per containing function ("functions"; see REPORT.md for the full field list):
  function : start rva, size, instruction count, func_hash (same normalised hash as s1_hash.py / site_context.py), feature-bag digest, feature bag (struct displacements with access size,
             immediates, rip constants, strings, imports, as multisets), callees / callers (1 hop) / callers (2 hops) each as {func_hash, digest, size, ntok},
             the sites that share the function in order of offset
  site     : offset in function, instruction index, instruction count, number of instructions of the function, window = the 32 instructions before and 32 after the site as
             [mnemonic, feature keys...] (register names are NOT stored; call targets are given as k:<func_hash>:<digest> of the callee).
"""
import sys, os, json, argparse, hashlib, collections, time
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L
import hint_lib as H

SCHEMA = 'fm27_site_hints_v1'


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        while True:
            b = f.read(1 << 24)
            if not b: break
            h.update(b)
    return h.hexdigest()


def hx(v): return '%016x' % int(v)


class Graph:
    def __init__(self, tab):
        self.tab = tab
        N = tab.N
        src = np.repeat(np.arange(N, dtype=np.int32), np.diff(tab.coff))
        dst = tab.callees
        o = np.argsort(dst, kind='stable')
        self.rsrc = src[o]; self.rdst = dst[o]
        self.roff = np.concatenate([[0], np.cumsum(np.bincount(self.rdst, minlength=N))])
        self.dup = collections.Counter(int(x) for x in tab.fh)

    def callers(self, k): return self.rsrc[self.roff[k]:self.roff[k + 1]]

    def entry(self, k):
        t = self.tab
        return dict(func_hash=hx(t.fh[k]), digest=hx(t.dg[k]), size=int(t.size[k]), ntok=int(t.toff[k + 1] - t.toff[k]), dup=self.dup[int(t.fh[k])])

    def pick(self, idxs, limit, exclude=()):
        """most informative first: unique func_hash, then more feature tokens, then rva (deterministic)"""
        t = self.tab
        idxs = sorted(set(int(i) for i in idxs) - set(exclude))
        idxs.sort(key=lambda i: (self.dup[int(t.fh[i])] > 3, -int(t.toff[i + 1] - t.toff[i]), i))
        return idxs[:limit]


def counts(keys, cat):
    c = collections.Counter(k[2:] for k in keys if k[0] == cat)
    return {k: c[k] for k in sorted(c)}


def rec_out(img, tab, r):
    addr, m, fk, cidx = r
    out = [m] + fk
    if cidx is not None: out.append('k:%s:%s' % (hx(tab.fh[cidx]), hx(tab.dg[cidx])))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dll', required=True, help='Game Pass 27.2.1 game_plugin.dll')
    ap.add_argument('--sites', required=True, help='patch spec json (data/patch_plugin_r5c.json)')
    ap.add_argument('--out', required=True)
    ap.add_argument('--work', default=None, help='folder for the scan cache (keep it off the system drive)')
    ap.add_argument('--procs', type=int, default=os.cpu_count() or 4)
    ap.add_argument('--window', type=int, default=32, help='instructions before / after the site (default 32)')
    ap.add_argument('--max-callees', type=int, default=40)
    ap.add_argument('--max-callers', type=int, default=12, help='callers (1 hop) and callers of callers (2 hops) kept per function')
    a = ap.parse_args()
    t0 = time.time()
    cache = None
    if a.work:
        os.makedirs(a.work, exist_ok=True); cache = os.path.join(a.work, 'scan_%d.npz' % os.stat(a.dll).st_size)
    tab = H.scan(a.dll, a.procs, cache)
    img = L.Img(a.dll); iat = H.load_iat(a.dll)
    G = Graph(tab)
    spec = json.load(open(a.sites, encoding='utf-8'))
    funcs = {}; sites = {}; frec = {}
    for s in spec['sites']:
        k = img.find_func(s['rva'])
        if k < 0:
            sites[s['name']] = dict(rva=s['rva'], func=None); continue
        if k not in frec: frec[k] = H.func_features(img, k, iat, True)
        f = frec[k]; recs = f['recs']
        i0 = next((i for i, r in enumerate(recs) if r[0] >= s['rva']), None)
        if i0 is None or recs[i0][0] != s['rva']:
            # not on an instruction boundary of our decode: use the instruction that covers the rva
            i0 = max(i for i, r in enumerate(recs) if r[0] <= s['rva'])
        i1 = i0
        while i1 < len(recs) and recs[i1][0] < s['rva'] + s['len']: i1 += 1
        W = a.window
        sites[s['name']] = dict(rva=s['rva'], len=s['len'], func='0x%x' % img.funcs[k][0], offset_in_func=s['rva'] - img.funcs[k][0], insn_index=i0, n_site_insn=i1 - i0,
                                n_func_insn=len(recs), site=[rec_out(img, tab, r) for r in recs[i0:i1]],
                                before=[rec_out(img, tab, r) for r in recs[max(0, i0 - W):i0]], after=[rec_out(img, tab, r) for r in recs[i1:i1 + W]],
                                _k=k)
    # functions
    by_func = collections.defaultdict(list)
    for n, v in sites.items():
        if v.get('func'): by_func[v['func']].append((v['offset_in_func'], n))
    for fr, lst in by_func.items():
        k = sites[lst[0][1]]['_k']; f = frec[k]; keys = f['keys']
        callees = G.pick(tab.calls(k), a.max_callees, exclude=[k])
        c1all = set(int(x) for x in G.callers(k)) - {k}
        c1 = G.pick(c1all, a.max_callers)
        c2all = set()
        for c in G.pick(c1all, 40):
            c2all.update(int(x) for x in G.callers(c))
        c2 = G.pick(c2all, a.max_callers, exclude=list(c1all) + [k])
        lst.sort()
        funcs[fr] = dict(rva=img.funcs[k][0], size=f['size'], ninsn=f['ninsn'], func_hash=hx(f['fh']), digest=hx(f['digest']), ntok=int(len(f['tokens'])),
                         feat=dict(disps=counts(keys, 'd'), imms=counts(keys, 'i'), consts=counts(keys, 'c'), strings=counts(keys, 's'), imports=counts(keys, 'm')),
                         callees=[G.entry(i) for i in callees], n_callees_total=int(len(tab.calls(k))),
                         callers1=[G.entry(i) for i in c1], n_callers1_total=len(c1all),
                         callers2=[G.entry(i) for i in c2], n_callers2_total=len(c2all),
                         sites=[n for _, n in lst])
    for n, v in sites.items():
        v.pop('_k', None)
        if v.get('func'):
            lst = by_func[v['func']]
            v['order_in_func'] = [x[1] for x in sorted(lst)].index(n)
            v['co_sites'] = [x[1] for x in sorted(lst) if x[1] != n]
    out = dict(schema=SCHEMA, source_sha256=sha256_file(a.dll), n_functions_in_dll=int(tab.N), window=a.window, functions=funcs, sites=sites)
    with open(a.out, 'w', encoding='utf-8') as fo:
        json.dump(out, fo, indent=1)
    print('wrote', a.out, '%d sites, %d functions, %.0f s' % (len(sites), len(funcs), time.time() - t0))


if __name__ == '__main__':
    main()
