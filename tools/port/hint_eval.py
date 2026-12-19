"""hint_eval.py - score a hint_search.py result against known site positions (for validation / calibration; the porter normally has no truth).

MIT License - Copyright (c) 2026 FM27Meta contributors

usage: python hint_eval.py --cands hint_candidates.json --truth truth.json [--names A,B,...]
truth.json: {"SITE_NAME": rva, ...} (rva = where the site really is in the dll that was searched). Prints, per grade, how many top-1 sites are exactly the true rva,
and how many have the true function as top-1 / in the top 3.
"""
import sys, os, json, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--cands', required=True); ap.add_argument('--truth', required=True); ap.add_argument('--names', default=None)
    ap.add_argument('--dll', default=None, help='the searched dll: needed only for the function-level columns')
    a = ap.parse_args()
    res = json.load(open(a.cands))['sites']; truth = json.load(open(a.truth))
    names = a.names.split(',') if a.names else [n for n in truth if n in res]
    tf = {}
    if a.dll:
        import pelib as L
        img = L.Img(a.dll)
        for n in names:
            k = img.find_func(truth[n]); tf[n] = img.funcs[k][0] if k >= 0 else None
    by = collections.defaultdict(lambda: [0, 0, 0, 0]); tot = [0, 0, 0, 0]
    for n in names:
        r = res[n]; c = r['candidates']; g = r['grade']
        ok = bool(c and c[0]['site_rva'] == truth[n])
        f1 = bool(tf and c and c[0]['func_rva'] == tf[n]); f3 = bool(tf and any(x['func_rva'] == tf[n] for x in c))
        for t in (by[g], tot):
            t[0] += 1; t[1] += ok; t[2] += f1; t[3] += f3
    print('%-10s %6s %10s %12s %12s' % ('grade', 'sites', 'site top1', 'func top1', 'func top3'))
    for g in ('CONFIDENT', 'LIKELY', 'UNSURE'):
        t = by[g]; print('%-10s %6d %10d %12s %12s' % (g, t[0], t[1], t[2] if tf else '-', t[3] if tf else '-'))
    print('%-10s %6d %10d %12s %12s' % ('all', tot[0], tot[1], tot[2] if tf else '-', tot[3] if tf else '-'))


if __name__ == '__main__':
    main()
