"""site_context.py - write data/site_context.json: for every site of a spec, hashes of the normalised instructions around it and of its whole function.
No code bytes are stored, only crc32 / blake2b of the normalised text (registers keep their size, rip / stack displacements and call targets are masked; immediates, struct
displacements and rip-relative constant values are kept - see pelib.analyze). steam_search.py uses it to tell the right candidate from a lookalike in a dll you only have one of.
usage: python site_context.py --dll game_plugin.dll --sites SPEC.json --out data/site_context.json [--window 6]
"""
import sys, os, json, hashlib, zlib, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L
import numpy as np


def func_hash(a):
    crcs = np.array(a['crcs'], dtype=np.uint32)
    return int.from_bytes(hashlib.blake2b(crcs.tobytes(), digest_size=8).digest(), 'little')


def window(a, rva, ln, w):
    """crc32 of the normalised text of w instructions before and w after the instructions covering [rva, rva+ln)"""
    ins = a['insns']; txt = a['texts']
    k0 = next((k for k, x in enumerate(ins) if x.address == rva), None)
    if k0 is None: return None
    k1 = k0
    while k1 < len(ins) and ins[k1].address < rva + ln: k1 += 1
    crc = lambda t: zlib.crc32(t.encode()) & 0xffffffff
    return dict(before=[crc(t) for t in txt[max(0, k0 - w):k0]], after=[crc(t) for t in txt[k1:k1 + w]], n_site_ins=k1 - k0)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dll', required=True); ap.add_argument('--sites', required=True); ap.add_argument('--out', required=True); ap.add_argument('--window', type=int, default=6)
    a = ap.parse_args()
    img = L.Img(a.dll); spec = json.load(open(a.sites, encoding='utf-8')); out = {}
    cache = {}
    for s in spec['sites']:
        fi = img.find_func(s['rva'])
        if fi < 0: out[s['name']] = dict(rva=s['rva'], func_rva=None); continue
        if fi not in cache: cache[fi] = L.analyze(img, *img.funcs[fi], True)
        an = cache[fi]
        w = window(an, s['rva'], s['len'], a.window)
        out[s['name']] = dict(rva=s['rva'], len=s['len'], func_rva=img.funcs[fi][0], func_size=img.funcs[fi][1] - img.funcs[fi][0], func_ninsn=len(an['insns']),
                              func_hash='%016x' % func_hash(an), offset_in_func=s['rva'] - img.funcs[fi][0], window=w)
    json.dump(dict(schema='fm27_site_context_v1', window=a.window, sites=out), open(a.out, 'w'), indent=0)
    print('wrote', a.out, len(out), 'sites;', sum(1 for v in out.values() if v.get('window')), 'with a window')
