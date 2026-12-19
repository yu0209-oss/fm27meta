"""s1_hash.py - stage 1: per-function normalised hashes of one game_plugin.dll.
usage: python s1_hash.py --dll game_plugin.dll --out s1_x.pkl [--procs 12]
(run it once for the old and once for the new dll; ~2 min each for a 390 MB dll on 12 cores)
"""
import sys, time, pickle, hashlib, zlib, argparse, os
import numpy as np
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L

_img = None
def init(path):
    global _img
    _img = L.Img(path)

def work(rng):
    lo, hi = rng
    out = []
    for k in range(lo, hi):
        b, e = _img.funcs[k]
        a = L.analyze(_img, b, e)
        ids = np.array(a['ids'], dtype=np.uint16)
        crcs = np.array(a['crcs'], dtype=np.uint32)
        crnj = np.array(a['crcs_nj'], dtype=np.uint32)
        fh = int.from_bytes(hashlib.blake2b(crcs.tobytes(), digest_size=8).digest(), 'little')
        sh = int.from_bytes(hashlib.blake2b(ids.tobytes(), digest_size=8).digest(), 'little')
        cs = tuple(sorted(zlib.crc32(repr(c).encode()) for c in a['consts']))
        out.append((k, len(ids), fh, sh, tuple(a['callees']), cs, ids.tobytes(), crcs.tobytes(), crnj.tobytes()))
    return out

def run(path, outp, procs=12):
    img = L.Img(path)
    n = len(img.funcs)
    del img
    chunks = [(i, min(i + 400, n)) for i in range(0, n, 400)]
    t = time.time()
    res = [None] * n
    with Pool(procs, initializer=init, initargs=(path,)) as p:
        for j, out in enumerate(p.imap_unordered(work, chunks)):
            for r in out: res[r[0]] = r
            if j % 50 == 0: print(path[-40:], j, len(chunks), time.time() - t, flush=True)
    # pack
    ids_off = np.zeros(n + 1, dtype=np.int64)
    for r in res: ids_off[r[0] + 1] = r[1]
    ids_off = np.cumsum(ids_off)
    allids = np.frombuffer(b''.join(r[6] for r in res), dtype=np.uint16)
    allcrc = np.frombuffer(b''.join(r[7] for r in res), dtype=np.uint32)
    allnj = np.frombuffer(b''.join(r[8] for r in res), dtype=np.uint32)
    meta = [(r[1], r[2], r[3], r[4], r[5]) for r in res]
    pickle.dump(dict(meta=meta, off=ids_off, ids=allids, crc=allcrc, crcnj=allnj), open(outp, 'wb'), protocol=4)
    print('done', outp, time.time() - t, int(ids_off[-1]), 'insns')

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dll', required=True); ap.add_argument('--out', required=True); ap.add_argument('--procs', type=int, default=os.cpu_count() or 4)
    a = ap.parse_args()
    run(a.dll, a.out, a.procs)
