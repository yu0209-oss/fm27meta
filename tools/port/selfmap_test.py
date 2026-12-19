"""selfmap_test.py - smoke test of the porting pipeline: old dll = new dll, so every site must map onto itself.

usage: python selfmap_test.py --dll game_plugin.dll --sites data/patch_plugin_r5d.json --work WORKDIR [--procs 12]

Runs s1_hash (once per side), s2_pair and sitemap, then checks for every site: status OK, Rva / Back / Alt equal to the old ones and the original bytes at the mapped Rva equal to Orig.
Exit code 0 only if all sites (159 for the r5c spec) are identical. Needs ~3 GB of free disk space and ~10 GB RAM in WORKDIR's drive / the machine; the dll is only read.
"""
import argparse, json, subprocess, sys, os, time
from pathlib import Path
H = Path(__file__).resolve().parent
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--dll', required=True); ap.add_argument('--sites', required=True); ap.add_argument('--work', required=True); ap.add_argument('--procs', type=int, default=os.cpu_count() or 4)
a = ap.parse_args()
W = Path(a.work); W.mkdir(parents=True, exist_ok=True)


def run(*cmd):
    t = time.time(); print('>>', ' '.join(str(c) for c in cmd), flush=True)
    r = subprocess.run([sys.executable, '-u'] + [str(c) for c in cmd]); assert r.returncode == 0, cmd
    print('   %.0f s' % (time.time() - t), flush=True)


run(H / 's1_hash.py', '--dll', a.dll, '--out', W / 's1_old.pkl', '--procs', a.procs)
run(H / 's1_hash.py', '--dll', a.dll, '--out', W / 's1_new.pkl', '--procs', a.procs)
run(H / 's2_pair.py', '--old-dll', a.dll, '--new-dll', a.dll, '--s1-old', W / 's1_old.pkl', '--s1-new', W / 's1_new.pkl', '--out', W / 's2_match.pkl')
run(H / 'sitemap.py', '--old-dll', a.dll, '--new-dll', a.dll, '--work', W, '--sites', a.sites)
rows = json.load(open(W / 'sites_map_raw.json'))
spec = json.load(open(a.sites, encoding='utf-8'))['sites']
assert len(rows) == len(spec)
same = 0; bad = []
for r, s in zip(rows, spec):
    ok = (r['status'] == 'OK' and r.get('rva_B') == s['rva'] and r.get('back_B') == s['back'] and r.get('orig_B') == s['orig_hex']
          and ((r.get('alt_B') or 0) == (s['alt'] or 0)))
    if ok: same += 1
    else: bad.append((r['name'], r['status'], r.get('rva_B'), s['rva']))
print('SELFMAP %d/%d sites identical' % (same, len(spec)))
for b in bad[:20]: print('  differs:', b)
sys.exit(0 if same == len(spec) else 1)
