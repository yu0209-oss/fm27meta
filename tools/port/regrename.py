"""regrename.py - register renames between paired instructions near each site that hit a register the cave reads as an input (cave_inputs.json from livein.py).
usage: python regrename.py --old-dll OLD --new-dll NEW --work WORK --sites SPEC.json --cave-inputs cave_inputs.json --out regrename.json
"""
import sys, json, collections, argparse
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument('--cave-inputs', required=True); ap.add_argument('--out', required=True)
args = common.parse(ap, need_sites=True); F = args.files
import sitemap_lib as SL
SL.load(args.old_dll, args.new_dll, F['s1_old'], F['s1_new'], F['s2'], args.sites, args.shift_delta, args.shift_lo, args.shift_hi); SL.export(globals())
from capstone.x86 import X86_OP_REG
import livein
CI = json.load(open(args.cave_inputs))
ev_by_f = {}
def events(fi):
    if fi in ev_by_f: return ev_by_f[fi]
    a, b, amap, ratio = align(fi); ev = []
    for x in a['insns']:
        y = amap.get(x.address)
        if y is None: continue
        z = b['insns'][y]
        if x.mnemonic != z.mnemonic or x.mnemonic == '.byte' or len(x.operands) != len(z.operands): continue
        for oa, ob in zip(x.operands, z.operands):
            pairs = []
            if oa.type == X86_OP_REG and ob.type == X86_OP_REG: pairs.append((oa.reg, ob.reg, 'reg'))
            if oa.type == X86_OP_MEM and ob.type == X86_OP_MEM:
                pairs.append((oa.mem.base, ob.mem.base, 'base')); pairs.append((oa.mem.index, ob.mem.index, 'index'))
            for ra, rb, role in pairs:
                if ra and rb and ra != rb:
                    fa = livein.fam(x, ra); fb = livein.fam(z, rb)
                    if fa and fb and fa != fb: ev.append((x.address, fa, fb, x.mnemonic, role, z.address))
    ev_by_f[fi] = ev; return ev
sites = d['sites']; out = {}
for s in sites:
    fi = IA.find_func(s['rva'])
    if fi < 0: out[s['name']] = 'no function'; continue
    ev = events(fi)
    inp = set(CI[s['name']]['inputs'])
    hits = [(hex(e[0]), e[0] - s['rva'], e[1], e[2], e[3], e[4]) for e in ev if e[1] in inp or e[2] in inp]
    # only renames that are close (same basic region): within 1500 bytes
    near = [h for h in hits if abs(h[1]) <= 1500]
    out[s['name']] = dict(n_events_func=len(ev), inputs=sorted(inp), near=near[:40], n_near=len(near))
json.dump(out, open(args.out, 'w'), indent=0)
nz = {k: v for k, v in out.items() if isinstance(v, dict) and v['n_near']}
print(len(out), 'sites;', len(nz), 'with register renames of a cave-input register within 1500 bytes of the site')
for k, v in nz.items(): print(k, v['n_near'], v['near'][:6])
nev = {k: v['n_events_func'] for k, v in out.items() if isinstance(v, dict) and v['n_events_func']}
print('sites in functions that have any rename event:', len(nev))
