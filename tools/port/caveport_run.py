"""caveport_run.py - first-pass operand decisions per cave from the engine window of its site (SHIFT / SAME / REVIEW).
usage: python caveport_run.py --old-dll OLD --new-dll NEW --work WORK --sites SPEC.json --shift-delta 0x20 --out cave_decisions.json
"""
import sys, json, collections, argparse
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument('--out', required=True)
args = common.parse(ap, need_sites=True); F = args.files
import sitemap_lib as SL
SL.load(args.old_dll, args.new_dll, F['s1_old'], F['s1_new'], F['s2'], args.sites, args.shift_delta, args.shift_lo, args.shift_hi); SL.export(globals())
from caveport_lib import *
rows={r['name']:r for r in json.load(open(F['sitemap']))}
dec={}
summary=collections.Counter()
for s in d['sites']:
    name=s['name']; r=rows[name]; code=bytes.fromhex(d['code_arrays'][s['code']])
    ops=cave_ops(code)
    fi=IA.find_func(r['rva_A']); a,b,amap,ratio=align(fi); ai={x.address:k for k,x in enumerate(a['insns'])}
    k0=ai[r['rva_A']]
    res=[]
    for o in ops:
        if not o['entry']:
            res.append(dict(o, decision='REVIEW', why='base register derived inside the cave')); summary['REVIEW-derived']+=1; continue
        ev=evidence(fi,k0,o['base'])
        sh=[e for e in ev if e[2]=='shift']; sm=[e for e in ev if e[2]=='same']; ot=[e for e in ev if e[2]=='other']
        if sh and not sm and not ot: dc='SHIFT'; why='window: %d uses of %s shift, 0 same'%(len(sh),o['base']); summary['SHIFT-window']+=1
        elif sm and not sh and not ot: dc='SAME'; why='window: %d uses of %s unchanged'%(len(sm),o['base']); summary['SAME-window']+=1
        elif not ev: dc='REVIEW'; why='no use of %s with in-band disp in window'%o['base']; summary['REVIEW-noev']+=1
        else: dc='REVIEW'; why='mixed evidence shift %d same %d other %d'%(len(sh),len(sm),len(ot)); summary['REVIEW-mixed']+=1
        res.append(dict(o, decision=dc, why=why, ev=ev[:6]))
    dec[name]=res
json.dump(dec,open(args.out,'w'),indent=1,default=str)
print(summary)
for n,res in dec.items():
    for o in res:
        if o['decision']=='REVIEW': print(n,o['text'],o['why'])
