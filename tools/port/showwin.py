"""showwin.py - side by side listing of the old and new instructions around a site.
usage: python showwin.py --old-dll OLD --new-dll NEW --work WORK --sites SPEC.json --names P3R,FW1 [--pre 10] [--post 10]
"""
import sys, json, argparse
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument('--names', required=True); ap.add_argument('--pre', type=int, default=10); ap.add_argument('--post', type=int, default=10)
args = common.parse(ap, need_sites=True); F = args.files
import sitemap_lib as SL
SL.load(args.old_dll, args.new_dll, F['s1_old'], F['s1_new'], F['s2'], args.sites, args.shift_delta, args.shift_lo, args.shift_hi); SL.export(globals())
names=args.names.split(','); pre=args.pre; post=args.post
for s in d['sites']:
    if s['name'] not in names: continue
    fi=IA.find_func(s['rva']); a,b,amap,ratio=align(fi)
    ai={x.address:k for k,x in enumerate(a['insns'])}
    k0=ai[s['rva']]
    print('=====',s['name'],hex(s['rva']),'back',hex(s['back']),'func',[hex(x) for x in IA.funcs[fi]],'->',[hex(x) for x in IB.funcs[pa[fi]]],'ratio',ratio)
    for k in range(k0-pre,k0+post):
        x=a['insns'][k]; y=amap.get(x.address)
        t=('%x: %s %s'%(x.address,x.mnemonic,x.op_str))
        u=('%x: %s %s'%(b['insns'][y].address,b['insns'][y].mnemonic,b['insns'][y].op_str)) if y is not None else '--'
        print(('>> ' if k==k0 else '   ')+t.ljust(60), '|', u)
