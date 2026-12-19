"""map_addr.py - map code addresses (SetAddrs cells, call targets, range ends) of the old dll to the new dll through the function pairing and instruction alignment.
usage: python map_addr.py --old-dll OLD --new-dll NEW --work WORK --sites SPEC.json [--rvas 0x43F6E36,0x4368BF0 | all-set-addrs]
'all-set-addrs' maps every cell of the spec's set_addrs list. A function start maps to the paired function start; any other address maps through the alignment of its function.
Data globals / vtables (not in .pdata) are NOT mapped here: find the constructor that stores the vtable pointer in both builds and compare the slots (see docs/PORTING_STEAM.md).
"""
import sys, json, argparse
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument('--rvas', default='all-set-addrs')
args = common.parse(ap, need_sites=True); F = args.files
import sitemap_lib as SL
SL.load(args.old_dll, args.new_dll, F['s1_old'], F['s1_new'], F['s2'], args.sites, args.shift_delta, args.shift_lo, args.shift_hi); SL.export(globals())


def map_code_addr(rva):
    fi = IA.find_func(rva)
    if fi < 0: return None, 'not in a pdata function (data, vtable or pdata-less leaf: map by hand)'
    j = pa[fi]
    if j < 0: return None, 'function unpaired'
    a, b, amap, ratio = align(fi)
    if rva == IA.funcs[fi][0]: return IB.funcs[j][0], 'function start; pair hash_same=%s' % (ma[fi][1] == mb[j][1])
    y = amap.get(rva)
    if y is None: return None, 'instruction not aligned'
    return b['insns'][y].address, 'aligned (func ratio %.3f)' % ratio


rv = [e['rva'] for e in d.get('set_addrs', [])] if args.rvas == 'all-set-addrs' else [int(x, 0) for x in args.rvas.split(',')]
for r in sorted(set(rv)):
    nb, note = map_code_addr(r)
    print(hex(r), '->', hex(nb) if nb is not None else None, '|', note)
