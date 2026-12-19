"""caveport_run2.py - final operand decisions per cave with grades: CONFIRMED (engine window / site function), LIKELY (census: offset only ever seen shifted; vtable-guarded player pointer), UNRESOLVED (decide by hand).
usage: python caveport_run2.py --old-dll OLD --new-dll NEW --work WORK --sites SPEC.json --shift-delta 0x20 --census s3_census.pkl --out cave_decisions2.json
Run caveport_run.py first only if you want the window-only first pass; this one needs sites_map_raw.json (sitemap.py) and the census (s3_census.py).
"""
import sys, json, collections, argparse, pickle
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument('--census', required=True); ap.add_argument('--out', required=True)
args = common.parse(ap, need_sites=True); F = args.files
import sitemap_lib as SL
SL.load(args.old_dll, args.new_dll, F['s1_old'], F['s1_new'], F['s2'], args.sites, args.shift_delta, args.shift_lo, args.shift_hi); SL.export(globals())
from caveport_lib import *
C=pickle.load(open(args.census,'rb'))
st=collections.defaultdict(collections.Counter)
for (o,n),c in C.items():
    if o==n: st[o]['same']+=c
    elif SL.SHIFT_DELTA and n==o-SL.SHIFT_DELTA: st[o]['shift']+=c
    else: st[o]['other']+=c
rows={r['name']:r for r in json.load(open(F['sitemap']))}
def guard_regs(code):
    ins=decode_cave(code); g=set()
    for o,i in ins.items():
        if i.mnemonic=='cmp':
            for op in i.operands:
                if op.type==X86_OP_MEM and op.mem.disp==0 and op.mem.index==0 and op.mem.base not in (0,X86_REG_RIP,X86_REG_RSP) and op.size==8:
                    g.add(fam(i.reg_name(op.mem.base)))
        if i.mnemonic=='mov' and i.operands[1].type==X86_OP_MEM and i.operands[1].mem.disp==0 and i.operands[1].size==8 and i.operands[1].mem.index==0 and i.operands[1].mem.base not in (0,X86_REG_RIP,X86_REG_RSP): pass
    return g
def func_evidence(fi, reg):
    a,b,amap,ratio=align(fi); ev=[]
    for x in a['insns']:
        if x.mnemonic=='.byte': continue
        y=amap.get(x.address)
        if y is None: continue
        for (bs,da,s) in inst_status(x,b['insns'][y]):
            if bs==reg and SL.SHIFT_LO<=da<SL.SHIFT_HI+0x100: ev.append(s)
    return collections.Counter(ev)
dec={}; summary=collections.Counter(); unresolved=[]
for s in d['sites']:
    name=s['name']; r=rows[name]; code=bytes.fromhex(d['code_arrays'][s['code']])
    ops=cave_ops(code); fi=IA.find_func(r['rva_A']); a,b,amap,ratio=align(fi); ai={x.address:k for k,x in enumerate(a['insns'])}; k0=ai[r['rva_A']]
    gr=guard_regs(code)
    groups=collections.defaultdict(list)
    for o in ops: groups[o['base']].append(o)
    res=[]
    for base,l in groups.items():
        grade=None; why=''
        ev=[]
        if any(o['entry'] for o in l): ev=evidence(fi,k0,base)
        if ev and all(e[2]=='shift' for e in ev): grade,why='CONFIRMED','engine window: %d uses of %s shift by the band delta, none unchanged'%(len(ev),base)
        if grade is None:
            fe=func_evidence(fi,base)
            if fe['shift']>=2 and not fe['same'] and not fe['other']: grade,why='CONFIRMED','site function: %d uses of %s shift, none unchanged'%(fe['shift'],base)
        if grade is None:
            pure=[o for o in l if st[o['disp']]['same']==0 and st[o['disp']]['shift']>=3]
            if pure: grade,why='LIKELY','offset %s only ever seen shifted in the whole DLL (%d pairs, 0 unchanged)'%(hex(pure[0]['disp']),st[pure[0]['disp']]['shift'])
        if grade is None and base in gr: grade,why='LIKELY','%s is vtable-guarded in the cave (player object)'%base
        if grade is None: grade,why='UNRESOLVED','window/function/census/guard evidence missing'
        for o in l: res.append(dict(o,grade=grade,why=why,decision='SHIFT' if grade!='UNRESOLVED' else 'UNRESOLVED'))
        summary[grade]+=len(l)
        if grade=='UNRESOLVED': unresolved.append((name,base,[(hex(o['disp']),o['text']) for o in l]))
    dec[name]=res
json.dump(dec,open(args.out,'w'),indent=1)
print(summary)
for u in unresolved: print(u)
