"""funcdiff_real.py - first-section paired functions whose change is more than a constant displacement shift: logic items (del/ins/op/imm/const), call changes.
usage: python funcdiff_real.py --old-dll OLD --new-dll NEW --work WORK --sites data/patch_plugin_r5c.json --shift-delta 0x20 [--sec1 0x48CE000]
--shift-delta: the displacement shift found by s3_census.py (items that only shift by it count as 'shift', not as logic). writes WORK/out/funcdiff_engine_all.json / _real.csv.
"""
import pickle, collections, sys, json, csv, argparse
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L, common
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument('--sec1', type=lambda x: int(x, 0), default=0x48CE000)
args = common.parse(ap, need_sites=True); F = args.files; OUT = F['out']; OUT.mkdir(exist_ok=True)
R = pickle.load(open(F['s3'], 'rb')); S2 = pickle.load(open(F['s2'], 'rb')); pa = S2['pa']; pb = S2['pb']
IA = L.Img(args.old_dll); IB = L.Img(args.new_dll)
sites = json.load(open(args.sites, encoding='utf-8'))['sites']
site_f=collections.defaultdict(list)
for s in sites:
    fi=IA.find_func(s['rva'])
    if fi>=0: site_f[fi].append(s['name'])
def hexint(x):
    try: return int(x,16)
    except: return None
rows=[]
for i,r in R.items():
    if IA.funcs[i][0]>=args.sec1: continue
    shift=other=0; oth=collections.Counter(); ex=[]
    for it in r['items']:
        k=it[0]
        if k in('frame','regalloc'): oth[k]+=1; continue
        if k=='disp' or (k=='imm'):
            a,b=hexint(it[1]),hexint(it[2])
            if args.shift_delta and a is not None and b is not None and a-b==args.shift_delta: shift+=1; continue
        oth[k]+=1
        if k in('del','ins','op','imm','f32','q','d') and len(ex)<5: ex.append('%s %s->%s @%x'%(k,it[1],it[2],it[4]))
    realn=sum(v for k,v in oth.items() if k in('del','ins','op','imm','f32','f64','q','d','x16','f32x2','f32x4','f64x2'))
    if shift==0 and realn==0 and not r['callchg'] and r['nitems']==0: continue
    rows.append(dict(a=IA.funcs[i][0],b=IB.funcs[r['j']][0],size_a=IA.funcs[i][1]-IA.funcs[i][0],size_b=IB.funcs[r['j']][1]-IB.funcs[r['j']][0],shift=shift,real=realn,oth=dict(oth),callchg=len(r['callchg']),addcalls=len(r['addcalls']),rmcalls=len(r['rmcalls']),sites=site_f.get(i,[]),ex=' | '.join(ex)))
json.dump(rows,open(OUT / 'funcdiff_engine_all.json','w'),indent=0)
real=[r for r in rows if r['real']>0 or r['callchg'] or r['addcalls'] or r['rmcalls']]
print('first-section changed pairs (not identical, not pure layout):',len(rows),'| shift-only (disp/imm +frame/regalloc):',sum(1 for r in rows if r not in real),'| with logic-level diffs (del/ins/op/imm/const/call):',len(real))
with open(OUT / 'funcdiff_engine_real.csv','w',newline='',encoding='utf-8') as f:
    w=csv.writer(f); w.writerow(['func_A','func_B','size_A','size_B','shift_items','logic_items','kinds','callchg','added_calls','removed_calls','sites_in_function','examples'])
    for r in sorted(real,key=lambda x:-x['real']): w.writerow([hex(r['a']),hex(r['b']),r['size_a'],r['size_b'],r['shift'],r['real'],r['oth'],r['callchg'],r['addcalls'],r['rmcalls'],';'.join(r['sites']),r['ex']])
for r in sorted(real,key=lambda x:-x['real'])[:45]: print(hex(r['a']),hex(r['b']),r['size_a'],r['size_b'],'shift',r['shift'],'logic',r['real'],r['oth'],r['sites'],'|',r['ex'][:150])
