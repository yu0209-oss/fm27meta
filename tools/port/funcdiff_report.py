"""funcdiff_report.py - the paired functions that contain a patch site and changed in more than layout (disp / frame / register), with examples.
usage: python funcdiff_report.py --old-dll OLD --new-dll NEW --work WORK --sites data/patch_plugin_r5d.json [--sec1 0x48CE000]
writes WORK/out/match_changed_funcs.json / .csv and prints the 60 most changed.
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
    fi=IA.find_func(s['rva']); 
    if fi>=0: site_f[fi].append(s['name'])
NONSTR={'disp','frame','regalloc'}
CONSTK={'imm','f32','f64','f32x2','f32x4','f64x2','q','d','x16'}
def classify(r):
    ks=set(it[0] for it in r['items'])
    if r['nitems']==0 and r['changed']==0: return 'identical' if r['jchg']==0 and not r['callchg'] else 'callchg/branchdist'
    if ks<=NONSTR: return 'layout'
    if ks<=NONSTR|CONSTK: return 'const'
    return 'structural'
rows=[]
for i,r in R.items():
    if IA.funcs[i][0]>=args.sec1: continue
    c=classify(r)
    if c in ('identical','layout'): continue
    j=r['j']
    kinds=collections.Counter(it[0] for it in r['items'])
    nonlayout=[it for it in r['items'] if it[0] not in NONSTR]
    ex=[]
    for it in nonlayout[:6]:
        ex.append('%s %s -> %s @%x/%x'%(it[0],it[1],it[2],it[4],it[5]))
    rows.append(dict(a=hex(IA.funcs[i][0]),b=hex(IB.funcs[j][0]),size_a=IA.funcs[i][1]-IA.funcs[i][0],size_b=IB.funcs[j][1]-IB.funcs[j][0],cls=c,changed=r['changed'],ratio=round(r['ratio'],3),nitems=r['nitems'],
        kinds=dict(kinds),sites=site_f.get(i,[]),callchg=len(r['callchg']),addcalls=len(r['addcalls']),rmcalls=len(r['rmcalls']),example=' | '.join(ex)))
rows.sort(key=lambda x:-x['changed'])
json.dump(rows,open(OUT / 'match_changed_funcs.json','w'),indent=1)
with open(OUT / 'match_changed_funcs.csv','w',newline='',encoding='utf-8') as f:
    w=csv.writer(f); w.writerow(['func_A','func_B','size_A','size_B','class','changed_lines','ratio','kinds','sites_in_function','callchg','addcalls','rmcalls','examples'])
    for r in rows: w.writerow([r['a'],r['b'],r['size_a'],r['size_b'],r['cls'],r['changed'],r['ratio'],r['kinds'],';'.join(r['sites']),r['callchg'],r['addcalls'],r['rmcalls'],r['example']])
print(len(rows),'rows; with sites:',sum(1 for r in rows if r['sites']))
for r in rows[:60]:
    print(r['a'],r['b'],r['size_a'],r['size_b'],r['cls'],r['changed'],r['ratio'],r['kinds'],r['sites'],'|',r['example'][:230])
