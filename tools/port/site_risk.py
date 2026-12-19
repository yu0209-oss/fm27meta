"""site_risk.py - classify every site (and every F8 group) by how much its cave depends on the host function's register allocation and stack frame.
Needs only the spec (no game dll). Use it to pick what to port first when the new build is a different compile.
usage:
  python tools/port/livein.py SPEC W/cave_inputs.json
  python tools/port/caveinfo.py SPEC W/caveinfo.json
  python tools/port/cave_stack.py SPEC > W/cave_stack.txt
  python tools/port/site_risk.py --spec SPEC --groups data/site_groups.json --work W --out W/site_risk.json
Tiers (per site):
  A  the cave reads no register that the stolen instructions do not already read, and no host stack slot.
     Porting = find the site, re-take the stolen bytes, rename the registers the stolen instructions use. Lowest risk.
  B  exactly one extra live-in register, no host stack slot. You must find which new register holds that value.
  C  two or more extra live-in registers, or host [rsp+x] reads/writes. Needs a save/restore adapter or a hand port.
A group's tier is the worst tier of its sites (a group is only safe when every site it owns is).
engine_fields = distinct struct displacements the cave reads; they do not depend on the compile but must be re-checked
if the game version differs (fields_check.py).
"""
import json, re, ast, collections, argparse, os
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--spec', required=True); ap.add_argument('--groups', required=True); ap.add_argument('--work', required=True); ap.add_argument('--out', required=True)
a = ap.parse_args(); W = a.work
spec = json.load(open(a.spec, encoding='utf-8'))
ci = json.load(open(os.path.join(W, 'cave_inputs.json'), encoding='utf-8'))
cinfo = json.load(open(os.path.join(W, 'caveinfo.json'), encoding='utf-8'))
own = json.load(open(a.groups, encoding='utf-8'))['owners']
stack = {}
for ln in open(os.path.join(W, 'cave_stack.txt'), encoding='utf-8'):
    m = re.match(r"(\w+) (\[.*?\]) (True|False) (\[.*\])$", ln.strip())
    if m:
        for s in ast.literal_eval(m.group(2)): stack[s] = len(ast.literal_eval(m.group(4))) + (100 if m.group(3) == 'True' else 0)
eng = {}
for c, v in cinfo.items():
    for s in v['sites']: eng[s] = len({tuple(e[:2]) for e in v['eng']})
out = {}
for s in spec['sites']:
    n = s['name']; x = ci.get(n, {}); ns = x.get('non_stolen', []); st = stack.get(n, 0)
    tier = 'A' if not ns and not st else ('B' if len(ns) <= 1 and not st else 'C')
    out[n] = {'tier': tier, 'extra_live_in': ns, 'stolen_reads': x.get('stolen_reads', []), 'host_stack_refs': st, 'engine_fields': eng.get(n, 0), 'len': s['len'], 'groups': own.get(n, [])}
g = collections.defaultdict(list)
for n, v in out.items():
    for gr in v['groups']: g[gr].append(v['tier'])
groups = {k: {'tier': max(v), 'sites': sorted(n for n, x in out.items() if k in x['groups']), 'tiers': dict(collections.Counter(v))} for k, v in sorted(g.items())}
json.dump({'schema': 'fm27_site_risk_v1', 'sites': out, 'groups': groups}, open(a.out, 'w', encoding='utf-8'), indent=1, ensure_ascii=False)
print('sites', dict(collections.Counter(v['tier'] for v in out.values())))
for t in 'ABC': print('groups', t, sorted(k for k, v in groups.items() if v['tier'] == t))
