"""gen_groups_cs.py - builds src/Groups.g.cs (the group table of the on/off frame) from groups_272.json + groups_ui_extra.json.

No group data is typed by hand into C#: ids, names, descriptions, default state, off cells (key / op / value / bit mask) and the 'also turn off' links all come from the json files.
The links are derived from the json: for every site, the groups listed in 'influenced_by' share that site; a group G whose own site is also influenced by H keeps part of H's behaviour when only G is off,
so H is listed in G's AlsoOff. Entries of 'inseparable' that have a note in groups_ui_extra.json and two or more groups (HOLD_H_PUSH: ROLE + CAP) link their groups both ways.

usage: python gen_groups_cs.py [--groups in/groups_272.json] [--extra in/groups_ui_extra.json] [--out src/Groups.g.cs]
"""
import json, sys, hashlib, argparse, re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ap = argparse.ArgumentParser()
ap.add_argument('--groups', default=str(HERE / 'in' / 'groups_272.json'))
ap.add_argument('--extra', default=str(HERE / 'in' / 'groups_ui_extra.json'))
ap.add_argument('--out', default=str(HERE.parent.parent / 'src' / 'Groups.g.cs'))
a = ap.parse_args()

raw = Path(a.groups).read_bytes(); rawx = Path(a.extra).read_bytes()
G = json.loads(raw.decode('utf-8')); X = json.loads(rawx.decode('utf-8'))
sha = hashlib.sha256(raw).hexdigest()[:16] + '+' + hashlib.sha256(rawx).hexdigest()[:16]


def q(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"').replace('\r', '\\r').replace('\n', '\\n').replace('\t', '\\t') + '"'


def num(v):
    r = repr(float(v))
    if r in ('inf', '-inf', 'nan'): raise ValueError(v)
    return r


groups = []
for g in G['groups']:
    g = dict(g)
    gid = g['id']
    ko = X['ko'].get(gid, {})
    g['name_ko'] = ko.get('name', g['name']); g['change_ko'] = ko.get('change', g['change'])
    if gid not in X['en']: raise SystemExit(f'no English text for group {gid}')
    g['name_en'] = X['en'][gid]['name']; g['change_en'] = X['en'][gid]['change']
    ov = X.get('cells_override', {}).get(gid)
    if ov:
        for k, v in ov.items(): g[k] = v
    if g['default_on'] is None: raise SystemExit(f'group {gid}: default_on missing (placeholder without override)')
    ch = X.get('choices', {}).get(gid)
    if ch:   # choice group (e.g. ROLE: old / new / off): the options replace the single off switch
        g['choice'] = ch; g['off_cells'] = []
        g['default_on'] = True
    groups.append(g)
ids = [g['id'] for g in groups]
assert len(ids) == len(set(ids))
unknown_choice = set(X.get('choices', {})) - set(ids)
if unknown_choice: raise SystemExit(f'choices for unknown groups: {unknown_choice}')
unused = set(X['en']) - set(ids)
if unused: raise SystemExit(f'English text for unknown groups: {unused}')

# ---- links ----
also = {i: set() for i in ids}
for s in G['sites']:
    gs = set(s['influenced_by'])
    for gid in s['influenced_by']:
        if gid != s['group'] and s['group'] in also: also[s['group']].add(gid)
notes = {i: ('', '') for i in ids}
for ins in G['inseparable']:
    # only entries that carry a user-facing note are real 'turn both off' links; patch.bits sharing is solved by the bit masks, the PM 7 cells by one check
    n = X.get('inseparable_notes', {}).get(ins['id'])
    gl = [x for x in ins['groups'] if x in also]
    if n and len(gl) >= 2:
        for x in gl:
            also[x] |= set(gl) - {x}
            notes[x] = (n['ko'], n['en'])

# ---- sanity: one key = one group (patch.bits excepted: shared by bit masks) ----
seen = {}
for g in groups:
    for c in g['off_cells']:
        if c['op'] not in ('set', 'clear_bits'): raise SystemExit(f"{g['id']}: unknown op {c['op']}")
        if not re.fullmatch(r'patch\.(bits|[if]\.[0-9A-F]+)', c['key']): raise SystemExit(f"bad key {c['key']}")
        if c['op'] == 'clear_bits':
            assert c['key'] == 'patch.bits' and c['mask'] > 0
            continue
        if c['key'] in seen: raise SystemExit(f"cell {c['key']} used by {seen[c['key']]} and {g['id']}")
        seen[c['key']] = g['id']
for g in groups:
    ch = g.get('choice')
    if not ch: continue
    opts = ch['options']; keysets = [set(o['cells']) for o in opts]
    if any(k != keysets[0] for k in keysets): raise SystemExit(f"{g['id']}: options must write the same cells")
    if ch['default'] not in [o['id'] for o in opts]: raise SystemExit(f"{g['id']}: default option missing")
    if 'off' not in [o['id'] for o in opts]: raise SystemExit(f"{g['id']}: an option with id off is required")
    for k in keysets[0]:
        if not re.fullmatch(r'patch\.[if]\.[0-9A-F]+', k): raise SystemExit(f'bad key {k}')
        if k in seen: raise SystemExit(f"cell {k} used by {seen[k]} and {g['id']}")
        seen[k] = g['id']
bit_owner = {}
for g in groups:
    for c in g['off_cells']:
        if c['op'] == 'clear_bits':
            for other, m in bit_owner.items():
                if m & c['mask']: raise SystemExit(f"bit mask of {g['id']} overlaps {other}")
            bit_owner[g['id']] = c['mask']

L = []
L.append('// <auto-generated> by gen_groups_cs.py from groups_272.json + groups_ui_extra.json. Do not edit by hand: change the json files and run the generator again.')
L.append('namespace FM27Meta')
L.append('{')
L.append('    internal static class Groups')
L.append('    {')
L.append(f'        public const string SourceTag = "{sha}";')
L.append('        public static readonly GroupDef[] All =')
L.append('        {')
for g in groups:
    cells = []
    for c in g['off_cells']:
        if c['op'] == 'clear_bits': cells.append(f'Cell.Clear({q(c["key"])}, 0x{c["mask"]:X}u)')
        else: cells.append(f'Cell.Set({q(c["key"])}, {num(c["value"])}, {num(c["on_value"])})')
    al = ', '.join(q(x) for x in sorted(also[g['id']], key=ids.index))
    chs = ''
    if g.get('choice'):
        ch = g['choice']; opts = []
        for o in ch['options']:
            oc = ', '.join(f'Cell.Set({q(k)}, {num(v)}, {num(v)})' for k, v in o['cells'].items())
            opts.append(f'new Choice({q(o["id"])}, {q(o["ko"])}, {q(o["en"])}, {q(o["desc_ko"])}, {q(o["desc_en"])}, new Cell[] {{ {oc} }})')
        chs = ', new Choice[] { ' + ', '.join(opts) + ' }, ' + str([o['id'] for o in ch['options']].index(ch['default']))
    cells_s = ', '.join(cells)
    L.append('            new GroupDef(' + ', '.join([
        q(g['id']), q(g['name_ko']), q(g['name_en']), q(g['change_ko']), q(g['change_en']),
        'true' if g['default_on'] else 'false', str(len(g['sites'])),
        'new Cell[] { ' + cells_s + ' }',
        'new string[] { ' + al + ' }',
        q(notes[g['id']][0]), q(notes[g['id']][1])]) + chs + '),')
L.append('        };')
L.append('    }')
CF = X['conflict']
L.append('    /// wording of a group that is switched off because another mod already changed one of its sites (r5; texts_src.json -> conflict)')
L.append('    internal static class ConflictText')
L.append('    {')
for k, n in (('title_ko', 'TitleKo'), ('title_en', 'TitleEn'), ('note_ko', 'NoteKo'), ('note_en', 'NoteEn')): L.append(f'        public const string {n} = {q(CF[k])};')
L.append('    }')
L.append('}')
Path(a.out).write_text('\n'.join(L) + '\n', encoding='utf-8', newline='\n')
print(f'wrote {a.out}: {len(groups)} groups, {sum(len(g["off_cells"]) for g in groups)} cells, tag {sha}')
for g in groups: print(' ', g['id'], 'default', g['default_on'], 'cells', len(g['off_cells']), 'also', sorted(also[g['id']]))
