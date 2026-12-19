"""apply_port_example.py - REFERENCE (worked example, not a ready tool): the apply step of our 27.2 -> 27.2.1 port. Name in our tree: port2721.py.

What it does, with no hand edits of addresses:
  inputs : sites_map_raw.json (sitemap.py), cave_decisions2.json (caveport_run2.py), the old PatchKit.cs source dir, the old patch spec json, both dlls.
  rules  : (1) Sites: Rva/Back/Alt come from the alignment map, Orig = the new dll bytes found at the new Rva.
           (2) Caves: stolen instruction copies -> the new dll bytes; player-struct operands (decision SHIFT) disp - delta; a few immediates (IMM_RULES below).
           (3) SetAddrs: vtable via constructor / vtable-slot pairing, code addresses via alignment, call targets from the stolen call rel32.
  outputs: a rewritten PatchKit.cs (+ the other sources), cave_changes.json (every change with its grade), set_addrs_map.json.
The IMM_RULES, the vtable address, the SETMAP list and the "-0x20" delta are the values of THAT port (Game Pass 27.2 -> 27.2.1, struct band shifted by 0x20). They are examples:
for the Steam port derive your own from s3_census.py / fields_check.py / dataref.py / map_addr.py. This file was de-localised (paths are arguments now) but not re-run after
the clean-up; the pipeline tools next to it (s1..s3, sitemap, caveport_*) are the tested ones.
usage: python apply_port_example.py --old-dll OLD --new-dll NEW --work WORK --sites OLD_SPEC.json --old-src OLD_SRC_DIR --out-src NEW_SRC_DIR --decisions cave_decisions2.json --out OUTDIR [--shift-delta 0x20]
"""
import sys, json, re, struct, hashlib, shutil, collections, csv, argparse, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import common
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--old-src', required=True); ap.add_argument('--out-src', required=True); ap.add_argument('--decisions', required=True); ap.add_argument('--out', required=True)
args = common.parse(ap, need_sites=True); F = args.files
import pelib as L
import sitemap_lib as SL
SL.load(args.old_dll, args.new_dll, F['s1_old'], F['s1_new'], F['s2'], args.sites, args.shift_delta, args.shift_lo, args.shift_hi); SL.export(globals())
from caveport_lib import *
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP
SHIFT = args.shift_delta
OUT = args.out; os.makedirs(OUT, exist_ok=True); os.makedirs(args.out_src, exist_ok=True)
rows = {r['name']: r for r in json.load(open(F['sitemap']))}
dec = json.load(open(args.decisions))
plug = d
SHA_B = hashlib.sha256(open(args.new_dll, 'rb').read()).hexdigest()
# ------------------------------------------------------------ immediates that are player-struct offsets (not memory operands); (cave, regex of instruction text, evidence)
IMM_RULES = [
    ('LsaCode', r'^mov r9d, 0x1290$', 'selects the player flag word 0x1290/0x1368 by side (cmp [rsi+0x720]); used as [r11 + r9] on a team player pointer'),
    ('LsaCode', r'^mov eax, 0x1368$', 'same'),
    ('LsbCode', r'^mov r9d, 0x1290$', 'same'), ('LsbCode', r'^mov eax, 0x1368$', 'same'),
    ('LsdCode', r'^mov r9d, 0x1290$', 'same'), ('LsdCode', r'^mov eax, 0x1368$', 'same'),
    ('RchCode', r'^mov r9d, 0x1290$', 'same'), ('RchCode', r'^mov eax, 0x1368$', 'same'),
    ('TfRollCode', r'^sub r10, 0x1e38$', 'rdx = address of a stat field inside the player object, compared against [player + 0x1e38, +0x90). CONFIRMED statically: the only callers of the function (0x4478xxx, 22 calls, rsi = player) pass rdx = [rsi+0x1e38..0x1ea0] in 27.2 and [rsi+0x1e18..0x1e80] in 27.2.1 (lea r13,[rsi+0x1e38]->0x1e18; lea rdx,[rsi+0x1e44]->0x1e24)'),
]
changes = collections.OrderedDict()
def split_stolen(img, rva, n):
    return list(cs.disasm(bytes(img.read(rva, n)), rva))
def transform_cave(name, site, row):
    code = bytearray(bytes.fromhex(plug['code_arrays'][site['code']]))
    ins = decode_cave(bytes(code))
    log = []
    done_ranges = []
    # (1) stolen instruction copies
    sa = split_stolen(IA, row['rva_A'], row['len']); sb = split_stolen(IB, row['rva_B'], row['len'])
    assert len(sa) == len(sb) and sum(i.size for i in sa) == row['len'], (name, 'stolen decode')
    for x, y in zip(sa, sb):
        if x.bytes == y.bytes: continue
        rel = any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in x.operands) or (x.mnemonic == 'call' or x.mnemonic[0] == 'j')
        if rel: continue      # rip-relative / branch stolen instructions are not copied byte-wise (cave re-implements them)
        assert len(x.bytes) == len(y.bytes), (name, 'stolen size', x.mnemonic)
        hits = [o for o, ci in ins.items() if bytes(code[o:o + ci.size]) == bytes(x.bytes)]
        if not hits:
            # re-expressed by the cave (e.g. cmp [mem],imm -> mov r,[mem] + cmp r,imm): the changed part must be a struct disp that the operand decisions cover
            dx = [op.mem.disp for op in x.operands if op.type == X86_OP_MEM]; dy = [op.mem.disp for op in y.operands if op.type == X86_OP_MEM]
            assert dx and dy and dx[0] - dy[0] == SHIFT, (name, 'stolen instruction not found in cave and not a plain - delta disp change', x.mnemonic, x.op_str, y.op_str)
            assert any(d['disp'] == dx[0] for d in dec.get(name, [])), (name, 'no decision for re-expressed stolen disp', hex(dx[0]))
            log.append(dict(kind='stolen-reexpressed(disp - delta via operand decisions)', old=x.mnemonic + ' ' + x.op_str, new=y.mnemonic + ' ' + y.op_str)); continue
        for o in hits:
            code[o:o + len(y.bytes)] = bytes(y.bytes); done_ranges.append((o, o + len(y.bytes)))
            log.append(dict(kind='stolen-copy', off=o, old=x.mnemonic + ' ' + x.op_str, new=y.mnemonic + ' ' + y.op_str))
    # (2) struct operands
    for op in dec.get(name, []):
        o = op['off']
        if any(a <= o < b for a, b in done_ranges):
            ci = list(cs.disasm(bytes(code[o:o + 15]), o))[0]
            log.append(dict(kind='struct-operand(by stolen copy)', off=o, old=op['text'], new=ci.mnemonic + ' ' + ci.op_str, grade=op['grade'])); continue
        assert op['decision'] == 'SHIFT', (name, op)
        ci = list(cs.disasm(bytes(code[o:o + 15]), o))[0]
        assert ci.disp_size == 4 and ci.disp == op['disp'], (name, o, ci.mnemonic, ci.op_str, ci.disp_size)
        code[o + ci.disp_offset:o + ci.disp_offset + 4] = struct.pack('<i', ci.disp - SHIFT)
        cn = list(cs.disasm(bytes(code[o:o + 15]), o))[0]
        log.append(dict(kind='struct-operand', off=o, old=ci.mnemonic + ' ' + ci.op_str, new=cn.mnemonic + ' ' + cn.op_str, grade=op['grade'], why=op['why']))
    # (3) immediates
    for cave, rx, why in IMM_RULES:
        if cave != site['code']: continue
        n = 0
        for o, ci in sorted(ins.items()):
            if re.match(rx, ci.mnemonic + ' ' + ci.op_str) and not any(a <= o < b for a, b in done_ranges):
                assert ci.imm_size == 4, (name, o)
                v = struct.unpack_from('<i', code, o + ci.imm_offset)[0]; assert v - SHIFT > 0
                code[o + ci.imm_offset:o + ci.imm_offset + 4] = struct.pack('<i', v - SHIFT); n += 1
                cn = list(cs.disasm(bytes(code[o:o + 15]), o))[0]
                log.append(dict(kind='struct-immediate', off=o, old=ci.mnemonic + ' ' + ci.op_str, new=cn.mnemonic + ' ' + cn.op_str, grade='CONFIRMED', why=why))
        assert n >= 1, (name, rx, 'rule did not hit')
    changes[name] = log
    return bytes(code)
# ------------------------------------------------------------ sites
new_arrays = {}; new_sites = []
users = collections.Counter(s['code'] for s in plug['sites'])
assert all(v == 1 for v in users.values()), [k for k, v in users.items() if v > 1]
for s in plug['sites']:
    r = rows[s['name']]
    assert r['status'] in ('OK', 'CHECK'), r['name']
    rvaB = r['rva_B']; ln = s['len']
    backB = r['back_B'] if r.get('back_B') is not None else (rvaB + ln if s['back'] == s['rva'] + ln else None)
    assert backB is not None and backB - rvaB == s['back'] - s['rva'], s['name']
    altB = 0
    if s['alt']:
        altB = r['alt_B']; assert altB, s['name']
    origB = bytes(IB.read(rvaB, ln))
    new_arrays[s['code']] = transform_cave(s['name'], s, r)
    new_sites.append(dict(s, rva=rvaB, back=backB, alt=altB, orig_hex=origB.hex(), code=s['code']))
helpers = {h: bytes.fromhex(plug['code_arrays'][h]) for h in plug['helpers_order']}
for h in helpers: new_arrays[h] = helpers[h]
# ------------------------------------------------------------ set_addrs mapping
def map_code_addr(rva):
    fi = IA.find_func(rva)
    if fi < 0 or pa[fi] < 0: return None, 'no pair'
    a, b, amap, ratio = align(fi)
    if rva == IA.funcs[fi][0]: return IB.funcs[pa[fi]][0], 'function start (pair, func hash same=%s)' % (ma[fi][1] == mb[pa[fi]][1])
    y = amap.get(rva)
    return (b['insns'][y].address, 'aligned instruction') if y is not None else (None, 'not aligned')
def call_target(img, rva, ln):
    for i in cs.disasm(bytes(img.read(rva, ln)), rva):
        if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM: return i.operands[0].imm
SETMAP = {}    # old rva -> (new rva, grade, note)
# vtable: constructor pairing (A 0x462f770 -> B 0x1541d0) and slot pairing
VT_A = 0x4BE6988
ctorA = IA.find_func(0x462fa78); ctorB = pa[ctorA]
b_ctor = L.analyze(IB, *IB.funcs[ctorB], True)
vtB = None
for k, x in enumerate(b_ctor['insns'][:-1]):
    if x.mnemonic == 'lea' and 'rip' in x.op_str and b_ctor['insns'][k + 1].mnemonic == 'mov' and b_ctor['insns'][k + 1].op_str.endswith('[rsi], rax'):
        vtB = x.address + x.size + x.operands[1].mem.disp
assert vtB is not None
slotsA = [struct.unpack('<Q', bytes(IA.read(VT_A + 8 * k, 8)))[0] for k in range(13)]; slotsB = [struct.unpack('<Q', bytes(IB.read(vtB + 8 * k, 8)))[0] for k in range(13)]
pair_ok = 0
for x, y in zip(slotsA, slotsB):
    fa = IA.find_func(x - 0x180000000)
    if fa >= 0 and pa[fa] >= 0 and IB.funcs[pa[fa]][0] == y - 0x180000000: pair_ok += 1
SETMAP[VT_A] = (vtB, 'CONFIRMED (static)', 'MATCH_PLAYER vtable: constructor 0x462f770->0x1541d0 loads it (lea rax,[rip+..]; mov [rsi],rax); vtable slot0/11/12 function pairs match (%d of 13 slots are pdata functions that pair); other slots are pdata-less leaf functions with the same +0x1260 shift' % pair_ok)
for ra in (0x43F6E36, 0x4368BF0):
    nb, note = map_code_addr(ra)
    SETMAP[ra] = (nb, 'CONFIRMED (static)' if nb else 'UNRESOLVED', note)
# B1_ZONE call target (0x43D2E60, pdata-less callee): from the stolen call rel32
ct_a = call_target(IA, rows['B1_ZONE']['rva_A'], rows['B1_ZONE']['len']); ct_b = call_target(IB, rows['B1_ZONE']['rva_B'], rows['B1_ZONE']['len'])
assert ct_a == 0x43D2E60
SETMAP[ct_a] = (ct_b, 'CONFIRMED (static)', 'stolen call rel32 of B1_ZONE; callee bytes compared below')
# callee byte check (first 48 bytes, rel/rip masked by capstone-compare of mtext)
def leaf_same(ra, rb, n=24):
    ia = list(cs.disasm(bytes(IA.read(ra, 120)), ra))[:n]; ib = list(cs.disasm(bytes(IB.read(rb, 120)), rb))[:n]
    return sum(1 for x, y in zip(ia, ib) if shiftA(mtext(x)) == mtext(y) or mtext(x) == mtext(y)), len(ia)
LEAF = leaf_same(ct_a, ct_b)
# unused (no cave references the cell): mapped only if the instruction aligns, else left as is
for ra, why in ((0x540E710, 'data global, cell 0xDF58 unused by any cave'), (0x43A1000, 'range start, cell 0x2A18 unused'), (0x43B0000, 'range end, cell 0x2A20 unused'), (0x336E8, 'cell 0x2A28 unused'),
                (0x43A1710, 'cell 0x2A30 unused (27.1 function start; stale in 27.2 already)'), (0x43B0F25, 'cell 0x2A38 unused'), (0x434FEF0, 'cell 0x38558 unused')):
    SETMAP[ra] = (None, 'UNUSED', why)
def remap_set_addrs(sa):
    out = []
    for e in sa:
        m = SETMAP.get(e['rva'])
        assert m is not None, hex(e['rva'])
        out.append(dict(e, rva=m[0] if m[0] is not None else e['rva'], _grade=m[1]))
    return out
# ------------------------------------------------------------ rewrite PatchKit.cs
pk = open(os.path.join(args.old_src, 'PatchKit.cs'), encoding='utf-8').read()
def hx(b): return ', '.join('0x%02X' % x for x in b)
n_arr = 0
for k, v in new_arrays.items():
    pat = re.compile(r'(static\s+readonly\s+byte\[\]\s+' + re.escape(k) + r'\s*=\s*\{)([^}]*)(\};)')
    m = pat.search(pk); assert m, k
    old = bytes(int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]{2})', m.group(2)))
    assert old == bytes.fromhex(plug['code_arrays'][k]), k
    if old != v:
        pk = pk[:m.start(2)] + ' ' + hx(v) + ' ' + pk[m.end(2):]; n_arr += 1
SITE_RE = re.compile(r'^(\s*)new Site \{ Name = "(\w+)", Rva = 0x([0-9A-F]+), Back = 0x([0-9A-F]+),(?: Alt = 0x([0-9A-F]+),)? Orig = new byte\[\] \{ ([^}]*) \}, Code = (\w+), Len = (\d+) \},([^\n]*)$', re.M)
nsite = {s['name']: s for s in new_sites}
def site_sub(m):
    nm = m.group(2); s = nsite[nm]; assert int(m.group(3), 16) == plug['sites'][[x['name'] for x in plug['sites']].index(nm)]['rva']
    alt = ' Alt = 0x%X,' % s['alt'] if s['alt'] else ''
    com = m.group(9).strip()
    com = re.sub(r'\s*PORT2721:.*$', '', com)
    return '%snew Site { Name = "%s", Rva = 0x%X, Back = 0x%X,%s Orig = new byte[] { %s }, Code = %s, Len = %d }, %s // PORT2721: 27.2 Rva 0x%X' % (m.group(1), nm, s['rva'], s['back'], alt, hx(bytes.fromhex(s['orig_hex'])), s['code'], s['len'], com, int(m.group(3), 16))
pk, nsub = SITE_RE.subn(site_sub, pk); assert nsub == len(plug["sites"]), (nsub, len(plug["sites"]))
# SetAddrs: replace 'mb + 0x<old>' occurrences by the mapped values (unused cells keep their old value)
def sa_sub(m):
    old = int(m.group(1), 16); e = SETMAP.get(old); assert e, hex(old)
    return 'mb + 0x%X' % (e[0] if e[0] is not None else old)
seg_start = pk.index('static void SetAddrs()'); seg_end = pk.index('public static void ResetDefaults()')
seg = pk[seg_start:seg_end]
seg2, nsa = re.subn(r'mb \+ 0x([0-9A-F]+)', sa_sub, seg)
pk = pk[:seg_start] + seg2 + pk[seg_end:]
pk = pk.replace('// Code-cave patch kit (derived from the FM27Probe development build;', '// PORT2721: ported from the 27.2 build (fecf2355) to 27.2.1 (5a94c363) by port2721.py (sites, caves, SetAddrs); v9.3-pre1-2721.\n    // Code-cave patch kit (derived from the FM27Probe development build;', 1)
for f in os.listdir(args.old_src):
    p = os.path.join(args.old_src, f)
    if os.path.isfile(p) and f.endswith(('.cs', '.csproj')): shutil.copy(p, os.path.join(args.out_src, f))
open(os.path.join(args.out_src, 'PatchKit.cs'), 'w', encoding='utf-8', newline='\n').write(pk)
json.dump(changes, open(os.path.join(OUT, 'cave_changes.json'), 'w'), indent=1)
json.dump({hex(k): dict(new=hex(v[0]) if v[0] is not None else None, grade=v[1], note=v[2]) for k, v in SETMAP.items()}, open(os.path.join(OUT, 'set_addrs_map.json'), 'w'), indent=1)
print('arrays changed', n_arr, 'sites', nsub, 'set_addrs substitutions', nsa, 'leaf callee match', LEAF)
print('cave changes by kind', collections.Counter(c['kind'] for v in changes.values() for c in v))
print('cave change grades', collections.Counter(c.get('grade') for v in changes.values() for c in v))
