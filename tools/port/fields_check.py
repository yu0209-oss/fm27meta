"""fields_check.py - is a struct field offset the same in the old and the new build?  (use it BEFORE anything else for 0x154FC, 0x14EB0, 0x14A14: see docs/DETERMINISM.md)

For every offset it prints, from the census of all aligned instruction pairs of the paired functions (s3_census.py):
  same   = pairs (off, off)          the field is accessed at the same displacement in both builds
  shift  = pairs (off, off - delta)  only if --shift-delta is given
  other  = every other new displacement seen for this old displacement (a different move or an unrelated field with the same number)
and which caves of the spec read/write that displacement (so you know what breaks if it moved).
Reading: a field is 'same' when same > 0 and shift == 0 and other is empty. Zero counts everywhere = not seen in the census range (--max-disp of s3_census.py): look at it by hand.
usage: python fields_check.py --census s3_census.pkl --sites SPEC.json --offsets 0x154FC,0x14EB0,0x14A14 [--shift-delta 0x20]
(offsets default to the set above; add the player-struct offsets your caves use, e.g. 0x2CD, 0x288, 0x2108)
"""
import sys, json, pickle, collections, argparse
from capstone import *
from capstone.x86 import *
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--census', required=True); ap.add_argument('--sites', required=True)
ap.add_argument('--offsets', default='0x154FC,0x14EB0,0x14A14'); ap.add_argument('--shift-delta', type=lambda x: int(x, 0), default=0)
a = ap.parse_args()
cs = Cs(CS_ARCH_X86, CS_MODE_64); cs.detail = True
OLD = json.load(open(a.sites, encoding='utf-8')); census = pickle.load(open(a.census, 'rb'))
usage = collections.defaultdict(list)
for s in OLD['sites']:
    for i in cs.disasm(bytes.fromhex(OLD['code_arrays'][s['code']]), 0):
        for o in i.operands:
            if o.type == X86_OP_MEM and o.mem.base != X86_REG_RIP and o.mem.disp > 0: usage[o.mem.disp].append(s['name'])
            if o.type == X86_OP_IMM and o.imm > 0x100: usage[o.imm].append(s['name'] + '(imm)')
for tok in a.offsets.split(','):
    off = int(tok, 0)
    pairs = {k[1]: v for k, v in census.items() if k[0] == off}
    same = pairs.get(off, 0); shift = pairs.get(off - a.shift_delta, 0) if a.shift_delta else 0
    other = {hex(k): v for k, v in pairs.items() if k != off and not (a.shift_delta and k == off - a.shift_delta)}
    cav = sorted(set(usage.get(off, [])))
    verdict = 'SAME' if same > 0 and not shift and not other else ('SHIFTED' if shift and not same else ('CHECK BY HAND' if (same or shift or other) else 'NOT SEEN'))
    print('%-8s same %-6d shift %-6d other %-40s %-13s caves: %s' % (hex(off), same, shift, dict(sorted(other.items(), key=lambda x: -x[1])[:4]), verdict, ','.join(cav)[:120]))
