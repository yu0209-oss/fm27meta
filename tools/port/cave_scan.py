"""cave_scan.py - per cave: rip-relative operands, non-placeholder movabs and branches leaving the cave (these need a remap when the code layout changes).
usage: python cave_scan.py SPEC.json"""
import sys, json, re, collections
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
d=json.load(open(sys.argv[1],encoding='utf-8'))
cd=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); cd.detail=True
PH={0x1111111111111111,0x3333333333333333,0x2222222222222222,0x4444444444444444,0x5555555555555555,0x6666666666666666}
use=collections.defaultdict(list)
for s in d['sites']: use[s['code']].append(s['name'])
for h in d['helpers_order']: use[h].append('helper')
print(len(d['code_arrays']), 'arrays; sites', len(d['sites']))
for name,hx in d['code_arrays'].items():
    code=bytes.fromhex(hx); n=len(code)
    items=[]
    for i in cd.disasm(code,0):
        if i.mnemonic=='movabs':
            v=int(i.op_str.split(',')[1],16)
            if v not in PH: items.append(('movabs-nonph',hex(i.address),i.op_str))
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                items.append(('rip',hex(i.address),i.mnemonic+' '+i.op_str))
        if i.mnemonic in ('call','jmp') or i.mnemonic.startswith('j'):
            op=i.operands[0] if i.operands else None
            if op is not None and op.type==X86_OP_IMM:
                t=op.imm
                if not (0<=t<n): items.append(('branch-out',hex(i.address),i.mnemonic+' '+i.op_str))
    if items: print(name, use.get(name), items)
