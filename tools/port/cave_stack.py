"""cave_stack.py - caves that touch the engine stack frame (rsp-relative operands below the cave own pushes): their frame offsets must be re-checked.
usage: python cave_stack.py SPEC.json"""
import sys, json, re, collections
import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RSP, X86_OP_REG
d=json.load(open(sys.argv[1],encoding='utf-8'))
cd=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); cd.detail=True
sites_of=collections.defaultdict(list)
for s in d['sites']: sites_of[s['code']].append(s['name'])
res={}
for name,hx in d['code_arrays'].items():
    code=bytes.fromhex(hx); delta=0; hits=[]; unk=False
    for i in cd.disasm(code,0):
        m=i.mnemonic; ops=i.operands
        # memory operands first (use current delta)
        for op in ops:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RSP:
                eng=op.mem.disp-delta
                hits.append((hex(i.address), i.mnemonic+' '+i.op_str, 'eng_off=%#x'%eng if eng>=0 else 'own(%d)'%eng))
        if m=='push': delta+=8
        elif m=='pop': delta-=8
        elif m=='sub' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_RSP: delta+=ops[1].imm
        elif m=='add' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_RSP: delta-=ops[1].imm
        elif m=='lea' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_RSP:
            if ops[1].mem.base==X86_REG_RSP: delta-=ops[1].mem.disp
            else: unk=True
        elif ops and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_RSP and m in('mov',): unk=True
    eng=[h for h in hits if h[2].startswith('eng_off')]
    if eng or unk: res[name]=dict(sites=sites_of.get(name),eng=eng,unk=unk)
for k,v in res.items(): print(k,v['sites'],v['unk'],v['eng'])
print(len(res),'caves touch engine stack frame')
