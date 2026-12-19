"""caveinfo.py - per cave: cfg-block cells it touches and engine (non-cfg) memory displacements it reads/writes.
usage: python caveinfo.py SPEC.json OUT.json"""
import sys, json, re, collections
import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_OP_REG
d=json.load(open(sys.argv[1],encoding='utf-8'))
cd=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); cd.detail=True
sites_of=collections.defaultdict(list)
for s in d['sites']: sites_of[s['code']].append(s['name'])
out={}
for name,hx in d['code_arrays'].items():
    code=bytes.fromhex(hx)
    cfg={}   # reg -> accumulated offset (cfg pointer regs)
    cfgrefs=set(); eng=collections.Counter(); engi=[]
    for i in cd.disasm(code,0):
        ops=i.op_str.split(',')
        if i.mnemonic=='movabs' and i.op_str.endswith('0x1111111111111111'):
            cfg[ops[0].strip()]=0; continue
        if i.mnemonic=='add' and ops[0].strip() in cfg and re.match(r'\s*0x[0-9a-f]+$',ops[1]): cfg[ops[0].strip()]+=int(ops[1],16); continue
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base not in (0,X86_REG_RIP):
                r=i.reg_name(op.mem.base)
                if r in cfg:
                    cfgrefs.add(cfg[r]+op.mem.disp)
                elif r!='rsp' and r!='rbp' or (r=='rbp'):
                    eng[(r,op.mem.disp)]+=1; engi.append((hex(i.address),i.mnemonic+' '+i.op_str))
        # register clobber -> drop from cfg
        if i.operands and i.operands[0].type==X86_OP_REG and i.mnemonic in ('mov','xor','pop','lea','movzx','movsxd','movsx'):
            r=i.reg_name(i.operands[0].reg)
            if r in cfg: del cfg[r]
    out[name]=dict(sites=sites_of.get(name,['helper']),cfg=sorted(cfgrefs),eng=[(r,hex(dd),n) for (r,dd),n in sorted(eng.items(),key=lambda x:(x[0][1],x[0][0]))],engi=engi)
json.dump(out,open(sys.argv[2],'w'),indent=0)
# union of engine disps
U=collections.defaultdict(set)
for n,o in out.items():
    for r,dd,c in o['eng']: U[int(dd,16)].add(n)
print(len(U),'distinct non-cfg disps in',len(out),'caves')
