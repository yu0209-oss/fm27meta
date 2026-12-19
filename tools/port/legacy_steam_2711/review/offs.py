from parse_pk import parse
import capstone,re
from capstone.x86 import X86_OP_MEM,X86_REG_RIP,X86_REG_RSP
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
def offsets(b):
    cfg=set()
    ins=list(md.disasm(b,0))
    for i in ins:
        if i.mnemonic=='movabs' and '0x1111111111111111' in i.op_str:
            cfg.add(i.op_str.split(',')[0].strip())
    out=set()
    for i in ins:
        for op in i.operands:
            if op.type==X86_OP_MEM:
                bn=i.reg_name(op.mem.base) if op.mem.base else None
                if bn in (None,'rip','rsp'): continue
                if bn in cfg or (bn and any(bn==c for c in cfg)): continue
                out.add((bn,op.mem.disp))
    return out
def offs_only(b): return {d for _,d in offsets(b)}
if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser(description='struct offsets the new caves use that the old GP (g) / old Steam (st) caves did not'); ap.add_argument('--gp-old-patchkit',required=True); ap.add_argument('--gp-new-patchkit',required=True); ap.add_argument('--steam-old-patchkit',required=True); A=ap.parse_args()
    S={}
    for k,p in [('g',A.gp_old_patchkit),('n',A.gp_new_patchkit),('st',A.steam_old_patchkit)]:
        s,a=parse(p); S[k]={x['name']:x for x in s}
    steam_union=set()
    for n,x in S['st'].items(): steam_union|=offs_only(x['codeb'])
    gp_union=set()
    for n,x in S['g'].items(): gp_union|=offs_only(x['codeb'])
    print('steam union',len(steam_union),'gp1129g union',len(gp_union))
    ch=['P3B','P3T','P12Q0','P12Q1','P12Q2','P12Q3','P18E','P18V','P18X','P18B0','P18B1','P23','RCT1','RCT2','GKV','DBL','SPD','GTH','GR1','GR2']
    for n in ch:
        o=offsets(S['n'][n]['codeb'])
        new=sorted({(b,hex(d)) for b,d in o if d not in steam_union})
        new_gp=sorted({(b,hex(d)) for b,d in o if d not in gp_union})
        print(n,'not in steam1129f-union:',new,'| not in gp1129g-union:',new_gp)
