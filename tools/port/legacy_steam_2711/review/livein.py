from parse_pk import parse
import capstone
from capstone import x86
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
def canon(r):
    n=r
    m={'eax':'rax','ax':'rax','al':'rax','ah':'rax','ecx':'rcx','cx':'rcx','cl':'rcx','edx':'rdx','dx':'rdx','dl':'rdx','ebx':'rbx','bx':'rbx','bl':'rbx','esi':'rsi','si':'rsi','sil':'rsi','edi':'rdi','di':'rdi','dil':'rdi','ebp':'rbp','bp':'rbp','bpl':'rbp'}
    if n in m: return m[n]
    for k in range(8,16):
        if n.startswith(f'r{k}') : return f'r{k}'
    return n
def livein(b):
    ins=list(md.disasm(b,0)); written=set(); live=set()
    for i in ins:
        if i.mnemonic in ('push','pop','pushfq','popfq'): 
            # push reads reg (save) - ignore; pop writes
            if i.mnemonic=='pop':
                for op in i.operands:
                    pass
            continue
        r,w=i.regs_access()
        for x in r:
            nm=canon(i.reg_name(x))
            if nm in('rsp','rip','rflags','eflags','flags') or nm.startswith('flags'): continue
            if nm not in written: live.add(nm)
        for x in w:
            nm=canon(i.reg_name(x)); written.add(nm)
        # zero idioms
        if i.mnemonic in('xor','xorps','pxor') and len(set(i.op_str.replace(' ','').split(',')))==1:
            pass
    return live
if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser(description='registers a cave reads before writing it: old (g) vs new (n) PatchKit.cs'); ap.add_argument('--old-patchkit',required=True); ap.add_argument('--new-patchkit',required=True); A=ap.parse_args()
    S={}
    for k,p in [('g',A.old_patchkit),('n',A.new_patchkit)]:
        s,a=parse(p); S[k]={x['name']:x for x in s}
    for n in ['P3B','P3T','P12Q0','P12Q1','P12Q2','P12Q3','P18E','P18V','P18X','P18B0','P18B1','P23','RCT1','RCT2','GKV']:
        a=livein(S['g'][n]['codeb']); b=livein(S['n'][n]['codeb'])
        # remove cfg regs (movabs'ed) roughly: values equal anyway
        print(n,'g-n:',sorted(a-b),'n-g:',sorted(b-a))
    for n in ['DBL','SPD','GTH','GR1','GR2']:
        print(n,sorted(livein(S['n'][n]['codeb'])))
