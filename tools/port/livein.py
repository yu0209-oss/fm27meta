"""livein.py - registers a cave reads before writing it (its inputs) and which of them the stolen instructions already read.
usage: python livein.py SPEC.json OUT_cave_inputs.json
"""
import sys, json, collections
from capstone import *
from capstone.x86 import *
cs = Cs(CS_ARCH_X86, CS_MODE_64); cs.detail = True
OLD = json.load(open(sys.argv[1], encoding='utf-8')) if __name__ == '__main__' else {'sites': [], 'code_arrays': {}}
FAM = {}
names = {'rax': ('rax', 'eax', 'ax', 'al', 'ah'), 'rcx': ('rcx', 'ecx', 'cx', 'cl', 'ch'), 'rdx': ('rdx', 'edx', 'dx', 'dl', 'dh'), 'rbx': ('rbx', 'ebx', 'bx', 'bl', 'bh'), 'rsi': ('rsi', 'esi', 'si', 'sil'), 'rdi': ('rdi', 'edi', 'di', 'dil'), 'rbp': ('rbp', 'ebp', 'bp', 'bpl'), 'rsp': ('rsp', 'esp', 'sp', 'spl')}
for i in range(8, 16): names['r%d' % i] = ('r%d' % i, 'r%dd' % i, 'r%dw' % i, 'r%db' % i)
for k, v in names.items():
    for n in v: FAM[n] = k
def fam(i, r): 
    n = i.reg_name(r); return FAM.get(n)
def inputs(code, stolen_regs_ok=()):
    ins = list(cs.disasm(code, 0)); by = {i.address: i for i in ins}
    # forward dataflow: state = frozenset of registers "defined" (written / loaded) on entry-path; inputs = reads of not-yet-defined regs
    seen = {}; inputs = collections.defaultdict(list); work = [(0, frozenset())]
    while work:
        a, d = work.pop()
        if a not in by: continue
        if (a, d) in seen: continue
        seen[(a, d)] = 1; i = by[a]
        try: rd, wr = i.regs_access()
        except CsError: rd, wr = [], []
        reads = {fam(i, r) for r in rd} - {None}; writes = {fam(i, r) for r in wr} - {None}
        if i.mnemonic == 'push': reads = {r for r in reads if r == 'rsp'}
        if i.mnemonic in ('pop',): writes |= {fam(i, i.operands[0].reg)} if i.operands[0].type == X86_OP_REG else set()
        if i.mnemonic in ('pushfq', 'popfq'): pass
        # xor r,r / sub r,r idiom
        if i.mnemonic in ('xor', 'sub') and len(i.operands) == 2 and i.operands[0].type == X86_OP_REG and i.operands[1].type == X86_OP_REG and i.operands[0].reg == i.operands[1].reg: reads = set()
        for r in reads - set(d) - {'rsp'}: inputs[r].append(a)
        nd = frozenset(set(d) | writes)
        if i.mnemonic in ('ret',) or (i.mnemonic == 'jmp' and i.operands[0].type != X86_OP_IMM): continue
        if i.mnemonic == 'jmp': work.append((i.operands[0].imm, nd)); continue
        if i.mnemonic[0] == 'j' and i.operands[0].type == X86_OP_IMM: work.append((i.operands[0].imm, nd))
        if i.mnemonic == 'call': 
            work.append((a + i.size, nd | {'rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'})); 
            if i.operands[0].type == X86_OP_IMM: pass
            continue
        work.append((a + i.size, nd))
    return inputs
if __name__ == '__main__':
    out = {}
    for s in OLD['sites']:
        c = bytes.fromhex(OLD['code_arrays'][s['code']])
        end = c.find(b'\x33' * 8); 
        inp = inputs(c)
        stol = set()
        for i in cs.disasm(bytes.fromhex(s['orig_hex']), 0):
            try: rd, wr = i.regs_access()
            except CsError: rd = []
            stol |= {fam(i, r) for r in rd} - {None}
        out[s['name']] = dict(inputs=sorted(inp), non_stolen=sorted(set(inp) - stol), stolen_reads=sorted(stol))
    json.dump(out, open(sys.argv[2], 'w'), indent=0)
    c = collections.Counter(len(v['non_stolen']) for v in out.values()); print(c)
    for k, v in out.items():
        if v['non_stolen']: print(k, v['non_stolen'], '| stolen reads', v['stolen_reads'])
