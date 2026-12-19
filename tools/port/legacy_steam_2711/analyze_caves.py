import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_PATCHKIT')
import re, json, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM

with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()

code_arrays = {}
for m in re.finditer(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]*)\}', src):
    code_arrays[m.group(1)] = bytes(int(x.strip(), 16) for x in m.group(2).split(',') if x.strip())

with open(cfg.work('master_80.json')) as f:
    master = json.load(f)

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

GPR_CANON = {}
for base, alts in [
    ('rax', ['rax','eax','ax','al','ah']),
    ('rbx', ['rbx','ebx','bx','bl','bh']),
    ('rcx', ['rcx','ecx','cx','cl','ch']),
    ('rdx', ['rdx','edx','dx','dl','dh']),
    ('rsi', ['rsi','esi','si','sil']),
    ('rdi', ['rdi','edi','di','dil']),
    ('rbp', ['rbp','ebp','bp','bpl']),
    ('rsp', ['rsp','esp','sp','spl']),
    ('r8',  ['r8','r8d','r8w','r8b']),
    ('r9',  ['r9','r9d','r9w','r9b']),
    ('r10', ['r10','r10d','r10w','r10b']),
    ('r11', ['r11','r11d','r11w','r11b']),
    ('r12', ['r12','r12d','r12w','r12b']),
    ('r13', ['r13','r13d','r13w','r13b']),
    ('r14', ['r14','r14d','r14w','r14b']),
    ('r15', ['r15','r15d','r15w','r15b']),
]:
    for a in alts:
        GPR_CANON[a] = base
for i in range(16):
    GPR_CANON[f'xmm{i}'] = f'xmm{i}'

def canon(rname):
    return GPR_CANON.get(rname, rname)

def analyze_code(name, bs):
    # Find placeholders
    ph = {}
    for label, val in [('CFG', 0x1111111111111111), ('ALT', 0x2222222222222222), ('BACK', 0x3333333333333333),
                       ('MBGET', 0x4444444444444444), ('MBFINDQ', 0x5555555555555555), ('RPM', 0x6666666666666666)]:
        offs = []
        p = struct.pack('<Q', val)
        idx = 0
        while True:
            i = bs.find(p, idx)
            if i < 0: break
            offs.append(i)
            idx = i + 8
        if offs:
            ph[label] = offs

    # Disassemble linearly, skipping 8-byte data slots right after jmp/call [rip] or jmp $+8
    insns = []
    pos = 0
    skip_ranges = set()
    for offs in ph.values():
        for o in offs:
            # if preceded by ff 25 00 00 00 00 or ff 15 02 00 00 00 eb 08, skip data bytes
            if o >= 6 and bs[o-6:o] == b'\xff\x25\x00\x00\x00\x00':
                for k in range(o, o+8): skip_ranges.add(k)
            elif o >= 8 and bs[o-8:o] == b'\xff\x15\x02\x00\x00\x00\xeb\x08':
                for k in range(o, o+8): skip_ranges.add(k)
            elif o >= 2 and bs[o-2:o] == b'\xeb\x08':
                for k in range(o, o+8): skip_ranges.add(k)

    # Disassemble segments outside skip_ranges
    i = 0
    while i < len(bs):
        if i in skip_ranges:
            i += 1
            continue
        j = i
        while j < len(bs) and j not in skip_ranges:
            j += 1
        for ins in md.disasm(bs[i:j], i):
            insns.append(ins)
        i = j

    # Track saved regs at prologue, stack delta, host [rsp+off] reads/writes, and regs read/written
    # Simple linear approximation (flag any dynamic stack adjustments)
    pushed = set()
    popped = set()
    saved_xmm = set()
    rsp_accesses = []
    rip_accesses = []
    reads = set()
    writes = set()
    written_so_far = set()
    reads_before_write = set()
    has_pushfq = False
    cfg_reg = None

    # Track push/sub at entry
    sp_delta = 0
    in_prologue = True
    for ins in insns:
        mn = ins.mnemonic
        if mn == 'pushfq': has_pushfq = True
        if in_prologue:
            if mn == 'push' and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG:
                r = canon(ins.reg_name(ins.operands[0].reg))
                pushed.add(r)
                sp_delta += 8
                continue
            elif mn == 'pushfq':
                sp_delta += 8
                continue
            elif mn == 'sub' and ins.op_str.startswith('rsp, '):
                sp_delta += ins.operands[1].imm
                continue
            elif mn in ('movdqu', 'movups', 'movaps', 'movdqa') and ins.operands[0].type == X86_OP_MEM and ins.reg_name(ins.operands[0].mem.base) == 'rsp' and ins.operands[1].type == X86_OP_REG:
                r = canon(ins.reg_name(ins.operands[1].reg))
                saved_xmm.add(r)
                continue
            else:
                in_prologue = False

        if mn == 'pop' and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG:
            popped.add(canon(ins.reg_name(ins.operands[0].reg)))

        # Check operands for rsp/rip memory access
        for op in ins.operands:
            if op.type == X86_OP_MEM:
                bname = ins.reg_name(op.mem.base) if op.mem.base else ''
                if bname == 'rsp':
                    disp = op.mem.disp
                    if disp >= sp_delta:
                        rsp_accesses.append((ins.address, disp, disp - sp_delta, f"{mn} {ins.op_str}"))
                elif bname == 'rip' and mn not in ('jmp', 'call'):
                    rip_accesses.append((ins.address, f"{mn} {ins.op_str}"))

        # Track reg reads/writes
        r_read, r_write = ins.regs_access()
        for r in r_read:
            rn = canon(ins.reg_name(r))
            if rn in ('rsp', 'rip', 'rflags', 'eflags'): continue
            if mn == 'xor' or mn == 'xorps' or mn == 'pxor':
                # self-xor doesn't read old value
                if len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG and ins.operands[1].type == X86_OP_REG and ins.operands[0].reg == ins.operands[1].reg:
                    continue
            reads.add(rn)
            if rn not in written_so_far:
                reads_before_write.add(rn)
        for r in r_write:
            rn = canon(ins.reg_name(r))
            if rn in ('rsp', 'rip', 'rflags', 'eflags'): continue
            writes.add(rn)
            written_so_far.add(rn)

    unrestored_writes = sorted((writes - pushed - saved_xmm) | (writes - popped - saved_xmm))
    # wait: only regs written that are NOT in pushed/saved_xmm
    live_out = sorted(writes - pushed - saved_xmm)
    live_in = sorted(reads_before_write)

    return {
        'len': len(bs),
        'ph': list(ph.keys()),
        'sp_delta': sp_delta,
        'pushfq': has_pushfq,
        'pushed': sorted(pushed),
        'saved_xmm': sorted(saved_xmm),
        'live_in': live_in,
        'live_out': live_out,
        'host_rsp': rsp_accesses,
        'rip_mem': rip_accesses,
    }

seen = set()
report = {}
for s in master:
    cn = s['code']
    if cn in seen: continue
    seen.add(cn)
    info = analyze_code(cn, code_arrays[cn])
    report[cn] = info
    rsp_s = ', '.join(f"host+0x{x[2]:X}" for x in info['host_rsp'][:6])
    if len(info['host_rsp']) > 6: rsp_s += f" (+{len(info['host_rsp'])-6})"
    print(f"{cn:18s} ({info['len']:4d}B) ph={','.join(info['ph']):14s} fq={'Y' if info['pushfq'] else 'N'} "
          f"in={','.join(info['live_in']):28s} out={','.join(info['live_out']):18s} rsp=[{rsp_s}]")

with open(cfg.work('cave_manifest.json'), 'w') as f:
    json.dump(report, f, indent=2)
