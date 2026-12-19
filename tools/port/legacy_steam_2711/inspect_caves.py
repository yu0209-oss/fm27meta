import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_PATCHKIT')
import re, capstone

src = open(cfg.GP_PATCHKIT, encoding='utf-8').read()
arrs = re.findall(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]+)\}', src)
print('Found', len(arrs), 'arrays:', [n for n,_ in arrs])

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
out = []
for name, body in arrs:
    b = bytes(int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+', body))
    out.append(f'=== {name} (len={len(b)}) ===')
    insns = list(md.disasm(b, 0))
    early_tgts = []
    for i in insns:
        if i.mnemonic.startswith('j'):
            try:
                tgt = int(i.op_str, 16)
                if tgt < 16 or tgt >= len(b) - 24:
                    early_tgts.append((i.address, i.mnemonic, tgt))
            except Exception:
                pass
    if early_tgts:
        out.append(f'  [BRANCHES near head/tail]: {[(hex(a),m,hex(tg)) for a,m,tg in early_tgts]}')
    if len(insns) <= 95:
        for i in insns:
            out.append(f'  +{i.address:03x} ({i.size:2d}): {i.mnemonic} {i.op_str}   [{i.bytes.hex()}]')
    else:
        out.append('  [HEAD 20]')
        for i in insns[:20]:
            out.append(f'  +{i.address:03x} ({i.size:2d}): {i.mnemonic} {i.op_str}   [{i.bytes.hex()}]')
        out.append('  [RSP/ABS/CONSTS]')
        for i in insns:
            if ('rsp' in i.op_str and '+' in i.op_str) or '0x42c80000' in i.op_str or '0x25b8' in i.op_str or '0x60a6' in i.op_str or '0x637d' in i.op_str or 'movabs' in i.mnemonic:
                out.append(f'  +{i.address:03x} ({i.size:2d}): {i.mnemonic} {i.op_str}   [{i.bytes.hex()}]')
        out.append('  [TAIL 25]')
        for i in insns[-25:]:
            out.append(f'  +{i.address:03x} ({i.size:2d}): {i.mnemonic} {i.op_str}   [{i.bytes.hex()}]')

open(cfg.work('cave_exact_dump.txt'), 'w', encoding='utf-8').write('\n'.join(out))
print('Wrote', len(out), 'lines')
