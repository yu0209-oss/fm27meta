import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_PATCHKIT')
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()
code_arrays = {}
for m in re.finditer(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]*)\}', src):
    code_arrays[m.group(1)] = bytes(int(x.strip(), 16) for x in m.group(2).split(',') if x.strip())

md = Cs(CS_ARCH_X86, CS_MODE_64)

def dis_short(name):
    bs = code_arrays[name]
    print(f"\n=== {name} ({len(bs)} B) ===")
    for ins in md.disasm(bs, 0):
        print(f"  +0x{ins.address:03X}: {ins.bytes.hex():20s} {ins.mnemonic} {ins.op_str}")
        if ins.mnemonic == 'jmp' and 'rip' in ins.op_str:
            break

for n in ['ST1Code', 'ST4Code', 'TopSpeedCode', 'FW1Code', 'FW2Code', 'FW6Code', 'GK7FCode', 'PkrCode', 'RecvCode', 'GKVCode']:
    dis_short(n)
