import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'ST_DLL')
import re, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL
gp_pe = pefile.PE(GP_PATH, fast_load=True)
st_pe = pefile.PE(ST_PATH, fast_load=True)
gp_raw = open(GP_PATH, 'rb').read()
st_raw = open(ST_PATH, 'rb').read()

def read_rva(pe, raw, rva, n):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            o = s.PointerToRawData + (rva - s.VirtualAddress)
            return raw[o:o+n]
    raise ValueError(hex(rva))

md = Cs(CS_ARCH_X86, CS_MODE_64)

# 1. Verify ALL RIP-relative float/table constants match between GP and Steam!
pairs = [
    ("ST1",   0x43938F0, 0x47F98BE, 4),
    ("P18B0", 0x0007B7D, 0x000925A, 4),
    ("P18B1", 0x433F2F2, 0x4779C9A, 4),
    ("P6D",   0x431E445, 0x47562C4, 4),
    ("GK7F",  0x45CEDFF, 0x498B336, 4),
    ("PY1",   0x0163711, 0x01A9800, 4),
    ("PY2",   0x0163DDE, 0x01A9C5C, 8), # 2 floats table {-0.25, +0.25}
    ("SMC",   0x00063BC, 0x0007A16, 4),
    ("GKV",   0x43458A3, 0x4780341, 4),
    ("AL1_1", 0x44FD2C7, 0x48C82E1, 4),
    ("AL1_2", 0x44FD2CF, 0x48C82E9, 4),
    ("G3A",   0x44DD422, 0x4820C9F, 4),
]
print("=== RIP-RELATIVE CONSTANT CHECK (GP vs STEAM) ===")
for name, gp_a, st_a, sz in pairs:
    gi = next(md.disasm(read_rva(gp_pe, gp_raw, gp_a, 16), gp_a))
    si = next(md.disasm(read_rva(st_pe, st_raw, st_a, 16), st_a))
    # extract rip disp
    gd = int(re.search(r'rip ([+-] 0x[0-9a-f]+)', gi.op_str).group(1).replace(' ', ''), 16)
    sd = int(re.search(r'rip ([+-] 0x[0-9a-f]+)', si.op_str).group(1).replace(' ', ''), 16)
    gt = gi.address + gi.size + gd
    st = si.address + si.size + sd
    gb = read_rva(gp_pe, gp_raw, gt, sz)
    sb = read_rva(st_pe, st_raw, st, sz)
    vals = struct.unpack(f'<{sz//4}f', gb)
    ok = (gb == sb)
    print(f"  {name:6s}: GP=0x{gt:07X} ST=0x{st:07X} val={vals} match={ok}")
    assert ok, f"MISMATCH on {name}: GP={gb.hex()} ST={sb.hex()}"

# 2. Check FW1..FW12 differences
with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()
print("\n=== FW1..FW12 summary ===")
for k in range(1, 13):
    m = re.search(rf'static readonly byte\[\] FW{k}Code\s*=\s*\{{([^}}]*)\}}', src)
    bs = bytes(int(x.strip(), 16) for x in m.group(1).split(',') if x.strip())
    insns = list(md.disasm(bs, 0))
    has_dec = any('0x7f7c' in x.op_str for x in insns)
    tail = [f"{x.mnemonic} {x.op_str}" for x in insns if x.address >= len(bs)-26 and x.mnemonic != 'jmp']
    print(f"  FW{k:<2d} ({len(bs):3d}B) has_dec={has_dec} first={insns[0].mnemonic} {insns[0].op_str:28s} | tail={tail[:4]}")
