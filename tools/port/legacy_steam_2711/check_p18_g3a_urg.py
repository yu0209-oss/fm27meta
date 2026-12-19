import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_PATCHKIT', 'ST_DLL')
import re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ST_PATH = cfg.ST_DLL
st_pe = pefile.PE(ST_PATH, fast_load=True)
st_raw = open(ST_PATH, 'rb').read()
def read_rva(rva, n):
    for s in st_pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            o = s.PointerToRawData + (rva - s.VirtualAddress)
            return st_raw[o:o+n]
md = Cs(CS_ARCH_X86, CS_MODE_64)

print("=== 1. ST P18E before 0x47B8728 ===")
for ins in md.disasm(read_rva(0x47B86D0, 0x58), 0x47B86D0):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("=== 2. ST P18V before 0x478CAD1 & after 0x478CB09 ===")
for ins in md.disasm(read_rva(0x478CA60, 0x71), 0x478CA60):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("--- after 0x478CB09 ---")
for ins in md.disasm(read_rva(0x478CB09, 0x40), 0x478CB09):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("=== 3. Check G3ACode all [rsp+...] accesses ===")
with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()
m = re.search(r'static readonly byte\[\] G3ACode\s*=\s*\{([^}]*)\}', src)
bs = bytes(int(x.strip(), 16) for x in m.group(1).split(',') if x.strip())
for ins in md.disasm(bs[:-14], 0):
    if 'rsp' in ins.op_str:
        print(f"  G3A +0x{ins.address:03X}: {ins.mnemonic} {ins.op_str}")
print("=== 4. Check UrgExecCode vs CarrierCode cfg offsets ===")
for cname in ('CarrierCode', 'UrgExecCode'):
    m = re.search(rf'static readonly byte\[\] {cname}\s*=\s*\{{([^}}]*)\}}', src)
    b = bytes(int(x.strip(), 16) for x in m.group(1).split(',') if x.strip())
    offs = sorted(set(re.findall(r'0x[0-9a-f]+', '\n'.join(f"{x.mnemonic} {x.op_str}" for x in md.disasm(b, 0)))))
    print(f"  {cname}: {len(offs)} unique hex imms")
    if cname == 'CarrierCode': c_offs = set(offs)
    else: u_offs = set(offs)
print("  In UrgExecCode but NOT CarrierCode:", sorted(u_offs - c_offs))
