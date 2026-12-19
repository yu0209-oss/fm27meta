import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('ST_DLL')
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ST_PATH = cfg.ST_DLL
st_pe = pefile.PE(ST_PATH, fast_load=True)
st_raw = open(ST_PATH, 'rb').read()
def rva_to_off(pe, rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
def read_rva(rva, n):
    o = rva_to_off(st_pe, rva); return st_raw[o:o+n]
md = Cs(CS_ARCH_X86, CS_MODE_64)

print("=== 1. ST P18E (0x47B847A..0x47B8728) rcx writes ===")
for ins in md.disasm(read_rva(0x47B847A, 0x47B8728-0x47B847A), 0x47B847A):
    if any(r in ins.op_str for r in ('rcx', 'ecx', 'cx', 'cl')):
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
print("  ...and 0x47B875F..0x47B8820 looking for mp:")
for ins in md.disasm(read_rva(0x47B875F, 0xC0), 0x47B875F):
    if any(k in ins.op_str for k in ('0x280]', '0x288]', '0x21', '0x22', '0x1e', 'rcx')):
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 2. ST P18V (0x478C9A0..0x478CB80) rdi / mp ===")
for ins in md.disasm(read_rva(0x478C900, 0x280), 0x478C900):
    if any(k in ins.op_str for k in ('rdi', '0x280]', '0x288]', '0x21', '0x22', '0x1e', '0x493]', '0x49e]', '0x4b3]')):
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 3. ST P6S1 (0x475447F..0x47544E0) r13 (cand) ===")
for ins in md.disasm(read_rva(0x475447F, 0x60), 0x475447F):
    print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")

print("\n=== 4. ST SMV (0x496F910..0x496FE80) [rsp+0xb0] uses ===")
for ins in md.disasm(read_rva(0x496F910, 0x496FE80-0x496F910), 0x496F910):
    if 'rsp + 0xb0]' in ins.op_str:
        print(f"  0x{ins.address:07X}: {ins.mnemonic} {ins.op_str}")
