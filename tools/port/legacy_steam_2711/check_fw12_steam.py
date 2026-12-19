import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('ST_DLL')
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

fw_rvas = [
    ("FW1",  0x47B97BF), ("FW2",  0x0007CE2), ("FW3",  0x472CFC9), ("FW4",  0x473E11A),
    ("FW5",  0x47402C0), ("FW6",  0x47420CC), ("FW7",  0x474D0CB), ("FW8",  0x4750B2B),
    ("FW9",  0x47529A9), ("FW10", 0x475608D), ("FW11", 0x476CE7F), ("FW12", 0x47A3F1A),
]
for nm, rva in fw_rvas:
    print(f"=== {nm} @ 0x{rva:07X} ===")
    for back in (0x38, 0x30, 0x28):
        insns = list(md.disasm(read_rva(rva-back, back+20), rva-back))
        if any(x.address == rva for x in insns):
            for x in insns:
                if x.address >= rva - 0x28 and x.address <= rva + 10:
                    mark = '>>>' if x.address == rva else '   '
                    print(f"{mark} 0x{x.address:07X}: {x.bytes.hex():18s} {x.mnemonic} {x.op_str}")
            break
