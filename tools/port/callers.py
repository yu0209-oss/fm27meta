"""callers.py - direct E8 callers of a function and the 9 instructions before each call (what the callers pass in registers).
usage: python callers.py --dll game_plugin.dll --target 0x30770 [--lo 0x1000] [--hi 0x48CE000] [--show 12]
"""
import sys, struct, re, argparse
import pefile
from capstone import *
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--dll', required=True); ap.add_argument('--target', type=lambda x: int(x, 0), required=True)
ap.add_argument('--lo', type=lambda x: int(x, 0), default=0x1000); ap.add_argument('--hi', type=lambda x: int(x, 0), default=0x48CE000); ap.add_argument('--show', type=int, default=12)
a = ap.parse_args()
cs = Cs(CS_ARCH_X86, CS_MODE_64); cs.detail = True
pe = pefile.PE(a.dll, fast_load=True); img = pe.get_memory_mapped_image()
data = bytes(img[a.lo:a.hi]); out = []
for m in re.finditer(b'\xE8', data):
    o = m.start()
    if o + 5 > len(data): continue
    rel = struct.unpack_from('<i', data, o + 1)[0]
    if a.lo + o + 5 + rel == a.target: out.append(a.lo + o)
print(len(out), 'callers', [hex(c) for c in out])
for c in out[:a.show]:
    st = max(0, c - 60)
    ins = [i for i in cs.disasm(bytes(img[st:c + 5]), st)]
    print('  call at %x' % c)
    for i in ins[-9:]: print('     %x: %s %s' % (i.address, i.mnemonic, i.op_str))
