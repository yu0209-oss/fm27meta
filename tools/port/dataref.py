"""dataref.py - find the code that references a data address by rip-relative operands (byte scan of the code sections, then capstone confirmation).
Use it to find who loads a vtable / global of the old dll (e.g. the constructor that stores the vtable pointer), then look for the same constructor in the new dll.
usage: python dataref.py --dll game_plugin.dll --target 0x4BE6988 [--limit 40]
"""
import sys, re, struct, argparse
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L
from capstone import Cs, CS_ARCH_X86, CS_MODE_64


def rip_refs(img, target_lo, target_hi):
    """rip-relative operands hitting [target_lo, target_hi): modrm mod=00 rm=101 forms; the instruction end is unknown (immediate may follow), so try tails 0..4"""
    out = []
    for va, end, raw, ch, vs in img.secs:
        if not (ch & 0x20000000): continue
        buf = bytes(img.buf[raw:raw + (end - va)])
        for m in re.finditer(rb'[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', buf):
            p = m.start()
            if p + 5 > len(buf): continue
            disp = struct.unpack_from('<i', buf, p + 1)[0]
            for tail in range(0, 5):
                tgt = va + p + 5 + tail + disp
                if target_lo <= tgt < target_hi: out.append((va + p, tail, tgt))
    return out


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dll', required=True); ap.add_argument('--target', type=lambda x: int(x, 0), required=True); ap.add_argument('--limit', type=int, default=40)
    a = ap.parse_args()
    img = L.Img(a.dll); cs = Cs(CS_ARCH_X86, CS_MODE_64)
    refs = rip_refs(img, a.target, a.target + 1)
    print(len(refs), 'candidate references')
    for p, tail, tgt in refs[:a.limit]:
        for back in range(1, 8):
            st = p - back
            ins = list(cs.disasm(bytes(img.read(st, 15)), st))
            if ins and ins[0].address == st and ins[0].size == back + 5 + tail:
                print(hex(st), ins[0].mnemonic, ins[0].op_str, 'func', img.find_func(st)); break
