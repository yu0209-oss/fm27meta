import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'ST_DLL')
import re, struct, json, bisect, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL
PK_PATH = cfg.GP_PATCHKIT

gp_pe = pefile.PE(GP_PATH, fast_load=True)
st_pe = pefile.PE(ST_PATH, fast_load=True)
gp_buf = open(GP_PATH, 'rb').read()
st_buf = open(ST_PATH, 'rb').read()

gp_sec0, st_sec0 = gp_pe.sections[0], st_pe.sections[0]
gp_code = gp_buf[gp_sec0.PointerToRawData : gp_sec0.PointerToRawData + gp_sec0.SizeOfRawData]
st_code = st_buf[st_sec0.PointerToRawData : st_sec0.PointerToRawData + st_sec0.SizeOfRawData]
GP_VA0, ST_VA0 = gp_sec0.VirtualAddress, st_sec0.VirtualAddress

def load_pdata(pe, buf):
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    for s in pe.sections:
        if s.VirtualAddress <= dd.VirtualAddress < s.VirtualAddress + s.SizeOfRawData:
            off = s.PointerToRawData + (dd.VirtualAddress - s.VirtualAddress)
            raw = buf[off : off + dd.Size]
            funcs = []
            for i in range(0, len(raw) - 11, 12):
                b, e, _ = struct.unpack_from('<III', raw, i)
                if b == 0 and e == 0: break
                funcs.append((b, e))
            funcs.sort()
            return funcs
    return []

gp_funcs = load_pdata(gp_pe, gp_buf)
st_funcs = load_pdata(st_pe, st_buf)

def find_func(funcs, rva):
    idx = bisect.bisect_right(funcs, (rva, 0xFFFFFFFF)) - 1
    if idx >= 0 and funcs[idx][0] <= rva < funcs[idx][1]:
        return funcs[idx]
    return None

def rva_to_off(pe, rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def read_f32(pe, buf, rva):
    off = rva_to_off(pe, rva)
    if off is not None and off + 4 <= len(buf):
        return struct.unpack_from('<f', buf, off)[0]
    return None

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def find_fn_by_search(gp_fn, hint_rvas=None, extra_needles=None):
    """Find Steam function matching gp_fn using unique 4-byte/8-byte constants or nearby Steam RVAs."""
    fb, fe = gp_fn
    fbytes = gp_code[fb - GP_VA0 : fe - GP_VA0]
    insns = list(md.disasm(fbytes, fb))
    # Collect distinctive disp32/imm32 and also 3-byte opcode+disp sequences
    cands = {}
    needles = set()
    for i in insns:
        if i.disp_offset and i.disp_size == 4:
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base not in (X86_REG_RIP, X86_REG_RSP, 0):
                    d = op.mem.disp
                    if 0x80 <= d <= 0x40000:
                        needles.add(struct.pack('<i', d))
        if i.imm_offset and i.imm_size == 4 and not i.mnemonic.startswith('j') and i.mnemonic != 'call':
            v = i.operands[-1].imm & 0xFFFFFFFF
            if v >= 0x40 and v not in (0xFFFFFFFF, 0x80000000):
                needles.add(struct.pack('<I', v))
    if extra_needles:
        for n in extra_needles:
            needles.add(n)

    # Search around expected Steam RVA window first! Notice:
    # Low RVAs (<0x200000): Steam is GP + ~0x0..+0x50000 (or GP - 0x40000 .. +0x60000)
    # High RVAs (>=0x3E00000): Steam is GP + ~0x380000..+0x4D0000
    if fb < 0x300000:
        win_lo, win_hi = 0, min(len(st_code), 0x350000)
    else:
        win_lo = max(0, (fb - ST_VA0) + 0x200000)
        win_hi = min(len(st_code), (fb - ST_VA0) + 0x600000)
    if hint_rvas:
        for hr in hint_rvas:
            sfn = find_func(st_funcs, hr)
            if sfn:
                cands[sfn] = cands.get(sfn, 0) + 100.0

    # Fast search within window
    sub = st_code[win_lo:win_hi]
    for nd in needles:
        hits = []
        pos = 0
        while len(hits) < 250:
            idx = sub.find(nd, pos)
            if idx == -1: break
            hits.append(win_lo + idx)
            pos = idx + 1
        if 0 < len(hits) < 250:
            w = 1.0 / len(hits)
            seen = set()
            for h in hits:
                sfn = find_func(st_funcs, ST_VA0 + h)
                if sfn and sfn not in seen:
                    seen.add(sfn)
                    cands[sfn] = cands.get(sfn, 0.0) + w
    ranked = []
    fsize = fe - fb
    for sfn, sc in cands.items():
        ssize = sfn[1] - sfn[0]
        sr = min(fsize, ssize) / max(fsize, ssize)
        ranked.append((sc * (0.4 + 0.6 * sr), sc, sr, sfn))
    ranked.sort(reverse=True)
    return ranked[:5]

# Inspect the 12 functions that had MISS or wrong match in check_all_81!
targets = [
    ('SMB/SMC',   0x000060D0, None, [b'\x66\x83\xf8\x5b', b'\x5b\x00']),
    ('V1R1/RCT1', 0x042D6650, [0x04706CC2], None),
    ('P23',       0x043B1FC0, [0x047F37B3], None),
    ('P11R',      0x04446110, None, None),
    ('P12Q0',     0x04495F50, None, None),
    ('G3A',       0x044DCDD0, None, None),
    ('FW12',      0x04364AD0, None, None),
    ('SHA_Alt',   0x001780E0, None, None),
    ('Set_336E8', 0x000336E8, None, None),
    ('P18X',      0x00006760, [0x00007E60], None),
    ('PD1/PD2',   0x00162A60, [0x001A87E0], None),
    ('SA/BZ/SC',  0x0000B020, [0x0000F340], None),
    ('P2L',       0x043361F0, [0x04769EB0], None),
    ('URGA/SHA',  0x043A1710, [0x047E44C0], None),
    ('P18V/P4R',  0x0434FEF0, [0x0478A780], None),
]

for label, rva, hints, extra in targets:
    gfn = find_func(gp_funcs, rva)
    res = find_fn_by_search(gfn, hints, extra)
    top3 = [(f"0x{x[3][0]:08X}..0x{x[3][1]:08X}(sz=0x{x[3][1]-x[3][0]:X})", round(x[0], 2), round(x[2], 2)) for x in res[:3]]
    print(f"{label:10s} GP=0x{gfn[0]:08X}(sz=0x{gfn[1]-gfn[0]:X}) -> {top3}")
