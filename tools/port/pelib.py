"""pelib.py - PE image reader (.pdata function bounds) and capstone-normalised function analysis shared by the port tools.

analyze() turns a function into per-instruction normalised texts: registers keep only their size, rsp displacements / rip displacements / call and jump targets are masked,
immediates, non-stack displacements (struct offsets, vtable slots) and the real value of rip-relative SSE constants are kept. Hashes of these texts pair functions
of two builds of game_plugin.dll.
"""
import struct, bisect, zlib, hashlib, mmap
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP


class Img:
    def __init__(self, path):
        self.path = path
        pe = pefile.PE(path, fast_load=True)
        self.secs = sorted([(s.VirtualAddress, s.VirtualAddress + s.SizeOfRawData, s.PointerToRawData, s.Characteristics, s.Misc_VirtualSize) for s in pe.sections])
        self.starts = [s[0] for s in self.secs]
        self.f = open(path, 'rb')
        self.buf = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        off = self.rva_to_off(dd.VirtualAddress)
        raw = self.buf[off:off + dd.Size]
        fl = []
        for i in range(0, len(raw) - 11, 12):
            b, e, u = struct.unpack_from('<III', raw, i)
            if b == 0 and e == 0: break
            fl.append((b, e))
        fl.sort()
        self.funcs = fl
        self.fstarts = [x[0] for x in fl]
        pe.close()
    def rva_to_off(self, rva):
        i = bisect.bisect_right(self.starts, rva) - 1
        if i < 0: return None
        s = self.secs[i]
        if rva < s[1]: return s[2] + rva - s[0]
        return None
    def sec_of(self, rva):
        i = bisect.bisect_right(self.starts, rva) - 1
        return self.secs[i] if i >= 0 else None
    def read(self, rva, n):
        o = self.rva_to_off(rva)
        if o is None: return None
        return self.buf[o:o + n]
    def find_func(self, rva):
        i = bisect.bisect_right(self.fstarts, rva) - 1
        if i >= 0 and self.funcs[i][0] <= rva < self.funcs[i][1]:
            return i
        return -1

_md = Cs(CS_ARCH_X86, CS_MODE_64)
_md.detail = True
_md.skipdata = True

IMGBASE = 0x180000000

def fmt_float(v):
    return '%.9g' % v

def fmt_double(v):
    return '%.17g' % v

def decode_const(m, size, data):
    """return (kind,text,keyval) for an rip-relative SSE constant"""
    if data is None or len(data) < size:
        return ('?', 'RIPC?', None)
    if size == 4:
        if 'cvtsi2' in m or m.startswith('pinsr') or m in ('movd',) or m.startswith('p'):
            v = struct.unpack('<I', data)[0]; return ('i', 'D:%#x' % v, v)
        f = struct.unpack('<f', data)[0]
        return ('f', 'F:' + fmt_float(f), struct.unpack('<I', data)[0])
    if size == 8:
        if 'cvtsi2' in m or m in ('movq',) or m.startswith('p'):
            v = struct.unpack('<Q', data)[0]; return ('i', 'Q:%#x' % v, v)
        if m.endswith('sd') or m.endswith('pd') or m in ('cvtsd2ss','cvtsd2si','cvttsd2si','cvtsd2ss','movsd','movlpd','movhpd', 'cvtpd2ps'):
            d = struct.unpack('<d', data)[0]
            return ('d', 'DBL:' + fmt_double(d), struct.unpack('<Q', data)[0])
        if m.endswith('ss') or m.endswith('ps'):
            a, b = struct.unpack('<ff', data)
            return ('f', 'F2:' + fmt_float(a) + ';' + fmt_float(b), struct.unpack('<Q', data)[0])
        v = struct.unpack('<Q', data)[0]; return ('i', 'Q:%#x' % v, v)
    if size == 16:
        if m.endswith('ps'):
            fs = struct.unpack('<4f', data)
            if len(set(struct.unpack('<4I', data))) == 1:
                return ('f', 'F4:' + fmt_float(fs[0]), struct.unpack('<I', data[:4])[0])
            return ('f', 'F4:' + ';'.join(fmt_float(x) for x in fs), int.from_bytes(data, 'little'))
        if m.endswith('pd'):
            ds = struct.unpack('<2d', data)
            return ('d', 'D2:' + ';'.join(fmt_double(x) for x in ds), int.from_bytes(data, 'little'))
        v = int.from_bytes(data, 'little')
        return ('i', 'X16:%032x' % v, v)
    return ('?', 'RIPC%d' % size, None)

def analyze(img, b, e, want_text=False):
    """returns dict: ins list of (addr,size,id,text), crc list, callees, consts"""
    code = img.read(b, e - b)
    insns = list(_md.disasm(code, b))
    n = len(insns)
    a2i = {x.address: i for i, x in enumerate(insns)}
    ids = []; crcs = []; crcs_nj = []; callees = []; consts = set(); texts = [] if want_text else None
    cinfo = [] if want_text else None   # per insn list of (kind,val) consts
    for idx, ins in enumerate(insns):
        m = ins.mnemonic
        parts = []
        ci = []
        callee = None
        is_br = (m == 'call' or m[0] == 'j' or m.startswith('loop'))
        if m == '.byte':
            parts.append('%02x' % ins.bytes[0])
        else:
          for op in ins.operands:
            t = op.type
            if t == X86_OP_REG:
                rn = ins.reg_name(op.reg)
                if rn.startswith('xmm') or rn.startswith('ymm') or rn.startswith('zmm'): parts.append('X')
                elif rn == 'rsp': parts.append('SP')
                elif False: pass
                else: parts.append('R%d' % op.size)
            elif t == X86_OP_IMM:
                if is_br:
                    tgt = op.imm - IMGBASE if op.imm >= IMGBASE else op.imm
                    # capstone gives absolute address within given start; we passed rva as base so imm is rva
                    tgt = op.imm
                    if m == 'call':
                        parts.append('REL'); callee = tgt
                    elif b <= tgt < e and tgt in a2i:
                        parts.append('J%+d' % (a2i[tgt] - idx))
                    else:
                        parts.append('REL'); callee = tgt
                else:
                    v = op.imm
                    parts.append('I:%#x' % v)
                    ci.append(('i', v, op.size))
                    if not (m in ('sub', 'add') and ins.operands[0].type == X86_OP_REG and ins.reg_name(ins.operands[0].reg) == 'rsp'):
                        if abs(v) >= 256: consts.add(('i', v))
            elif t == X86_OP_MEM:
                mem = op.mem
                if mem.base == X86_REG_RIP:
                    if m == 'lea' or is_br:
                        parts.append('RIP')
                    else:
                        tgt = ins.address + ins.size + mem.disp
                        has_x = any(o.type == X86_OP_REG and ins.reg_name(o.reg)[:3] in ('xmm', 'ymm') for o in ins.operands)
                        sz = op.size
                        if has_x and sz in (4, 8, 16):
                            k, txt, key = decode_const(m, sz, img.read(tgt, sz))
                            parts.append(txt)
                            ci.append((k, txt, sz))
                            if key is not None: consts.add((k, key))
                        else:
                            parts.append('RIP')
                elif mem.base == X86_REG_RSP:
                    parts.append('STK')
                else:
                    parts.append('M%d:%x%s' % (op.size, mem.disp & 0xffffffff, '*%d' % mem.scale if mem.index else ''))
        txt = m + ' ' + ','.join(parts)
        ids.append(ins.id)
        crcs.append(zlib.crc32(txt.encode()) & 0xffffffff)
        ntxt = txt if not (is_br and parts and parts[0][0] == 'J') else m + ' J'
        crcs_nj.append(zlib.crc32(ntxt.encode()) & 0xffffffff)
        if callee is not None: callees.append(callee)
        if want_text:
            texts.append(txt); cinfo.append(ci)
    return dict(insns=insns, ids=ids, crcs=crcs, crcs_nj=crcs_nj, callees=callees, consts=consts, texts=texts, cinfo=cinfo)
