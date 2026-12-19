"""hint_lib.py - shared code of site_hints.py (generator, needs the Game Pass dll) and hint_search.py (porter side, needs only the new dll).

It adds NO second normaliser: the per-function hash and the instruction texts come from pelib.analyze / site_context.func_hash. On top of that it extracts a compiler-robust
"feature bag" per function (struct displacements, non-trivial immediates, rip-relative constant values, string literals, import names), the one-hop call graph, and a compact
per-instruction record (mnemonic + feature keys, registers ignored) used to align a window around a site.

Feature keys (all text, no code bytes):
  d:<disp>:<size>   struct displacement of a memory operand (base not rsp/rip; negative rbp frame slots, jump-table rvas excluded) and its access size
  i:<value>         immediate, |v| > 16, stack adjusts (sub/add rsp) excluded, masked to the operand size
  c:<text>          value of an rip-relative constant read by an SSE instruction (F:0.5, DBL:..., D:0x..., ...), the pelib.decode_const text
  s:<text>          string literal (ASCII or UTF-16) referenced by an rip-relative lea into a non-executable section
  m:<dll>!<name>    import called / read through the IAT
  k:<fhash>:<digest> (window only) a direct call/jmp target: func_hash and feature-bag digest of the callee
"""
import sys, os, struct, bisect, hashlib, zlib, time, pickle
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L
from site_context import func_hash
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_REG_RSP, X86_REG_RBP, X86_OP_REG

CAT_D, CAT_I, CAT_C, CAT_S, CAT_M = 0, 1, 2, 3, 4
CAT_OF = {'d': CAT_D, 'i': CAT_I, 'c': CAT_C, 's': CAT_S, 'm': CAT_M}
CAT_NAMES = ['struct displacement', 'immediate', 'rip constant', 'string', 'import']
EXEC = 0x20000000


def tok(cat, key):
    """32-bit token: 3 bits category, 29 bits crc32 of the key text"""
    return (zlib.crc32(key.encode('utf-8', 'replace')) & 0x1fffffff) | (cat << 29)


def tokens_of_keys(keys):
    """feature keys -> sorted unique token array. d: keys are used WITHOUT the access size (the size is kept in the hints for humans / window alignment only)"""
    out = set()
    for k in keys:
        c = k[0]
        if c == 'd':
            k = k.rsplit(':', 1)[0]
        elif c == 'k':
            continue
        out.add(tok(CAT_OF[c], k))
    return np.array(sorted(out), dtype=np.uint32)


def digest_of_tokens(t):
    return int.from_bytes(hashlib.blake2b(np.asarray(t, dtype=np.uint32).tobytes(), digest_size=8).digest(), 'little')


def load_iat(path):
    """{iat slot rva: 'dll!name'}"""
    import pefile
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'], pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
    base = pe.OPTIONAL_HEADER.ImageBase
    iat = {}
    for attr in ('DIRECTORY_ENTRY_IMPORT', 'DIRECTORY_ENTRY_DELAY_IMPORT'):
        for ent in getattr(pe, attr, []) or []:
            dll = ent.dll.decode('latin1').lower()
            if dll.endswith('.dll'): dll = dll[:-4]
            for imp in ent.imports:
                nm = imp.name.decode('latin1') if imp.name else 'ord%d' % imp.ordinal
                if imp.address: iat[imp.address - base] = dll + '!' + nm
    pe.close()
    return iat


def _read_string(img, tgt):
    d = img.read(tgt, 72)
    if not d or len(d) < 5: return None
    d = bytes(d)
    n = 0
    while n < len(d) and 0x20 <= d[n] < 0x7f: n += 1
    if n >= 4 and n < len(d) and d[n] == 0: return d[:n].decode('ascii')
    if n == len(d) and n >= 4: return None
    n = 0
    while 2 * n + 1 < len(d) and d[2 * n + 1] == 0 and 0x20 <= d[2 * n] < 0x7f: n += 1
    if n >= 4 and 2 * n + 1 < len(d) and d[2 * n] == 0 and d[2 * n + 1] == 0: return d[:2 * n:2].decode('ascii')
    return None


def func_features(img, k, iat, want_records=False):
    """analyse function k (index into img.funcs). returns dict:
       fh (func_hash int), size, ninsn, keys (list of all feature keys of the function, duplicates kept), tokens (sorted unique uint32), digest (int),
       callees (sorted unique function indices of direct call/jmp targets that are function starts), recs (if want_records: per instruction (addr, mnemonic, [keys], callee_idx or None))"""
    b, e = img.funcs[k]
    a = L.analyze(img, b, e, True)
    ins = a['insns']; cinfo = a['cinfo']
    keys = []; recs = [] if want_records else None; callees = set()
    exec_cache = {}
    for idx, x in enumerate(ins):
        m = x.mnemonic
        fk = []; kk = None
        if m != '.byte':
            for v in cinfo[idx]:
                if isinstance(v[1], int):
                    val, sz = v[1], v[2]
                    if abs(val) <= 16: continue
                    if m in ('sub', 'add') and x.operands[0].type == X86_OP_REG and x.reg_name(x.operands[0].reg) == 'rsp': continue
                    if val < 0 and sz in (1, 2, 4, 8): val &= (1 << (8 * sz)) - 1
                    fk.append('i:%#x' % val)
                else:
                    fk.append('c:' + v[1])
            for op in x.operands:
                if op.type != X86_OP_MEM: continue
                mem = op.mem
                if mem.base == X86_REG_RIP:
                    tgt = x.address + x.size + mem.disp
                    nm = iat.get(tgt)
                    if nm is not None: fk.append('m:' + nm)
                    elif m == 'lea':
                        sec = img.sec_of(tgt)
                        if sec is not None and not (sec[3] & EXEC) and tgt < sec[1]:
                            s = _read_string(img, tgt)
                            if s is not None: fk.append('s:' + s)
                    continue
                if mem.base == X86_REG_RSP or (mem.base == 0 and mem.index == 0): continue
                d = mem.disp
                if d == 0: continue
                if m == 'lea' and d < 0x40: continue          # lea used as an add (lea r,[r+5]), not a field address
                if mem.base == X86_REG_RBP and d < 0: continue
                if mem.index and abs(d) >= 0x100000: continue
                fk.append('d:%#x:%d' % (d, 0 if m == 'lea' else op.size))
        cidx = None
        if m == 'call' or m[0] == 'j':
            ops = x.operands
            if ops and ops[0].type == 2:  # X86_OP_IMM
                t = ops[0].imm
                if not (b <= t < e):
                    j = bisect.bisect_left(img.fstarts, t)
                    if j < len(img.fstarts) and img.fstarts[j] == t and j != k:
                        cidx = j; callees.add(j)
        keys.extend(fk)
        if want_records: recs.append((x.address, m, fk, cidx))
    toks = tokens_of_keys(keys)
    return dict(fh=func_hash(a), size=e - b, ninsn=len(ins), keys=keys, tokens=toks, digest=digest_of_tokens(toks),
                callees=np.array(sorted(callees), dtype=np.int32), recs=recs)


# ----------------------------------------------------------------- whole-dll scan (multiprocessing)
_img = None; _iat = None
def _init(path, iat):
    global _img, _iat
    _img = L.Img(path); _iat = iat

def _work(rng):
    lo, hi = rng
    out = []
    for k in range(lo, hi):
        try:
            f = func_features(_img, k, _iat)
            out.append((k, f['size'], f['ninsn'], f['fh'], f['digest'], f['tokens'].tobytes(), f['callees'].tobytes()))
        except Exception as ex:  # a broken function must not stop the scan
            out.append((k, _img.funcs[k][1] - _img.funcs[k][0], 0, 0, 0, b'', b''))
    return out


class Table:
    """compact per-function table of a whole dll: size, ninsn, fh, digest, tokens (CSR), callees (CSR)"""
    def __init__(self, d):
        self.__dict__.update(d)
        self.N = len(self.size)

    def toks(self, k): return self.tokens[self.toff[k]:self.toff[k + 1]]
    def calls(self, k): return self.callees[self.coff[k]:self.coff[k + 1]]


def scan(path, procs=None, cache=None, log=print):
    """returns Table. cache = .npz path; a matching cache (same dll size + mtime-independent: stored sha of first 1MB + size) is reused"""
    st = os.stat(path)
    key = '%d' % st.st_size
    if cache and os.path.exists(cache):
        z = np.load(cache, allow_pickle=False)
        if str(z['key']) == key and int(z['version']) == 3:
            log('table cache hit', cache)
            return Table({k: z[k] for k in z.files if k not in ('key', 'version')})
    from multiprocessing import Pool
    img = L.Img(path); n = len(img.funcs); fstart = np.array(img.fstarts, dtype=np.int64); iat = load_iat(path); del img
    chunks = [(i, min(i + 300, n)) for i in range(0, n, 300)]
    res = [None] * n; t = time.time()
    with Pool(procs or os.cpu_count() or 4, initializer=_init, initargs=(path, iat)) as p:
        for j, out in enumerate(p.imap_unordered(_work, chunks)):
            for r in out: res[r[0]] = r
            if j % 40 == 0: log('scan %d/%d %.0fs' % (j, len(chunks), time.time() - t))
    size = np.array([r[1] for r in res], dtype=np.int32); ninsn = np.array([r[2] for r in res], dtype=np.int32)
    fh = np.array([r[3] for r in res], dtype=np.uint64); dg = np.array([r[4] for r in res], dtype=np.uint64)
    tl = np.array([len(r[5]) // 4 for r in res], dtype=np.int64); cl = np.array([len(r[6]) // 4 for r in res], dtype=np.int64)
    toff = np.concatenate([[0], np.cumsum(tl)]); coff = np.concatenate([[0], np.cumsum(cl)])
    tokens = np.frombuffer(b''.join(r[5] for r in res), dtype=np.uint32); callees = np.frombuffer(b''.join(r[6] for r in res), dtype=np.int32)
    d = dict(size=size, ninsn=ninsn, fh=fh, dg=dg, toff=toff, tokens=tokens, coff=coff, callees=callees, fstart=fstart)
    if cache:
        np.savez(cache, key=np.array(key), version=np.array(3), **d)
    log('scan done %.0fs, %d functions, %d tokens' % (time.time() - t, n, len(tokens)))
    return Table(d)
