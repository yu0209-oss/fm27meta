"""steam_search.py - fallback when you do NOT have the old (Game Pass) dll: find each site of the spec in a new dll by a masked search of its original bytes, then
confirm the candidate with the context hashes of data/site_context.json.

usage: python steam_search.py --dll steam_game_plugin.dll --sites data/patch_plugin_r5c.json --context data/site_context.json --out steam_candidates.json

Masking: rel32 of call / jmp / jcc and the disp32 of rip-relative operands are wildcards (they change with the code layout); every other byte must match.
Per site the result is one of
  MATCH      exactly one candidate has the original bytes and its context agrees (>= --min-ctx of the 2*window instructions around it match)
  FUNC_ONLY  one candidate, the function hash agrees, but fewer context lines agree (look at it by hand)
  AMBIGUOUS  several candidates survive: do NOT guess, use sitemap.py with the old dll or reverse by hand
  NONE       no candidate with a passing context (function changed or the bytes are too generic)
  SHORT      the longest unmasked run of the signature is < 3 bytes: a byte search is meaningless, use neighbouring MATCH sites and the call graph
This is much less reliable than function pairing (s1_hash / s2_pair / sitemap): the signature is a few bytes, a lookalike elsewhere is likely for short sites, and a changed function leaves NONE.
Back / Alt are NOT mapped here (they depend on the stolen span); check them with verify_sites.py after you fill in the new table. Only the first MATCH rows are safe to take as-is.
"""
import sys, os, re, json, argparse, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pelib as L
from site_context import window, func_hash
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_OP_IMM

cs = Cs(CS_ARCH_X86, CS_MODE_64); cs.detail = True


def mask_of(orig):
    """per-byte mask: True = must match"""
    m = [True] * len(orig)
    for i in cs.disasm(orig, 0):
        if (i.mnemonic == 'call' or i.mnemonic[0] == 'j') and i.operands and i.operands[0].type == X86_OP_IMM:
            for k in range(i.size - 4, i.size): m[i.address + k] = False        # rel32 is the last 4 bytes (rel8 forms keep their byte: layout shifts rarely change them)
            if i.size - 4 < 1 and False: pass
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and i.disp_size == 4:
                for k in range(i.disp_offset, i.disp_offset + 4): m[i.address + k] = False
    return m


def longest_run(orig, m):
    best = (0, 0); s = None
    for k in range(len(orig) + 1):
        if k < len(orig) and m[k]:
            if s is None: s = k
        else:
            if s is not None and k - s > best[1] - best[0]: best = (s, k)
            s = None
    return best


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dll', required=True); ap.add_argument('--sites', required=True); ap.add_argument('--context', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--min-ctx', type=int, default=9, help='of 2*window context lines at least this many must agree (default 9 of 12)')
    ap.add_argument('--max-cand', type=int, default=300, help='more byte-level candidates than this = AMBIGUOUS without looking at the context')
    ap.add_argument('--first-section-only', action='store_true', help='scan only the first executable section (faster; 2 of the 159 GP sites are in the later obfuscated section and would be missed)')
    a = ap.parse_args()
    img = L.Img(a.dll); spec = json.load(open(a.sites, encoding='utf-8')); ctx = json.load(open(a.context))
    W = ctx['window']; secs = []
    for va, end, raw, ch, vs in img.secs:
        if ch & 0x20000000 and not (a.first_section_only and secs): secs.append((va, bytes(img.buf[raw:raw + (end - va)])))
    print('code sections:', [(hex(v), len(b)) for v, b in secs], flush=True)
    res = {}; cache = {}; t0 = time.time()
    for s in spec['sites']:
        n = s['name']; orig = bytes.fromhex(s['orig_hex']); m = mask_of(orig); lo, hi = longest_run(orig, m)
        if hi - lo < 3: res[n] = dict(status='SHORT', unmasked_run=hi - lo); continue
        rx = re.compile(b''.join(re.escape(orig[k:k + 1]) if m[k] else b'.' for k in range(len(orig))), re.S)
        anchor = orig[lo:hi]; cands = []; toomany = False
        for va, buf in secs:
            p = buf.find(anchor)
            while p >= 0:
                st = p - lo
                if st >= 0 and rx.match(buf, st): cands.append(va + st)
                if len(cands) > 20 * a.max_cand: toomany = True; break
                p = buf.find(anchor, p + 1)
            if toomany: break
        if len(cands) > a.max_cand: res[n] = dict(status='AMBIGUOUS', note='more than %d byte-level candidates' % a.max_cand); continue
        want = ctx['sites'][n]; good = []
        for c in cands:
            fi = img.find_func(c)
            if fi < 0: continue
            if fi not in cache:
                if len(cache) > 64: cache.clear()
                cache[fi] = L.analyze(img, *img.funcs[fi], True)
            an = cache[fi]; w = window(an, c, s['len'], W)
            if w is None or want.get('window') is None: continue
            score = sum(1 for x, y in zip(reversed(w['before']), reversed(want['window']['before'])) if x == y) + sum(1 for x, y in zip(w['after'], want['window']['after']) if x == y)
            fh = '%016x' % func_hash(an)
            good.append(dict(rva=c, ctx=score, func_hash_same=(fh == want['func_hash']), func_rva=img.funcs[fi][0]))
        keep = [g for g in good if g['ctx'] >= a.min_ctx]
        if len(keep) == 1: res[n] = dict(status='MATCH', **keep[0], byte_candidates=len(cands))
        elif len(keep) > 1: res[n] = dict(status='AMBIGUOUS', candidates=keep[:6], byte_candidates=len(cands))
        else:
            fo = [g for g in good if g['func_hash_same']]
            if len(fo) == 1: res[n] = dict(status='FUNC_ONLY', **fo[0], byte_candidates=len(cands))
            else: res[n] = dict(status='NONE', byte_candidates=len(cands), best=sorted(good, key=lambda g: -g['ctx'])[:3])
    import collections
    print('status counts:', dict(collections.Counter(r['status'] for r in res.values())), '%.0f s' % (time.time() - t0))
    json.dump(res, open(a.out, 'w'), indent=1)
    return res


if __name__ == '__main__':
    main()
