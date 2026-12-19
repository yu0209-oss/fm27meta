"""verify_sites.py - static check of a site table against a dll (no emulation): original bytes N/N, how often each Orig occurs in the code sections (unique = a signature search can find it),
overlapping sites, stolen branch/call targets, and the Back/Alt/placeholder shape of every cave.
usage: python verify_sites.py --dll game_plugin.dll --sites SPEC.json [--out report.json]
Exit code 0 only when every site's Orig bytes are found at its Rva.  Run it on the Game Pass dll with data/patch_plugin_r5c.json: 159/159.
Run it on your Steam dll with a spec whose sites you ported (sites_map_raw.json -> new Rva / Orig): N/N is the gate before any in-game test.
"""
import sys, json, re, collections, argparse
import pefile
from capstone import *
from capstone.x86 import *
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--dll', required=True); ap.add_argument('--sites', required=True); ap.add_argument('--out')
a = ap.parse_args()
cs = Cs(CS_ARCH_X86, CS_MODE_64); cs.detail = True
pe = pefile.PE(a.dll, fast_load=True); img = pe.get_memory_mapped_image()
SP = json.load(open(a.sites, encoding='utf-8')); sites = SP['sites']
res = collections.OrderedDict(); fails = []
ok = [s for s in sites if bytes(img[s['rva']:s['rva'] + s['len']]).hex() == s['orig_hex']]
res['orig_bytes_found'] = '%d/%d' % (len(ok), len(sites))
res['orig_bytes_missing'] = [s['name'] for s in sites if s not in ok]
sec = [(s.VirtualAddress, s.Misc_VirtualSize) for s in pe.sections if s.Characteristics & 0x20000000]
uniq = {}
for s in sites:
    pat = bytes.fromhex(s['orig_hex']); cnt = 0
    for va, sz in sec:
        d = bytes(img[va:va + sz]); i = d.find(pat)
        while i >= 0: cnt += 1; i = d.find(pat, i + 1)
    uniq[s['name']] = cnt
res['orig_hex_unique_sites'] = sum(1 for v in uniq.values() if v == 1)
res['orig_hex_nonunique_sites'] = {k: v for k, v in uniq.items() if v != 1}
iv = sorted((s['rva'], s['rva'] + s['len'], s['name']) for s in sites)
res['overlapping_sites'] = [(iv[i][2], iv[i + 1][2]) for i in range(len(iv) - 1) if iv[i][1] > iv[i + 1][0]]
tg = []
for s in sites:
    for i in cs.disasm(bytes(img[s['rva']:s['rva'] + s['len']]), s['rva']):
        if (i.mnemonic == 'call' or i.mnemonic[0] == 'j') and i.operands[0].type == X86_OP_IMM: tg.append((s['name'], i.mnemonic, hex(i.operands[0].imm)))
res['stolen_branch_targets'] = len(tg)
bad = []
for s in sites:
    cb = bytes.fromhex(SP['code_arrays'][s['code']])
    if sum(1 for k in range(len(cb) - 7) if cb[k:k + 8] == b'\x33' * 8) < 1: bad.append((s['name'], 'no back placeholder'))
    if s['alt'] and sum(1 for k in range(len(cb) - 7) if cb[k:k + 8] == b'\x22' * 8) < 1: bad.append((s['name'], 'alt site without alt placeholder'))
    if not re.search(rb'\xff\x25[\x00-\x20]\x00\x00\x00', cb): bad.append((s['name'], 'no jmp [rip] exit'))
res['cave_shape_problems'] = bad
res['dll_sha256_in_spec'] = SP.get('verified_dll_sha256')
import hashlib
res['dll_sha256'] = hashlib.sha256(open(a.dll, 'rb').read()).hexdigest()
if a.out: json.dump(res, open(a.out, 'w'), indent=1, default=str)
print(json.dumps({k: v for k, v in res.items() if k not in ('orig_hex_nonunique_sites',)}, indent=1, default=str)); print('non-unique Orig:', len(res['orig_hex_nonunique_sites']))
sys.exit(0 if len(ok) == len(sites) else 1)
