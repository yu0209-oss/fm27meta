import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'ST_DLL')
import re, struct, json, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL
PK_PATH = cfg.GP_PATCHKIT

gp_pe = pefile.PE(GP_PATH, fast_load=True)
st_pe = pefile.PE(ST_PATH, fast_load=True)
gp_buf = open(GP_PATH, 'rb').read()
st_buf = open(ST_PATH, 'rb').read()

# Code sections (first section in both DLLs)
gp_code_sec = gp_pe.sections[0]
st_code_sec = st_pe.sections[0]
gp_code = gp_buf[gp_code_sec.PointerToRawData : gp_code_sec.PointerToRawData + gp_code_sec.SizeOfRawData]
st_code = st_buf[st_code_sec.PointerToRawData : st_code_sec.PointerToRawData + st_code_sec.SizeOfRawData]
GP_VA0 = gp_code_sec.VirtualAddress
ST_VA0 = st_code_sec.VirtualAddress
print(f"GP code: VA=0x{GP_VA0:X} len=0x{len(gp_code):X}")
print(f"ST code: VA=0x{ST_VA0:X} len=0x{len(st_code):X}")

def rva_to_off(pe, rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def read_rva(pe, buf, rva, n):
    off = rva_to_off(pe, rva)
    return None if off is None else buf[off:off+n]

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def make_masked_pattern(code_bytes, start_rva, length):
    """Disassemble bytes starting at start_rva for `length` bytes, masking disp32 of RIP-rel and rel32 of branches/calls."""
    pat = bytearray(code_bytes[:length])
    mask = bytearray(b'\xFF' * len(pat))
    for insn in md.disasm(code_bytes[:length], start_rva):
        rel_off = insn.address - start_rva
        # Mask RIP-relative disp32
        if insn.disp_offset and insn.disp_size == 4:
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    for k in range(4):
                        mask[rel_off + insn.disp_offset + k] = 0
        # Mask rel32 call/jmp/jcc
        if insn.mnemonic == 'call' or insn.mnemonic.startswith('j'):
            if insn.imm_offset and insn.imm_size == 4:
                for k in range(4):
                    mask[rel_off + insn.imm_offset + k] = 0
    return bytes(pat), bytes(mask)

def search_masked(haystack, pat, mask, anchor_hint=None):
    """Fast search using longest unmasked run as anchor."""
    # Find longest contiguous run of 0xFF in mask
    best_s, best_l = 0, 0
    cur_s, cur_l = 0, 0
    for i, m in enumerate(mask):
        if m == 0xFF:
            if cur_l == 0:
                cur_s = i
            cur_l += 1
            if cur_l > best_l:
                best_s, best_l = cur_s, cur_l
        else:
            cur_l = 0
    needle = pat[best_s : best_s + best_l]
    n = len(pat)
    matches = []
    pos = 0
    while True:
        idx = haystack.find(needle, pos)
        if idx == -1:
            break
        base = idx - best_s
        if 0 <= base and base + n <= len(haystack):
            ok = True
            for i in range(n):
                if mask[i] and haystack[base + i] != pat[i]:
                    ok = False
                    break
            if ok:
                matches.append(base)
        pos = idx + 1
    return matches

def find_rva_in_steam(gp_rva, label="", pre_windows=(0, 32, 64, 128), post_windows=(48, 80, 128, 256)):
    """Try progressively wider masked patterns starting at gp_rva (or aligned before gp_rva) to get unique match."""
    gp_off = gp_rva - GP_VA0
    # First try starting right at gp_rva with increasing post lengths
    for post in post_windows:
        pat, mask = make_masked_pattern(gp_code[gp_off : gp_off + post], gp_rva, post)
        ms = search_masked(st_code, pat, mask)
        if len(ms) == 1:
            return ST_VA0 + ms[0], f"post={post}"
        if len(ms) == 0:
            break
    # If multiple matches, expand backward by finding clean instruction boundary before gp_rva
    # Check candidate matches by also matching backward bytes (masked)
    pat0, mask0 = make_masked_pattern(gp_code[gp_off : gp_off + 32], gp_rva, 32)
    cands = search_masked(st_code, pat0, mask0)
    if not cands:
        # try shorter
        pat0, mask0 = make_masked_pattern(gp_code[gp_off : gp_off + 16], gp_rva, 16)
        cands = search_masked(st_code, pat0, mask0)
    if len(cands) == 1:
        return ST_VA0 + cands[0], "post=16"
    if len(cands) > 1:
        # Score each candidate by matching backward bytes and wider forward bytes
        scored = []
        for c in cands:
            # compare bytes in [-128..+256] roughly via exact byte similarity
            s_back = sum(1 for k in range(1, 256) if gp_off - k >= 0 and c - k >= 0 and gp_code[gp_off - k] == st_code[c - k])
            s_fwd = sum(1 for k in range(0, 256) if gp_off + k < len(gp_code) and c + k < len(st_code) and gp_code[gp_off + k] == st_code[c + k])
            scored.append((s_back + s_fwd, s_back, s_fwd, ST_VA0 + c))
        scored.sort(reverse=True)
        if scored[0][0] >= scored[1][0] + 60:
            return scored[0][3], f"disambig({len(cands)} cands, top={scored[0][0]} vs 2nd={scored[1][0]})"
        return None, f"AMBIGUOUS({len(cands)} cands, top2={scored[:2]})"
    return None, "NOT_FOUND"

# Parse Sites from PatchKit.cs
pk_src = open(PK_PATH, 'r', encoding='utf-8').read()
site_pat = re.compile(
    r'new Site\s*\{\s*Name\s*=\s*"([^"]+)",\s*Rva\s*=\s*0x([0-9A-Fa-f]+),\s*Back\s*=\s*0x([0-9A-Fa-f]+),'
    r'(?:\s*Alt\s*=\s*0x([0-9A-Fa-f]+),)?\s*Orig\s*=\s*new byte\[\]\s*\{([^}]*)\},\s*Code\s*=\s*(\w+),\s*Len\s*=\s*(\d+)\s*\}'
)
sites = []
for m in site_pat.finditer(pk_src):
    sites.append({
        'name': m.group(1),
        'rva': int(m.group(2), 16),
        'back': int(m.group(3), 16),
        'alt': int(m.group(4), 16) if m.group(4) else 0,
        'orig': bytes(int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]{2})', m.group(5))),
        'code_name': m.group(6),
        'len': int(m.group(7)),
    })

results = {}
failed = []
print("\n=== MATCHING 81 SITES IN STEAM game_plugin.dll ===")
for s in sites:
    st_rva, info = find_rva_in_steam(s['rva'], s['name'])
    if st_rva is None:
        failed.append((s['name'], s['rva'], info))
        print(f"  FAIL {s['name']:6s} GP=0x{s['rva']:08X} -> {info}")
        continue
    # Verify masked Orig bytes match 100%!
    orig_pat, orig_mask = make_masked_pattern(s['orig'], s['rva'], len(s['orig']))
    st_orig = st_code[st_rva - ST_VA0 : st_rva - ST_VA0 + len(s['orig'])]
    mask_ok = all((not orig_mask[i]) or (st_orig[i] == orig_pat[i]) for i in range(len(s['orig'])))

    # Compute Back
    if s['back'] == s['rva'] + s['len']:
        st_back = st_rva + s['len']
        back_ok = True
    else:
        # GKC / GKC2: locate GP Back in Steam near st_rva
        delta_gp = s['back'] - s['rva']
        st_back_cand = st_rva + delta_gp
        # verify masked match at st_back_cand
        b_pat, b_mask = make_masked_pattern(gp_code[s['back'] - GP_VA0 : s['back'] - GP_VA0 + 16], s['back'], 16)
        st_b_bytes = st_code[st_back_cand - ST_VA0 : st_back_cand - ST_VA0 + 16]
        if all((not b_mask[i]) or (st_b_bytes[i] == b_pat[i]) for i in range(16)):
            st_back = st_back_cand
            back_ok = True
        else:
            st_back, binfo = find_rva_in_steam(s['back'], s['name'] + "_Back")
            back_ok = (st_back is not None)

    # Compute Alt
    st_alt = 0
    alt_ok = True
    if s['alt'] != 0:
        # Check if Orig ends with a branch targeting GP Alt
        st_insns = list(md.disasm(st_orig, st_rva))
        gp_insns = list(md.disasm(s['orig'], s['rva']))
        if gp_insns and (gp_insns[-1].mnemonic.startswith('j') or gp_insns[-1].mnemonic == 'call') and gp_insns[-1].operands[0].imm == s['alt']:
            st_alt = st_insns[-1].operands[0].imm
            # verify code at st_alt matches code at gp alt (masked 16 bytes)
            a_pat, a_mask = make_masked_pattern(gp_code[s['alt'] - GP_VA0 : s['alt'] - GP_VA0 + 16], s['alt'], 16)
            st_a_bytes = st_code[st_alt - ST_VA0 : st_alt - ST_VA0 + 16]
            alt_ok = all((not a_mask[i]) or (st_a_bytes[i] == a_pat[i]) for i in range(16))
        else:
            # Non-branch Alt (like SHA calling 0x1780E0)
            st_alt, ainfo = find_rva_in_steam(s['alt'], s['name'] + "_Alt")
            alt_ok = (st_alt is not None)

    delta = st_rva - s['rva']
    same_orig = (st_orig == s['orig'])
    status = "OK" if (mask_ok and back_ok and alt_ok) else "CHECK"
    if status != "OK":
        failed.append((s['name'], s['rva'], f"mask={mask_ok} back={back_ok} alt={alt_ok}"))
    results[s['name']] = {
        'gp_rva': s['rva'], 'st_rva': st_rva, 'delta': delta,
        'gp_back': s['back'], 'st_back': st_back,
        'gp_alt': s['alt'], 'st_alt': st_alt,
        'st_orig_hex': st_orig.hex(), 'same_orig': same_orig,
        'info': info, 'status': status,
    }
    print(f"  {status:5s} {s['name']:6s} GP=0x{s['rva']:08X} -> ST=0x{st_rva:08X} (d={delta:+08X}) Back=0x{st_back:08X} Alt=0x{st_alt:08X} sameOrig={same_orig} [{info}]")

print(f"\nSUMMARY: {len(results) - len([x for x in results.values() if x['status']!='OK'])}/{len(sites)} matched cleanly, failed={len(failed)}")
if failed:
    print("FAILED:", failed)

# Save intermediate results
with open(cfg.work('sites_map.json'), 'w') as f:
    json.dump(results, f, indent=2)
