import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_DLL', 'GP_PATCHKIT', 'ST_DLL')
import re, json, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

GP_PATH = cfg.GP_DLL
ST_PATH = cfg.ST_DLL
gp_pe = pefile.PE(GP_PATH, fast_load=True)
st_pe = pefile.PE(ST_PATH, fast_load=True)
gp_raw = open(GP_PATH, 'rb').read()
st_raw = open(ST_PATH, 'rb').read()

def rva_to_off(pe, rva):
    for s in pe.sections:
        va = s.VirtualAddress
        sz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if va <= rva < va + sz:
            return s.PointerToRawData + (rva - va)
    raise ValueError(hex(rva))

def read_rva(pe, raw, rva, n):
    off = rva_to_off(pe, rva)
    return raw[off:off+n]

md = Cs(CS_ARCH_X86, CS_MODE_64)

with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()

code_arrays = {}
for m in re.finditer(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]*)\}', src):
    code_arrays[m.group(1)] = bytes(int(x.strip(), 16) for x in m.group(2).split(',') if x.strip())

sites = []
for m in re.finditer(r'new Site\s*\{([^\n]+)\},', src):
    body = m.group(1)
    name = re.search(r'Name\s*=\s*"([^"]+)"', body).group(1)
    rva = int(re.search(r'Rva\s*=\s*0x([0-9A-Fa-f]+)', body).group(1), 16)
    back = int(re.search(r'Back\s*=\s*0x([0-9A-Fa-f]+)', body).group(1), 16)
    alt_m = re.search(r'Alt\s*=\s*0x([0-9A-Fa-f]+)', body)
    alt = int(alt_m.group(1), 16) if alt_m else 0
    orig_m = re.search(r'Orig\s*=\s*new byte\[\]\s*\{([^}]*)\}', body)
    orig = [int(x.strip(), 16) for x in orig_m.group(1).split(',') if x.strip()]
    code = re.search(r'Code\s*=\s*(\w+)', body).group(1)
    ln = int(re.search(r'Len\s*=\s*(\d+)', body).group(1))
    sites.append({'name': name, 'gp_rva': rva, 'gp_back': back, 'gp_alt': alt, 'gp_orig': orig, 'code': code, 'gp_len': ln})

with open(cfg.work('sites_81_pass2.json')) as f:
    s81 = json.load(f)

# Manual / newly resolved overrides
overrides = {
    'P2L':  0x000A5E5,
    'PD1':  0x01AA8F8, # or 0x1AA8EC / 0x1AA900 - we'll inspect exact hook point
    'PD2':  0x01AB105,
    'P18V': 0x478CAD1,
    'P18X': 0x0007F27,
    'FW4':  0x473E11A,
    'FW5':  0x47402C0,
    'FW8':  0x4750B2B,
    'FW9':  0x47529A9,
    'FW10': 0x475608D,
    'SHA':  0x47E9D4B,
    'URGA': None, # merged into P23 in Steam
}

print(f"{'No':>2} {'Name':7s} {'Code':17s} {'GP RVA':9s} {'ST RVA':9s} {'GP Orig insns':40s} | {'ST insns at ST RVA'}")
print("-" * 135)
master = []
for i, s in enumerate(sites):
    nm = s['name']
    if nm in overrides:
        st_rva = overrides[nm]
    elif nm in s81 and s81[nm].get('st_rva'):
        st_rva = s81[nm]['st_rva']
    else:
        st_rva = None
    gp_ins = '; '.join(f"{x.mnemonic} {x.op_str}" for x in md.disasm(bytes(s['gp_orig']), s['gp_rva']))
    if st_rva:
        st_ins_list = list(md.disasm(read_rva(st_pe, st_raw, st_rva, 24), st_rva))
        # pick enough insns to cover >= 5 bytes (or match gp_orig count)
        n_gp = len(list(md.disasm(bytes(s['gp_orig']), s['gp_rva'])))
        st_pick = []
        tot = 0
        for x in st_ins_list:
            st_pick.append(x)
            tot += x.size
            if tot >= 5 and len(st_pick) >= min(n_gp, 2):
                break
        st_ins = '; '.join(f"{x.mnemonic} {x.op_str}" for x in st_pick)
        st_rva_s = f"0x{st_rva:07X}"
    else:
        st_ins = "NONE (URGA merged into P23)" if nm == 'URGA' else "MISSING!"
        st_rva_s = "   NONE  "
    print(f"{i+1:2d} {nm:7s} {s['code']:17s} 0x{s['gp_rva']:07X} {st_rva_s} {gp_ins[:40]:40s} | {st_ins[:55]}")
    master.append({**s, 'st_rva': st_rva})

with open(cfg.work('master_80.json'), 'w') as f:
    json.dump(master, f, indent=2)
print("\nSaved master_80.json")
