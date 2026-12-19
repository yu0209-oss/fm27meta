import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_PATCHKIT')
import re, json, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

with open(cfg.GP_PATCHKIT, 'r', encoding='utf-8') as f:
    src = f.read()

# Parse all code arrays
code_arrays = {}
for m in re.finditer(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]*)\}', src):
    name = m.group(1)
    bs = bytes(int(x.strip(), 16) for x in m.group(2).split(',') if x.strip())
    code_arrays[name] = bs

# Parse all Site definitions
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
    sites.append({
        'name': name, 'rva': rva, 'back': back, 'alt': alt,
        'orig': orig, 'code': code, 'len': ln,
        'code_len': len(code_arrays[code])
    })

print(f"Total code arrays: {len(code_arrays)}, Total sites: {len(sites)}")
for i, s in enumerate(sites):
    print(f"{i+1:2d}. {s['name']:8s} Rva=0x{s['rva']:07X} Back=0x{s['back']:07X} Alt=0x{s['alt']:07X} Len={s['len']:2d} Code={s['code']:18s} ({s['code_len']} B)")

# Check against sites_81_pass2.json
with open(cfg.work('sites_81_pass2.json')) as f:
    s81 = json.load(f)

s81_names = {x['name'] for x in s81}
f_names = {x['name'] for x in sites}
print("\nIn 1129e (s81) but removed in 1129f:", s81_names - f_names)
print("In 1129f but not in s81:", f_names - s81_names)
