"""chk_orig.py - do the Orig bytes of a PatchKit.cs Site table match a dll, and do the sites overlap?
usage: python chk_orig.py --check LABEL DLL PATCHKIT [--check LABEL DLL PATCHKIT ...] [--show GPW_B,GPW_R,GPW_S]
--show prints name, rva and Orig hex of those sites of the LAST --check (the keeper-perception sites that were added by hand after the tool ran). Output only to the console.
"""
import pefile, sys, argparse
from parse_pk import parse


def img(p):
    pe = pefile.PE(p, fast_load=True); return pe.get_memory_mapped_image()


ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--check', nargs=3, action='append', metavar=('LABEL', 'DLL', 'PATCHKIT'), required=True); ap.add_argument('--show', default='GPW_B,GPW_R,GPW_S')
a = ap.parse_args(); imgs = {}
for label, dll, pk in a.check:
    im = imgs.setdefault(dll, img(dll))
    s, _ = parse(pk); bad = []
    for x in s:
        n = len(x['Orig'])
        if bytes(im[x['Rva']:x['Rva'] + n]) != x['Orig']: bad.append(x['name'])
    print(label, len(s), 'orig mismatch:', bad)
    ss = sorted(s, key=lambda x: x['Rva'])
    print(' overlaps', [(p['name'], q['name']) for p, q in zip(ss, ss[1:]) if p['Rva'] + len(p['Orig']) > q['Rva']])
for x in s:
    if x['name'] in a.show.split(','): print(x['name'], hex(x['Rva']), x['Orig'].hex(), len(x['codeb']))
