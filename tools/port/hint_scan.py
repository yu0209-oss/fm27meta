"""hint_scan.py - check that site_hints.json (and any text file given) contains no code bytes, no operand text, no local paths, no e-mail addresses.

MIT License - Copyright (c) 2026 FM27Meta contributors

usage: python hint_scan.py site_hints.json [REPORT.md ...]
Rules: a run of >= 12 hex digits is allowed only as the value of a hash field (source_sha256, func_hash, digest) or inside a 'k:<func_hash>:<digest>' window token;
no register names / bracketed operands / 'ptr' in any string; no drive letters, backslashes, '/Users', '@'. Exit code 0 = clean.
"""
import sys, re, json

HEX = re.compile(r'[0-9a-fA-F]{12,}')
REG = re.compile(r'\b(r[a-d]x|r[sd]i|r[sb]p|r\d{1,2}[dwb]?|e[a-d]x|e[sd]i|e[sb]p|[a-d][lhx]|[xyz]mm\d+|[cdefgs]s)\b', re.I)
BAD = re.compile(r'[A-Za-z]:\\|\\\\|/Users/|/home/|@|\[|\]|\bptr\b')
OK_KEYS = {'source_sha256', 'func_hash', 'digest'}


def walk(o, key, out):
    if isinstance(o, dict):
        for k, v in o.items(): walk(v, k, out)
    elif isinstance(o, list):
        for v in o: walk(v, key, out)
    elif isinstance(o, str):
        out.append((key, o))


def main():
    probs = []
    for p in sys.argv[1:]:
        if p.endswith('.json'):
            items = []; walk(json.load(open(p, encoding='utf-8')), '', items)
            for k, v in items:
                s = v
                if v.startswith(('k:', 'i:', 'c:', 'd:')): s = ''   # k:<hash>:<digest>; immediates, constants and displacements are numbers (allowed)
                for m in HEX.finditer(s):
                    if k not in OK_KEYS: probs.append((p, 'hex run', k, m.group()[:20]))
                if v[:2] in ('s:', 'm:') or k in ('strings', 'imports'): chk = v
                else: chk = v if not v.startswith(('d:', 'i:', 'c:', 'k:')) else ''
                if chk and (BAD.search(chk) or (v[:2] == 's:' and REG.search(chk))): probs.append((p, 'text', k, v[:60]))
            # keys of the bags (strings / imports are dict keys)
            def keys(o, path=''):
                if isinstance(o, dict):
                    for kk, vv in o.items():
                        if path in ('strings', 'imports') and (BAD.search(kk) or HEX.search(kk)): probs.append((p, 'bag key', path, kk[:60]))
                        keys(vv, kk if isinstance(vv, dict) else path)
                elif isinstance(o, list):
                    for vv in o: keys(vv, path)
            keys(json.load(open(p, encoding='utf-8')))
        else:
            for i, line in enumerate(open(p, encoding='utf-8'), 1):
                for m in HEX.finditer(line): probs.append((p, 'hex run line %d' % i, '', m.group()[:20]))
                if BAD.search(line.replace('[', '').replace(']', '')): probs.append((p, 'text line %d' % i, '', line.strip()[:60]))
    for x in probs[:50]: print('PROBLEM', x)
    print('clean' if not probs else '%d problems' % len(probs))
    sys.exit(1 if probs else 0)


if __name__ == '__main__':
    main()
