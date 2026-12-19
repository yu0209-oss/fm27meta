"""scrub_check.py - privacy gate: scans EVERY file of the repository (text and binary, ASCII and UTF-16LE, file names too) and must report 0 hits before anything is published.

usage (from the repository root):  python tools/scrub_check.py [--root .] [--allow-handle yu0209-oss]

Looks for: local drive paths and local folder names, the e-mail address and user name of the git identity configured on THIS machine (read at run time, never stored here),
any e-mail address other than a GitHub noreply of the allowed handle, GitHub handles other than the allowed one, access tokens, and store-licensing / activation material.
The patterns are assembled from fragments at run time, so this file does not contain what it looks for. Exit code 0 = 0 hits.
"""
import argparse, getpass, os, re, subprocess, sys
from pathlib import Path


def b(*parts): return ''.join(parts)


def git_cfg(key):
    try: return subprocess.run(['git', 'config', '--global', key], capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception: return ''


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default=str(Path(__file__).resolve().parent.parent)); ap.add_argument('--allow-handle', default='yu0209-oss')
    a = ap.parse_args(); root = Path(a.root).resolve(); allow = a.allow_handle.lower()
    rules = [  # (label, compiled regex over text)
        ('drive path (letter + colon + slash)', re.compile(r'(?<![A-Za-z0-9_])[A-Za-z]:[\\/](?!/)')),
        ('user profile path', re.compile(b(r'(?i)[\\/]', 'Us', 'ers', r'[\\/]'))),
        ('posix-style local path', re.compile(b('/', 'f/', 'fm', '27'))),
        ('local tmp folder', re.compile(b('fm', '27', r'[\\/]', 'tmp'))),
        ('agent folder name', re.compile(b('age', 'nt_'))),
        ('github token', re.compile(r'\b(?:gh[opusr]_[A-Za-z0-9]{6,}|' + b('github', '_pat_') + r'[A-Za-z0-9_]{6,})')),
        ('store-licensing / activation material', re.compile(r'(?i)(?:' + b('den', 'uvo') + '|' + b('steam', '_appid') + '|' + b('steam', '_api') + '|' + b('Microsoft', 'Game', r'\.config') + '|' + b('msix', 'vc') + r'|\.' + b('x', 'vc') + r'\b|\bproduct key\b|\blicen[sc]e key\b|\bactivation (?:key|code)\b|\bcd.?key\b|\bkeygen\b|\bcrack(?:ed)?\b|\b' + b('d', 'rm') + r'\b)')),
    ]
    email_rx = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+')
    handle_rx = re.compile(r'github\.com[/:]([A-Za-z0-9_-]+)', re.I)
    mention_rx = re.compile(r'(?<![\w@./"\'`$-])@([A-Za-z][A-Za-z0-9-]{2,38})\b')
    literals = []   # (label, str) matched case-insensitively as plain text, taken from this machine
    gem, gnm = git_cfg('user.email'), git_cfg('user.name')
    if gem: literals += [('global git e-mail', gem), ('global git e-mail local part', gem.split('@')[0])]
    if gnm and len(gnm) >= 3: literals.append(('global git user name', gnm))
    try:
        home = Path.home().name
        if len(home) >= 4: literals.append(('home folder name', home))
        usr = getpass.getuser()
        if len(usr) >= 4 and usr != home: literals.append(('login name', usr))
    except Exception: pass
    hits = []; nfiles = 0; nbytes = 0
    files = [p for p in sorted(root.rglob('*')) if p.is_file() and '.git' not in p.relative_to(root).parts]
    for p in files:
        rel = p.relative_to(root).as_posix(); nfiles += 1
        data = p.read_bytes(); nbytes += len(data)
        texts = [('ascii', data.decode('latin-1')), ('utf8', data.decode('utf-8', 'replace'))]
        try: texts.append(('utf16', data.decode('utf-16-le', 'ignore')))
        except Exception: pass
        seen = set()
        def add(label, m, enc):
            key = (label, m)
            if key in seen: return
            seen.add(key); hits.append((rel, label + ' [' + enc + ']', m[:80]))
        for enc, t in texts:
            for label, rx in rules:
                for m in rx.finditer(t):
                    s = m.group(0)
                    if label.startswith('drive path') and t[m.end():m.end() + 7].lower() == 'windows': continue      # the system fonts folder of the OS (UitkFont.cs)
                    add(label, s, enc)
            for m in email_rx.finditer(t):
                s = m.group(0).lower()
                if s.endswith('@users.noreply.github.com') and s.split('@')[0].split('+')[-1] == allow: continue
                add('e-mail address', m.group(0)[:2] + '***@' + m.group(0).split('@')[-1][:3] + '***', enc)
            for m in handle_rx.finditer(t):
                if m.group(1).lower() != allow: add('github handle', m.group(0), enc)
            if p.suffix.lower() in ('.md', '.txt', '.json'):
                for m in mention_rx.finditer(t):
                    if m.group(1).lower() != allow: add('@mention', m.group(0), enc)
            tl = t.lower()
            for label, lit in literals:
                if lit.lower() in tl: add(label, '<value of this machine, not shown>', enc)
        for label, lit in literals:
            if lit.lower() in rel.lower(): hits.append((rel, label + ' [file name]', '<not shown>'))
        for label, rx in rules:
            if rx.search(rel): hits.append((rel, label + ' [file name]', rel[:80]))
    # commit identities of a local repo, if any
    if (root / '.git').exists():
        try:
            out = subprocess.run(['git', '-C', str(root), 'log', '--all', '--format=%an|%ae|%cn|%ce|%B'], capture_output=True, text=True, timeout=60).stdout
            for line in out.splitlines():
                for m in email_rx.finditer(line):
                    s = m.group(0).lower()
                    if not (s.endswith('@users.noreply.github.com') and s.split('@')[0].split('+')[-1] == allow) and b('noreply@', 'anthropic.com') not in s: hits.append(('.git history', 'commit e-mail', m.group(0)))
            for label, lit in literals:
                if lit.lower() in out.lower(): hits.append(('.git history', label, '<not shown>'))
        except Exception as e:
            hits.append(('.git history', 'could not read git log', str(e)))
    print('scanned %d files, %d bytes (text + binary, ascii / utf-8 / utf-16le), %d machine-specific literals checked, %d rule patterns' % (nfiles, nbytes, len(literals), len(rules) + 3))
    for h in hits: print('HIT  %-40s %-45s %s' % h)
    print('SCRUB RESULT: %d hits' % len(hits))
    return 0 if not hits else 1


if __name__ == '__main__':
    sys.exit(main())
