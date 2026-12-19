"""apply_ui_texts.py - ui_texts.json (the one place of every group's UI text) -> in/groups_ui_extra.json ('ko' / 'en' name + change of every group).
gen_groups_cs.py (F8 rows, Groups.g.cs) reads groups_ui_extra.json; nothing is typed into C# by hand.
Checks: every plugin group of groups_272.json has Korean and English name + description; Korean text contains Hangul, English text does not; no slider wording.
usage: python apply_ui_texts.py"""
import json, re, hashlib, sys
from pathlib import Path
R = Path(__file__).resolve().parent
TJ = json.loads((R / 'in' / 'ui_texts.json').read_text(encoding='utf-8')); T = TJ['groups']; CF = TJ['conflict']
G = json.loads((R / 'in' / 'groups_272.json').read_text(encoding='utf-8')); X = json.loads((R / 'in' / 'groups_ui_extra.json').read_text(encoding='utf-8'))
ids = [g['id'] for g in G['groups']]; errs = []
hangul = re.compile('[가-힣]')
for i in ids:
    t = T.get(i)
    if not t: errs.append(f'{i}: no text'); continue
    for k in ('name_ko', 'name_en', 'desc_ko', 'desc_en'):
        if not t.get(k, '').strip(): errs.append(f'{i}: {k} empty')
    if t.get('name_ko') and not hangul.search(t['name_ko'] + t['desc_ko']): errs.append(f'{i}: Korean text has no Hangul')
    if hangul.search(t.get('name_en', '') + t.get('desc_en', '')): errs.append(f'{i}: English text contains Hangul')
    if re.search('슬라이더|[Ss]lider', t['desc_ko'] + t['desc_en'] + t['name_ko'] + t['name_en']): errs.append(f'{i}: slider wording in text')
    if len(t['desc_ko']) > 520: errs.append(f'{i}: Korean description {len(t["desc_ko"])} chars (> 520)')
for k in ('title_ko', 'title_en', 'note_ko', 'note_en'):
    if not CF.get(k, '').strip(): errs.append(f'conflict.{k} empty')
if not hangul.search(CF['title_ko'] + CF['note_ko']) or hangul.search(CF['title_en'] + CF['note_en']): errs.append('conflict text: Hangul check')
extra = set(T) - set(ids)
if extra: errs.append(f'texts for unknown groups {extra}')
if errs: raise SystemExit('\n'.join(errs))
X['ko'] = {i: {'name': T[i]['name_ko'], 'change': T[i]['desc_ko']} for i in ids}
X['en'] = {i: {'name': T[i]['name_en'], 'change': T[i]['desc_en']} for i in ids}
X['conflict'] = CF
X['_ui_texts_sha256_16'] = hashlib.sha256((R / 'in' / 'ui_texts.json').read_bytes()).hexdigest()[:16]
(R / 'in' / 'groups_ui_extra.json').write_text(json.dumps(X, ensure_ascii=False, indent=1), encoding='utf-8')
print(f'groups_ui_extra.json updated: {len(ids)} groups ko+en, ui_texts sha {X["_ui_texts_sha256_16"]}; max Korean description {max(len(T[i]["desc_ko"]) for i in ids)} chars')
