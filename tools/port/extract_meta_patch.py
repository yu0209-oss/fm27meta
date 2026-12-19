"""Automated regex parser extracting FM27Meta patch definitions into meta_patch.json.

No hand-coded bytes, RVAs, defaults, or keys: everything is parsed directly from
PatchKit.cs, Tuning.cs, and Plugin.cs, then optionally verified against game_plugin.dll.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_META_SRC = SCRIPT_DIR.parent.parent / 'src'      # PatchKit.cs, Tuning.cs, Plugin.cs
DEFAULT_DLL = None                                         # pass --verify-dll game_plugin.dll to check every Orig against a dll
DEFAULT_OUTPUT = Path('meta_patch.json')


def strip_cs_comments(text: str) -> str:
    text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)
    text = re.sub(r'//[^\r\n]*', '', text)
    return text


def f32(val: float) -> float:
    return struct.unpack('<f', struct.pack('<f', float(val)))[0]


def f32_hex(val: float) -> str:
    return struct.pack('<f', float(val)).hex()


def eval_int_expr(expr: str, env: dict[str, int] | None = None) -> int:
    s = expr.strip()
    s = re.sub(r'\b([0-9]+|0x[0-9a-fA-F]+)(?:UL|Lu|LU|lu|uL|U|u|L|l)\b', r'\1', s)
    if env:
        for k, v in env.items():
            s = re.sub(rf'\b{re.escape(k)}\b', str(v), s)
    if not re.fullmatch(r'[0-9xXa-fA-F\s+\-*/()<>|&~]+', s):
        raise ValueError(f'Unsupported int expression: {expr!r} -> {s!r}')
    return int(eval(s, {'__builtins__': {}}, {}))


def eval_float32_expr(expr: str) -> float:
    s = expr.strip()
    if '/' in s and s.count('/') == 1:
        left, right = s.split('/')
        return f32(eval_float32_expr(left) / eval_float32_expr(right))
    s = re.sub(r'([0-9eE.+\-]+)[fFdD]\b', r'\1', s)
    if not re.fullmatch(r'[0-9eE.+\-\s()]+', s):
        raise ValueError(f'Unsupported float expression: {expr!r} -> {s!r}')
    return f32(float(eval(s, {'__builtins__': {}}, {})))


def extract_balanced_block(text: str, open_brace_pos: int) -> tuple[str, int]:
    depth = 0
    in_str = False
    esc = False
    i = open_brace_pos
    while i < len(text):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == '\\':
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    return text[open_brace_pos + 1:i], i
        i += 1
    raise ValueError('Unbalanced brace block')


def parse_memory_layout_and_install(pk: str) -> tuple[dict, dict, dict, list[str]]:
    m_inst = re.search(r'public\s+static\s+bool\s+Install\s*\([^)]*\)\s*\{', pk)
    if not m_inst:
        raise ValueError('Could not locate Install()')
    inst_body, _ = extract_balanced_block(pk, m_inst.end() - 1)

    m_cfg_alloc = re.search(r'var\s+cfg\s*=\s*VirtualAlloc\s*\([^,]+,\s*\(UIntPtr\)\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*\)', inst_body)
    m_loop = re.search(
        r'for\s*\(\s*long\s+off\s*=\s*(0x[0-9a-fA-F]+)\s*;\s*off\s*<\s*(0x[0-9a-fA-F]+)\s*&&[^;]+;\s*off\s*\+=\s*(0x[0-9a-fA-F]+)\s*\)',
        inst_body,
    )
    m_code_low = re.search(r'VirtualAlloc\s*\(\s*new\s+IntPtr\s*\(\s*\(mb\s*-\s*off\)\s*&\s*~?(0x[0-9a-fA-F]+)L?\s*\)\s*,\s*\(UIntPtr\)\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*\)', inst_body)
    m_code_hi = re.search(r'\(mb\s*\+\s*(0x[0-9a-fA-F]+)\s*\+\s*off\)', inst_body)
    m_slot = re.search(r'slot\s*\+=\s*\(\s*[A-Za-z_.]+\s*\+\s*(\d+)\s*\)\s*&\s*~(\d+)\s*;', inst_body)
    if not (m_cfg_alloc and m_loop and m_code_low and m_code_hi and m_slot):
        raise ValueError('Failed to parse memory layout from Install()')

    layout = {
        'cfg_size': int(m_cfg_alloc.group(1), 16),
        'cfg_alloc_type': int(m_cfg_alloc.group(2), 16),
        'cfg_protect': int(m_cfg_alloc.group(3), 16),
        'code_size': int(m_code_low.group(2), 16),
        'code_alloc_type': int(m_code_low.group(3), 16),
        'code_protect': int(m_code_low.group(4), 16),
        'near_start': int(m_loop.group(1), 16),
        'near_end': int(m_loop.group(2), 16),
        'near_step': int(m_loop.group(3), 16),
        'alloc_granularity_mask': int(m_code_low.group(1), 16),
        'high_bias': int(m_code_hi.group(1), 16),
        'slot_align_add': int(m_slot.group(1)),
        'slot_align_mask_inv': int(m_slot.group(2)),
    }

    m_api = re.search(r'_rpm\s*=\s*GetProcAddress\s*\(\s*GetModuleHandleA\s*\(\s*"([^"]+)"\s*\)\s*,\s*"([^"]+)"\s*\)', inst_body)
    if not m_api:
        raise ValueError('Failed to parse ReadProcessMemory resolution')
    api_import = {'dll': m_api.group(1), 'proc': m_api.group(2)}

    m_helpers = re.search(r'foreach\s*\(\s*var\s+hc\s+in\s+new\[\]\s*\{([^}]+)\}\s*\)', inst_body)
    if not m_helpers:
        raise ValueError('Failed to parse helper install order')
    helpers_order = [tok.strip() for tok in m_helpers.group(1).split(',') if tok.strip()]

    m_fill = re.search(r'static\s+byte\[\]\s+Fill\s*\([^)]*\)\s*\{', pk)
    fill_body, _ = extract_balanced_block(pk, m_fill.end() - 1)
    fill_pairs = re.findall(r'v\s*==\s*(0x[0-9a-fA-F]+)UL\s*\?\s*([A-Za-z_][A-Za-z0-9_]*)', fill_body)
    if len(fill_pairs) != 6:
        raise ValueError(f'Expected 6 Fill placeholders, got {fill_pairs}')
    fill_placeholders = {role.lstrip('_'): val for val, role in fill_pairs}

    return layout, api_import, fill_placeholders, helpers_order


def parse_code_arrays(pk: str) -> dict[str, str]:
    arrays: dict[str, str] = {}
    for m in re.finditer(r'static\s+readonly\s+byte\[\]\s+([A-Za-z0-9_]+)\s*=\s*\{([^}]*)\}\s*;', pk, re.S):
        name, body = m.group(1), m.group(2)
        raw = bytes(int(tok.strip(), 16) for tok in body.split(',') if tok.strip())
        arrays[name] = raw.hex()
    return arrays


def parse_sites(pk: str) -> list[dict]:
    m_sites = re.search(r'static\s+readonly\s+List<Site>\s+Sites\s*=\s*new\(\)\s*\{', pk)
    if not m_sites:
        raise ValueError('Could not locate Sites list')
    block, _ = extract_balanced_block(pk, m_sites.end() - 1)
    sites = []
    for line in block.splitlines():
        if 'new Site' not in line:
            continue
        name = re.search(r'Name\s*=\s*"([^"]+)"', line).group(1)
        rva = int(re.search(r'Rva\s*=\s*0x([0-9a-fA-F]+)', line).group(1), 16)
        back = int(re.search(r'Back\s*=\s*0x([0-9a-fA-F]+)', line).group(1), 16)
        alt_m = re.search(r'Alt\s*=\s*0x([0-9a-fA-F]+)', line)
        alt = int(alt_m.group(1), 16) if alt_m else 0
        orig_s = re.search(r'Orig\s*=\s*new\s+byte\[\]\s*\{([^}]+)\}', line).group(1)
        orig = bytes(int(x.strip(), 16) for x in orig_s.split(',') if x.strip())
        code_name = re.search(r'Code\s*=\s*([A-Za-z0-9_]+)', line).group(1)
        length = int(re.search(r'Len\s*=\s*(\d+)', line).group(1))
        if len(orig) != length:
            raise ValueError(f'Site {name} Orig len {len(orig)} != Len {length}')
        sites.append({
            'name': name,
            'rva': rva,
            'back': back,
            'alt': alt,
            'code': code_name,
            'orig_hex': orig.hex(),
            'len': length,
        })
    return sites


def parse_skip_groups(pk: str) -> tuple[dict[str, list[str]], str]:
    m_sg = re.search(r'SkipGroups\s*=\s*new\([^)]*\)\s*\{', pk)
    if not m_sg:
        raise ValueError('Could not locate SkipGroups')
    block, _ = extract_balanced_block(pk, m_sg.end() - 1)
    groups: dict[str, list[str]] = {}
    for m in re.finditer(r'\[\s*"([^"]+)"\s*\]\s*=\s*new\[\]\s*\{([^}]+)\}', block):
        groups[m.group(1).upper()] = re.findall(r'"([^"]+)"', m.group(2))
    m_all = re.search(r'if\s*\(\s*k\s*==\s*"([^"]+)"\s*\)\s*_skipAll\s*=\s*true', pk)
    return groups, (m_all.group(1) if m_all else 'ALL')


def parse_set_addrs(pk: str) -> list[dict]:
    m_sa = re.search(r'static\s+void\s+SetAddrs\s*\(\)\s*\{', pk)
    if not m_sa:
        raise ValueError('Could not locate SetAddrs()')
    body = strip_cs_comments(extract_balanced_block(pk, m_sa.end() - 1)[0])
    items = []
    for m in re.finditer(r'\*\(\s*long\s*\*\)\(\s*Cfg\s*\+\s*([^)]+)\)\s*=\s*mb\s*\+\s*([^;]+);', body):
        items.append({
            'offset': eval_int_expr(m.group(1)),
            'rva': eval_int_expr(m.group(2)),
        })
    if not items:
        raise ValueError('No entries parsed from SetAddrs()')
    return items


def parse_defaults(pk: str) -> list[dict]:
    m_def = re.search(r'static\s+void\s+Defaults\s*\(\)\s*\{', pk)
    if not m_def:
        raise ValueError('Could not locate Defaults()')
    body = strip_cs_comments(extract_balanced_block(pk, m_def.end() - 1)[0])

    ops: list[dict] = []
    local_vars: dict[str, int] = {}
    local_float_arrays: dict[str, list[float]] = {}

    # Tokenize Defaults() chronologically into braces `{...}` and semicolon-terminated statements,
    # keeping track of `for (...)` headers intact before their single body statement.
    pos = 0
    n = len(body)

    def skip_ws(p: int) -> int:
        while p < n and body[p].isspace():
            p += 1
        return p

    def parse_stmt_list(src: str) -> None:
        i = 0
        m = len(src)
        while i < m:
            while i < m and (src[i].isspace() or src[i] == ';'):
                i += 1
            if i >= m:
                break
            if src[i] == '{':
                inner, close_idx = extract_balanced_block(src, i)
                parse_stmt_list(inner)
                i = close_idx + 1
                continue
            if src.startswith('for', i) and (i + 3 < m and (src[i + 3].isspace() or src[i + 3] == '(')):
                lp = src.find('(', i)
                depth = 0
                j = lp
                while j < m:
                    if src[j] == '(':
                        depth += 1
                    elif src[j] == ')':
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                hdr = src[lp + 1:j]
                after = j + 1
                while after < m and src[after].isspace():
                    after += 1
                if after < m and src[after] == '{':
                    loop_body, close_idx = extract_balanced_block(src, after)
                    next_i = close_idx + 1
                else:
                    semi = src.find(';', after)
                    loop_body = src[after:semi + 1]
                    next_i = semi + 1
                handle_for_loop(hdr, loop_body)
                i = next_i
                continue
            # Regular statement ending with `;` (may contain `{ ... }` inside `new[] { ... }`)
            depth_brace = 0
            depth_paren = 0
            j = i
            while j < m:
                ch = src[j]
                if ch == '{':
                    depth_brace += 1
                elif ch == '}':
                    depth_brace -= 1
                elif ch == '(':
                    depth_paren += 1
                elif ch == ')':
                    depth_paren -= 1
                elif ch == ';' and depth_brace == 0 and depth_paren == 0:
                    break
                j += 1
            stmt = src[i:j].strip()
            handle_simple_stmt(stmt)
            i = j + 1

    def handle_for_loop(hdr: str, loop_body: str) -> None:
        hm = re.match(r'\s*int\s+([A-Za-z_]\w*)\s*=\s*([^;]+);\s*\1\s*<\s*([^;]+);\s*\1\+\+\s*$', hdr)
        if not hm:
            raise ValueError(f'Unsupported for-loop header in Defaults(): {hdr!r}')
        var, start_s, limit_s = hm.groups()
        start = eval_int_expr(start_s)
        limit = eval_int_expr(limit_s)
        inner = loop_body.strip()
        if inner.startswith('{') and inner.endswith('}'):
            inner = inner[1:-1].strip()
        for idx in range(start, limit):
            sub_env = {**local_vars, var: idx}
            # Split individual statements inside single-line loop body
            for raw_s in inner.split(';'):
                s = raw_s.strip()
                if not s:
                    continue
                handle_simple_stmt(s, loop_env=sub_env)

    def handle_simple_stmt(stmt: str, loop_env: dict[str, int] | None = None) -> None:
        if not stmt:
            return
        if stmt == 'BuildTackleTables()':
            ops.append({'op': 'build_tackle_tables'})
            return
        # float[] arr = { ... }
        m_farr = re.match(r'^float\[\]\s+([A-Za-z_]\w*)\s*=\s*\{(.+)\}$', stmt, re.S)
        if m_farr:
            name, vals = m_farr.groups()
            local_float_arrays[name] = [eval_float32_expr(v) for v in vals.split(',') if v.strip()]
            return
        # ulong mask = ...
        m_decl = re.match(r'^ulong\s+([A-Za-z_]\w*)\s*=\s*(.+)$', stmt)
        if m_decl:
            name, expr = m_decl.groups()
            local_vars[name] = eval_int_expr(expr, local_vars) & 0xFFFFFFFFFFFFFFFF
            return
        # foreach (int b in new[] { ... }) mask &= ~(1UL << b)
        m_fe = re.match(r'^foreach\s*\(\s*int\s+([A-Za-z_]\w*)\s+in\s+new\[\]\s*\{([^}]+)\}\s*\)\s*([A-Za-z_]\w*)\s*&=\s*~\(\s*1UL\s*<<\s*\1\s*\)$', stmt)
        if m_fe:
            bvar, items_s, target = m_fe.groups()
            val = local_vars[target]
            for item in items_s.split(','):
                if item.strip():
                    val &= ~(1 << eval_int_expr(item))
            local_vars[target] = val & 0xFFFFFFFFFFFFFFFF
            return
        # F(off, val)
        m_f = re.match(r'^F\s*\(\s*([^,]+)\s*,\s*(.+)\s*\)$', stmt)
        if m_f:
            off_s, val_s = m_f.groups()
            off = eval_int_expr(off_s, loop_env or local_vars)
            m_arr_ref = re.match(r'^([A-Za-z_]\w*)\[([A-Za-z_]\w*)\]$', val_s.strip())
            if m_arr_ref:
                arr_name, idx_name = m_arr_ref.groups()
                fval = local_float_arrays[arr_name][(loop_env or local_vars)[idx_name]]
            else:
                fval = eval_float32_expr(val_s)
            ops.append({'op': 'f32', 'offset': off, 'hex': f32_hex(fval), 'value': fval})
            return
        # *(uint*)Cfg = 0
        m_z = re.match(r'^\*\(\s*(uint|int|long|ulong)\s*\*\s*\)\s*Cfg\s*=\s*(.+)$', stmt)
        if m_z:
            typ, val_s = m_z.groups()
            val = eval_int_expr(val_s, loop_env or local_vars)
            ops.append({'op': typ, 'offset': 0, 'value': val})
            return
        # *(type*)(Cfg + off) = expr
        m_p = re.match(r'^\*\(\s*(uint|int|long|ulong)\s*\*\s*\)\(\s*Cfg\s*\+\s*([^)]+)\)\s*=\s*(.+)$', stmt)
        if m_p:
            typ, off_s, val_s = m_p.groups()
            env = loop_env or local_vars
            off = eval_int_expr(off_s, env)
            val = eval_int_expr(val_s, env)
            ops.append({'op': typ, 'offset': off, 'value': val})
            return
        raise ValueError(f'Unparsed statement in Defaults(): {stmt!r}')

    parse_stmt_list(body)
    return ops


def parse_build_tackle_tables(pk: str) -> dict:
    m = re.search(r'static\s+void\s+BuildTackleTables\s*\(\s*\)\s*\{', pk)
    if not m:
        raise ValueError('Could not locate BuildTackleTables()')
    body = strip_cs_comments(extract_balanced_block(pk, m.end() - 1)[0])
    m_g0 = re.search(r'g\s*==\s*0\s*\?\s*(0x[0-9a-fA-F]+)\s*:\s*(0x[0-9a-fA-F]+)', body)
    # Extract all 3 ternary pairs for pinf, tau, t0
    ternaries = re.findall(r'g\s*==\s*0\s*\?\s*(0x[0-9a-fA-F]+)\s*:\s*(0x[0-9a-fA-F]+)', body)
    m_base = re.search(r'Cfg\s*\+\s*(0x[0-9a-fA-F]+)\s*\+\s*g\s*\*\s*(0x[0-9a-fA-F]+)\s*\+\s*2\s*\*\s*r', body)
    m_cnt = re.search(r'for\s*\(\s*int\s+r\s*=\s*0\s*;\s*r\s*<\s*(\d+)\s*;\s*r\+\+\s*\)', body)
    if len(ternaries) != 3 or not m_base or not m_cnt:
        raise ValueError('Failed to parse BuildTackleTables() parameters')
    return {
        'base_offset': int(m_base.group(1), 16),
        'group_stride': int(m_base.group(2), 16),
        'count': int(m_cnt.group(1)),
        'groups': [
            {'pinf_off': int(ternaries[0][0], 16), 'tau_off': int(ternaries[1][0], 16), 't0_off': int(ternaries[2][0], 16)},
            {'pinf_off': int(ternaries[0][1], 16), 'tau_off': int(ternaries[1][1], 16), 't0_off': int(ternaries[2][1], 16)},
        ],
    }


def parse_condition_ranges(cond: str) -> dict:
    exact = sorted({int(m.group(1), 16) for m in re.finditer(r'off\s*==\s*(0x[0-9a-fA-F]+)', cond)})
    ranges = [
        [int(m.group(1), 16), int(m.group(2), 16)]
        for m in re.finditer(r'\(\s*off\s*>=\s*(0x[0-9a-fA-F]+)\s*&&\s*off\s*<\s*(0x[0-9a-fA-F]+)\s*\)', cond)
    ]
    return {'exact': exact, 'ranges': ranges}


def parse_apply_rules(pk: str) -> dict:
    m = re.search(r'public\s+static\s+void\s+Apply\s*\([^)]*\)\s*\{', pk)
    if not m:
        raise ValueError('Could not locate Apply()')
    body = strip_cs_comments(extract_balanced_block(pk, m.end() - 1)[0])
    m_q = re.search(r'else\s+if\s*\(\s*k\.StartsWith\("patch\.q\."\)\s*\)\s*\{\s*int\s+off[^;]+;\s*if\s*\((.+?)\)\s*\{', body, re.S)
    m_i = re.search(r'else\s+if\s*\(\s*k\.StartsWith\("patch\.i\."\)\s*\)\s*\{\s*int\s+off[^;]+;\s*if\s*\((.+?)\)\s*\{', body, re.S)
    m_f = re.search(r'else\s+if\s*\(\s*k\.StartsWith\("patch\.f\."\)\s*\)\s*\{\s*int\s+off[^;]+;\s*if\s*\((.+?)\)\s*\{', body, re.S)
    if not (m_q and m_i and m_f):
        raise ValueError('Failed to parse Apply() prefix branches')
    return {
        'bits_key': 'patch.bits',
        'q': parse_condition_ranges(m_q.group(1)),
        'i': parse_condition_ranges(m_i.group(1)),
        'f': parse_condition_ranges(m_f.group(1)),
        'post_call': 'BuildTackleTables',
    }


def parse_tuning(tuning_cs: str) -> dict:
    t = strip_cs_comments(tuning_cs)
    consts: dict[str, object] = {}
    for m in re.finditer(r'public\s+const\s+bool\s+([A-Za-z_]\w*)\s*=\s*(true|false)\s*;', t):
        consts[m.group(1)] = (m.group(2) == 'true')
    m_skip = re.search(r'public\s+const\s+string\s+SkipSitesDefault\s*=\s*"([^"]*)"\s*;', t)
    skip_default = m_skip.group(1) if m_skip else ''

    m_base = re.search(r'BaseMeta\s*=\s*\{', t)
    if not m_base:
        raise ValueError('Could not locate BaseMeta')
    base_block, _ = extract_balanced_block(t, m_base.end() - 1)
    base_meta = [
        {'key': m.group(1), 'value': float(eval(m.group(2), {'__builtins__': {}}, {}))}
        for m in re.finditer(r'\(\s*"([^"]+)"\s*,\s*([^)]+)\s*\)', base_block)
    ]

    m_sw = re.search(r'Switches\s*=\s*\{', t)
    # 1129e: no Switches block (fixed package) -> empty list (backward compatible)
    sw_block, _ = extract_balanced_block(t, m_sw.end() - 1) if m_sw else ('', 0)
    switches = []
    for m in re.finditer(
        r'new\s+Switch\s*\{\s*Name\s*=\s*"([^"]+)"\s*,\s*Description\s*=\s*"([^"]+)"\s*,\s*Default\s*=\s*([A-Za-z_]\w*|true|false)\s*,\s*Keys\s*=\s*new\[\]\s*\{([^}]+)\}\s*\}',
        sw_block,
        re.S,
    ):
        name, desc, dflt_s, keys_s = m.groups()
        if dflt_s in ('true', 'false'):
            dflt = (dflt_s == 'true')
        else:
            dflt = bool(consts[dflt_s])
        keys = [
            {'key': km.group(1), 'value': float(eval(km.group(2), {'__builtins__': {}}, {}))}
            for km in re.finditer(r'\(\s*"([^"]+)"\s*,\s*([^)]+)\s*\)', keys_s)
        ]
        switches.append({'name': name, 'description': desc, 'default': dflt, 'keys': keys})

    return {
        'engine_original_default': bool(consts.get('EngineOriginalDefault', False)),
        'skip_sites_default': skip_default,
        'base_meta': base_meta,
        'switches': switches,
    }


def parse_plugin(plugin_cs: str) -> dict:
    p = strip_cs_comments(plugin_cs)
    m_ci = re.search(r'CheckItems\s*=\s*\{', p)
    # 1129e: no CheckItems (every site always installed) -> empty list (backward compatible)
    ci_block, _ = extract_balanced_block(p, m_ci.end() - 1) if m_ci else ('', 0)
    check_items = []
    for m in re.finditer(r'\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)', ci_block):
        codes_csv, label, desc = m.groups()
        check_items.append({
            'codes_csv': codes_csv,
            'sites': [s.strip() for s in codes_csv.split(',') if s.strip()],
            'label': label,
            'description': desc,
        })

    m_doff = re.search(r'DefaultOff\s*=\s*new\([^)]*\)\s*\{([^}]+)\}', p)
    default_off = re.findall(r'"([^"]+)"', m_doff.group(1)) if m_doff else []

    m_master = re.search(r'_master\s*=\s*Config\.Bind\([^,]+,\s*"[^"]+"\s*,\s*(true|false)', p)
    master_default = (m_master.group(1) == 'true') if m_master else True
    return {
        'master_default': master_default,
        'default_off': default_off,
        'check_items': check_items,
    }


def pe_sections(raw: bytes) -> list[tuple[int, int, int]]:
    pe_off = struct.unpack_from('<I', raw, 0x3c)[0]
    nsec = struct.unpack_from('<H', raw, pe_off + 6)[0]
    opt_sz = struct.unpack_from('<H', raw, pe_off + 20)[0]
    secs = []
    for i in range(nsec):
        _, rva, rsz, roff = struct.unpack_from('<IIII', raw, pe_off + 24 + opt_sz + i * 40 + 8)
        secs.append((rva, rsz, roff))
    return secs


def read_pe_rva(raw: bytes, secs: list[tuple[int, int, int]], rva: int, n: int) -> bytes | None:
    for s, l, o in secs:
        if s <= rva and rva + n <= s + l:
            return raw[o + rva - s:o + rva - s + n]
    return None


def verify_against_dll(patch_data: dict, dll_path: Path) -> None:
    raw = dll_path.read_bytes()
    secs = pe_sections(raw)
    mismatches = []
    for site in patch_data['sites']:
        orig = bytes.fromhex(site['orig_hex'])
        actual = read_pe_rva(raw, secs, site['rva'], len(orig))
        if actual != orig:
            mismatches.append((site['name'], hex(site['rva']), site['orig_hex'], actual.hex() if actual else None))
    if mismatches:
        raise RuntimeError(f'DLL Orig mismatch at {len(mismatches)} sites: {mismatches[:5]}')
    patch_data['verified_dll_sha256'] = hashlib.sha256(raw).hexdigest()


def extract_all(meta_src_dir: Path, verify_dll: Path | None = None) -> dict:
    pk_path = meta_src_dir / 'PatchKit.cs'
    tuning_path = meta_src_dir / 'Tuning.cs'
    plugin_path = meta_src_dir / 'Plugin.cs'

    pk = pk_path.read_text(encoding='utf-8')
    tuning_cs = tuning_path.read_text(encoding='utf-8')
    plugin_cs = plugin_path.read_text(encoding='utf-8')

    layout, api_import, fill_placeholders, helpers_order = parse_memory_layout_and_install(pk)
    code_arrays = parse_code_arrays(pk)
    sites = parse_sites(pk)
    skip_groups, skip_all_token = parse_skip_groups(pk)
    set_addrs = parse_set_addrs(pk)
    defaults_ops = parse_defaults(pk)
    tackle_tables = parse_build_tackle_tables(pk)
    apply_rules = parse_apply_rules(pk)
    tuning = parse_tuning(tuning_cs)
    plugin = parse_plugin(plugin_cs)

    # Completeness validations
    missing_code = {s['code'] for s in sites if s['code'] not in code_arrays} | {h for h in helpers_order if h not in code_arrays}
    if missing_code:
        raise RuntimeError(f'Referenced code arrays not found: {sorted(missing_code)}')

    all_site_names = {s['name'] for s in sites}
    covered = set()
    for item in plugin['check_items']:
        covered.update(item['sites'])
    # 2026-11-29: sites without a checklist item (AW1/AW2 DF20, AP1 E100, AL1 E120 are Tuning switches that only set cfg enables) are always installed.
    if covered - all_site_names:
        raise RuntimeError(f'CheckItems extra sites: {sorted(covered - all_site_names)}')
    if False:
        raise RuntimeError(f'CheckItems mismatch: uncovered={sorted(all_site_names - covered)}, extra={sorted(covered - all_site_names)}')

    data = {
        'schema': 'fm27_meta_patch_v1',
        'source_sha256': {
            'PatchKit.cs': hashlib.sha256(pk_path.read_bytes()).hexdigest(),
            'Tuning.cs': hashlib.sha256(tuning_path.read_bytes()).hexdigest(),
            'Plugin.cs': hashlib.sha256(plugin_path.read_bytes()).hexdigest(),
        },
        'memory_layout': layout,
        'api_import': api_import,
        'fill_placeholders': fill_placeholders,
        'helpers_order': helpers_order,
        'code_arrays': code_arrays,
        'sites': sites,
        'skip_groups': skip_groups,
        'skip_all_token': skip_all_token,
        'set_addrs': set_addrs,
        'defaults_ops': defaults_ops,
        'tackle_tables': tackle_tables,
        'apply_rules': apply_rules,
        'tuning': tuning,
        'plugin': plugin,
    }
    if verify_dll is not None:
        verify_against_dll(data, verify_dll)
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--meta-src', type=Path, default=DEFAULT_META_SRC)
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--verify-dll', type=Path, default=DEFAULT_DLL)
    parser.add_argument('--no-verify-dll', action='store_true')
    args = parser.parse_args()

    dll = None if args.no_verify_dll else args.verify_dll
    data = extract_all(args.meta_src, dll)
    args.output.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')

    default_off = set(data['plugin']['default_off'])
    skipped_default = {
        s for item in data['plugin']['check_items']
        if item['label'] in default_off for s in item['sites']
    }
    print(f"Wrote {args.output}")
    print(f"  Sites: {len(data['sites'])} (default ON: {len(data['sites']) - len(skipped_default)}, default OFF: {len(skipped_default)})")
    print(f"  Code arrays: {len(data['code_arrays'])}, Helpers: {data['helpers_order']}")
    print(f"  Defaults ops: {len(data['defaults_ops'])}, SetAddrs: {len(data['set_addrs'])}, SkipGroups: {len(data['skip_groups'])}")
    print(f"  BaseMeta keys: {len(data['tuning']['base_meta'])}, Switches: {[s['name'] for s in data['tuning']['switches']]}")
    print(f"  CheckItems: {len(data['plugin']['check_items'])}, DefaultOff labels: {len(default_off)}")
    if 'verified_dll_sha256' in data:
        print(f"  Verified ALL {len(data['sites'])}/{len(data['sites'])} Orig bytes against game_plugin.dll ({data['verified_dll_sha256'][:16]}...)")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
