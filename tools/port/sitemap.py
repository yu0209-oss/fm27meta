"""sitemap.py - map the sites of a patch spec (old dll RVAs) to the new dll by function pairing + instruction alignment, with a register-sensitive window check.
usage: python sitemap.py --old-dll OLD --new-dll NEW --work WORK --sites data/patch_plugin_r5d.json [--shift-delta 0x20]
reads WORK/s1_old.pkl s1_new.pkl s2_match.pkl, writes WORK/sites_map_raw.json. Status per site: OK / CHECK (look at it by hand) / FUNC_UNPAIRED / SITE_UNALIGNED / SITE_LEN_DIFF / ...
"""
import sys, os, json, collections, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
args = common.parse(ap, need_sites=True)
import sitemap_lib as SL
F = args.files
SL.load(args.old_dll, args.new_dll, F['s1_old'], F['s1_new'], F['s2'], args.sites, args.shift_delta, args.shift_lo, args.shift_hi)
SL.export(globals())
rows = []
for s in d['sites']:
    rva, back, alt, ln = s['rva'], s['back'], s['alt'], s['len']
    row = dict(name=s['name'], rva_A=rva, back_A=back, alt_A=alt, len=ln, orig_A=s['orig_hex'], code=s['code'])
    fi = IA.find_func(rva); row['fA'] = IA.funcs[fi] if fi >= 0 else None
    if fi < 0: row['status'] = 'NO_PDATA_A'; rows.append(row); continue
    j = pa[fi]
    if j < 0: row['status'] = 'FUNC_UNPAIRED'; rows.append(row); continue
    row['fB'] = IB.funcs[j]; row['func_hash_same'] = (ma[fi][1] == mb[j][1])
    a, b, amap, ratio = align(fi)
    row['func_ratio'] = round(ratio, 4)
    ai = {x.address: k for k, x in enumerate(a['insns'])}
    if rva not in ai: row['status'] = 'SITE_NOT_INSN_START'; rows.append(row); continue
    k0 = ai[rva]
    # span instructions: those starting in [rva, max(rva+len, back))  (back may be a skip target)
    span_end = max(rva + ln, back) if back < IA.funcs[fi][1] and back > rva else rva + ln
    # for far back (skip), only the first len bytes are overwritten; compare instrs covering len bytes + the jump target region start
    k1 = k0
    while k1 < len(a['insns']) and a['insns'][k1].address < rva + ln: k1 += 1
    site_ins = a['insns'][k0:k1]
    row['n_ins'] = len(site_ins)
    row['sum_len_A'] = sum(x.size for x in site_ins)
    newr = amap.get(rva)
    if newr is None: row['status'] = 'SITE_UNALIGNED'; rows.append(row); continue
    rB = b['insns'][newr].address
    # B site instrs
    bsite = []
    bad = 0
    for x in site_ins:
        y = amap.get(x.address)
        if y is None: bad += 1; continue
        bsite.append(b['insns'][y])
    row['rva_B'] = rB
    consec = (bad == 0 and all(bsite[q].address + bsite[q].size == bsite[q + 1].address for q in range(len(bsite) - 1)))
    row['site_consecutive'] = consec
    row['sum_len_B'] = sum(x.size for x in bsite)
    if row['sum_len_B'] != ln: row['status'] = 'SITE_LEN_DIFF'
    row['orig_B'] = bytes(IB.read(rB, ln)).hex()
    row['orig_same_bytes'] = (row['orig_B'] == s['orig_hex'])
    # exact masked text compare on site
    ta = [mtext(x) for x in site_ins]; tb = [mtext(x) for x in bsite]
    row['site_text_same'] = (ta == tb)
    row['site_text_same_shift'] = ([shiftA(x) for x in ta] == tb)
    if ta != tb: row['site_text_diff'] = [(x.address, x.mnemonic + ' ' + x.op_str, y.mnemonic + ' ' + y.op_str) for x, y in zip(site_ins, bsite) if mtext(x) != mtext(y)]
    # rip constants of the site
    cd = []
    for x, y in zip(site_ins, bsite):
        for (t1, d1), (t2, d2) in zip(ripdata(IA, x), ripdata(IB, y)):
            cd.append((hex(t1), hex(t2), d1[:8].hex(), d2[:8].hex(), d1[:16] == d2[:16]))
    row['rip_consts'] = cd
    # skipped region (back > rva+len): compare masked text of instrs between rva and back too
    bk = ai.get(back)
    if back != rva + ln:
        row['back_skip'] = back - rva - ln
    nb = amap.get(back)
    row['back_B'] = b['insns'][nb].address if nb is not None else None
    if nb is None and back in ai: row['back_B_status'] = 'UNALIGNED'
    if bk is None: row['back_B_status'] = 'BACK_NOT_INSN_START'
    # skip span text compare (instructions from site end to back)
    if bk is not None and bk > k1 and bk - k1 < 400:
        seg = a['insns'][k1:bk]; mism = 0
        for x in seg:
            y = amap.get(x.address)
            if y is None or mtext(x) != mtext(b['insns'][y]): mism += 1
        row['skip_span_ins'] = len(seg); row['skip_span_mism'] = mism
    # window compare +-12 instructions (register-sensitive), and consecutive-span back
    lo = max(0, k0 - 12); hi = min(len(a['insns']), (bk if bk is not None and bk > k0 and bk - k0 < 60 else k1) + 12)
    mism = []; shiftonly = 0
    for k in range(lo, hi):
        x = a['insns'][k]; y = amap.get(x.address)
        if y is None: mism.append((hex(x.address), 'UNALIGNED', mtext(x))); continue
        if mtext(x) != mtext(b['insns'][y]):
            if shiftA(mtext(x)) == mtext(b['insns'][y]): shiftonly += 1
            else: mism.append((hex(x.address), mtext(x), mtext(b['insns'][y])))
    row['win_n'] = hi - lo; row['win_mism'] = len(mism); row['win_shift_only'] = shiftonly; row['win_mism_list'] = mism[:8]
    stkc = stkmap[fi]; row['stack_changed'] = sorted([(hex(o), hex(n), c) for (o, n), c in stkc.items() if o != n])[:20]; row['stack_n_changed'] = sum(c for (o, n), c in stkc.items() if o != n); row['stack_n_same'] = sum(c for (o, n), c in stkc.items() if o == n)
    # alt
    if alt:
        if alt in ai:
            na = amap.get(alt); row['alt_B'] = b['insns'][na].address if na is not None else None
        else:
            fa = IA.find_func(alt)
            if fa >= 0 and IA.funcs[fa][0] == alt and pa[fa] >= 0:
                row['alt_B'] = IB.funcs[pa[fa]][0]; row['alt_func_hash_same'] = (ma[fa][1] == mb[pa[fa]][1])
            else: row['alt_B'] = None
    # global hit count of the old orig bytes in B (exact), and of the new orig bytes
    rows.append(row)
    if 'status' not in row:
        row['status'] = 'OK' if (consec and (row['site_text_same'] or row['site_text_same_shift']) and row['win_mism'] == 0) else 'CHECK'
json.dump(rows, open(F['sitemap'], 'w'), indent=1)
c = collections.Counter(r['status'] for r in rows); print(c)
for r in rows:
    if r['status'] != 'OK': print(r['name'], r['status'], {k: r.get(k) for k in ('site_text_same','win_mism','back_B','func_hash_same','sum_len_B')}, r.get('win_mism_list'), r.get('site_text_diff'))
