# site_hints - compiler-robust site hints for Steam porters without a Game Pass dll (issue #1)

Files (put the four `.py` tools next to `pelib.py` / `site_context.py` in `tools/port`, `site_hints.json` in `data/`):

| file | who runs it | what |
|---|---|---|
| `site_hints.py` | maintainer (needs the GP 27.2.1 dll) | writes `site_hints.json` |
| `hint_search.py` | porter (needs only their dll + `site_hints.json`) | ranks functions, aligns the site window, grades |
| `hint_lib.py` | imported by both | feature extractor, whole-dll scan (built on `pelib.analyze`, `site_context.func_hash`; no second normaliser) |
| `hint_eval.py`, `hint_scan.py` | validation | score a result against known positions / scan the json for code bytes |
| `site_hints.json` | data | 159 sites, 70 functions, window 32+32, ~0.9 MB |

## How a porter uses it (3 commands)
```
python tools/port/hint_search.py --dll STEAM/game_plugin.dll --hints data/site_hints.json --out W/hint_candidates.json --work W   # 1.5 min scan + 2-3 min search on 12 cores
python tools/port/steam_search.py --dll STEAM/game_plugin.dll --sites data/patch_plugin_r5c.json --context data/site_context.json --out W/steam_candidates.json
python tools/port/verify_sites.py --dll STEAM/game_plugin.dll --sites <your spec filled with the new rva / orig bytes>
```
`hint_candidates.json` has per site `grade` and `candidates` (top 3: `func_rva`, `site_rva`, `score`, `margin`, plus `fscore`, `ascore`, `local`, `pos_margin`). Take CONFIDENT as a strong lead (check with 3), LIKELY as a lead to inspect by hand, UNSURE only as a place to start looking. Where `steam_search` MATCH and a hint_search CONFIDENT agree, that is the strongest evidence you can get without the GP dll. If the player struct of your build is shifted against GP 27.2.1, pass `--shift-delta N` (band `--shift-lo/--shift-hi`, hint coordinates, default 0xE08..0x23E0).
The result is a **position** only. Back / Alt, the stolen span (`len`) and the original bytes must be derived from your dll (on Steam the register allocation differs, so the GP `orig_hex` will often NOT be at the site: in the proxy test below only 20 of 80 sites had identical bytes).

## Fields of site_hints.json (`schema fm27_site_hints_v1`)
No code bytes. Only RVAs, sizes, counts, hashes, displacement numbers, immediate / constant values, mnemonic names, string literals, import names.
- top: `source_sha256` (GP dll), `n_functions_in_dll`, `window`.
- `functions[<start rva>]` (one per containing function): `size`, `ninsn`, `func_hash` (identical to `site_context.json`, verified 159/159), `digest` (blake2b-8 of the sorted feature tokens), `ntok`, `sites` (names in order of offset),
  `feat` = multisets `disps` ("0x2d0:4" = displacement : access size, base not rsp/rip, negative rbp slots and jump-table rvas excluded), `imms` (|v| > 16, stack adjusts excluded), `consts` (rip-relative constant values read by SSE code, e.g. `F:0.5`), `strings`, `imports`;
  `callees`, `callers1` (callers), `callers2` (callers of callers; max 40 / 12 / 12 entries, most informative first) each `{func_hash, digest, size, ntok, dup}` (`dup` = functions in the GP dll with the same hash); `n_*_total` give the real counts.
- `sites[name]`: `rva`, `len`, `func`, `offset_in_func`, `insn_index`, `n_site_insn`, `n_func_insn`, `order_in_func`, `co_sites` (other sites of the function), `site` / `before` / `after` = instruction records `[mnemonic, feature keys...]`
  (`d:` displacement, `i:` immediate, `c:` rip constant, `s:` string, `m:` import, `k:<func_hash>:<digest>` = callee of a direct call/jmp). Register names are never stored.

## How hint_search works
1. Every function of the porter's dll gets the same feature tokens (hashed, 3 bits category + 29 bits crc32) and call graph (`hint_lib.scan`, multiprocess, cached in `--work`).
2. Per hint function, all ~141k functions are scored: 0.55 * (0.6 weighted Jaccard + 0.4 weighted recall of the feature bag; IDF weights from the porter's dll, category weights disp 1.0 / imm 0.8 / const 1.5 / string 2.0 / import 1.5) + 0.15 callee hits + 0.12 caller hits + 0.08 two-hop caller hits (match by func_hash OR digest, hashes occurring > 100 times ignored) + 0.10 size ratio (missing components are dropped and the rest renormalised).
3. In the best 8 functions the 65-instruction window is aligned (mnemonic class + feature overlap, registers ignored; similarity is corrected by chance level so `mov` / `jmp` runs count for nothing; semi-global alignment with gaps around diagonal seeds). `ascore` = 0.5 * local match (site +-4 instructions) + 0.5 * whole window. Sites of one function are placed jointly in hint order (monotone), with a weak prior on the relative position in the function. `pos_margin` = ascore minus the best alternative place > 2 instructions away in the same function (low = repeated code).
4. `score` = 0.6 * function score + 0.4 * ascore; `margin` = score minus the next candidate. Co-sites that come out in a different order / function drop one grade.

Grade thresholds (constants `GRADE_*` in hint_search.py)
- CONFIDENT: score >= 0.65, margin >= 0.10, fscore >= 0.45, ascore >= 0.60, local >= 0.70, pos_margin >= 0.05
- LIKELY: score >= 0.55, margin >= 0.05, ascore >= 0.50, pos_margin >= 0.02
- else UNSURE.

## Validation (honest numbers)
Truth for the cross tests: our own 27.2 -> 27.2.1 port (`site_map_2721.json` / `sites_map_raw.json`), the 27.2 rva has the v9.3 original bytes verbatim in the 27.2 dll. 149 of the 159 sites have a 27.2 position (143 `OK`, 6 `CHECK` = flagged doubtful by that port; 10 newer sites have none). Top-1 = the exact site rva.

| test | sites | top-1 exact | CONFIDENT | LIKELY | UNSURE |
|---|---|---|---|---|---|
| (a) self: hints 27.2.1, dll 27.2.1 | 159 | 159 | 159 / 159 | - | - |
| (b) cross: hints 27.2.1, dll GP 27.2 (143 `OK` sites) | 143 | **143** | 127 / 127 | 13 / 13 | 3 / 3 |
| (b') same, `--shift-delta 0x20` | 143 | 143 | 136 / 136 | 5 / 5 | 2 / 2 |
| (b'') same incl. the 6 `CHECK` sites | 149 | 149 | 132 / 132 | 14 / 14 | 3 / 3 |
| (b''') ablation `--no-graph` (no callee / caller hints) | 143 | 143 | - | - | - |
| (c) proxy for the real problem: hints GP 27.1, dll **Steam 27.1.1** | 79 | **75** (function top-1 78) | 47 / 47 | 18 / 20 | 10 / 12 |
| (c') same, `--no-graph` | 79 | 74 | - | - | - |

steam_search.py on the same pairs: (b) MATCH 91 + FUNC_ONLY 1 of 143 (all correct), AMBIGUOUS 32, NONE 10, SHORT 9; (c) MATCH 5 (all correct), AMBIGUOUS 21, NONE 53 (the issue #1 situation). The 5 MATCH of (c) are all CONFIDENT and identical in hint_search.

Honest reading
- (a) is trivial. (b) is **too easy to calibrate on**: 27.2 and 27.2.1 are almost the same compile (138 of the 143 site functions have a different normalised hash, but only because of the -0x20 player-struct shift and small edits). No wrong answer exists in (b), so CONFIDENT "0 wrong" there says little.
- (c) is the only test with a real compiler difference (Game Pass 27.1 vs Steam 27.1.1; register allocation differs, about 60 of 80 sites do not even have the same bytes). Its truth is the older semi-manual port (`master_80.json`, static + emulation checks, **never verified in game**), 80 sites of the old 1129g set, not the 159 of r5c. 79 have a Steam position (URGA has none). **The thresholds were chosen on (c) (and on b), so 47/47 CONFIDENT is in-sample.** With the first, hand-picked thresholds one CONFIDENT was wrong (SHA, 2 instructions off: the site instruction is a plain register spill after a `jmp`, no feature to anchor on); the final thresholds exclude it, which is a calibration to that case, not a proof.
- Failures in (c): P2L (right function not in the top 3; reason UNKNOWN, not analysed), PD1 / PD2 (low alignment, graded UNSURE), SHA (above). Everything the grader put in CONFIDENT was right in (c).
- Expectation for the real Steam dll (sha 56f41570..., not available here): UNKNOWN. By (c) roughly 90-95% top-1, ~60% CONFIDENT, which would leave ~40% LIKELY/UNSURE sites needing manual work. Treat that as an estimate from one pair.

## Limits
- The tool gives a site position only. It does not map Back / Alt, `len`, the cave's references (vtables, helpers, register assumptions) or the original bytes. Verify with `verify_sites.py` and the other steps of PORTING_STEAM.md.
- A site whose instruction is generic (stack spill, `mov` between registers) can be off by a few instructions; repeated code (e.g. the FW* family, which share near-identical blocks) is ambiguous by nature: `pos_margin` shows it, ordering of co-sites resolves some, not all.
- Function rewritten / split / inlined in the other compile -> the function ranking fails (P2L). The hints cover only the 70 functions of the 159 sites; nothing else.
- Struct-field shifts between builds hurt the displacement tokens (use `--shift-delta`); in (b) the effect was small.
- Time: scan ~90 s per dll (12 cores, 141k functions), search 1-2.5 min. Needs capstone, pefile, numpy.
- Hints were generated with window 32 (window 16 gave 73 instead of 75 correct in (c)). Strings: 17 of the 70 functions reference any string, 12 any import; the signal comes mostly from displacements, constants, callee identity and the window.
- `hint_scan.py site_hints.json REPORT.md` reports clean (no hex runs outside hash fields, no operand text, no paths, no e-mail); immediates >= 12 hex digits (64-bit constants) are allowed as numbers.

Reproduce (c): `site_hints.py` with a spec built from `master_80.json` on the GP 27.1 dll (sha 814f0190...), `hint_search.py` on the Steam 27.1.1 dll (sha 47814394...), `hint_eval.py --truth` {name: st_rva}. Intermediate files lived only in the agent's work folder.
