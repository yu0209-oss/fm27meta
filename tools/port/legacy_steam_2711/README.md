# legacy_steam_2711 - 옛 Steam 이식 도구 (1129g, 81곳, Steam 27.1.1)

> **English summary.** This folder keeps, as a **reference only**, the first toolset we used to port FM27Meta **1129g** (81 sites, the Game Pass build of that time) to a **Steam 27.1.1**
> `game_plugin.dll` (SHA-256 `4781439443abfb4b8197de03f1bed5b76063c862d014cfe01c5f54d83c9875ee`). It is a different method from the 27.2 -> 27.2.1 toolkit in `tools/port`: functions of the two builds were
> matched semi-manually (.pdata bounds, unique constants, RVA windows, manual resolution of the rest), sites were located by instruction-window alignment, and every cave was **re-assembled with keystone inside
> an automatic save/restore frame** (0x180 bytes, all GPR + xmm) instead of relocating its bytes. The addresses, the site set (81 vs 159), the cave sources and the struct knowledge are outdated.
> What is still reusable is listed below. Nothing here is tested against r5c, and the Steam result was never verified in game. All paths are command-line options (`cfg.py`); no game file or dump is included.

> **경고.** 이 도구가 옮긴 동굴은 r5b/r5c의 시드 갈림 수정(경기별 블록, 스택 저장 등) **이전** 소스입니다. 옛 동굴의 상태 처리를 그대로 가져가지 마십시오. [../../../docs/DETERMINISM.md](../../../docs/DETERMINISM.md)를 먼저 읽으십시오.

## 무엇이었나

- 대상: FM27Meta **1129g**(Game Pass용, 사이트 81곳)을 **Steam 27.1.1**의 `game_plugin.dll`로 옮기는 일. 이 Steam DLL의 SHA-256은 위와 같습니다(도구가 `EXPECTED_ST_SHA256`로 확인하고 다르면 멈춥니다).
- 결과: 79곳짜리 Steam용 `PatchKit.cs`와 `steam_sites.json`을 만들었습니다(1129f 때의 수). 정적 검사(원래 바이트, 겹침, 경계)와 unicorn 에뮬레이션을 거쳤습니다. 이 단계에서는 Steam 실기 시험을 하지 않았고, 그 뒤 고쳐진 Steam 진단판(아래 "낡은 것")은 이 도구 밖에서 손으로 만들었습니다.
- 지금 `tools/port`의 도구와는 별개로, **Steam 이식이 처음 시도된 기록**입니다. 이 저장소의 Steam 지원 상태는 아직 "미지원"입니다([../../../README.md](../../../README.md)).

## 방법 (27.2 -> 27.2.1 도구와 다른 점)

| | 27.2 -> 27.2.1 (`tools/port`) | 옛 Steam 이식 (이 폴더) |
|---|---|---|
| 함수 짝짓기 | 모든 `.pdata` 함수의 정규화 해시 + 호출 그래프를 자동으로 짝짓기 (`s1_hash`, `s2_pair`) | `.pdata` 경계를 읽고 유일 상수, RVA 창(낮은 RVA는 GP+0~0x50000 등), 명령 빈도로 후보를 찾은 뒤 **남은 것은 손으로 풀기** (`match_functions`, `locate_all_44`, `resolve_*`, `check_*`) |
| 사이트 대응 | 짝지은 함수 안에서 명령 정렬 (`sitemap`) | 함수 쌍 안에서 정규화 명령 창/빈도 주머니로 정렬 (`build_site_map`, `check_all_81`) |
| 동굴 처리 | 같은 동굴 **바이트를 옮김**: 훔친 명령 복사본 교체, 밀린 구조체 변위 보정 (`caveport_*`, `apply_port_example`) | 동굴 **몸통은 GP 그대로** 두고, 앞뒤에 **레지스터/스택 저장·복원 틀**(0x180 바이트, GPR 15개 + xmm)을 **keystone으로 다시 어셈블**해 두름. 틀 안에서 GP 몸통이 읽는 레지스터/스택 칸을 Steam 쪽 것으로 잇는 표가 `in_map`/`out_map` (`build_steam_port`) |
| 동굴 분류 (1129f) | 모두 같은 규칙 | A 그대로 18 / B 손으로 20(FW 12개 포함) / C 손으로 4 / D 틀에 넣음 37 |
| 검증 | 원래 바이트 N/N, 동굴 에뮬레이션(도구 없음), 게임 안 시험 | 원래 바이트, 겹침, 경계 + `verify_unicorn_all79` (unicorn, 합성 구조체) |

레지스터 배정이 GP와 Steam에서 달라 동굴을 바이트 단위로 옮길 수 없을 때, 저장 틀로 감싸는 방법은 쓸 만합니다. 대신 틀 때문에 동굴이 커지고, 틀 안에서 호스트 스택 칸을 잇는 대응표를 맞게 만드는 일이 어렵습니다(`P6S1`/`P6S2`는 틀렸던 사례).

## 낡은 것 (그대로 쓰지 마십시오)
- **주소**: 코드 안의 모든 RVA(GP 1129/1130, Steam 27.1.1)와 `fn_map_gp1129_steam2711.json`의 함수 쌍. 지금 r5c(GP 27.2.1)와 Steam 현재 빌드에는 맞지 않습니다.
- **사이트 집합**: 1129g의 81곳(r5c는 159곳). 도구의 자리 검사(`assert`)가 80곳(79곳)을 기대해서 다른 PatchKit에서는 처음에 멈춥니다. 1130 배열에서도 꼬리 위치가 어긋나 멈추는 곳이 8곳 있었습니다.
- **동굴 소스**: 시드 갈림 수정 이전. `MbGet` 틱 비움, P3B/P3T 선수 번호 칸, GKV/P23 포인터 해시 제거, FW3~12 판단 몫은 이 도구가 모릅니다. P6S1/P6S2의 받는 선수 읽기는 틀린 채입니다.
- **구조체 지식**: 오프셋 표는 27.1/27.2 시절 것입니다. 현재는 `tools/port/fields_check.py`로 다시 확인하십시오.
- **입력 형식**: `PatchKit.cs`의 `Site` 줄과 `static readonly byte[]` 배열을 정규식으로 읽는데, r5c의 형식(`Alt` 등)과 맞는다고 확인하지 않았습니다.
- 키퍼 지각(GPW_R/B/S), URGA는 이 도구의 자리에 없었습니다. SHA, P4R, SA, P18E/P18V/P18B0, AW1/AW2, SMV는 "느슨하게" 맞춘 것이라 검증이 더 필요했습니다.

## 아직 쓸 만한 것
- `find_steam_sites.py`: 원래 바이트에서 rip 변위와 rel32를 가리고 가장 긴 고정 구간을 닻으로 검색하는 방식(`tools/port/steam_search.py`와 같은 생각).
- `match_functions.py`: `.pdata` 경계 읽기와 함수 후보 점수.
- `build_site_map.py`, `check_all_81.py`: 함수 쌍 안에서 레지스터 이름과 rip/분기 주소를 가린 명령 창 비교, 신뢰도가 낮은 대응 가려내기.
- `analyze_caves.py`: 동굴 기계어를 선형 디스어셈블해 8바이트 자리표시자/데이터 슬롯을 건너뛰고, 저장하는 레지스터와 스택 변화, 호스트 `[rsp+off]` 읽기/쓰기, 읽고 쓰는 레지스터를 요약.
- `build_steam_port.py`: **저장 틀 어댑터** 구성(레지스터/스택 대응표, `jmp [rip]` 꼬리, keystone 재어셈블)과 `--help`로 보이는 CLI.
- `verify_unicorn_all79.py`: unicorn 합성 메모리(경기/선수 구조체, 스텁 도우미)에서 동굴을 돌리는 틀. `tools/port` 문서의 "동굴 에뮬레이션 시험"(PORTING_STEAM.md 9단계)의 출발점으로 쓸 수 있습니다.
- `test_fw_div.py`: 저장 틀 어댑터 컴파일러의 초기 시제품(FRAME_SIZE 0x180, 16바이트 정렬 유지).
- `deep_audit_*.py`, `check_p2l_*`, `check_6_loose.py` 등: 사이트마다 사람이 어떻게 확인했는지의 예(프롤로그 비교, 호출자 확인, 상수 검색).
- `review/`: `parse_pk.py`(PatchKit.cs 파서), `chk_orig.py`(Orig 바이트와 겹침 점검), `livein.py`, `offs.py`(동굴이 쓰는 레지스터/구조체 오프셋의 옛-새 비교).

## 쓰는 법 (참고용)
필요: Python 3, `pip install pefile capstone keystone-engine unicorn numpy`. 경로는 모두 옵션입니다(`cfg.py` 참조; `FM27_*` 환경 변수도 됩니다).

```
--gp-dll <Game Pass game_plugin.dll>   --steam-dll <Steam game_plugin.dll>   --gp-patchkit <1129g PatchKit.cs>
--work <중간 파일 폴더>                  --out-dir <생성 소스 폴더>              [--steam-dll1 <두 번째 Steam DLL>]
```
옛 실행 순서(파일 시각 순서로 추정한 것, 확인한 기록은 아님):
1. `analyze_port.py`, `find_steam_sites.py` -> `sites_map.json`
2. `match_functions.py` -> `fn_map.json` (이 폴더의 `fn_map_gp1129_steam2711.json`을 작업 폴더에 `fn_map.json`으로 복사하면 옛 결과로 시작)
3. `locate_all_44.py`, `resolve_*.py`, `finish_last3.py`, `check_*.py`, `find_p2l_pd_urg.py` (남은 함수와 사이트를 손으로 풂)
4. `build_site_map.py` -> `sites_81_pass2.json`, `build_master_80.py` -> `master_80.json`
5. `analyze_caves.py` -> `cave_manifest.json`, `deep_audit_*.py`(정적 감사, 텍스트 출력)
6. `build_steam_port.py --gp-dir ... --steam-dll ... --out-dir ... --out-json steam_sites.json`
7. `verify_unicorn_all79.py` (입력: 6의 `steam_sites.json`)

이 스크립트들은 최상위 스크립트로 쓰였고 정리하면서 경로만 바꿨습니다. `py_compile`만 확인했고 다시 돌려 보지는 않았습니다(게임 DLL이 필요합니다). 출력 json/txt에는 게임 바이트가 들어가므로 **공개 저장소에 올리지 마십시오**.

## 넣지 않은 것
- 어떤 `game_plugin.dll`도, 디스어셈블 덤프(`batch*.txt`, `deep*.txt`, `loose6.txt`, `cave_exact_dump.txt`), 데이터 json(`steam_sites.json`, `master_80.json`, `sites_81_pass2.json`, `cave_manifest.json`).
- 덤프를 만드는 `dump_all_batches.py`, `audit_batch1.py`; 공유본을 만들고 검사하던 `make_share.py`, `check_share.py`, `equiv_test.py`(협업 팀의 비공개 검사 도구에 의존); 게임 명령 글이 들어 있는 `verify_slices.py`, `chk_new5.py`.
- `build_steam_port.py`는 게임 명령 바이트와 PC 경로를 이미 지운 공유본을 썼습니다. 게임 원래 명령은 실행할 때 각자의 DLL에서 읽습니다.
- `fn_map_gp1129_steam2711.json`은 함수 RVA 범위 쌍, 사이트 이름, 점수만 있는 표라 넣었습니다(게임 바이트 없음).
