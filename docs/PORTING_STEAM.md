# PORTING_STEAM.md - FM27Meta r5d를 Steam 빌드로 이식하기

> **English summary.** r5d (same 159 sites as r5c) is written for the Game Pass 27.2.1 `game_plugin.dll` (SHA-256 `5a94c363...`). On the Steam build every one of the 159 sites mismatches, so nothing is installed. The code layout of
> two builds of the same game version is different and the shift is **not** a constant, so an offset added to every RVA does not work. The method that worked for our 27.2 -> 27.2.1 port is function pairing
> (capstone-normalised hashes of every `.pdata` function plus call graph), then per site: paired function, context match, original bytes; then remap every address a cave uses, check struct offsets,
> emulate every cave, check the original bytes N/N, and test in game. `tools/port` has the tools (the pairing and site map are tested here: old = new = the GP dll gives 159/159 sites identical).
> If you do not have the Game Pass dll, only a weaker signature search is possible (section 6). Grades: CONFIRMED / LIKELY / UNVERIFIED.

> ### **경고: 동굴(cave)을 하나라도 고치거나 옮기기 전에 [DETERMINISM.md](DETERMINISM.md)를 먼저 읽으십시오.**
> **Read DETERMINISM.md before changing any cave.** 같은 시드가 경기마다 다른 결과를 내는 문제(전역 cfg 블록에 경기별 상태를 두는 실수)를 우리는 네 번 겪었습니다.
> 이식 과정에서 `0x154FC`(경기 틱) 같은 필드 오프셋이 틀리면 오류도 크래시도 없이 여러 묶음이 조용히 깨집니다. 그 오프셋을 다른 무엇보다 먼저 확인하십시오(4절 6단계).

## 1. 지금 상태 (등급)

| 사실 | 등급 |
|---|---|
| 플러그인은 `PatchKit.cs`의 `Sites` 표(`Name`, `Rva`, `Back`, `Alt`, `Orig`, `Code`, `Len`)로 사이트마다 **원래 바이트**(`Orig`)를 `game_plugin.dll` 메모리와 비교한 뒤에만 설치합니다. 다른 곳은 쓰지 않습니다. | CONFIRMED (코드) |
| 부분 설치 규칙: 어긋난 사이트가 **8곳 이상**(`bad >= 10 또는 bad*20 > 159`)이면 아무것도 설치하지 않습니다. 8곳 미만이어도 어긋난 사이트가 (a) 어느 묶음에도 속하지 않거나 (b) 여러 묶음이 함께 쓰거나 (c) 다른 묶음과 인프라를 공유하는 묶음에 속하면 설치하지 않습니다. 그 외에는 따로 뺄 수 있는 묶음(18개)만 강제로 끄고("다른 모드와 겹쳐 꺼짐") 나머지를 설치합니다. 인프라 묶음은 17개입니다. | CONFIRMED (코드 `Classify`, `SiteGroups.g.cs`) |
| Steam에서는 지금 159곳이 모두 어긋나므로 설치되지 않고 로그에 `game version mismatch`가 남습니다. | CONFIRMED |
| 플러그인은 `game_plugin.dll`의 해시를 계산하지 않습니다. 빌드 판별은 오로지 `Orig` 바이트 비교입니다. | CONFIRMED (코드) |
| 같은 게임 버전이라도 Steam 빌드와 Game Pass 빌드는 코드 배치가 다르고, 이동량이 **일정하지 않습니다.** 공개된 tactics-lab RVA 표에서 RVA 0x48xxxxx 부근의 Steam 27.2.0 -> GP 27.2.1 차이는 -0x250EA0에서 -0x429375까지 흩어집니다. 그래서 오프셋을 더하는 방식은 안 되고 함수 짝짓기로 이식해야 합니다. | CONFIRMED |
| 우리 자신의 GP 27.2 -> 27.2.1 이식에서도 RVA 이동은 상수가 아니었습니다: 짝지은 함수 140895개의 이동량 최빈값이 +0x1240(59307개), +0x11A0(33698개), +0x1260(14153개), +0x550(13344개) 등으로 갈렸습니다. 경기 엔진 구역에서 동일 133953, 배치만 다름 810, 상수 변경 144, 구조 변경 129. | CONFIRMED (우리 로그) |
| Steam 27.2.1과 GP 27.2.1의 구조체 배치(경기 객체, 선수 객체의 필드 오프셋)는 같을 **가능성이 높습니다**: Steam 전용 모드가 우리 동굴과 똑같이 `match+0x154FC`의 틱, 선수 `+0x2CD` 편, `+0x288`을 읽습니다. 그러나 확인한 것은 아닙니다. 반드시 `fields_check.py`로 확인하십시오. | LIKELY |
| 구조체 필드가 바뀐다면 우리 경험상 "구조체 일부 구간이 상수만큼 밀리는" 꼴입니다(27.2 -> 27.2.1에서 선수 객체의 0xE28..0x2400 구간이 -0x20). Steam에서는 밀림이 없을 수도, 다른 값일 수도 있습니다. `s3_census.py`가 찾아 줍니다. | CONFIRMED (GP 27.2 -> 27.2.1 한정) |

## 2. 알아 둘 규모

`data/patch_plugin_r5d.json`의 159곳 중:
- 원래 바이트(`Orig`)가 실행 영역 전체에서 **한 번만** 나오는 곳은 88곳뿐입니다(71곳은 여러 번 나옴, `verify_sites.py` 결과).
- 24곳은 훔친 명령에 call/jmp(rel32)가 있고, 13곳은 rip 상대 피연산자가 있습니다. 이런 바이트는 배치가 바뀌면 달라지므로 그대로 검색하면 못 찾습니다.
- 18곳은 `Alt`(다른 되돌아올 곳)를 씁니다. `Back`/`Alt`는 훔친 구간의 길이로 정해지므로 새 DLL에서 다시 계산해야 합니다.
- 동굴(`code_arrays`)은 161개(보조 2개 포함)이고 영역 안의 스택 프레임을 건드리는 동굴이 47개입니다(`cave_stack.py`).
- 동굴이 참조하는 절대 주소(`set_addrs`)는 15칸입니다: 데이터 전역 1, MATCH_PLAYER vtable(GP 27.2.1에서 RVA 0x4BE69C8) 5칸, 코드 주소와 함수 시작 약 9칸. 이 중 실제로 동굴이 읽는 것은 vtable, `0x43F80E6`(복귀 주소, call 바로 뒤), `0x43D4110`(B1_ZONE 계열이 부르는 함수), `0x4369DC0`이고 나머지는 어떤 동굴도 읽지 않습니다(GP 27.2 -> 27.2.1 이식 때의 조사).

## 3. 준비물

| 필요한 것 | 설명 |
|---|---|
| Steam `game_plugin.dll` | 이식할 대상. 사용자가 가진 파일을 읽기만 합니다. SHA-256을 기록해 두십시오. |
| Game Pass 27.2.1 `game_plugin.dll` (SHA-256 `5a94c363ea67130d56b714f8cc0f34c593d00fba64554df90834574c89980302`) | **있으면 함수 짝짓기가 가능합니다(5절, 신뢰할 수 있는 방법).** 이 파일은 저장소에 없습니다. 자기가 정상적으로 설치한 Game Pass 판에서만 쓰고, 파일 자체를 주고받지 마십시오. |
| `data/patch_plugin_r5d.json` | GP RVA, 원래 바이트, 동굴 바이트, `set_addrs`. GP DLL이 없어도 이 파일은 있습니다. |
| `data/site_context.json` | 사이트 주변 명령의 정규화 해시(코드 바이트는 없음). GP DLL이 없을 때 후보를 가려내는 데 씁니다. |
| Python 3.11 + `pefile capstone numpy` | `tools/port` 실행. |
| 디스크 수 GB | `--work` 폴더(DLL당 약 200 MB pkl 등). |

## 4. 절차 (Game Pass DLL이 있을 때)

아래 `OLD`는 GP 27.2.1 DLL, `NEW`는 Steam DLL, `W`는 작업 폴더, `SPEC`은 `data/patch_plugin_r5d.json`입니다. 모든 도구는 `--old-dll`, `--new-dll`, `--work`를 받습니다.

### 0단계. 도구가 이 환경에서 도는지 먼저 확인 (자기 대응 시험)
```
python tools/port/selfmap_test.py --dll OLD --sites SPEC --work W_self
```
OLD를 old와 new에 모두 넣고 함수 짝짓기와 사이트 대응을 돌려, 159곳이 모두 자기 자신으로 대응되는지 확인합니다(`SELFMAP 159/159 sites identical`). 우리는 이 시험을 통과했습니다(약 4분, 12코어).
```
python tools/port/verify_sites.py --dll OLD --sites SPEC      # 원래 바이트 159/159
```

### 1~2단계. 함수 해시와 짝짓기 (.pdata 함수 경계 + capstone 정규화 해시 + 호출 그래프)
```
python tools/port/s1_hash.py --dll OLD --out W/s1_old.pkl
python tools/port/s1_hash.py --dll NEW --out W/s1_new.pkl
python tools/port/s2_pair.py --old-dll OLD --new-dll NEW --s1-old W/s1_old.pkl --s1-new W/s1_new.pkl --out W/s2_match.pkl
```
`pelib.analyze`가 함수 하나를 명령 단위의 정규화 텍스트로 바꿉니다(레지스터는 크기만, rsp/rip 변위와 call/jmp 대상은 가리고, 즉값·구조체 변위·rip로 읽는 상수의 실제 값은 남김).
`s2_pair.py`는 (1) 한 번만 나오는 정확한 해시를 닻으로 삼아 최장 증가 부분열로 순서를 잡고, (2) 닻 사이 구간에서 같은 해시를 순서대로 잇고, (3) 남은 것을 명령 빈도 + 크기 + 호출 대상 상수 + 호출 집합의 유사도로 구간 안에서 동적계획법으로 잇고, (4) 마지막으로 전역 상호 최선 짝을 잇습니다.
출력은 함수마다 짝과 근거(`exact-unique`, `exact-order`, `gap-sim`, `global-sim` 등)입니다. GP 27.2 -> 27.2.1에서는 141047개 중 140895개가 짝지어졌습니다.

### 3단계. 함수 차이와 필드 이동 조사
```
python tools/port/s3_diff.py   --old-dll OLD --new-dll NEW --s2 W/s2_match.pkl --out W/s3_diff.pkl
python tools/port/s3_census.py --old-dll OLD --new-dll NEW --s2 W/s2_match.pkl --out W/s3_census.pkl
python tools/port/funcdiff_summary.py --old-dll OLD --new-dll NEW --work W --sec1 <첫 코드 구역 끝 RVA>
python tools/port/funcdiff_report.py  --old-dll OLD --new-dll NEW --work W --sites SPEC --sec1 <...>
```
`s3_census.py`는 짝지은 모든 명령쌍의 메모리 변위쌍(옛 값, 새 값)을 셉니다. 필드가 상수만큼 밀렸다면 (옛, 새-상수) 쌍이 압도적으로 나옵니다. 밀림이 있으면 이후 도구에 `--shift-delta 0x..`와 `--shift-lo/--shift-hi`(밀린 구간)을 주십시오. 없으면 0입니다.
`--sec1`은 경기 엔진이 있는 첫 코드 구역이 끝나는 RVA(GP는 0x48CE000)이며 Steam은 PE 구역 표로 직접 찾아야 합니다.

### 4단계. 사이트 대응 (가장 중요한 결과)
```
python tools/port/sitemap.py --old-dll OLD --new-dll NEW --work W --sites SPEC [--shift-delta 0x..]
```
사이트마다 (1) 사이트가 들어 있는 함수의 짝, (2) 사이트 명령들의 정렬 위치, (3) 새 DLL의 명령이 이어져 있는지와 길이, (4) 사이트 앞뒤 12 명령의 레지스터까지 포함한 창 비교, (5) 건너뛰는 `Back`의 정렬을 계산해 `W/sites_map_raw.json`에 씁니다.
상태 `OK`는 연속이고 텍스트가 같고 창 불일치가 0인 곳입니다. `CHECK`, `FUNC_UNPAIRED`, `SITE_UNALIGNED`, `SITE_LEN_DIFF` 등은 손으로 봐야 합니다.
`showwin.py --names P3R,FW1`이 옛/새 명령을 나란히 보여 줍니다.
새 `Orig`는 **새 DLL에서 새 Rva 위치의 바이트를 읽은 것**이어야 합니다(옛 바이트를 복사하지 마십시오).

### 5단계. 동굴이 참조하는 주소를 모두 다시 잡기
동굴은 (a) 훔친 명령의 복사본, (b) 엔진 도우미 함수와 전역을 가리키는 절대 주소 `set_addrs` 15칸, (c) 구조체 필드 오프셋, (d) 엔진 스택 프레임 슬롯, (e) 레지스터 가정을 씁니다.
```
python tools/port/cave_scan.py SPEC                     # rip 상대, 비플레이스홀더 movabs, 동굴 밖으로 가는 분기
python tools/port/cave_stack.py SPEC                    # 엔진 스택 프레임을 건드리는 동굴(47개)
python tools/port/caveinfo.py SPEC W/caveinfo.json      # 동굴이 읽는 비 cfg 변위 목록
python tools/port/livein.py SPEC W/cave_inputs.json     # 동굴이 쓰기 전에 읽는 레지스터
python tools/port/regrename.py --old-dll OLD --new-dll NEW --work W --sites SPEC --cave-inputs W/cave_inputs.json --out W/regrename.json
python tools/port/map_addr.py --old-dll OLD --new-dll NEW --work W --sites SPEC          # set_addrs의 코드 주소를 짝짓기+정렬로 대응
python tools/port/dataref.py --dll OLD --target 0x4BE69C8   # vtable 같은 데이터를 누가 쓰는지(생성자 찾기)
python tools/port/callers.py --dll NEW --target 0x...       # 함수의 호출자와 호출 직전 명령
```
- **vtable(MATCH_PLAYER)**: `.pdata` 함수가 아니므로 짝짓기로 안 잡힙니다. 옛 DLL에서 vtable 주소를 `lea rax,[rip+..]; mov [rsi],rax` 꼴로 쓰는 생성자를 `dataref.py`로 찾고, 그 생성자의 짝(`sitemap`/`map_addr`)에서 같은 꼴 명령이 새 vtable 주소를 줍니다. 슬롯 함수 쌍이 짝지어지는지 확인합니다. 동굴은 이 주소로 "선수 객체인가" 가드를 합니다.
- **복귀 주소 / 호출 대상**: 훔친 `call rel32`의 대상과 call 바로 뒤 주소는 `map_addr.py`로 대응하고, 대상 바이트를 옛/새로 비교합니다.
- **레지스터**: 같은 명령인데 레지스터 배정이 바뀐 곳(`regrename.json`의 `near`)은 동굴이 그 레지스터를 입력으로 가정하면 깨집니다. 훔친 명령이 바뀐 사이트는 동굴의 복사본을 새 바이트로 바꿔야 합니다.

### 6단계. 필드 오프셋 확인 (다른 무엇보다 먼저)
```
python tools/port/fields_check.py --census W/s3_census.pkl --sites SPEC --offsets 0x154FC,0x14EB0,0x14A14,0x2CD,0x288
```
`0x154FC`(경기 틱), `0x14EB0`(경기 컨텍스트), `0x14A14`가 **같아야** 합니다(`SAME`). 이 값이 틀리면 `mb_get`을 쓰는 P3B, P3T, KA_ANCH, FBT, FEXE, FCODE, B8B_RX3_A/B, B8B_KICK이 오류 없이 조용히 깨집니다(경기별 블록이 영영 안 지워지거나 호출마다 지워짐). 자세히는 [DETERMINISM.md](DETERMINISM.md).
밀린 필드가 있으면 `caveport_run2.py`가 동굴 피연산자마다 `SHIFT`/`UNRESOLVED`와 등급(CONFIRMED / LIKELY)을 매깁니다:
```
python tools/port/caveport_run2.py --old-dll OLD --new-dll NEW --work W --sites SPEC --shift-delta 0x.. --census W/s3_census.pkl --out W/cave_decisions2.json
```
등급 근거는 (1) 사이트 앞뒤 엔진 창에서 그 레지스터로 접근하는 명령쌍이 모두 밀림, (2) 사이트 함수 전체에서 모두 밀림, (3) 전체 DLL에서 그 변위가 밀린 쌍으로만 나타남(LIKELY), (4) 동굴 안에서 vtable 가드가 있는 선수 포인터(LIKELY)입니다. `UNRESOLVED`는 손으로 결정하십시오. 즉값으로 쓰인 오프셋(`mov r9d, 0x1290` 꼴)은 도구가 찾지 못하므로 동굴 소스를 직접 훑어야 합니다.

### 7단계. 새 사이트표와 동굴 바이트 만들기 (적용)
`tools/port/reference/apply_port_example.py`는 우리 27.2 -> 27.2.1 이식의 적용 단계(`port2721.py`)입니다. 규칙은 다음과 같습니다.
1. 사이트: `Rva/Back/Alt`는 대응표에서, `Orig`는 새 DLL의 그 위치 바이트에서.
2. 동굴: 훔친 명령 복사본은 새 바이트로, 구조체 피연산자(`SHIFT` 판정)는 변위에서 밀림만큼 빼고, 즉값 몇 개(`IMM_RULES`)를 따로 고칩니다.
3. `SetAddrs`: vtable은 생성자 짝으로, 코드 주소는 정렬로, 호출 대상은 훔친 call로.
4. 근거가 없는 것은 지어내지 말고 `UNRESOLVED`로 남기고, 그 사이트가 속한 묶음은 Steam 사이트표에서 뺍니다(플러그인은 빠진 묶음을 지원하지 못하면 그냥 설치하지 않는 쪽이 안전합니다).
이 파일은 주소와 밀림 값이 GP 27.2 -> 27.2.1의 값이므로 **그대로 돌리는 도구가 아니라 예시**입니다. 정리하면서 경로를 인자로 바꿨지만 다시 돌려 보지는 않았습니다(확인한 것은 문법뿐).
**Steam용 사이트표는 `PatchKit.cs`의 GP 표를 고치지 말고 별도로 두십시오(8절).**

### 8단계. 원래 바이트 N/N 확인
```
python tools/port/verify_sites.py --dll NEW --sites NEW_SPEC.json
```
모든 사이트의 `Orig`가 새 DLL의 `Rva`에 있어야 합니다(N/N). 겹치는 사이트가 없는지, 훔친 분기 대상, `Back`/`Alt` 자리표시자 모양도 봅니다. `extract_meta_patch.py`는 `PatchKit.cs`에서 사양 JSON을 다시 뽑는 도구라 소스와 JSON의 일치를 확인할 때 씁니다.

### 9단계. 동굴 에뮬레이션 시험 (저장소에 도구 없음)
우리는 unicorn으로 모든 동굴을 에뮬레이션했습니다. 도구(`unitest2721.py`)는 우리 실험실 호스트의 cfg 생성 코드에 의존해서 이 저장소에 넣지 못했습니다. 절차는 다음과 같습니다.
- 경기 객체/선수 객체 풀(10개)을 무작위로 채운 가상 메모리를 만들고, 옛 동굴을 옛 배치에, 이식한 동굴을 새 배치(밀린 구간을 반영)에 올립니다.
- 같은 난수 레지스터·xmm·플래그·스택·cfg 이미지로 실행해 종료 지점(Back/Alt/오류와 오류 위치), 모든 레지스터, xmm0-15, 플래그, 스택, cfg 이미지, 모든 객체(밀림을 되돌린 뒤)가 같은지 비교합니다. cfg 상태는 켬 / 켬+무작위 교란 / 끔 세 가지.
- 끔 이미지로 실행한 결과는 새 DLL에서 그 자리의 원래 훔친 명령을 실행한 결과와 같아야 합니다(끄면 원래 엔진과 같아야 한다는 규칙의 시험).
- 음성 대조: 이식하지 않은 옛 동굴을 새 배치에서 돌리면 바뀐 피연산자가 있는 곳에서 **실패해야** 합니다. 실패하지 않으면 시험이 아무것도 못 잡는 것입니다.
- 동굴이 건드리는 레지스터가 새 코드에서 `Back` 이후에 살아 있는지(옛 코드에서는 죽어 있었는지)도 봅니다.

### 10단계. 게임 안 시험
고정 시드 경기를 돌려 점수·xG·슛이 [DETERMINISM.md](DETERMINISM.md)의 시험 4가지를 통과해야 합니다. 통과 전에는 배포하지 마십시오.

## 5. 왜 이 방법이 믿을 만한가
함수 짝짓기는 **두 DLL이 모두 있을 때만** 됩니다. 같은 게임 버전이라도 대부분의 함수는 명령 내용이 같고 위치만 다르므로(GP 27.2 -> 27.2.1 엔진 구역 133953개 동일), 정규화 해시가 위치와 무관하게 짝을 줍니다. 바뀐 함수는 유사도와 호출 그래프로 잇고, 사이트 단위로 정렬해서 명령 단위로 확인합니다. 근거가 약한 짝(`gap-sim`, `global-sim`)의 사이트는 `CHECK`로 걸러 손으로 봅니다.

## 6. Game Pass DLL이 없는 경우 (대체 방법, 덜 믿을 만함)

`data/patch_plugin_r5d.json`(사이트의 GP RVA, 원래 바이트, 동굴)과 `data/site_context.json`(사이트 주변 정규화 해시, 함수 해시)은 GP DLL 없이도 있습니다. 그러나 **함수 짝짓기는 두 DLL이 모두 필요**하므로 이 방법은 쓸 수 없습니다. 대신:
```
python tools/port/steam_search.py --dll NEW --sites SPEC --context data/site_context.json --out W/steam_candidates.json
```
각 사이트의 `Orig`에서 call/jmp의 rel32와 rip 상대 변위를 와일드카드로 가리고 새 DLL의 실행 구역(GP에서는 사이트 2곳이 뒤쪽 난독화 구역에 있으므로 모든 실행 구역)을 검색한 뒤, 후보마다 사이트 앞뒤 6+6 명령의 정규화 해시와 함수 해시를 `site_context.json`과 비교합니다.
결과는 `MATCH`(후보가 하나이고 문맥이 맞음), `FUNC_ONLY`, `AMBIGUOUS`, `NONE`, `SHORT`(마스크하고 남은 연속 바이트가 3바이트 미만)입니다.

정직한 한계:
- **믿을 수 있는 것은 `MATCH`뿐**이고 그것도 `Back/Alt`는 따로 계산해야 합니다. 후보가 여럿이면 추측하지 말고 `AMBIGUOUS`로 두십시오.
- 서명이 짧고(5~57바이트) 88곳만 원래 바이트가 유일합니다. 함수가 바뀌었으면 `NONE`이 나옵니다.
- 이 방법은 동굴이 쓰는 참조(vtable, 도우미 주소, 레지스터 가정)를 대응해 주지 않습니다. 그것은 새 DLL을 직접 분석해야 합니다(`dataref.py`, `callers.py`).
- 모든 대응 결과는 8단계 `verify_sites.py`와 9단계 에뮬레이션과 10단계 게임 안 시험을 통과해야 합니다.
- 자기 시험(옛=새=GP DLL, 자기 자신을 찾는지)의 결과는 아래와 같습니다.

옛=새=GP 27.2.1 DLL로 돌린 자기 시험(159곳, 약 2분): `MATCH` 108 + `FUNC_ONLY` 1 = 109곳이 후보를 하나로 좁혔고 **모두 올바른 위치**였습니다(틀린 것 0). 나머지는 `AMBIGUOUS` 41곳(후보가 300개를 넘음 26곳, 문맥까지 통과한 후보가 여럿 15곳, 이 15곳에서는 진짜 위치가 후보 목록에 있었지만 고르지 못함)과 `SHORT` 9곳입니다.
즉 **GP 빌드 안에서도 159곳 중 50곳(약 31%)은 이 방법으로 정할 수 없습니다.** 게다가 이것은 가장 유리한 경우입니다(사이트 주변이 하나도 안 바뀐 같은 DLL). Steam 빌드에서 함수가 바뀌었거나 문맥 명령이 다르면 `MATCH`는 더 줄어듭니다.

### 컴파일이 다른 빌드에서 자리 찾기 (`data/site_hints.json` + `hint_search.py`, GP DLL 필요 없음)
`steam_search.py`는 원래 바이트를 찾으므로, 레지스터 배정이 다른 빌드에서는 대부분 `NONE`/`AMBIGUOUS`가 됩니다. `hint_search.py`는 컴파일이 바뀌어도 잘 안 변하는 특징(함수가 쓰는 구조체 변위·상수·문자열·임포트, 호출하는/호출받는 함수의 해시, 사이트 앞뒤 명령의 니모닉 순서)으로 함수를 고르고 사이트 위치를 정렬합니다. 레지스터 이름과 코드 바이트는 저장하지 않습니다.
```
python tools/port/hint_search.py --dll STEAM/game_plugin.dll --hints data/site_hints.json --out W/hint_candidates.json --work W
```
결과는 사이트마다 상위 3 후보와 등급(`CONFIDENT`/`LIKELY`/`UNSURE`)입니다. 정직한 수치(자세히는 [SITE_HINTS.md](SITE_HINTS.md)):
- 컴파일러가 실제로 다른 유일한 시험 쌍(GP 27.1 -> Steam 27.1.1, 옛 80곳, 정답은 게임 안 검증 없는 옛 반수동 이식): top-1 정답 75/79, `CONFIDENT` 47/47 정답. 같은 쌍에서 `steam_search`는 `MATCH` 5뿐이었습니다. **등급 임계값을 이 시험으로 골랐으므로 47/47은 표본 안 수치입니다.**
- 실제 Steam DLL에서의 성능은 모릅니다. 대략 `CONFIDENT` 60% 안팎, 나머지는 손으로 확인해야 한다고 보십시오.
- 결과는 **위치뿐**입니다. `Back`/`Alt`, 훔칠 길이, 원래 바이트는 자기 DLL에서 구하고 8~10단계 검증을 거치십시오. `steam_search`의 `MATCH`와 `CONFIDENT`가 일치하면 가장 강한 근거입니다.

### 무엇부터 옮길까 (`data/site_risk.json`, GP DLL 필요 없음)
Steam 빌드가 다른 컴파일(레지스터 배정, 스택 틀이 다름)이면 동굴이 호스트 함수에 얼마나 기대는지가 이식 난이도를 정합니다. `tools/port/site_risk.py`가 스펙만으로 사이트마다 등급을 매깁니다(만드는 법은 파일 머리말).
- **A**: 훔친 명령이 이미 읽는 레지스터 말고는 읽지 않고, 호스트 스택 칸도 안 씀. 사이트를 찾고 훔친 명령만 새로 가져오면 됨.
- **B**: 따로 읽는 레지스터가 1개. 새 빌드에서 그 값을 가진 레지스터를 찾아야 함.
- **C**: 따로 읽는 레지스터 2개 이상, 또는 호스트 `[rsp+x]`를 읽고 씀. 저장 틀 어댑터나 손 이식이 필요.

r5c·r5d(사이트 같음): 사이트 A 37 / B 52 / C 70. 묶음 단위(묶음의 모든 사이트가 그 등급 이하): **A는 PHY(17곳)뿐**, B는 DOWN, DUEL, JKY, OTB, PKN, RB1, 나머지는 C입니다. 등급은 레지스터·스택 의존만 본 것이고, 사이트 위치 찾기와 구조체 오프셋 확인은 따로 해야 합니다.

가능하면 Game Pass 27.2.1을 정상적으로 설치해 가진 사람이 자기 파일로 5절 방법을 돌리는 편이 훨씬 안전합니다. **게임 파일(`game_plugin.dll` 등)을 주고받거나 올리지 마십시오.** 공개해도 되는 것은 이 저장소처럼 주소, 짧은 원래 바이트 서명, 해시뿐입니다.

## 7. 버전 확인 (플러그인 쪽에서 할 일)
- 현재 플러그인은 DLL 해시를 보지 않고 `Orig` 바이트만 봅니다. Steam 빌드가 여러 개(패치마다 다름)가 될 것이므로, 이식한 플러그인은 **알려진 Steam `game_plugin.dll`의 식별값(SHA-256 또는 PE 헤더의 TimeDateStamp/SizeOfImage/CheckSum)을 로그에 남기고 모르는 빌드면 설치를 거절**하게 하십시오. 해시를 계산하지 않고 PE 헤더 값만 쓰면 시작이 느려지지 않습니다. (권고, 아직 구현 안 됨)
- **Steam 사이트표는 별도로 두십시오.** `PatchKit.cs`의 GP `Sites` 표를 고쳐 쓰지 말고, 빌드마다 사이트표(와 `set_addrs`, 필요하면 동굴)를 따로 가지고 시작할 때 `game_plugin.dll`의 식별값으로 고르는 구조로 하십시오. 그래야 GP 지원이 깨지지 않고 두 표가 서로 오염되지 않습니다.
- 사이트표가 달라도 묶음 표(`Groups.g.cs`)와 사이트-묶음 표(`SiteGroups.g.cs`)는 같은 사이트 이름을 씁니다. 사이트를 빼면 `SiteGroups`의 소유 묶음 정보가 맞는지 다시 확인하십시오.

## 8. 도구 이름 대응표 (우리 작업 때의 이름 -> 이 저장소)

| 우리 때 이름 | 이 저장소 | 비고 |
|---|---|---|
| `lib2721.py` | `tools/port/pelib.py` | 경로 상수 제거 |
| `stage1.py` | `tools/port/s1_hash.py` | `--dll --out` |
| `stage2.py` | `tools/port/s2_pair.py` | |
| `stage3.py` | `tools/port/s3_diff.py` | |
| `stage3b.py`, `stage3c.py` | `tools/port/s3_census.py` | `--max-disp`로 합침 |
| `funcdiff_export.py` | `tools/port/funcdiff_summary.py` | `--sec1` |
| `funcdiff_report.py` | `tools/port/funcdiff_report.py` | |
| `funcdiff_real.py` | `tools/port/funcdiff_real.py` | `--shift-delta` |
| `sitemap.py` | `tools/port/sitemap.py` + `sitemap_lib.py` | `exec` 분할을 모듈로 |
| `showwin.py` | `tools/port/showwin.py` | |
| `caveinfo.py`, `cave_scan.py`, `cave_stack.py` | 같은 이름 | 사양 JSON을 인자로 |
| `livein.py`, `regrename.py` | 같은 이름 | |
| `caveport.py` | `tools/port/caveport_lib.py` | 밀림 값을 인자로 |
| `caveport_run.py`, `caveport_run2.py` | 같은 이름 | P18 수동 규칙은 뺌(27.2.1 전용) |
| `fields2721.py` | `tools/port/fields_check.py` | 오프셋 목록을 인자로 |
| `datamap.py` | `tools/port/dataref.py` | |
| `setaddr_map.py` | `tools/port/map_addr.py` | |
| `tfcallers.py` | `tools/port/callers.py` | |
| `extract_meta_patch.py` | `tools/port/extract_meta_patch.py` | 기본 경로 제거 |
| `port2721.py` | `tools/port/reference/apply_port_example.py` | 예시 |
| `verify2721.py`(1~2번 점검) | `tools/port/verify_sites.py` | 일반화 |
| (새로 씀) | `common.py`, `selfmap_test.py`, `site_context.py`, `steam_search.py` | |

저장소에 넣지 않은 것: `stage4~7.py`, `lib272.py`(27.1 -> 27.2 때의 이전 파이프라인, 위 도구가 대체함), `unitest2721*.py`, `clobber2721.py`(우리 실험실 호스트에 의존), `sitemap_final.py`, `verify2721.py`의 나머지(우리 27.2.1 산출물에 의존).

옛 방법(참고): 1129g(81곳)를 Steam 27.1.1로 옮길 때 쓴 첫 도구 모음이 [`tools/port/legacy_steam_2711/`](../tools/port/legacy_steam_2711/README.md)에 있습니다. 함수를 반자동으로 짝짓고 동굴을 저장 틀로 감싸 keystone으로 다시 어셈블하는 다른 방법이며, 주소와 사이트 집합은 낡았습니다(참고용).

## 9. 이식 체크리스트
- [ ] 0단계 자기 대응 시험이 `159/159`.
- [ ] 필드 오프셋 `0x154FC`, `0x14EB0`, `0x14A14`(그리고 쓰는 선수 필드)가 `SAME` 또는 밀림 값이 확정됨.
- [ ] 사이트 159곳 중 `OK`가 아닌 곳을 모두 손으로 판정함(안 되면 그 묶음을 뺌).
- [ ] 동굴이 읽는 모든 절대 주소(vtable, 복귀 주소, 호출 대상)를 새 DLL에서 대응함.
- [ ] 훔친 명령, 구조체 변위, 즉값, 레지스터 가정을 새 DLL 기준으로 고침(근거 등급 기록).
- [ ] `verify_sites.py` N/N.
- [ ] 동굴 에뮬레이션 시험 통과(음성 대조가 실패하는 것도 확인).
- [ ] [DETERMINISM.md](DETERMINISM.md)의 규칙을 어기지 않았고 시험 4가지 통과.
- [ ] Steam 사이트표가 GP 표와 분리되어 있고 모르는 빌드는 거절.
