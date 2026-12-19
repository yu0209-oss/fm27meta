# FM27Meta (fm27meta)

> **English summary.** FM27Meta is a BepInEx (IL2CPP) plugin for Football Manager 27. It patches the match engine in memory (code caves written over 159 sites of `game_plugin.dll`)
> so that player attributes show more clearly on the pitch. It has 35 groups, each switchable in the F8 window or in the cfg file; off = the original engine for that part.
> The released build **r5d** supports one game build only: **Game Pass 27.2.1** (`game_plugin.dll` SHA-256 `5a94c363ea67130d56b714f8cc0f34c593d00fba64554df90834574c89980302`).
> It checks the original bytes at every site and refuses to install on any other build. **The Steam build is NOT supported yet**: this repository is published so that someone can port it.
> No game files are included (no `game_plugin.dll`, no disassembly, no dumps). License: MIT.
> Porting guide: [docs/PORTING_STEAM.md](docs/PORTING_STEAM.md). Build: [docs/BUILD.md](docs/BUILD.md).

> ### **경고 / WARNING: 동굴(cave)을 하나라도 고치거나 옮기기 전에 [docs/DETERMINISM.md](docs/DETERMINISM.md)를 먼저 읽으십시오.**
> **Read [docs/DETERMINISM.md](docs/DETERMINISM.md) before changing any cave.**
> FM은 여러 경기를 동시에, 다른 스레드에서 시뮬레이션합니다. 전역 cfg 블록에 선수별/경기별 상태를 두면 경기끼리 새어 나가 같은 시드가 다른 결과를 냅니다(같은 경기의 하이라이트가 볼 때마다 달라짐).
> 우리가 네 번 겪었고(모두 고침), 이식하면서 다시 만들기 쉽습니다.
> FM simulates several matches at once on different threads. State kept per player or per match in the global cfg block leaks between matches and the same seed gives different results.

## 이것은 무엇인가

FM27Meta는 경기 엔진(경기 중 선수의 판단과 움직임을 정하는 부분)을 고쳐서 선수 능력치가 경기장에서 더 또렷하게 나타나게 하는 BepInEx 플러그인입니다.
게임 메모리의 `game_plugin.dll`에서 159곳(사이트)의 원래 코드를 읽고, 그 자리에 코드 동굴로 가는 점프를 써서 동작합니다. 저장 파일은 건드리지 않습니다.
묶음(그룹)은 모두 35개이며 기본으로 모두 켜져 있고, F8 창이나 cfg 파일에서 하나씩 끌 수 있습니다. 끄면 그 부분은 원래 엔진과 같아집니다.

## 35개 묶음 (F8 번호와 이름, 설정 이름)

| # | 이름 | 설정 | 한 줄 설명 |
|---|---|---|---|
| 1 | 공 받기 (퍼스트 터치) | FT | 퍼스트 터치가 나쁜 선수는 빠른 패스를 발밑에서 튕기고, 좋은 선수는 공을 가까이 둡니다. |
| 2 | 패스 시야 | VIS | 시야가 좋은 선수는 먼 패스 선택지를 더 보고, 판단력에 따라 패스 가치를 달리 봅니다. |
| 3 | 패스 마스터 선수 | PM | 시야·패스·테크닉·판단력·예측력이 매우 높은 소수가 좋은 패스를 더 자주 찾고 압박을 벗어납니다. |
| 4 | 슈팅 정확도 | SHOT | 결정력과 침착성이 높은 선수의 슛이 한가운데가 아니라 구석으로 더 정확히 갑니다. |
| 5 | 골키퍼 빠른 배급 | GK | 골키퍼가 옆발 발리와 빠른 던지기·킥으로 공을 돌립니다. |
| 6 | 페널티킥 | PK | 페널티 속도, 방향, 오차가 키커의 페널티 능력치를 따릅니다. |
| 7 | 크로스 구질 선택 | XK | 크로스가 좋은 선수는 날카로운 구질을 더 자주 고르고 실행 정확도가 능력치를 따릅니다. |
| 8 | 크로스 정확도·속도 | XR | 크로스 능력치가 높을수록 정확하고 빠른 크로스가 나갑니다(12~20 구간에서 부드럽게 변함). |
| 9 | 플레어·감아차기 | FL | 플레어와 테크닉이 높은 선수만 아웃사이드 킥과 감아차기를 더 씁니다. |
| 10 | 약발 처리 | FOOT | 주발을 더 선호하고, 주발을 쓸 수 있는 선택지를 고르며 약발 차이가 더 드러납니다. |
| 11 | 수비 반응 속도 | REACT | 필드 선수가 킥과 바운드에 더 빨리 반응합니다(예측력·판단력·집중력이 높을수록 빠름). |
| 12 | 수비 압박 붙기 | JKY | 수비수가 공 든 선수에게 붙는 정도가 마크와 집중력을 따릅니다. |
| 13 | 1대1 태클 | DUEL | 태클이 좋은 선수는 더 멀리 닿고 더 빨리 걸고 더 자주 공을 땁니다. |
| 14 | 속력·가속·점프 반영 | PHY | 속력과 가속 차이가 더 드러나고, 점프 높이에 근력과 민첩성이 섞입니다. |
| 15 | 체력 바닥 때 느려짐 | CAP | 지친 선수는 역할 위치와 속도를 유지하지 못하고 느려집니다. |
| 16 | 베컴형 얼리 크로스 | B1 | 크로스·테크닉·패스·시야가 높은 측면 미드필더가 깊은 위치에서 일찍 크로스합니다. |
| 17 | 역할별 서는 위치 | ROLE | 역할과 지시가 선수의 서는 높이(앞뒤)를 정하고, 받으러 뛰기와 마크가 따라갑니다. 좌우(폭) 위치는 원래 엔진 그대로입니다. |
| 18 | 미드필더 중거리 자제 | MID | 중거리 슛이 선택됐지만 앞이 비어 있으면 공을 몰고 가고, 막혀 있으면 패스·크로스·드리블을 다시 고릅니다. |
| 19 | 빈자리 침투 | RB1 | 2선 선수가 내려온 스트라이커가 비운 자리를 달릴 목표로 더 자주 고릅니다. |
| 20 | 전술 이해도 부담 완화 | TFAM | 전술 이해도가 낮아도 기술 능력치(퍼스트 터치, 테크닉, 침착성, 태클)가 깎이지 않습니다. |
| 21 | 카드 수 | CARD | 심판이 몸싸움에 너그러워져 파울당 카드가 약 0.63배로 줄고 파울 수는 그대로입니다. |
| 22 | 홈 관중 효과 | CROWD | 홈 관중 효과를 양 팀 평균으로 맞추고 0.85배로 줄여 실제 EPL 홈 이점에 맞춥니다. |
| 23 | 수비수 공중볼 받아내기 | AERC | 주변에 상대가 없으면 수비수가 높은 공을 가슴 높이까지 기다려 받아냅니다. |
| 24 | 파넨카 막기 | PKN | 엔진에서 거의 성공하지 않는 파넨카(가운데 칩슛)를 더 고르지 않습니다. |
| 25 | 골키퍼 선방·쳐내기 | GKB | 쳐낸 공이 가운데가 아니라 옆으로 가고, 잡기·쳐내기 선택과 선방 곡선이 키퍼 능력치를 따릅니다. |
| 26 | 드리블 마스터 (메시급) | DRB | 드리블+테크닉+플레어+민첩성 합이 370 이상인 선수만 속임 동작과 돌파를 더 시도하고 더 잘 성공합니다. |
| 27 | 패스 마스터의 동료 반응 | PMB | 패스 마스터의 패스를 받는 동료가 더 빨리 반응하고 첫 터치가 평균으로 보정됩니다. |
| 28 | 패스 마스터의 위험 지역 패스 | KP | 패스 마스터가 위험 지역(파이널 서드, 박스, 전환, 긴 전진 패스)으로 가는 패스를 더 높게 평가합니다. |
| 29 | 공중볼 경합 파울 제거 | AIR | 공중볼 경합에서 팔·몸 파울을 불지 않습니다(접촉 자체는 그대로). |
| 30 | 박스 앞 열린 공간 몰고 가기 | O8 | 공격 지역에서 앞이 열려 있으면 박스 안으로 몰고 들어가는 선택이 늘어납니다. |
| 31 | 오프더볼 침투 | OTB | 오프더볼이 뛰어난 공격수가 수비수 등 뒤로 빠지면 수비수가 한 박자 늦게 반응합니다. |
| 32 | 누워 있기 단축 | DOWN | 태클 뒤 쓰러진 선수가 바로 일어납니다(파울 판정은 그대로). |
| 33 | 먼 거리 슈팅 덜 고르기 | LSF | 가망 없는 중거리 슛을 덜 고르고 드리블이나 패스로 이어 갑니다. |
| 34 | 열린 공간 드리블 | CTR5 | 앞이 열려 있으면 공을 멀리 밀고 달립니다(터치 약 1.4 m에서 3 m). |
| 35 | 공 없는 몸싸움 파울 없애기 | OFK | 공에서 4 m 넘게 떨어진 선수를 밀거나 다리를 거는 동작 자체가 나오지 않습니다. |

효과 측정값과 알려진 한계는 [docs/RELEASE_NOTES_r5d.md](docs/RELEASE_NOTES_r5d.md)를 보십시오(이전 판 r5c: [docs/RELEASE_NOTES_r5c.md](docs/RELEASE_NOTES_r5c.md)). 시험판이며 효과를 확인하지 못한 묶음이 많습니다.

## 지원 빌드와 Steam 상태

| 빌드 | 상태 |
|---|---|
| Game Pass 27.2.1 (`game_plugin.dll` SHA-256 `5a94c363ea67130d56b714f8cc0f34c593d00fba64554df90834574c89980302`) | 지원 (r5d: 159곳 모두 원래 바이트 확인 후 설치) |
| Steam (모든 버전) | **아직 지원하지 않음.** 지금 Steam에서는 159곳이 모두 어긋나서 아무것도 설치하지 않고 스스로 꺼집니다. 이 저장소는 이식할 사람을 위한 것입니다. |

Steam 이식 방법은 [docs/PORTING_STEAM.md](docs/PORTING_STEAM.md), 시드가 갈리는 문제는 [docs/DETERMINISM.md](docs/DETERMINISM.md)에 있습니다.

## 배포된 DLL 설치 (Game Pass 27.2.1 전용)

1. 게임 폴더 `Football Manager 27\Content`에 BepInEx(IL2CPP)가 있어야 합니다.
2. 설치된 `BepInEx\plugins\FM27Meta\FM27Meta.dll`을 백업한 뒤 배포본의 `FM27Meta.dll`로 덮어씁니다. 배포본 DLL의 SHA-256은 `5dc01dd4af457582488a494b7e036555c7ff5aebb2b9b55f5b7bcb35814eb1d1` (r5d)입니다(이 저장소에는 DLL이 들어 있지 않습니다. 배포본은 따로 배포되며, 소스에서 직접 빌드할 수도 있습니다: [docs/BUILD.md](docs/BUILD.md). 직접 빌드한 DLL은 경로 차이로 해시가 배포본과 다르지만 사이트 표는 같습니다).
3. 게임을 켜서 `BepInEx\LogOutput.log`에 `FM27Meta: installed 159/159 sites [v9.3-pre4test-otbelite-o8-r5d-2721]`가 있는지 확인합니다.
4. 게임 안에서 F8을 누르면 켜고 끄는 창이 열립니다. 같은 설정이 `BepInEx\config\local.fm27.meta.cfg`에 있습니다.
5. 되돌리기: `FM27Meta.dll`을 지우거나 이름을 바꿉니다(게임은 원래대로 돌아갑니다).

다른 게임 버전이면 플러그인이 스스로 꺼지고 게임은 원래대로 돌아갑니다. 다른 모드가 같은 자리를 이미 바꿨다면 그 묶음만 꺼지고 나머지는 설치됩니다(F8 창에 "다른 모드와 겹쳐 꺼짐").

## 저장소 구성

| 경로 | 내용 |
|---|---|
| `src/` | 플러그인 소스 (C#). `PatchKit.cs`에 Sites 표(Rva, Back, Orig, cave)와 동굴 바이트가 있습니다. `*.g.cs`는 `tools/gen`이 만든 파일입니다. |
| `test/` | `GroupsTest`: 묶음 표와 켜고 끄기 논리를 검사하는 작은 콘솔 프로그램(경기 시뮬레이션은 하지 않습니다). |
| `data/` | `patch_plugin_r5d.json`(159곳의 사이트 사양과 동굴, 현재 판), `patch_plugin_r5c.json`(이전 판; r5d와 사이트는 같고 17번 동굴 한 곳의 2바이트와 설정 기본값만 다름), `site_groups.json`, `group_class.json`, `site_context.json`(사이트 주변 정규화 해시). |
| `tools/gen/` | `Groups.g.cs`, `SiteGroups.g.cs`를 만드는 스크립트와 입력 JSON. |
| `tools/port/` | 이식 도구(함수 짝짓기, 사이트 대응, 동굴 점검, 자기 대응 시험). |
| `docs/` | `PORTING_STEAM.md`, `DETERMINISM.md`, `BUILD.md`, `RELEASE_NOTES_r5d.md`, `RELEASE_NOTES_r5c.md`. |

## 라이선스

MIT (`LICENSE`). 게임 파일은 하나도 들어 있지 않습니다. 이식에 쓰는 도구는 사용자가 가진 `game_plugin.dll`을 읽기 전용으로 열 뿐입니다.
