# BUILD.md - 플러그인과 도구 빌드

English summary: the plugin is a net6.0 class library built against BepInEx (IL2CPP) and the IL2CPP interop assemblies of your own game install. Reference assemblies are not in the repo: pass
`-p:FM27GameDir=<...>\Football Manager 27\Content` (or `BepInExDir` + `InteropDir`). The port tools are plain Python 3.11 (`pefile`, `capstone`, `numpy`).

## 1. 플러그인 (`src/FM27Meta.csproj`)

필요한 것
- .NET SDK (우리는 SDK 10.0.201로 `net6.0`을 빌드했습니다. SDK 6 이상이면 됩니다).
- 게임에 설치된 BepInEx(IL2CPP) 폴더의 `core`(BepInEx.Core, BepInEx.Unity.IL2CPP, 0Harmony, Il2CppInterop.Runtime, Il2CppInterop.Common)와,
  BepInEx가 게임 첫 실행 때 만든 interop 어셈블리 폴더(`Il2Cppmscorlib`, `FM.GamePlugin`, `SI.Interop`, `SI.Core`, `UnityEngine.*`, `Unity.InputSystem`).
  이 어셈블리들은 게임 파일에서 나오므로 저장소에 넣지 않았습니다.

csproj는 세 가지 MSBuild 속성을 씁니다.

| 속성 | 뜻 | 기본값 |
|---|---|---|
| `FM27GameDir` | 게임 `Content` 폴더(그 아래에 `BepInEx\core`, `BepInEx\interop`이 있음) | 없음 |
| `BepInExDir` | BepInEx `core` 폴더 | `$(FM27GameDir)\BepInEx\core` |
| `InteropDir` | IL2CPP interop 어셈블리 폴더 | `$(FM27GameDir)\BepInEx\interop` |

```
dotnet build src/FM27Meta.csproj -c Release -o <출력 폴더> -p:FM27GameDir="<게임 폴더>\Football Manager 27\Content"
```
또는
```
dotnet build src/FM27Meta.csproj -c Release -o <출력 폴더> "-p:BepInExDir=<...>\BepInEx\core" "-p:InteropDir=<...>\interop"
```
결과는 `<출력 폴더>\FM27Meta.dll`입니다. 빌드는 저장소 안에 `src/obj`를 만듭니다(`.gitignore`에 있음). 참조 어셈블리는 읽기만 합니다(`Private=false`).

같은 소스를 다른 폴더에서 빌드하면 DLL 바이트(해시)가 달라질 수 있습니다(경로와 모듈 ID가 들어갑니다). 같은지 볼 때는 해시가 아니라 Sites 표를 비교하십시오:
```
python tools/port/extract_meta_patch.py --output my_patch.json
```
이 명령은 `src/PatchKit.cs` 등에서 사이트, 동굴 바이트, 기본값을 정규식으로 뽑습니다. `data/patch_plugin_r5c.json`과 `source_sha256`을 뺀 모든 항목이 같아야 합니다.
`--verify-dll game_plugin.dll`을 주면 모든 사이트의 `Orig`가 그 DLL에 있는지도 확인합니다.

### 이 저장소의 빌드 확인 결과 (r5c 소스)
- 빌드 경고 0, 오류 0.
- 추출한 사양이 `data/patch_plugin_r5c.json`과 같습니다(159곳, 동굴 161개, `source_sha256`만 다름: 주석에서 로컬 폴더 이름을 지웠기 때문).
- 배포본 DLL(`836466677788905c...`)과 바이트까지 같지는 않습니다. 다른 폴더에서 같은 소스를 두 번 빌드해도 해시가 달랐으므로 이것은 빌드 경로 차이입니다.

## 2. 묶음 표 시험 (`test/GroupsTest.csproj`, net8.0)
```
dotnet build test/GroupsTest.csproj -c Release -o <출력 폴더>
dotnet <출력 폴더>/GroupsTest.dll table          # 묶음 표를 JSON으로 출력
dotnet <출력 폴더>/GroupsTest.dll combos c.json  # 켜고 끄기 조합 -> 쓰일 cfg 칸
```
이 시험은 묶음 논리만 봅니다. 경기를 돌리지 않으므로 [DETERMINISM.md](DETERMINISM.md)의 시험을 대신하지 못합니다.

## 3. 생성 파일 다시 만들기 (`tools/gen`)
`Groups.g.cs`와 `SiteGroups.g.cs`는 손으로 고치지 않고 입력 JSON에서 만듭니다.
```
python tools/gen/apply_ui_texts.py        # in/ui_texts.json -> in/groups_ui_extra.json
python tools/gen/gen_groups_cs.py         # -> src/Groups.g.cs
python tools/gen/gen_sitegroups.py        # -> src/SiteGroups.g.cs
```
이 저장소의 입력으로 돌리면 `src/Groups.g.cs`, `src/SiteGroups.g.cs`와 바이트까지 같은 파일이 나옵니다(확인함).
`in/site_groups.json`(= `data/group_class.json`)은 사이트마다 어느 묶음이 쓰는지 동굴을 정적 검사해서 얻은 표입니다. 그 검사 스크립트는 이 저장소에 없습니다.
새 동굴이나 새 사이트표를 만들면 이 표도 다시 만들어야 합니다(Steam 이식에서는 동굴 내용이 바뀌지 않으면 그대로 씁니다).

## 4. 이식 도구 (`tools/port`)
- Python 3.11, `pip install pefile capstone numpy`.
- 390 MB 짜리 `game_plugin.dll` 두 개를 다루므로 작업 폴더(`--work`)에 수 GB가 필요합니다(함수 해시 pkl 각 약 200 MB). 시스템 드라이브가 아닌 곳에 두십시오.
- 12코어에서 DLL 하나당 해시 약 2분, 함수 차이 계산 약 2분. 메모리는 8 GB 이상 권장.
- 사용법은 [PORTING_STEAM.md](PORTING_STEAM.md).
