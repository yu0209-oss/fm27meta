# DETERMINISM.md - 같은 시드가 갈라지는 문제 ("시드 갈리는 문제")

> **English summary.** FM simulates several matches at once on different threads (and LIKELY re-simulates a match for highlights). All FM27Meta caves share ONE global cfg memory block.
> Any per-player or per-match state kept in that global block leaks between concurrent matches, so results depend on thread timing: the same finished match shows different
> highlights each time, and in the lab the same seed gave different results in different sessions. We hit this four times (listed below, all fixed in r5b/r5c). Whether the in-game highlight symptom is fully gone in r5c is still being checked in game.
> A port must not re-introduce it. Read this file before changing or porting any cave. Grades: CONFIRMED = reproduced and fixed in our own logs; UNVERIFIED = suspected, not shown to be a cause.

## 1. 증상 (CONFIRMED)
- 사용자 쪽: 이미 끝난 같은 경기를 열 때마다 하이라이트가 다르게 나옵니다.
- 실험실: 같은 시드로 돌려도 세션이 다르면 결과가 달랐습니다.
- r5c에서 4건을 모두 고친 뒤 하이라이트 증상이 완전히 사라졌는지는 아직 게임 안에서 확인 중입니다. 다른 원인이 남아 있을 수 있습니다(6절 참고).

## 2. 원인의 종류 (CONFIRMED)
FM은 여러 경기를 서로 다른 스레드에서 동시에 시뮬레이션합니다(CONFIRMED). 하이라이트를 볼 때 경기를 다시 계산하는 것으로 보입니다(LIKELY, 하이라이트가 볼 때마다 달라진 증상에서 추정).
FM27Meta의 모든 동굴(cave)은 하나의 전역 cfg 메모리 블록을 같이 씁니다. 선수별 또는 경기별 상태를 이 전역 블록에 두면 동시에 돌아가는 다른 경기로 새어 나가고,
결과가 스레드 타이밍에 따라 달라집니다.

## 3. 실제로 있었고 고친 버그 (모두 CONFIRMED)
1. **DRB 속임 동작 상태, PMB 수신자 상태, KA 닻 캐시**가 전역 cfg 칸에 있었습니다. 경기별 블록(`mb_get`)으로 옮겼습니다 (pre2-fix).
2. **B1_ZS1~5**가 `[match+0x14A14]`를 잠시 덮어쓰면서, 이전 값, 경기 포인터, 중첩 깊이를 전역 cfg(0x39FE0 / 0x39FE8 / 0x39FF0)에 저장했습니다. 두 스레드가 서로의 값을 덮어썼습니다.
   고침: 저장을 스택 프레임에 하고, 그 칸이 이미 목표 값이면 건너뜁니다.
3. **F9F_PASS (ROLE 묶음)**가 공유 배열 `cfg+0x3AD40+4*(side*32+shirt)`에 썼고, KA_ANCH가 그것을 읽고 지웠습니다. 동시에 도는 경기끼리 간섭했습니다.
   고침(r5b): KaCode가 경기 컨텍스트 `[match+0x14EB0]`를 경기별 블록의 +0x1F10에 등록하고, F9F는 블록 +0x1F20에 씁니다.
4. **`mb_get`이 틱을 `[match+0x154EC]`에서 읽었습니다.** 이 칸은 뒤처지는 필드라서 "새 경기" 판정이 틀리고 낡은 상태가 살아남았습니다.
   고침(r5b): 실제 틱 `[match+0x154FC]`를 읽습니다.

## 4. `mb_get`이 하는 일 (r5c, CONFIRMED)
1. match+0x154FC의 4바이트 틱을 r9d로 읽습니다.
2. 저장된 포인터가 이 경기인 블록을 찾습니다.
3. 틱이 `[block+8]`보다 작으면(부호 있는 비교) 블록을 0으로 채웁니다(`rep stosq`, 0x438 qword). 새 경기 또는 되감기(재생 재시작)라는 뜻입니다.
4. 호출할 때마다 틱을 `[block+8]`에 저장합니다.

사용하는 동굴: P3B, P3T, KA_ANCH, FBT, FEXE, FCODE, B8B_RX3_A, B8B_RX3_B, B8B_KICK.

**Steam에서는 다른 무엇보다 먼저** `tools/port/fields_check.py`로 0x154FC, 0x14EB0, 0x14A14를 확인하십시오.
틱 오프셋이 틀리면 위의 모든 묶음이 소리 없이 깨집니다(블록이 영영 안 지워지거나, 호출마다 지워짐). 오류도 크래시도 나지 않습니다.

## 5. 동굴을 만들거나 옮길 때 지킬 규칙 (체크리스트)
- [ ] 선수별/경기별 상태를 전역 cfg 블록에 두지 않습니다. 상태는 경기별 블록(`mb_get`, 경기 포인터로 구분)이나 스택에만 둡니다.
- [ ] 전역 칸에 둘 수 있는 것은 플러그인이 쓴 설정 값과, 판단에 읽히지 않는 `lock inc` 카운터뿐입니다. 로그 링은 기본으로 꺼 둡니다.
- [ ] 바깥 무작위 요소 금지: rdtsc, 시간, 자체 난수, 스레드 번호를 쓰지 않습니다. (하지 말아야 할 예: 다른 모드가 판단마다 자기 `Random`을 쓰는 것.)
- [ ] 엔진 필드를 잠시 덮어쓰는 동굴은 자기 스택 프레임에 저장하고 복구합니다. 전역에 저장하지 않습니다.
- [ ] 끈 상태(off)는 원래 엔진과 비트 단위로 같아야 합니다.
- [ ] 경기 시작 때 플러그인이 초기화해 주리라 기대하지 않습니다. 우리 실험실은 `ResetCounters`를 부르지 않고, 게임은 경기를 동시에 돌립니다.

## 6. 알려진 열린 위험 (UNVERIFIED, 원인으로 확인된 적 없음. 이 패턴을 따라 하지 말 것)
`Plugin.cs`의 `ApplyConfig`는 `PatchKit.ResetDefaults()`를 부른 다음 `PatchKit.Apply(...)`를 부릅니다. 그래서 잠깐 동안 경기가 돌고 있는데
cfg 블록이 기본값을 가지고 있는 순간이 있을 수 있습니다. 더 안전한 이식은 최종 값을 한 번에 쓰는 것입니다(기본값을 쓰고 다시 값을 쓰는 두 단계 없이).
우리는 이것을 아직 고치지 않았고, 실제로 결과를 갈랐다는 증거도 없습니다.

## 7. 이식하는 사람이 돌려야 하는 시험 4가지 (모두 통과해야 배포)
저장소에는 이 시험을 돌리는 실험실 호스트가 들어 있지 않습니다(`GroupsTest`는 묶음 로직만 검사합니다). 그래서 절차로 적습니다.
자기 쪽 시뮬레이터(또는 게임)가 있으면 아래 절차를 그대로 쓰십시오.

1. **같은 시드 두 번.** 같은 시드로 한 세션 안에서 두 번, 게임을 다시 켜서 또 한 번 돌립니다. 점수, xG, 슛, 유효슛, 마지막 틱이 모두 같아야 합니다.
2. **동시 대 단독.** 경기 두 개를 동시에 돌린 결과와 각각 혼자 돌린 결과가 같아야 합니다.
3. **끔 대 원래 엔진.** 모든 묶음을 끈 결과가 플러그인 없는 원래 엔진과 같아야 합니다.
4. **게임 안에서.** 끝난 경기 하나의 하이라이트를 3번 열어서 사건이 같아야 합니다.

하나라도 다르면 위 5절 체크리스트부터 의심하고, 4절의 틱/경기 포인터 오프셋(0x154FC, 0x14EB0, 0x14A14)이 Steam 빌드에서 맞는지 다시 확인하십시오.
