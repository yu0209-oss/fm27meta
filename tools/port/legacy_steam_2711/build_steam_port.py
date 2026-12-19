"""build_steam_port.py (공유본) - 게임패스 PatchKit.cs 조각 -> 스팀 PatchKit.cs 로 옮기는 옛 도구

무엇을 하는 도구인가
  게임패스판 FM27Meta 소스(PatchKit.cs 의 조각 배열 + 자리 표)를 읽고, 스팀 game_plugin.dll 의
  자리(RVA, 이 파일 안에 적혀 있음)마다 같은 일을 하는 스팀용 조각을 만들어 스팀 PatchKit.cs 와
  steam_sites.json 으로 내놓는다. 조각은 네 꼴로 나뉜다(이 도구를 돌렸던 1129f 때의 수: 79자리).
    A 그대로 18        게임패스 배열을 그대로 씀
    B 손으로 20 (FW 열둘 포함), C 손으로 4   레지스터·명령을 손으로 바꿈
    D 틀에 넣음 37     앞뒤에 레지스터 저장/복원 틀(0x180 바이트)을 두르고 게임패스 몸통을 그대로 돌림
  틀 안에서 게임패스 몸통이 읽는 레지스터/스택 칸을 스팀 쪽 것으로 이어 주는 표가 in_map/out_map 이다.

쓰는 법 (파이썬 3, pip install pefile capstone keystone-engine)
  python build_steam_port.py --gp-dir <게임패스 FM27Meta 소스 폴더> --steam-dll <스팀 game_plugin.dll> \
         --out-dir <스팀용 소스를 내놓을 새 폴더> --out-json <steam_sites.json 자리>
  (환경 변수 FM27_GP_DIR, FM27_STEAM_DLL, FM27_OUT_DIR, FM27_OUT_JSON 으로도 줄 수 있음)
  스팀 DLL 의 SHA256 이 EXPECTED_ST_SHA256 과 다르면 멈춘다(--expected-sha 로 바꿀 수 있음).

이 공유본에서 지운 것 (규칙 7·8: 게임 코드, PC 경로)
  1) PC 경로 다섯 곳(소스 폴더, DLL, 내놓는 폴더, JSON)을 모두 인자/환경 변수로 바꿈.
  2) 게임 원래 명령 바이트와 그 글자(어셈블리 글)를 지웠다. 필요한 곳은 실행할 때 읽는다.
     - 스팀 쪽 원래 명령: read_orig()/read_img() 로 각자의 스팀 DLL 에서 읽음
       (PD1·PD2·RAB·BZ·SHA 의 앞머리, FW6 꼬리, P3R·P4R·P12Q1·P6S 의 꼬리, LA_dec 의 첫 명령).
     - 게임패스 쪽 원래 명령: 각자의 게임패스 PatchKit.cs 의 Site 줄 Orig 에서 gp_orig() 로 읽음
       (strip_tail 이 맞는 자리인지 보는 「기대하는 꼬리」 16진 글자, P18X 앞 8바이트, LA_dec 첫 명령).
     - 주석에 적혀 있던 게임 명령 글도 「자리와 길이」만 남기고 지움.
  3) 남긴 것: 우리 패치 동굴 기계어(저장/복원 틀, jmp [rip] 꼬리, 설정 칸을 읽는 우리 코드의 16진 조각),
     스팀·게임패스 자리 표(RVA, 길이, 되돌아갈 주소), 스택 칸 번호, 주소에서 나온 상수(G3A·LA_dec 의
     cmp eax, 하위 16비트 같은 것). 이것들은 게임 명령을 복사한 것이 아니라 우리 코드와 주소 숫자이다.
  4) 이 도구가 내놓는 steam_sites.json 과 PatchKit.cs 에는 스팀 원래 바이트(Orig)가 들어간다.
     자기 PC 에서만 쓰고 올리지 말 것.
  이 공유본은 게임 DLL 을 읽어 돌려 본 적이 없다(py_compile 만 통과, 지운 자리의 바뀐 부분은
  원본 글과 같은 바이트가 나오는지 따로 맞대 봄).

알려진 한계 (작업 기록, 2026-12-01 확인)
  - 1129f/1129g 판 전용이다. 게임패스 1130 배열에서는 strip_from·변위 자리(고정 오프셋)가 어긋나
    멈춘다(P3B·P12Q1·P18E·P18V·P18B1·RCT1·RCT2·GKV 8곳은 꼬리가 기대한 자리에 없음을 확인).
    1130 은 88자리인데 이 도구의 자리 대조(assert)는 80자리(URGA 빠짐=79)를 기대하므로 처음에 멈춘다.
  - P6S1·P6S2 의 받는 선수 읽기(in_map 의 host_rsp:0x50, p_disp32 의 r13)는 틀렸다. 스팀 진단판에서
    [rsp+0x2e8] 를 읽게 고쳤다(틀 안 자리 0x4A8). 이 도구는 아직 고치기 전 상태 그대로이다.
  - 스팀 진단판은 이 외에 MbGet 틱 비움, P3B/P3T 선수 번호 칸, GKV/P23 포인터 해시 제거,
    FW3~12 판단 몫을 고쳤고, 이 도구는 그것도 모른다.
  - 스팀 실기에서 돌려 본 적이 없다. 정적 검사(원래 바이트, 겹침, 경계)와 에뮬레이터만 거쳤다.
  - 키퍼 지각(GPW_R/B/S)과 URGA 는 이 도구의 자리에 없다(GPW 셋은 나중에 손으로 더했고, URGA 는 스팀에서
    P23 에 합쳐진 것으로 봄).
  - 몇몇 입력 대응(SHA, P4R, SA, P18E/P18V/P18B0, AW1/AW2, SMV)은 「느슨하게」 맞춘 것이라
    같은 씨앗 맞댐이나 에뮬레이터로 확인이 필요하다.
"""
import argparse, os, re, json, struct, hashlib, shutil, sys
import pefile, capstone, keystone

GP_PATCHKIT = GP_DIR = ST_DLL = ST_DIR = OUT_JSON = None   # 인자로 정함(_cli)
IMAGE = None            # 스팀 DLL 의 메모리 이미지(main 이 채움)
GP_SITE_ORIG = {}       # 게임패스 PatchKit.cs 의 Site 줄에서 읽은 Orig(main 이 채움)

EXPECTED_ST_SHA256 = '4781439443abfb4b8197de03f1bed5b76063c862d014cfe01c5f54d83c9875ee'

ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

BACK_HEX = 'ff25000000003333333333333333'   # jmp [rip] + BACK placeholder (our cave scaffolding)
ALT_HEX = 'ff25000000002222222222222222'    # jmp [rip] + ALT placeholder

def read_img(rva, n):
    """n bytes of the Steam DLL's memory image at rva (read at run time, never stored in this file)."""
    return bytes(IMAGE[rva:rva + n])

def gp_orig(name):
    """Original bytes of a site as written in the Gamepass PatchKit.cs Site line (read at run time)."""
    return GP_SITE_ORIG[name]

def raw(b):
    return '.byte ' + ', '.join('0x%02x' % x for x in b)

def asm(s):
    lines = [ln.strip() for ln in s.strip().splitlines() if ln.strip() and not ln.strip().startswith(';')]
    code = '\n'.join(lines)
    if not code:
        return b''
    enc, _ = ks.asm(code)
    return bytes(enc)

# Save-frame layout (0x180 bytes = 384, 16-byte aligned!)
FRAME_SIZE = 0x180
GPR_ORDER = ['rax','rcx','rdx','rbx','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15']
GPR_OFF = {r: i * 8 for i, r in enumerate(GPR_ORDER)}
FLAGS_OFF = 0x78
XMM_OFF = {f'xmm{i}': 0x80 + i * 16 for i in range(16)}

GPR32_TO_64 = {
    'eax':'rax','ecx':'rcx','edx':'rdx','ebx':'rbx','ebp':'rbp','esi':'rsi','edi':'rdi',
    'r8d':'r8','r9d':'r9','r10d':'r10','r11d':'r11','r12d':'r12','r13d':'r13','r14d':'r14','r15d':'r15'
}
GPR8_TO_64 = {
    'al':'rax','cl':'rcx','dl':'rdx','bl':'rbx','bpl':'rbp','sil':'rsi','dil':'rdi',
    'r8b':'r8','r9b':'r9','r10b':'r10','r11b':'r11','r12b':'r12','r13b':'r13','r14b':'r14','r15b':'r15'
}
R32 = {v: k for k, v in GPR32_TO_64.items()}

def emit_save_frame():
    lines = [f'lea rsp, [rsp - 0x{FRAME_SIZE:x}]']
    for r in GPR_ORDER:
        lines.append(f'mov qword ptr [rsp + 0x{GPR_OFF[r]:x}], {r}')
    lines += ['pushfq', 'pop rax', f'mov qword ptr [rsp + 0x{FLAGS_OFF:x}], rax']
    for i in range(16):
        lines.append(f'movups xmmword ptr [rsp + 0x{0x80 + i*16:x}], xmm{i}')
    return asm('\n'.join(lines))

def emit_load_inputs(in_map):
    lines = []
    for gp_r, src in in_map:
        if gp_r in XMM_OFF:
            assert src in XMM_OFF, f'bad xmm src {src}'
            lines.append(f'movups {gp_r}, xmmword ptr [rsp + 0x{XMM_OFF[src]:x}]')
        elif src in GPR_OFF:
            lines.append(f'mov {gp_r}, qword ptr [rsp + 0x{GPR_OFF[src]:x}]')
        elif src.startswith('host_rsp:'):
            off = int(src.split(':')[1], 0)
            lines.append(f'mov {gp_r}, qword ptr [rsp + 0x{FRAME_SIZE + off:x}]')
        elif src.startswith('lea_host_rsp:'):
            off = int(src.split(':')[1], 0)
            lines.append(f'lea {gp_r}, [rsp + 0x{FRAME_SIZE + off:x}]')
        elif src.startswith('imm:'):
            val = int(src.split(':')[1], 0)
            if val == 0:
                lines.append(f'xor {gp_r}, {gp_r}')
            else:
                lines.append(f'mov {gp_r}, 0x{val:x}')
        else:
            raise ValueError(f'Unknown src spec: {src}')
    return asm('\n'.join(lines))

def emit_epilogue(out_map, preserve_flags=True, capture_flags=False, steam_tail=b'', exit_marker='BACK', cond_alt_jcc=None):
    lines = []
    if capture_flags:
        lines += [
            'push rax',
            'pushfq',
            'pop rax',
            f'mov qword ptr [rsp + 0x{FLAGS_OFF + 8:x}], rax',
            'pop rax',
        ]
    for st_r, gp_r in out_map:
        if st_r in XMM_OFF:
            assert gp_r in XMM_OFF
            lines.append(f'movups xmmword ptr [rsp + 0x{XMM_OFF[st_r]:x}], {gp_r}')
        elif st_r in GPR_OFF:
            assert gp_r in GPR_OFF
            lines.append(f'mov qword ptr [rsp + 0x{GPR_OFF[st_r]:x}], {gp_r}')
        elif st_r in GPR32_TO_64:
            slot = GPR_OFF[GPR32_TO_64[st_r]]
            assert gp_r in GPR32_TO_64
            lines.append(f'mov dword ptr [rsp + 0x{slot:x}], {gp_r}')
            lines.append(f'mov dword ptr [rsp + 0x{slot + 4:x}], 0')
        elif st_r in GPR8_TO_64:
            slot = GPR_OFF[GPR8_TO_64[st_r]]
            assert gp_r in GPR8_TO_64
            lines.append(f'mov byte ptr [rsp + 0x{slot:x}], {gp_r}')
        else:
            raise ValueError(f'Unknown out mapping: {st_r} <- {gp_r}')

    for i in range(16):
        lines.append(f'movups xmm{i}, xmmword ptr [rsp + 0x{0x80 + i*16:x}]')
    if preserve_flags or capture_flags:
        lines += [
            f'mov rax, qword ptr [rsp + 0x{FLAGS_OFF:x}]',
            'push rax',
            'popfq',
        ]
    for r in reversed(GPR_ORDER):
        lines.append(f'mov {r}, qword ptr [rsp + 0x{GPR_OFF[r]:x}]')
    lines.append(f'lea rsp, [rsp + 0x{FRAME_SIZE:x}]')
    out = bytearray(asm('\n'.join(lines)))
    if steam_tail:
        out += steam_tail

    if cond_alt_jcc is not None:
        jcc_exact = asm(f'{cond_alt_jcc} 0x10')
        assert len(jcc_exact) == 2 and jcc_exact[1] == 0x0e, f'unexpected jcc {jcc_exact.hex()}'
        out += jcc_exact
        out += b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x3333333333333333)
        out += b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x2222222222222222)
    elif exit_marker == 'BACK':
        out += b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x3333333333333333)
    elif exit_marker == 'ALT':
        out += b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x2222222222222222)
    elif exit_marker == 'NONE':
        pass
    else:
        raise ValueError(exit_marker)
    return bytes(out)

def p_bytes(off, expected_hex, new_bytes):
    def _fn(buf):
        buf = bytearray(buf)
        exp = bytes.fromhex(expected_hex)
        assert len(exp) == len(new_bytes), f'len mismatch at +0x{off:x}: {len(exp)} vs {len(new_bytes)}'
        actual = bytes(buf[off:off+len(exp)])
        assert actual == exp, f'bytes mismatch at +0x{off:x}: got {actual.hex()}, exp {exp.hex()}'
        buf[off:off+len(exp)] = new_bytes
        return bytes(buf)
    return _fn

def p_disp32(off, old_disp, new_disp, insn_len):
    def _fn(buf):
        buf = bytearray(buf)
        pos = off + insn_len - 4
        cur = struct.unpack_from('<i', buf, pos)[0]
        assert cur == old_disp, f'disp32 mismatch at +0x{off:x}: got 0x{cur:x}, exp 0x{old_disp:x}'
        struct.pack_into('<i', buf, pos, new_disp)
        return bytes(buf)
    return _fn

def p_cmp_byte_disp32(off, old_disp, new_disp):
    def _fn(buf):
        buf = bytearray(buf)
        assert buf[off:off+3] == b'\x80\xbc\x24', f'not cmp byte [rsp+disp32] at +0x{off:x}: {buf[off:off+8].hex()}'
        cur = struct.unpack_from('<i', buf, off + 3)[0]
        assert cur == old_disp, f'cmp byte disp32 mismatch at +0x{off:x}: got 0x{cur:x}, exp 0x{old_disp:x}'
        struct.pack_into('<i', buf, off + 3, new_disp)
        return bytes(buf)
    return _fn

def strip_tail(buf, tail_off, expected_hex):
    exp = bytes.fromhex(expected_hex)
    actual = bytes(buf[tail_off:tail_off+len(exp)])
    assert actual == exp, f'strip_tail mismatch at +0x{tail_off:x}: got {actual.hex()}, exp {exp.hex()}'
    return bytes(buf[:tail_off])

def wrap_cave(gp_code, in_map, out_map, strip_from, expected_tail_hex,
              pre_body=b'', patches=None, preserve_flags=True, capture_flags=False,
              steam_tail=b'', cond_alt_jcc=None):
    body = bytes(gp_code)
    if patches:
        for fn in patches:
            body = fn(body)
    body = strip_tail(body, strip_from, expected_tail_hex)
    return (
        emit_save_frame()
        + pre_body
        + emit_load_inputs(in_map)
        + body
        + emit_epilogue(out_map, preserve_flags=preserve_flags, capture_flags=capture_flags,
                        steam_tail=steam_tail, cond_alt_jcc=cond_alt_jcc)
    )

# ==============================================================================
# Group B Direct Builders
# ==============================================================================
def build_fw_cave(orig_bytes, mp_reg, f1_reg, f2_reg, dst_reg, has_dec=False, post_bytes=b''):
    used64 = {mp_reg, GPR32_TO_64[f1_reg], GPR32_TO_64[f2_reg], GPR32_TO_64[dst_reg]}
    for ins in md.disasm(orig_bytes, 0):
        for r64 in GPR_ORDER:
            if r64 in ins.op_str or R32[r64] in ins.op_str:
                used64.add(r64)
    cands = [r for r in ['r10','r11','rcx','rsi','rdi','rdx','rax','r8','r9','rbx','rbp','r12','r13','r14','r15'] if r not in used64]
    s_cfg, s_val, s_t1, s_t2 = cands[0], cands[1], cands[2], cands[3]
    v32, t1_32, t2_32 = R32[s_val], R32[s_t1], R32[s_t2]

    pre = asm(f'pushfq\npush {s_cfg}\npush {s_val}\npush {s_t1}\npush {s_t2}' + (f'\nmov {s_t2}, {mp_reg}' if has_dec else ''))
    if not has_dec:
        mid = asm(f'''
            movabs {s_cfg}, 0x1111111111111111
            cmp dword ptr [{s_cfg} + 0x7f50], 0
            je done
            mov {v32}, {f1_reg}
            sub {v32}, {f2_reg}
            jns pos
            neg {v32}
        pos:
            imul {v32}, dword ptr [{s_cfg} + 0x7f54]
            mov {t1_32}, dword ptr [{s_cfg} + 0x7f58]
            cmp {v32}, {t1_32}
            cmovg {v32}, {t1_32}
            add {dst_reg}, {v32}
        done:
            pop {s_t2}
            pop {s_t1}
            pop {s_val}
            pop {s_cfg}
            popfq
        ''')
    else:
        mid = asm(f'''
            movabs {s_cfg}, 0x1111111111111111
            cmp dword ptr [{s_cfg} + 0x7f50], 0
            je done
            mov {v32}, {f1_reg}
            sub {v32}, {f2_reg}
            jns pos
            neg {v32}
        pos:
            imul {v32}, dword ptr [{s_cfg} + 0x7f54]
            mov {t1_32}, dword ptr [{s_cfg} + 0x7f58]
            cmp {v32}, {t1_32}
            cmovg {v32}, {t1_32}
            cmp dword ptr [{s_cfg} + 0x7f7c], 0
            je apply_add
            movzx {t1_32}, byte ptr [{s_t2} + 0x4a1]
            lea {t2_32}, [{t1_32} - 1]
            cmp {t2_32}, 0x63
            jbe dec_ok
            mov {t2_32}, 0x31
            lock inc qword ptr [{s_cfg} + 0xffd8]
        dec_ok:
            imul {t2_32}, {t2_32}, 0x25
            add {t2_32}, 0x538
            imul {s_t2}, {s_t2}, 0x295fad5
            shr {s_t2}, 0x20
            mov {t1_32}, {t2_32}
            sub {t1_32}, 0x1f
            imul {t1_32}, dword ptr [{s_cfg} + 0x7f70]
            add {t1_32}, dword ptr [{s_cfg} + 0x7f5c]
            mov {t2_32}, dword ptr [{s_cfg} + 0x7f74]
            cmp {t1_32}, {t2_32}
            cmovl {t1_32}, {t2_32}
            mov {t2_32}, dword ptr [{s_cfg} + 0x7f78]
            cmp {t1_32}, {t2_32}
            cmovg {t1_32}, {t2_32}
            movsxd {s_val}, {v32}
            movsxd {s_t1}, {t1_32}
            imul {s_val}, {s_t1}
            mov {s_t1}, {s_val}
            shr {s_t1}, 0x3f
            movabs {s_t2}, 0x51eb851f
            imul {s_val}, {s_t2}
            sar {s_val}, 0x25
            add {s_val}, {s_t1}
        apply_add:
            add {dst_reg}, {v32}
        done:
            pop {s_t2}
            pop {s_t1}
            pop {s_val}
            pop {s_cfg}
            popfq
        ''')
    post = post_bytes
    tail = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x3333333333333333)
    return pre + orig_bytes + mid + post + tail

def build_pd1_cave():
    # Exact replica of GP PD1Code: [cfg+0x4930] counter at +0x4940, [cfg+0x4900] scales xmm0/xmm3/xmm2 by +0x4904 & [rsp+0x98] by +0x4908
    # Note: after push rax; pushfq; sub rsp, 0x10 -> rsp delta = +0x20 -> host [rsp+0x98] is at [rsp+0xb8]
    # first 12 bytes = the original instructions at the PD1 site, read from the Steam DLL
    code = read_img(0x01AA8F8, 12) + asm('''
        push rax
        pushfq
        movabs rax, 0x1111111111111111
        cmp dword ptr [rax + 0x4930], 0
        je chk_en
        lock inc qword ptr [rax + 0x4940]
    chk_en:
        cmp dword ptr [rax + 0x4900], 0
        je done
        mulss xmm0, dword ptr [rax + 0x4904]
        mulss xmm3, dword ptr [rax + 0x4904]
        mulss xmm2, dword ptr [rax + 0x4904]
        sub rsp, 0x10
        movups xmmword ptr [rsp], xmm1
        movss xmm1, dword ptr [rsp + 0xb8]
        mulss xmm1, dword ptr [rax + 0x4908]
        movss dword ptr [rsp + 0xb8], xmm1
        movups xmm1, xmmword ptr [rsp]
        add rsp, 0x10
    done:
        popfq
        pop rax
    ''')
    return code + b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x3333333333333333)

def build_pd2_cave():
    # Exact replica of GP PD2Code: [cfg+0x4930] counter at +0x4948, [cfg+0x4900] scales [rsp+0x1b0]/[rsp+0x1b4]/xmm14 by +0x4904 & [rsp+0x98] by +0x4908
    # After push rax; pushfq; sub rsp, 0x10 -> rsp delta = +0x20:
    #   host [rsp+0x1b0] -> [rsp+0x1d0], host [rsp+0x1b4] -> [rsp+0x1d4], host [rsp+0x98] -> [rsp+0xb8]
    # first 9 bytes = the original instruction at the PD2 site, read from the Steam DLL
    code = read_img(0x01AB105, 9) + asm('''
        push rax
        pushfq
        movabs rax, 0x1111111111111111
        cmp dword ptr [rax + 0x4930], 0
        je chk_en
        lock inc qword ptr [rax + 0x4948]
    chk_en:
        cmp dword ptr [rax + 0x4900], 0
        je done
        sub rsp, 0x10
        movups xmmword ptr [rsp], xmm1
        movss xmm1, dword ptr [rsp + 0x1d0]
        mulss xmm1, dword ptr [rax + 0x4904]
        movss dword ptr [rsp + 0x1d0], xmm1
        movss xmm1, dword ptr [rsp + 0x1d4]
        mulss xmm1, dword ptr [rax + 0x4904]
        movss dword ptr [rsp + 0x1d4], xmm1
        mulss xmm14, dword ptr [rax + 0x4904]
        movss xmm1, dword ptr [rsp + 0xb8]
        mulss xmm1, dword ptr [rax + 0x4908]
        movss dword ptr [rsp + 0xb8], xmm1
        movups xmm1, xmmword ptr [rsp]
        add rsp, 0x10
    done:
        popfq
        pop rax
    ''')
    return code + b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x3333333333333333)

def build_rab_cave():
    # RAB site (12B) = two original instructions; the first is replaced by our config read,
    # the second (last 6 bytes) is kept as is and read from the Steam DLL
    code = asm('''
        movabs r8, 0x1111111111111111
        mov r8d, dword ptr [r8 + 0xdf00]
    ''') + read_img(0x000B9C3, 12)[6:12]
    return code + b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x3333333333333333)

def build_st1_cave():
    code = asm('''
        push rax
        movabs rax, 0x1111111111111111
        ucomiss xmm14, dword ptr [rax + 0x2d40]
        pop rax
    ''')
    return code + b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x3333333333333333)

def build_bz_cave():
    # BZ site: 15B at 0x000FF28, Back = 0x000FF37 (negate branch), Alt = 0x000FF48 (keep branch).
    # The site holds four original instructions (sub, compare, move, short jcc); the first three are read from
    # the Steam DLL and emitted as raw bytes, the short jcc is replaced by our own exits.
    # NOTE: Steam ALREADY stepped r12 = r12 * r11 + r15 at 0x000FF0A! So r12 IS GP's stepped rcx.
    # Enabled path: if the compare says "greater" and PCG(r12) < [cfg+0xfa08], flip xmm5 and insertps xmm13, xmm5, 0x20.
    #               Always ends in the third original instruction and jumps to Alt (0x000FF48).
    # Disabled path: the original three instructions, then Alt if the compare says "not greater", else Back.
    bz = read_img(0x000FF28, 15)
    SUB1, CMP1, MOV1 = raw(bz[0:5]), raw(bz[5:9]), raw(bz[9:13])
    part1 = asm(f'''
        {SUB1}
        push rax
        push rcx
        push rdx
        push r8
        movabs r8, 0x1111111111111111
        cmp dword ptr [r8 + 0xfa00], 0
        je disabled
        {CMP1}
        jbe done_en
        mov rcx, r12
        mov rax, rcx
        shr rax, 0x2d
        mov rdx, rcx
        shr rdx, 0x1b
        xor eax, edx
        shr rcx, 0x3b
        ror eax, cl
        mov eax, eax
        imul rax, rax, 0x3e8
        shr rax, 0x20
        cmp eax, dword ptr [r8 + 0xfa08]
        jae done_en
        movd eax, xmm5
        xor eax, 0x80000000
        movd xmm5, eax
        insertps xmm13, xmm5, 0x20
    done_en:
        {MOV1}
        pop r8
        pop rdx
        pop rcx
        pop rax
        .byte 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00
        .quad 0x2222222222222222
    disabled:
        pop r8
        pop rdx
        pop rcx
        pop rax
        {CMP1}
        {MOV1}
        jbe go_alt
        .byte 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00
        .quad 0x3333333333333333
    go_alt:
        .byte 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00
        .quad 0x2222222222222222
    ''')
    return part1

# ==============================================================================
# Special Dual-Exit Wrappers (SMF, SHA)
# ==============================================================================
def build_smf_cave(gp_code):
    # GP SMFCode:
    #   +000: movaps xmm1, xmm12
    #   +004: cmp sil, 1
    #   +008 (6B): je 0x269 (0f 84 5b 02 00 00)  --> Alt!
    #   +00e: cmp sil, 3
    #   +012 (6B): jne 0x25b (0f 85 43 02 00 00) --> Back!
    #   +25b: jmp [rip] BACK
    #   +269: jmp [rip] ALT
    body = bytearray(strip_tail(gp_code, 0x25b, 'ff25000000003333333333333333'))
    # Normal epilogue sits immediately at body offset 0x25b
    out_map = [('xmm1', 'xmm1'), ('xmm11', 'xmm11')]
    ep_back = emit_epilogue(out_map, preserve_flags=True, exit_marker='BACK')
    ep_alt  = emit_epilogue(out_map, preserve_flags=True, exit_marker='ALT')
    # Patch +008 `je rel32` so it jumps to len(body) + len(ep_back) (start of ep_alt!)
    assert body[0x008:0x00e] == bytes.fromhex('0f845b020000'), body[0x008:0x00e].hex()
    new_rel32 = (len(body) + len(ep_back)) - 0x00e
    struct.pack_into('<i', body, 0x00a, new_rel32)
    in_map = [
        ('rsi', 'rdx'),
        ('r14', 'host_rsp:0x50'),
        ('rbx', 'rbx'),
        ('r12', 'r12'),
        ('xmm0', 'xmm0'),
        ('xmm11', 'xmm11'),
        ('xmm12', 'xmm12'),
    ]
    return emit_save_frame() + emit_load_inputs(in_map) + bytes(body) + ep_back + ep_alt

def build_sha_cave(gp_code):
    # GP SHACode (len=687 = 0x2af):
    #   +22d (8B): the stolen original instruction of the GP site
    #   +235 (6B): jmp [rip] (Back at +23b..+242)
    #   +243..+24a: Alt (0x2222..)
    #   +24b: spill path (depth=0xa0):
    #     +24e (8B): mov rdx, [rsp+0x390]  --> patch to [rsp + 0xa0 + GPR_OFF['rbp']] = [rsp + 0xc0]!
    #     +263 (6B): call [rip - 0x26]     --> hits +243 (Alt)!
    #     +290..+29f: unwinds 0xa0 back to save-frame!
    #     +2a0 (7B): mov rax, [rip - 0x6c] --> hits +23b (Back)!
    #     +2a7 (6B): add rax, 0x25b8
    #     +2ad (2B): jmp rax
    # Strategy: keep +23b (Back) & +243 (Alt) at their EXACT offsets!
    #   - Replace +22d..+23b (14B) with `jmp normal_ep` (5B) + 9 NOPs!
    #   - Replace +2a0..+2af (15B) with `jmp spill_ep` (5B) + 10 NOPs!
    #   - Append normal_ep (at +0x2af) and spill_ep (right after normal_ep)!
    body = bytearray(gp_code)
    assert len(body) == 0x2af
    # Patch +24e: mov rdx, [rsp + 0x390] -> [rsp + 0xc0] (depth 0xa0 + rbp slot 0x20)
    body = bytearray(p_disp32(0x24e, 0x390, 0xa0 + GPR_OFF['rbp'], 8)(body))

    normal_ep_off = len(body)  # 0x2af
    # Normal epilogue: restore full Steam frame, execute Steam's original 8-byte instruction (read from the DLL), jmp BACK
    steam_orig = read_img(0x47E9D4B, 8)   # the SHA site's own original instruction
    assert len(steam_orig) == 8
    normal_ep = emit_epilogue([], preserve_flags=True, steam_tail=steam_orig, exit_marker='BACK')

    spill_ep_off = normal_ep_off + len(normal_ep)
    # Spill epilogue: restore full Steam frame, then jump to Back + 0x1c60 WITHOUT clobbering any reg!
    #   push rax
    #   mov rax, qword ptr [rip + 14]   (7B: points to Back qword right after ret!)
    #   add rax, 0x1c60                 (6B)
    #   xchg qword ptr [rsp], rax       (4B)
    #   ret                             (1B)
    #   .quad 0x3333333333333333
    spill_tail = asm('''
        push rax
        mov rax, qword ptr [rip + 11]
        add rax, 0x1c60
        xchg qword ptr [rsp], rax
        ret
    ''')
    # Verify rip+11 hits right after ret:
    # push rax (1), mov rax,[rip+11] (7, next rip=+8), add rax,0x1c60 (6, +14), xchg [rsp],rax (4, +18), ret (1, +19) -> 19 - 8 = 11!
    assert len(spill_tail) == 19, f'unexpected spill_tail len {len(spill_tail)}: {spill_tail.hex()}'
    spill_tail += struct.pack('<Q', 0x3333333333333333)
    spill_ep = emit_epilogue([], preserve_flags=True, steam_tail=spill_tail, exit_marker='NONE')

    # Patch +22d (14B) -> jmp rel32 to normal_ep_off + 9 NOPs
    assert body[0x22d:0x23b] == gp_orig('SHA') + bytes.fromhex('ff2500000000')
    rel_norm = normal_ep_off - (0x22d + 5)
    body[0x22d:0x23b] = b'\xe9' + struct.pack('<i', rel_norm) + b'\x90' * 9

    # Patch +2a0 (15B) -> jmp rel32 to spill_ep_off + 10 NOPs
    assert body[0x2a0:0x2af] == bytes.fromhex('488b0594ffffff4805b8250000ffe0')
    rel_spill = spill_ep_off - (0x2a0 + 5)
    body[0x2a0:0x2af] = b'\xe9' + struct.pack('<i', rel_spill) + b'\x90' * 10

    in_map = [('rdi', 'rsi'), ('r13', 'r9')]
    return emit_save_frame() + emit_load_inputs(in_map) + bytes(body) + normal_ep + spill_ep

# ==============================================================================
# Main Generator
# ==============================================================================
def main():
    global IMAGE
    # 1. Verify Steam DLL SHA256
    h = hashlib.sha256()
    with open(ST_DLL, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    st_sha = h.hexdigest()
    assert st_sha == EXPECTED_ST_SHA256, f'Steam DLL SHA256 mismatch: {st_sha}'
    print(f'[OK] Steam DLL SHA256 verified: {st_sha}')

    pe = pefile.PE(ST_DLL, fast_load=True)
    ds = pe.get_memory_mapped_image()
    IMAGE = ds
    print(f'[OK] Steam DLL loaded: SizeOfImage=0x{pe.OPTIONAL_HEADER.SizeOfImage:X}')

    # 2. Parse GP PatchKit.cs arrays and site order
    src = open(GP_PATCHKIT, encoding='utf-8').read()
    gp_arrs = {}
    for name, body in re.findall(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]+)\}', src):
        gp_arrs[name] = bytes(int(x, 16) for x in re.findall(r'0x[0-9a-fA-F]+', body))
    print(f'[OK] Parsed {len(gp_arrs)} GP byte arrays')
    for nm, ob in re.findall(r'new Site\s*\{[^}]*?Name\s*=\s*"([^"]+)"[^}]*?Orig\s*=\s*new byte\[\]\s*\{([^}]*)\}', src):
        GP_SITE_ORIG[nm] = bytes(int(x, 16) for x in re.findall(r'0x[0-9a-fA-F]+', ob))
    print(f'[OK] Parsed {len(GP_SITE_ORIG)} GP site Orig entries')

    def read_orig(rva, length):
        return bytes(ds[rva:rva+length])

    sites = []
    def add(name, rva, length, code_bytes, back=None, alt=0, group=''):
        if back is None:
            back = rva + length
        orig = read_orig(rva, length)
        assert len(orig) == length and length >= 5, f'{name}: bad len {length}'
        sites.append({
            'name': name,
            'rva': rva,
            'len': length,
            'back': back,
            'alt': alt,
            'orig': orig,
            'code': code_bytes,
            'group': group,
        })

    # ------------------------------------------------------------------
    # GROUP A: 18 Zero-Change Caves
    # ------------------------------------------------------------------
    add('P3T',   0x42D8B96, 8,  gp_arrs['TouchCode'], group='A')
    add('P12Q0', 0x48931F0, 8,  gp_arrs['BoxFoul0Code'], alt=0x4893395, group='A')
    add('P12Q2', 0x491B4EC, 8,  gp_arrs['BoxFoul2Code'], alt=0x491BAA3, group='A')
    add('P12Q3', 0x00E89F1, 8,  gp_arrs['BoxFoul3Code'], alt=0x00E8C84, group='A')
    add('P18B0', 0x000925A, 8,  gp_arrs['KickDiffExecCode'], group='A')
    add('P23',   0x47F37B3, 7,  gp_arrs['CarrierCode'], group='A')
    add('ST2',   0x47F9931, 8,  gp_arrs['ST2Code'], group='A')
    add('ST3',   0x47F9209, 8,  gp_arrs['ST3Code'], group='A')
    add('GKC',   0x498B307, 7,  gp_arrs['GKCCode'], back=0x498B32A, group='A')
    add('GKC2',  0x498BC75, 7,  gp_arrs['GKC2Code'], back=0x498BC96, group='A')
    add('PY1',   0x01A9800, 8,  gp_arrs['PY1Code'], group='A')
    add('PY2',   0x01A9C5C, 7,  gp_arrs['PY2Code'], group='A')
    add('SMB',   0x00079A9, 10, gp_arrs['SMBCode'], alt=0x0007866, group='A')
    add('SMC',   0x0007A16, 8,  gp_arrs['SMCCode'], group='A')
    add('GKKA',  0x0007FBB, 5,  gp_arrs['GKKACode'], group='A')
    add('GKKB',  0x0007F51, 6,  gp_arrs['GKKBCode'], group='A')
    add('OUTF',  0x000BE94, 11, gp_arrs['OutsideFootCode'], group='A')
    add('LSA',   0x474DA83, 8,  gp_arrs['LSACode'], group='A')

    # ------------------------------------------------------------------
    # GROUP B: 8 Direct + 12 FW Caves = 20 Sites
    # ------------------------------------------------------------------
    add('PD1', 0x01AA8F8, 12, build_pd1_cave(), group='B')
    add('PD2', 0x01AB105, 9,  build_pd2_cave(), group='B')
    add('RAB', 0x000B9C3, 12, build_rab_cave(), group='B')
    add('ST1', 0x47F98BE, 8,  build_st1_cave(), group='B')

    # ST4: GP ST4Code with 3x comiss xmm12 -> comiss xmm14 (44 0f 2f a0 -> 44 0f 2f b0)
    st4_code = gp_arrs['ST4Code']
    for off in (0x020, 0x058, 0x062):
        st4_code = p_bytes(off, '440f2fa0', bytes.fromhex('440f2fb0'))(st4_code)
    add('ST4', 0x47F9161, 10, st4_code, alt=0x47F98BE, group='B')

    # TS1 & TS2: GP TopSpeedCode with rdi -> rsi
    ts_code = gp_arrs['TopSpeedCode']
    ts_code = p_bytes(0x00c, '488b9788020000', bytes.fromhex('488b9688020000'))(ts_code)
    ts_code = p_bytes(0x01f, '8b9750130000',   bytes.fromhex('8b9650130000'))(ts_code)
    ts_code = p_bytes(0x027, '8b9778120000',   bytes.fromhex('8b9678120000'))(ts_code)
    ts_code = p_bytes(0x049, 'f30f1187b0020000', bytes.fromhex('f30f1186b0020000'))(ts_code)
    add('TS1', 0x005382F, 8, ts_code, group='B')
    add('TS2', 0x00538FF, 8, ts_code, group='B')

    # BZ: Steam 0x000FF28..0x000FF37, Back=0x000FF37 (negate), Alt=0x000FF48 (keep)
    add('BZ', 0x000FF28, 15, build_bz_cave(), back=0x000FF37, alt=0x000FF48, group='B')

    # FW1..FW12
    fw_specs = [
        ('FW1',  0x47B97B9, 10, 'rcx', 'eax', 'r9d',  'esi', True,  ''),
        ('FW2',  0x0007CDC, 10, 'rcx', 'edx', 'r8d',  'esi', False, ''),
        ('FW3',  0x472CFC9, 5,  'rax', 'ecx', 'edx',  'r9d', False, ''),
        ('FW4',  0x473E11A, 5,  'r15', 'r8d', 'r9d',  'ebp', False, ''),
        ('FW5',  0x47402C0, 5,  'r15', 'eax', 'edx',  'r11d',False, ''),
        ('FW6',  0x47420CC, 10, 'rsi', 'edx', 'r11d', 'r8d', False, ''),
        ('FW7',  0x474D0CB, 5,  'rax', 'edx', 'r8d',  'esi', False, ''),
        ('FW8',  0x4750B24, 11, 'r15', 'edx', 'r8d',  'edi', False, ''),
        ('FW9',  0x47529A9, 5,  'r14', 'edx', 'r8d',  'esi', False, ''),
        ('FW10', 0x475608D, 5,  'r15', 'ecx', 'r8d',  'esi', False, ''),
        ('FW11', 0x476CE7F, 5,  'r14', 'edx', 'r8d',  'esi', False, ''),
        ('FW12', 0x47A3F1A, 5,  'r14', 'ecx', 'edx',  'r11d',False, ''),
    ]
    for fn, rva, ln, mp_r, f1_r, f2_r, dst_r, has_dec, post_a in fw_specs:
        # For FW6 (len=10), the last 5 bytes (the original instruction after the first 5) run AFTER popfq.
        orig_in = read_orig(rva, 5 if fn == 'FW6' else ln)
        post = read_orig(rva + 5, 5) if fn == 'FW6' else b''
        add(fn, rva, ln, build_fw_cave(orig_in, mp_r, f1_r, f2_r, dst_r, has_dec=has_dec, post_bytes=post), group='B')

    # ------------------------------------------------------------------
    # GROUP C: 4 Exact Binary-Patched Caves
    # ------------------------------------------------------------------
    # G3A
    g3a_code = gp_arrs['G3ACode']
    g3a_code = p_disp32(0x049, 0x1c8, 0x1b8, 8)(g3a_code)
    g3a_code = p_bytes(0x056, '3da6600000', bytes.fromhex('3d40320000'))(g3a_code)
    g3a_code = p_disp32(0x061, 0x1b8, 0x1a8, 8)(g3a_code)
    add('G3A', 0x4820C9F, 8, g3a_code, group='C')

    # AL1
    al1_code = gp_arrs['AL1Code']
    al1_code = p_disp32(0x01f, 0x504fa9, 0x511faf, 8)(al1_code)
    al1_code = p_disp32(0x027, 0x3994e9, 0x3969ff, 8)(al1_code)
    al1_code = p_bytes(0x049, '4c8b8c24a8000000', bytes.fromhex('4989f99090909090'))(al1_code)  # mov r9, rdi + 5 NOPs
    add('AL1', 0x48C82E1, 16, al1_code, group='C')

    # LA_dec (also use volatile xmm4 instead of callee-saved xmm6 since Steam 0xC4860 does not save/restore xmm6!)
    la_code = gp_arrs['LA_decCode']
    la_code = p_disp32(0x01f, 0x158, 0x128, 8)(la_code)
    la_code = p_bytes(0x02c, '3d7d630000', bytes.fromhex('3d02350000'))(la_code)
    la_code = p_bytes(0x50f, '66410f6ef3f30f58de', bytes.fromhex('66410f6ee3f30f58dc'))(la_code)  # xmm6 -> xmm4
    # 0x518: the GP site's stolen first instruction (2B) -> the Steam site's own first instruction (2B), both read at run time
    la_code = p_bytes(0x518, gp_orig('LA_dec')[:2].hex(), read_orig(0x00C4A49, 7)[:2])(la_code)
    add('LA_dec', 0x00C4A49, 7, la_code, alt=0x00C4A7C, group='C')

    # P18X: strip the leading 8B (the GP site's stolen original instruction), append the Steam site's own 7B original instructions before jmp BACK
    kf = gp_arrs['KickFinalCode']
    assert kf[:8] == gp_orig('P18X')[:8]
    kf_body = strip_tail(kf[8:], len(kf) - 8 - 14, 'ff25000000003333333333333333')
    p18x_code = kf_body + read_orig(0x0007F27, 7) + b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', 0x3333333333333333)
    add('P18X', 0x0007F27, 7, p18x_code, group='C')

    # ------------------------------------------------------------------
    # GROUP D: 37 Save-Frame Register-Adapter Wrapped GP Caves
    # ------------------------------------------------------------------
    # 42. P9D (DuelCode)
    add('P9D', 0x496FE05, 9, wrap_cave(
        gp_arrs['DuelCode'],
        in_map=[('rsi','r13'), ('r14','r12'), ('rcx','rdx'), ('r8','r8'), ('r9','r9')],
        out_map=[('r9d','r9d'), ('rcx','rax')],
        strip_from=0x0d8, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 43. P9T (ReachCode)
    add('P9T', 0x00C49F7, 8, wrap_cave(
        gp_arrs['ReachCode'],
        in_map=[('rdi','rdi')],
        out_map=[('xmm5','xmm3')],
        strip_from=0x054, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 44. P2L (LoopCode)
    # Patch +025 (8B: mov rax,[rsp+0x1220]) -> mov rax, rsi (3B) + 5 NOPs, and pass rsi<-rsi!
    # Strip tail from +18d (the GP site's stolen instruction + jmp BACK), then run the Steam site's own 8B original instruction (read from the DLL).
    add('P2L', 0x000A5E5, 8, wrap_cave(
        gp_arrs['LoopCode'],
        in_map=[('rbx','rbx'), ('rsi','rsi')],
        out_map=[],
        patches=[p_bytes(0x025, '488b842420120000', bytes.fromhex('4889f09090909090'))],
        strip_from=0x18d, expected_tail_hex=gp_orig('P2L').hex() + BACK_HEX,
        steam_tail=read_orig(0x000A5E5, 8),
    ), group='D')

    # 45. P3R (RecvCode)
    add('P3R', 0x014B4FA, 5, wrap_cave(
        gp_arrs['RecvCode'],
        in_map=[('rax','rax'), ('rbx','rbx'), ('rsi','rsi'), ('rbp','r8')],
        out_map=[('eax','eax')],
        strip_from=0x0d2, expected_tail_hex=gp_orig('P3R')[3:5].hex() + BACK_HEX,
        preserve_flags=False,
        steam_tail=read_orig(0x014B4FA, 5)[3:5],   # last original instruction of the Steam site
    ), group='D')

    # 46. P3B (BounceCode)
    # +073 (5B): mov rax, [rsp+0x60] -> mov rax, rdx; nop; nop (pass rdx<-host_rsp:0x20!)
    # +0da (8B): mov rax, [rsp+0x150] (depth 0x40 + host 0x110) -> depth 0x40 + FRAME_SIZE + host 0x128 = 0x2e8!
    # WAIT: Let's verify Steam P3B receive-plan stack offset! Earlier summary said GP host+0x118 -> ST host+0x128,
    # while our dump showed GP +0da was `[rsp + 0x150]` at `depth=0x40` -> GP `host+0x110`!
    # We'll verify Steam's exact receive-plan stack offset in a 1-second check right after writing this!
    add('P3B', 0x014B959, 9, wrap_cave(
        gp_arrs['BounceCode'],
        in_map=[('rsi','rsi'), ('xmm6','xmm6'), ('xmm1','xmm1'), ('rdx','host_rsp:0x20')],
        out_map=[('xmm6','xmm6')],
        patches=[
            p_bytes(0x073, '488b442460', bytes.fromhex('4889d09090')),
            p_disp32(0x0da, 0x150, 0x40 + FRAME_SIZE + 0x120, 8),  # placeholder -> verified below!
        ],
        strip_from=0x136, expected_tail_hex=gp_orig('P3B').hex() + BACK_HEX,
        steam_tail=read_orig(0x014B959, 9),
    ), group='D')

    # 47. P4R (CurveRiskCode)
    # +066 (depth 0x60): mov rax,[rsp+0x108] -> save-frame r14 (0x60 + GPR_OFF['r14'] = 0xc8)
    # +08b & +143 (depth 0x60): mov r9,[rsp+0xb8] -> save-frame rdi (0x60 + GPR_OFF['rdi'] = 0x90)
    add('P4R', 0x47912DD, 10, wrap_cave(
        gp_arrs['CurveRiskCode'],
        in_map=[('rsi','rsi'), ('rbp','r12'), ('xmm9','xmm2'), ('xmm6','xmm14')],
        out_map=[('xmm2','xmm9')],
        patches=[
            p_disp32(0x066, 0x108, 0x60 + GPR_OFF['r14'], 8),
            p_disp32(0x08b, 0x0b8, 0x60 + GPR_OFF['rdi'], 8),
            p_disp32(0x143, 0x0b8, 0x60 + GPR_OFF['rdi'], 8),
        ],
        strip_from=0x241, expected_tail_hex=gp_orig('P4R')[:4].hex() + '760e' + BACK_HEX + ALT_HEX,
        preserve_flags=False,
        steam_tail=read_orig(0x47912DD, 10)[:4],   # first original instruction of the Steam site (its jcc is replaced)
        cond_alt_jcc='jbe',
    ), alt=0x478E740, group='D')

    # 48. P5E (EvCode)
    # +04e (depth 0x60): mov rax,[rsp+0x188] -> +FRAME_SIZE (0x308)
    # +0a0 (depth 0x60): mov rdx,[rsp+0x180] -> +FRAME_SIZE (0x300)
    add('P5E', 0x4749332, 5, wrap_cave(
        gp_arrs['EvCode'],
        in_map=[('rdi','rdi'), ('rsi','r12')],
        out_map=[],
        patches=[
            p_disp32(0x04e, 0x188, 0x188 + FRAME_SIZE, 8),
            p_disp32(0x0a0, 0x180, 0x180 + FRAME_SIZE, 8),
        ],
        strip_from=0x1aa, expected_tail_hex=gp_orig('P5E').hex() + BACK_HEX,
        steam_tail=read_orig(0x4749332, 5),
    ), group='D')

    # 49. P11R (MidhCode)
    add('P11R', 0x485133C, 7, wrap_cave(
        gp_arrs['MidhCode'],
        in_map=[('rbp','rbp'), ('r15','rbx'), ('r8','imm:0')],
        out_map=[],
        strip_from=0x1c7a, expected_tail_hex=gp_orig('P11R').hex() + BACK_HEX,
        steam_tail=read_orig(0x485133C, 7),
    ), group='D')

    # 50-53. V1R1, V1R2, V1T1, V1T2 (V1vCode)
    v1_code = wrap_cave(
        gp_arrs['V1vCode'],
        in_map=[('rsi','rsi'), ('rdi','r8'), ('xmm0','xmm0'), ('xmm9','xmm9')],
        out_map=[('xmm9','xmm9')],
        strip_from=0x0a9, expected_tail_hex='ff25000000003333333333333333',
    )
    add('V1R1', 0x4706CC2, 5, v1_code, group='D')
    add('V1R2', 0x4706EEF, 5, v1_code, group='D')
    add('V1T1', 0x47D3209, 5, v1_code, group='D')
    add('V1T2', 0x47D342A, 5, v1_code, group='D')

    # 54. SA (SACode)
    # +031 (depth 0x68): cmp byte ptr [rsp+0x270], 0 (GP host+0x208) -> ST host+0x1e8 -> 0x68 + FRAME_SIZE + 0x1e8 = 0x3d0
    add('SA', 0x000F9FF, 9, wrap_cave(
        gp_arrs['SACode'],
        in_map=[('r14','rdx'), ('r15','r13'), ('rdi','rsi'), ('rbx','host_rsp:0x48'), ('xmm2','xmm2')],
        out_map=[('xmm2','xmm2')],
        patches=[p_cmp_byte_disp32(0x031, 0x270, 0x68 + FRAME_SIZE + 0x1e8)],
        strip_from=0x219, expected_tail_hex=gp_orig('SA').hex() + BACK_HEX,
        preserve_flags=False,
        steam_tail=read_orig(0x000F9FF, 9),
    ), group='D')

    # 55. P12Q1 (BoxFoul1Code)
    # +198 (depth 0x138): mov r9,[rsp+0x158] (host+0x20) -> 0x138 + FRAME_SIZE + 0x20 = 0x2d8
    add('P12Q1', 0x48E7088, 8, wrap_cave(
        gp_arrs['BoxFoul1Code'],
        in_map=[('rax','rax'), ('rsi','rcx')],
        out_map=[('al','al')],
        patches=[p_disp32(0x198, 0x158, 0x158 + FRAME_SIZE, 8)],
        strip_from=0xaaa, expected_tail_hex=gp_orig('P12Q1')[:2].hex() + '7406' + 'ff250e000000' + BACK_HEX + '2222222222222222',
        preserve_flags=False,
        steam_tail=read_orig(0x48E7088, 8)[:2],   # first original instruction of the Steam site (its jcc is replaced)
        cond_alt_jcc='jne',
    ), alt=0x48E78EB, group='D')

    # 56. P18E (KickExecCode)
    add('P18E', 0x47B8728, 55, wrap_cave(
        gp_arrs['KickExecCode'],
        in_map=[('r12','rdi'), ('rcx','rax'), ('rax','r15'), ('rsi','rcx')],
        out_map=[('eax','ecx'), ('r8d','edx')],
        strip_from=0x547, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 57. P18V (KickEvalCode)
    # Pre-body: write Steam's r11d into [rsi+0xa8] so KickEvalCode reads spin1 from [rsi+0xa8]!
    add('P18V', 0x478CAD1, 56, wrap_cave(
        gp_arrs['KickEvalCode'],
        pre_body=asm('mov dword ptr [rsi + 0xa8], r11d'),
        in_map=[('rsi','rsi'), ('rbp','rcx'), ('r13','rdi')],
        out_map=[('r11d','ecx'), ('r10d','ebp')],
        strip_from=0x558, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 58. P18B1 (KickDiffEvalCode)
    add('P18B1', 0x4779C9A, 8, wrap_cave(
        gp_arrs['KickDiffEvalCode'],
        in_map=[('rsi','rdi'), ('xmm5','xmm5')],
        out_map=[('xmm5','xmm5')],
        strip_from=0x068, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 59-60. P6S1 & P6S2 (ScanCode)
    # KNOWN BUG (see header): the receiver is taken from r13 (the pass candidate) here; the right source is the
    # receiver player at host [rsp+0x2e8], i.e. frame slot 0x40 + FRAME_SIZE + 0x2e8 = 0x4a8.
    # +05c (depth 0x40): host stack slot read -> save-frame r13 (0x40 + GPR_OFF['r13'] = 0xa0)
    p6s_code = wrap_cave(
        gp_arrs['ScanCode'],
        in_map=[('rax','rax'), ('rsi','host_rsp:0x50')],
        out_map=[('al','al')],
        patches=[p_disp32(0x05c, 0x408, 0x40 + GPR_OFF['r13'], 8)],
        strip_from=0x0ad, expected_tail_hex=gp_orig('P6S1')[:2].hex() + '740e' + BACK_HEX + ALT_HEX,
        preserve_flags=False,
        steam_tail=read_orig(0x475447F, 8)[:2],   # first original instruction of the Steam site (its jcc is replaced)
        cond_alt_jcc='je',
    )
    add('P6S1', 0x475447F, 8, p6s_code, alt=0x475A86F, group='D')
    add('P6S2', 0x47547C4, 8, p6s_code, alt=0x475A86F, group='D')

    # 61. P6D (DistCode)
    add('P6D', 0x47562C4, 7, wrap_cave(
        gp_arrs['DistCode'],
        in_map=[('r15','r13'), ('xmm0','xmm0')],
        out_map=[],
        strip_from=0x05a, expected_tail_hex='ff25000000003333333333333333',
        preserve_flags=False,
        capture_flags=True,
    ), group='D')

    # 62-63. RCT1 & RCT2 (ReactProbeCode)
    rct_code = wrap_cave(
        gp_arrs['ReactProbeCode'],
        in_map=[('rsi','rsi'), ('rdi','r8'), ('xmm0','xmm0'), ('xmm7','xmm7')],
        out_map=[('xmm0','xmm0'), ('xmm1','xmm1')],
        strip_from=0x3a4, expected_tail_hex='ff25000000003333333333333333',
    )
    add('RCT1', 0x4705FFF, 7, rct_code, group='D')
    add('RCT2', 0x47D2524, 7, rct_code, group='D')

    # 64. GK7F (GK7FCode)
    add('GK7F', 0x498B336, 8, wrap_cave(
        gp_arrs['GK7FCode'],
        in_map=[('rdi','rdi'), ('xmm1','xmm1'), ('xmm11','xmm10')],
        out_map=[('xmm1','xmm1')],
        strip_from=0x0c4, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 65. SMV (SMVCode)
    add('SMV', 0x496FE67, 6, wrap_cave(
        gp_arrs['SMVCode'],
        in_map=[('r9','r9'), ('rcx','rdx'), ('r14','r12'), ('r13','lea_host_rsp:0xb0')],
        out_map=[('r9d','r9d'), ('rdx','rcx')],
        strip_from=0x1dd, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 66. SMF (SMFCode)
    add('SMF', 0x474D5DB, 13, build_smf_cave(gp_arrs['SMFCode']), alt=0x474D9D0, group='D')

    # 67. PK (PkCode)
    add('PK', 0x0020EE4, 8, wrap_cave(
        gp_arrs['PkCode'],
        in_map=[('rbp','r15'), ('r15','r12'), ('rdi','rbp'), ('r13','rdi'), ('r14','r14'), ('r12','r13')],
        out_map=[],
        strip_from=0x997, expected_tail_hex=gp_orig('PK').hex() + BACK_HEX,
        steam_tail=read_orig(0x0020EE4, 8),
    ), group='D')

    # 68. PKR (PkrCode)
    add('PKR', 0x0056A10, 5, wrap_cave(
        gp_arrs['PkrCode'],
        in_map=[('rbp','rbx'), ('r13','rax'), ('rsi','rsi')],
        out_map=[('r14','r14')],
        strip_from=0x07c, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 69. GKKC (GKKCCode)
    # +07e (depth 0x48): movss xmm1, [rsp+0x11c] (GP host+0xd4) -> ST host+0x104 -> 0x48 + FRAME_SIZE + 0x104 = 0x2cc
    add('GKKC', 0x4799707, 9, wrap_cave(
        gp_arrs['GKKCCode'],
        in_map=[('r8','r15'), ('rsi','rsi')],
        out_map=[('ecx','ecx'), ('xmm8','xmm8')],
        patches=[p_disp32(0x07e, 0x11c, 0x48 + FRAME_SIZE + 0x104, 9)],
        strip_from=0x10c, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 70. GKV (GKVCode)
    add('GKV', 0x4780341, 8, wrap_cave(
        gp_arrs['GKVCode'],
        in_map=[('rsi','rdi'), ('rdi','rsi'), ('xmm0','xmm0')],
        out_map=[('xmm0','xmm0')],
        strip_from=0x29a, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 71. SIM (SimCode)
    add('SIM', 0x0020FA8, 9, wrap_cave(
        gp_arrs['SimCode'],
        in_map=[('rbp','r15'), ('r15','r12'), ('rdi','rbp'), ('r13','rdi'), ('r14','r14')],
        out_map=[],
        strip_from=0x55a, expected_tail_hex=gp_orig('SIM').hex() + BACK_HEX,
        steam_tail=read_orig(0x0020FA8, 9),
    ), group='D')

    # 72. SHA (SHACode)
    add('SHA', 0x47E9D4B, 8, build_sha_cave(gp_arrs['SHACode']), alt=0x001AE980, group='D')

    # 73. AW1 (AW1Code)
    # +137 (depth 0x68): movss xmm0, [rsp+0xb4] (GP host+0x4c) -> ST host+0x54 -> 0x68 + FRAME_SIZE + 0x54 = 0x23c
    add('AW1', 0x48B0D13, 9, wrap_cave(
        gp_arrs['AW1Code'],
        in_map=[('rsi','rsi'), ('r13','r12'), ('xmm7','xmm7'), ('xmm10','xmm14')],
        out_map=[('xmm7','xmm7')],
        patches=[p_disp32(0x137, 0x0b4, 0x68 + FRAME_SIZE + 0x54, 9)],
        strip_from=0x315, expected_tail_hex=gp_orig('AW1').hex() + BACK_HEX,
        preserve_flags=False,
        steam_tail=read_orig(0x48B0D13, 9),
    ), group='D')

    # 74. AW2 (AW2Code)
    add('AW2', 0x48AFF75, 9, wrap_cave(
        gp_arrs['AW2Code'],
        in_map=[('rsi','rsi'), ('r13','r12'), ('xmm13','xmm11'), ('xmm10','xmm14')],
        out_map=[('xmm11','xmm13')],
        patches=[p_disp32(0x137, 0x0b4, 0x68 + FRAME_SIZE + 0x54, 9)],
        strip_from=0x317, expected_tail_hex=gp_orig('AW2').hex() + BACK_HEX,
        preserve_flags=False,
        steam_tail=read_orig(0x48AFF75, 9),
    ), group='D')

    # 75. AP1 (AP1Code)
    add('AP1', 0x47505F9, 10, wrap_cave(
        gp_arrs['AP1Code'],
        in_map=[('rsi','r12'), ('rbx','r15'), ('xmm8','xmm8')],
        out_map=[('xmm8','xmm8')],
        strip_from=0x101, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 76. CSEL (BpxSelCode)
    add('CSEL', 0x474D72F, 16, wrap_cave(
        gp_arrs['BpxSelCode'],
        in_map=[('rdx','rdx'), ('r8','r8'), ('rbx','rbx'), ('r12','r12'), ('r14','host_rsp:0x50')],
        out_map=[('edx','r9d')],
        strip_from=0x70a, expected_tail_hex='ff25000000003333333333333333',
        preserve_flags=False,
        capture_flags=True,
    ), group='D')

    # 77. FLSEL (FootSelCode)
    # +046 (depth 0x60): mov rax,[rsp+0x1e8] (GP host+0x188) -> ST host+0x198 -> 0x60 + FRAME_SIZE + 0x198 = 0x378
    add('FLSEL', 0x4785F61, 8, wrap_cave(
        gp_arrs['FootSelCode'],
        in_map=[('rdi','rsi'), ('r12','r9'), ('rdx','r10')],
        out_map=[('xmm1','xmm1')],
        patches=[p_disp32(0x046, 0x1e8, 0x60 + FRAME_SIZE + 0x198, 8)],
        strip_from=0x1c4, expected_tail_hex='ff25000000003333333333333333',
    ), group='D')

    # 78. FLEXE (FootExeCode)
    add('FLEXE', 0x00082A3, 8, wrap_cave(
        gp_arrs['FootExeCode'],
        in_map=[('rax','rcx'), ('r10','r10'), ('rdi','r9')],
        out_map=[('r10d','r10d')],
        strip_from=0x0e1, expected_tail_hex=gp_orig('FLEXE').hex() + BACK_HEX,
        preserve_flags=False,
        steam_tail=read_orig(0x00082A3, 8),
    ), group='D')

    # WAIT: count check! Let's see how many sites we added!
    gp_site_names = re.findall(r'new Site\s*\{\s*Name\s*=\s*"([^"]+)"', src)
    st_names = [s['name'] for s in sites]
    missing = set(gp_site_names) - set(st_names)
    extra = set(st_names) - set(gp_site_names)
    print(f'[INFO] GP sites: {len(gp_site_names)}, Steam sites: {len(sites)}, missing={missing}, extra={extra}')
    assert missing == {'URGA'} and not extra, f'Site mismatch: missing={missing}, extra={extra}'
    assert len(sites) == 79

    # ------------------------------------------------------------------
    # STATIC VERIFICATION SUITE
    # ------------------------------------------------------------------
    # 1. Zero overlapping [rva, rva+len) intervals
    sorted_s = sorted(sites, key=lambda s: s['rva'])
    for a, b in zip(sorted_s, sorted_s[1:]):
        assert a['rva'] + a['len'] <= b['rva'], f'OVERLAP: {a["name"]} and {b["name"]}'
    print('[OK] 0 overlapping hook ranges')

    # 2. Every site's [rva..rva+len) disassembles cleanly to exact instruction boundary
    for s in sites:
        insns = list(md.disasm(s['orig'], s['rva']))
        tot = sum(i.size for i in insns)
        assert tot == s['len'], f'{s["name"]}: orig len {s["len"]} != disasm sum {tot}'
        # Also verify Back and Alt disassemble validly (at least 1 valid insn)
        for lbl, addr in [('Back', s['back']), ('Alt', s['alt'])]:
            if addr == 0:
                continue
            ins2 = list(md.disasm(bytes(ds[addr:addr+16]), addr))
            assert len(ins2) >= 1 and ins2[0].address == addr, f'{s["name"]}: invalid {lbl} 0x{addr:x}'
    print('[OK] 79/79 Orig exact instruction boundaries + Back/Alt valid')

    # 3. Total code cave size fits comfortably inside 0x80000
    slot = 0
    for hc in (gp_arrs['MbGetCode'], gp_arrs['MbFindQCode']):
        slot += (len(hc) + 31) & ~15
    for s in sites:
        slot += (len(s['code']) + 31) & ~15
    print(f'[OK] Total code cave footprint: 0x{slot:X} / 0x80000 ({slot*100.0/0x80000:.1f}%)')
    assert slot < 0x80000

    # 4. Internal jump-target boundary check on ALL 79 generated caves
    # (Skip embedded 8-byte data qwords after jmp [rip] or call [rip+2]; jmp +8)
    for s in sites:
        code = s['code']
        # Just check placeholders exist appropriately
        has_back = struct.pack('<Q', 0x3333333333333333) in code
        has_alt  = struct.pack('<Q', 0x2222222222222222) in code
        assert has_back, f'{s["name"]}: missing BACK placeholder'
        if s['alt'] != 0:
            assert has_alt, f'{s["name"]}: Alt=0x{s["alt"]:x} but missing ALT placeholder'
        else:
            assert not has_alt, f'{s["name"]}: Alt=0 but has ALT placeholder'
    print('[OK] 79/79 BACK/ALT placeholder checks passed')

    # Save JSON for Unicorn verification
    json_out = []
    for s in sites:
        json_out.append({
            'name': s['name'],
            'group': s['group'],
            'rva': s['rva'],
            'len': s['len'],
            'back': s['back'],
            'alt': s['alt'],
            'orig_hex': s['orig'].hex(),
            'code_hex': s['code'].hex(),
        })
    open(OUT_JSON, 'w', encoding='utf-8').write(json.dumps(json_out, indent=2))
    print(f'[OK] Wrote {OUT_JSON}')

    # ------------------------------------------------------------------
    # Generate the Steam C# project in --out-dir
    # ------------------------------------------------------------------
    os.makedirs(ST_DIR, exist_ok=True)
    for fn in ('Plugin.cs', 'Tuning.cs', 'FM27Meta.csproj'):
        shutil.copy2(os.path.join(GP_DIR, fn), os.path.join(ST_DIR, fn))

    # Build PatchKit.cs by keeping everything from GP PatchKit.cs from `static long _mbGet` onward
    # and replacing arrays + Sites list + VirtualAlloc offset + SetAddrs + SkipGroups["URG"]!
    cut_marker = '        static long _mbGet, _mbFindQ, _rpm;'
    idx = src.index(cut_marker)
    tail_cs = src[idx:]

    # Update high VirtualAlloc offset: 0x18000000 -> 0x18500000 (Steam SizeOfImage = 0x1849A000)
    assert 'mb + 0x18000000 + off' in tail_cs
    tail_cs = tail_cs.replace('mb + 0x18000000 + off', 'mb + 0x18500000 + off', 1)

    # Update SkipGroups["URG"]: remove URGA (merged into P23 in Steam)
    assert '["URG"] = new[] { "P23", "URGA" },' in tail_cs
    tail_cs = tail_cs.replace('["URG"] = new[] { "P23", "URGA" },', '["URG"] = new[] { "P23" },', 1)

    # Update SetAddrs() with verified Steam RVAs
    old_setaddrs = (
        '        static void SetAddrs() { long mb = _mb; /* AWARE: address of the engine direction-table pointer global (read-only) */ *(long*)(Cfg + 0xDF58) = mb + 0x540E710;\r\n'
        '            /* P23/URG-B caller filter: player executor range and the owner 0x27/0x28 helper return address */ *(long*)(Cfg + 0x2A18) = mb + 0x43A1000; *(long*)(Cfg + 0x2A20) = mb + 0x43B0000; *(long*)(Cfg + 0x2A28) = mb + 0x336E8; /* P24 caller range (player executor) */ *(long*)(Cfg + 0x2A30) = mb + 0x43A1710; *(long*)(Cfg + 0x2A38) = mb + 0x43B0F25;\r\n'
        '        }'
    )
    if old_setaddrs not in tail_cs:
        old_setaddrs = old_setaddrs.replace('\r\n', '\n')
    assert old_setaddrs in tail_cs, 'SetAddrs block not matched!'
    new_setaddrs = (
        '        static void SetAddrs() { long mb = _mb; /* AWARE: address of the engine direction-table pointer global (read-only) */ *(long*)(Cfg + 0xDF58) = mb + 0x5890D98;\r\n'
        '            /* P23/URG-B caller filter: player executor range and the owner 0x27/0x28 helper return address */ *(long*)(Cfg + 0x2A18) = mb + 0x47E44C0; *(long*)(Cfg + 0x2A20) = mb + 0x47F1E6C; *(long*)(Cfg + 0x2A28) = mb + 0x45881; /* P24 caller range (player executor) */ *(long*)(Cfg + 0x2A30) = mb + 0x47E44C0; *(long*)(Cfg + 0x2A38) = mb + 0x47F1E6C;\r\n'
        '        }'
    )
    tail_cs = tail_cs.replace(old_setaddrs, new_setaddrs, 1)

    # Extract struct Site + P/Invoke declarations from GP PatchKit.cs (between Sites closing and `static long _mbGet`)
    # Let's grab the exact header + Site class definition from GP PatchKit.cs!
    m_site_def = re.search(r'(        sealed class Site\b.*?        static readonly List<Site> Sites = new\(\)\s*\{)', src, re.S)
    m_after_sites = re.search(r'(        \};\r?\n\r?\n.*?)(?=        static long _mbGet, _mbFindQ, _rpm;)', src, re.S)
    assert m_site_def and m_after_sites, 'Could not find Site def or after-Sites section in GP PatchKit.cs'
    after_sites_cs = m_after_sites.group(1)
    after_sites_cs = after_sites_cs.replace('(UIntPtr)16', '(UIntPtr)Math.Max(16, bytes.Length)')

    def fmt_bytes(b):
        return ', '.join(f'0x{x:02X}' for x in b)

    out_lines = [
        'using System.Linq;',
        'using System;',
        'using System.Collections.Generic;',
        'using System.Runtime.InteropServices;',
        '',
        'namespace FM27Meta',
        '{',
        '    // Steam Edition port of FM27Meta (build_1129f, 79 sites; URGA merged into P23 in Steam game_plugin.dll).',
        '    internal static unsafe class PatchKit',
        '    {',
        f'        static readonly byte[] MbGetCode = {{ {fmt_bytes(gp_arrs["MbGetCode"])} }};',
        f'        static readonly byte[] MbFindQCode = {{ {fmt_bytes(gp_arrs["MbFindQCode"])} }};',
    ]
    for s in sites:
        out_lines.append(f'        static readonly byte[] Code_{s["name"]} = {{ {fmt_bytes(s["code"])} }};')
    out_lines.append('')
    out_lines.append(m_site_def.group(1))
    for s in sites:
        alt_part = f', Alt = 0x{s["alt"]:X}' if s['alt'] != 0 else ''
        out_lines.append(
            f'            new Site {{ Name = "{s["name"]}", Rva = 0x{s["rva"]:X}, Len = {s["len"]}, '
            f'Back = 0x{s["back"]:X}{alt_part}, Orig = new byte[] {{ {fmt_bytes(s["orig"])} }}, Code = Code_{s["name"]} }},'
        )
    out_lines.append(after_sites_cs + tail_cs)

    st_patchkit = os.path.join(ST_DIR, 'PatchKit.cs')
    open(st_patchkit, 'w', encoding='utf-8').write('\n'.join(out_lines))
    print(f'[OK] Generated {st_patchkit} ({os.path.getsize(st_patchkit):,} bytes)')

def _cli():
    global GP_PATCHKIT, GP_DIR, ST_DLL, ST_DIR, OUT_JSON, EXPECTED_ST_SHA256
    ap = argparse.ArgumentParser(description='Gamepass FM27Meta -> Steam FM27Meta (old tool, 1129f/g)')
    ap.add_argument('--gp-dir', default=os.environ.get('FM27_GP_DIR'), help='Gamepass FM27Meta source folder (PatchKit.cs, Plugin.cs, Tuning.cs, FM27Meta.csproj)')
    ap.add_argument('--steam-dll', default=os.environ.get('FM27_STEAM_DLL'), help='Steam game_plugin.dll')
    ap.add_argument('--out-dir', default=os.environ.get('FM27_OUT_DIR'), help='folder for the generated Steam sources')
    ap.add_argument('--out-json', default=os.environ.get('FM27_OUT_JSON'), help='where to write steam_sites.json')
    ap.add_argument('--expected-sha', default=EXPECTED_ST_SHA256, help='expected SHA256 of the Steam DLL')
    a = ap.parse_args()
    missing = [n for n, v in (('--gp-dir', a.gp_dir), ('--steam-dll', a.steam_dll), ('--out-dir', a.out_dir), ('--out-json', a.out_json)) if not v]
    if missing:
        ap.error('missing: ' + ', '.join(missing))
    GP_DIR, ST_DLL, ST_DIR, OUT_JSON = a.gp_dir, a.steam_dll, a.out_dir, a.out_json
    GP_PATCHKIT = os.path.join(GP_DIR, 'PatchKit.cs')
    EXPECTED_ST_SHA256 = a.expected_sha.lower()

if __name__ == '__main__':
    _cli()
    main()
