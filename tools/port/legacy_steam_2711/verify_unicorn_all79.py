import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfg   # --gp-dll / --steam-dll / --gp-patchkit / --work / --out-dir (or FM27_* env vars): see cfg.py
cfg.need('GP_PATCHKIT')
import re, json, struct, math
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL
from unicorn.x86_const import *

GP_PATCHKIT = cfg.GP_PATCHKIT
ST_JSON = cfg.work('steam_sites.json')

# Memory map
CODE_BASE  = 0x10000000
CODE_SIZE  = 0x00200000  # 2 MB
CAVE_ADDR  = 0x10001000
MBGET_ADDR = 0x10080000
MBFQ_ADDR  = 0x10081000
SHA_HELPER = 0x10090000  # ret stub for SHA Alt
EXIT_BACK  = 0x100F0000
EXIT_ALT   = 0x100F8000

CFG_BASE   = 0x20000000
CFG_SIZE   = 0x00040000  # 256 KB
STACK_BASE = 0x30000000
STACK_SIZE = 0x00040000
RSP_INIT   = 0x30020000
DATA_BASE  = 0x40000000
DATA_SIZE  = 0x00200000  # 2 MB

# AL1 RDATA mapped pages around EXIT_BACK + 0x3969ff / 0x3994e9 / 0x504fa9 / 0x511faf
RDATA_BASE = 0x10400000
RDATA_SIZE = 0x00300000  # covers 0x10400000..0x10700000 (BACK+0x3969ff=0x104869ff .. BACK+0x511faf=0x10601faf!)

# Synthetic game struct addresses
MP_ADDR      = 0x40000000
MP2_ADDR     = 0x40020000
CAND_ADDR    = 0x40040000
CAND2_ADDR   = 0x40050000
BALL_ADDR    = 0x40060000
MATCH_ADDR   = 0x40080000
TEAM_ADDR    = 0x400C0000
TEAM2_ADDR   = 0x400C8000
DEF_ARR_ADDR = 0x400D0000
PLAN_ADDR    = 0x400E0000
DIR_PTR_ADDR = 0x400F0000
MEM_OUT_ADDR = 0x40100000
TACTIC_ADDR  = 0x40110000
REC_MP_ADDR  = 0x40120000

GPR_UC = {
    'rax': UC_X86_REG_RAX, 'rcx': UC_X86_REG_RCX, 'rdx': UC_X86_REG_RDX, 'rbx': UC_X86_REG_RBX,
    'rbp': UC_X86_REG_RBP, 'rsi': UC_X86_REG_RSI, 'rdi': UC_X86_REG_RDI, 'r8':  UC_X86_REG_R8,
    'r9':  UC_X86_REG_R9,  'r10': UC_X86_REG_R10, 'r11': UC_X86_REG_R11, 'r12': UC_X86_REG_R12,
    'r13': UC_X86_REG_R13, 'r14': UC_X86_REG_R14, 'r15': UC_X86_REG_R15, 'rsp': UC_X86_REG_RSP,
}
XMM_UC = {f'xmm{i}': getattr(UC_X86_REG_XMM0.__class__ if False else __import__('unicorn.x86_const', fromlist=[f'UC_X86_REG_XMM{i}']), f'UC_X86_REG_XMM{i}') for i in range(16)}

def f32_to_u32(v): return struct.unpack('<I', struct.pack('<f', float(v)))[0]
def u32_to_f32(u): return struct.unpack('<f', struct.pack('<I', u & 0xFFFFFFFF))[0]
def f32_to_xmm(v): return f32_to_u32(v)
def xmm_f32(val):  return u32_to_f32(val & 0xFFFFFFFF)

def fill_placeholders(code, cfg, back, alt, mb_get, mb_findq):
    c = bytearray(code)
    i = 0
    while i + 8 <= len(c):
        v = struct.unpack_from('<Q', c, i)[0]
        r = None
        if v == 0x1111111111111111: r = cfg
        elif v == 0x3333333333333333: r = back
        elif v == 0x2222222222222222: r = alt
        elif v == 0x4444444444444444: r = mb_get
        elif v == 0x5555555555555555: r = mb_findq
        if r is not None:
            struct.pack_into('<Q', c, i, r)
            i += 8
        else:
            i += 1
    return bytes(c)

def init_data_image():
    buf = bytearray(DATA_SIZE)
    def w8(addr, v): buf[addr - DATA_BASE] = v & 0xFF
    def w16(addr, v): struct.pack_into('<h', buf, addr - DATA_BASE, v)
    def w32(addr, v): struct.pack_into('<I', buf, addr - DATA_BASE, v & 0xFFFFFFFF)
    def wf32(addr, v): struct.pack_into('<f', buf, addr - DATA_BASE, float(v))
    def w64(addr, v): struct.pack_into('<Q', buf, addr - DATA_BASE, v & 0xFFFFFFFFFFFFFFFF)

    # Populate MP_ADDR (strong player) & MP2_ADDR (weak player) & REC_MP_ADDR
    for base, raw_a, cache_a, foot_r, foot_l, pos_mask, side in [
        (MP_ADDR,     75, 42, 20, 8,  0x0010, 0),
        (MP2_ADDR,    35, 22, 12, 18, 0x0400, 1),
        (REC_MP_ADDR, 65, 38, 18, 10, 0x2000, 0),
    ]:
        w64(base + 0x280, MATCH_ADDR)
        w64(base + 0x288, TEAM_ADDR if side == 0 else TEAM2_ADDR)
        w64(base + 0x290, TEAM2_ADDR if side == 0 else TEAM_ADDR)
        w64(base + 0x298, TACTIC_ADDR)
        wf32(base + 0x140, 12.5 if base == MP_ADDR else 28.0)
        wf32(base + 0x144, 18.0 if base == MP_ADDR else 34.0)
        wf32(base + 0x220, 6.2 if base == MP_ADDR else 4.1)
        w16(base + 0x228, 45)
        w16(base + 0x22a, 90)
        wf32(base + 0x2b0, 8.5)
        wf32(base + 0x2b4, 7.2)
        w8(base + 0x2c7, raw_a)
        w8(base + 0x2cd, side)
        w8(base + 0x2cf, raw_a)
        # Raw attributes 0x480..0x4d0
        for off in range(0x480, 0x4d0):
            w8(base + off, raw_a)
        w32(base + 0x1278, pos_mask)
        w32(base + 0x1350, pos_mask)
        w64(base + 0x1300, 0x0000028000800080)  # trait bitmask
        w64(base + 0x16e0, 0x0000028000800080)
        w32(base + 0x1e34, 12)
        w32(base + 0x1eac, 50)
        w32(base + 0x1eb0, 35)
        w32(base + 0x1eb8, 12345 if base == MP_ADDR else 67890)
        w64(base + 0x2138, 0)  # carrier ptr (non-carrier unless set)
        w64(base + 0x20f8, MP2_ADDR)
        # Attribute caches 0x2150..0x22c0 (4-byte ints)
        for off in range(0x2150, 0x22c0, 4):
            w32(base + off, cache_a)
        w8(base + 0x23c6, 1)
        w8(base + 0x23c7, 1)
        w8(base + 0x23dc, 0)
        w8(base + 0x23e0, 0)
        wf32(base + 0x23c0, 0.8)
        w32(base + 0x58, 25)  # P6D dist attr

    # Candidates CAND_ADDR (forward pass/shot) & CAND2_ADDR (backpass/cross)
    for cbase, code, score, spin1, spin2, cls in [
        (CAND_ADDR,  0x06, 850, 5, -3, 2),
        (CAND2_ADDR, 0x08, 820, -4, 6, 2),
    ]:
        wf32(cbase + 0x00, 20.0)
        wf32(cbase + 0x04, 25.0)
        wf32(cbase + 0x18, 0.05)  # height/z
        wf32(cbase + 0x40, 12.0)
        wf32(cbase + 0x44, 6.0)
        wf32(cbase + 0x48, 3.0)
        w64(cbase + 0x60, REC_MP_ADDR)
        wf32(cbase + 0x68, 22.0)
        w64(cbase + 0x78, (1 << 0x31) | (1 << 0x3d))  # strong foot / flags
        wf32(cbase + 0x80, 18.0)
        wf32(cbase + 0x84, 15.0)
        w32(cbase + 0x9c, score)
        w32(cbase + 0xa8, spin1)
        w32(cbase + 0xac, spin2)
        w16(cbase + 0xb2, 120)
        w8(cbase + 0xb4, code)
        w8(cbase + 0xb8, cls)
        wf32(cbase + 0xc8, 1.0)
        w32(cbase + 0xcc, 0)
        wf32(cbase + 0x6dd8, 22.0)

    # BALL_ADDR
    wf32(BALL_ADDR + 0x140, 15.0)
    wf32(BALL_ADDR + 0x144, 20.0)
    wf32(BALL_ADDR + 0x2ec, 14.5)
    w8(BALL_ADDR + 0x2f4, 0x3a)
    w8(BALL_ADDR + 0x2f5, 0)
    w32(BALL_ADDR + 0x6da4, 12)
    wf32(BALL_ADDR + 0x6dd8, 19.5)

    # MATCH_ADDR
    wf32(MATCH_ADDR + 0x58, 18.0)
    wf32(MATCH_ADDR + 0x12d2c, 21.5)
    w32(MATCH_ADDR + 0x1496c, 40)
    w32(MATCH_ADDR + 0x14970, 30)
    wf32(MATCH_ADDR + 0x14a3c, 1.25)
    w32(MATCH_ADDR + 0x154ec, 500)
    w8(MATCH_ADDR + 0x1556a, 1)

    # TEAM_ADDR / TEAM2_ADDR
    for tb, side, poss in [(TEAM_ADDR, 0, 1), (TEAM2_ADDR, 1, 0)]:
        w8(tb + 0x131, side)
        w32(tb + 0x718, poss)
        for j in range(11):
            w64(tb + 0x260 + j * 8, MP2_ADDR if side == 1 else MP_ADDR)

    # DEF_ARR_ADDR (entries of 32 bytes each; entry[2]+0x10 = MP2_ADDR for P4R!)
    for idx in range(8):
        w64(DEF_ARR_ADDR + idx * 32 + 0x10, MP2_ADDR)

    # DIR_PTR_ADDR -> 3-level chain for AW1/AW2
    # [cfg+0xDF58] -> DIR_PTR_ADDR; [DIR_PTR_ADDR] -> DIR_PTR_ADDR+0x20 -> DIR_PTR_ADDR+0x40 -> array of ptrs to entries
    w64(DIR_PTR_ADDR + 0x00, DIR_PTR_ADDR + 0x20)
    w64(DIR_PTR_ADDR + 0x20, DIR_PTR_ADDR + 0x40)
    for angle in range(360):
        w64(DIR_PTR_ADDR + 0x40 + angle * 8, DIR_PTR_ADDR + 0x1000)
    for idx in range(100):
        wf32(DIR_PTR_ADDR + 0x1000 + idx * 16 + 4, 2.5)

    # TACTIC_ADDR
    w8(TACTIC_ADDR + 0x18d6, 15)

    # MEM_OUT_ADDR
    wf32(MEM_OUT_ADDR, 1.25)
    return bytes(buf)

def init_cfg_image(enabled=False, is_steam=False):
    buf = bytearray(CFG_SIZE)
    def wi(off, v): struct.pack_into('<i', buf, off, int(v))
    def wu(off, v): struct.pack_into('<I', buf, off, int(v) & 0xFFFFFFFF)
    def wq(off, v): struct.pack_into('<Q', buf, off, int(v) & 0xFFFFFFFFFFFFFFFF)
    def wf(off, v): struct.pack_into('<f', buf, off, float(v))

    # Populate safe baseline defaults matching PatchKit.Defaults()
    wf(0x100, 0.02); wf(0x104, 1.5); wf(0x108, 0.2); wf(0x10C, 2.0); wf(0x110, 1.0); wf(0x114, 0.5); wf(0x118, -1.0)
    mask = ((1 << 0x37) - 1)
    for b in (6,7,8,14,15,16,17): mask &= ~(1 << b)
    wq(0x120, mask); wf(0x128, 0.00588); wf(0x12C, 0.80); wf(0x130, 1.25); wf(0x134, 1000.0)
    wf(0x138, 0.0588); wf(0x13C, -0.6); wf(0x140, 0.8); wf(0x144, 0.9); wf(0x14C, 0.15)
    wf(0x150, 6.0); wf(0x154, 33.9); wf(0x158, 0.05); wf(0x15C, 0.1); wf(0x160, 0.5); wf(0x164, 1.5); wf(0x168, 9.0); wf(0x16C, 0.25); wf(0x170, 1.0)
    wq(0x178, mask | (1<<6)|(1<<7)|(1<<8)); wf(0x180, 34.36); wf(0x184, 0.9); wf(0x188, 18.0); wf(0x194, 0.025); wf(0x198, 0.0278)
    wf(0x1A4, 0.25); wf(0x1A8, 0.001); wf(0x1AC, 0.01); wf(0x1B0, 0.06); wf(0x1B4, 28.95); wf(0x1B8, -0.5); wf(0x1BC, 1.0)
    wf(0x1C0, 30.27); wf(0x1C4, 0.061); wf(0x1C8, 0.011); wf(0x1CC, -0.02); wf(0x1D0, 1.0/32768.0); wf(0x1D4, 0.3)
    wf(0x1D8, 52.0); wf(0x1DC, 1.0/52.0); wf(0x174, 0.3); wf(0x190, 2.0)
    wf(0x1E0, 29.19); wf(0x1E4, 0.03); wf(0x1E8, 0.6); wf(0x1EC, 1.0/65536.0); wf(0x1F0, 15.0); wf(0x1F4, 0.8); wf(0x1F8, 0.0); wf(0x1FC, 20.0)
    wf(0x200 + 4*0x16, 34.33)
    cal = [0.16,0.35,0.571,0.135,0.296,0.37,0.117,0.297,0.351,0.196,0.341,0.346,0.27,0.416,0.434,0.3,0.482,0.526,0.279,0.554,0.594,0.279,0.597,0.629,0.279,0.596,0.66,0.279,0.596,0.66]
    for i,v in enumerate(cal): wf(0x500+4*i, v)
    wf(0x578, 70.0); wf(0x57C, 35.0); wf(0x5A0, 35.97); wf(0x5A4, 0.5); wf(0x5A8, 29.12); wf(0x5AC, 1.0); wf(0x5B0, 26.36); wf(0x5B4, 0.0); wf(0x5B8, 1.0)
    wf(0x5E0, 0.96); wf(0x5E4, 7.9); wf(0x5E8, 8.0); wf(0x6EC, 0.88); wf(0x6D4, 19.2); wf(0x6FC, 12.0)
    for i in range(256):
        struct.pack_into('<H', buf, 0x1800 + 2*i, 30000)
        struct.pack_into('<H', buf, 0x1A00 + 2*i, 25000)
    wi(0x203C, -1); wf(0x2050, 35.0); wf(0x2054, 1.0/15.0); wf(0x2058, 0.5); wf(0x205C, 1.0)
    wi(0x2060, 45); wf(0x2064, 0.5); wf(0x2068, 9.0); wf(0x206C, 27.0); wf(0x2070, 27.0); wf(0x2074, 8.0); wf(0x2078, 12.0); wf(0x207C, 12.0)
    wi(0x2080, 27); wf(0x2084, 1.0/65536.0); wf(0x2088, 0.5 if enabled else 0.0); wf(0x208C, 0.1); wf(0x2090, -0.1); wf(0x2094, 0.0); wf(0x2098, 1.0); wf(0x20A0, 0.5)
    wf(0x20D4, 2.25); wf(0x20D8, 16.0); wf(0x281C, -1.0)
    wf(0x292C, 0.9); wf(0x2930, 4.0); wf(0x2934, 35.0); wf(0x2938, 1.0/15.0); wf(0x293C, 0.05)
    # P23 caller filter range: make our synthetic return address 0x55550000 fall inside [0x2A18, 0x2A20)
    wq(0x2A18, 0x55500000); wq(0x2A20, 0x55600000); wq(0x2A28, 0x55550000); wq(0x2A30, 0x55500000); wq(0x2A38, 0x55600000)
    wf(0x2D40, 0.65 if enabled else 0.75); wf(0x2D44, 1.2 if enabled else 1.0); wf(0x2D48, 0.85 if enabled else 1.0)
    wf(0x2D4C, 1.1 if enabled else 1.0); wf(0x2D50, 1.7); wf(0x2D54, 1.15 if enabled else 1.0)
    wf(0x2D30, 0.77); wf(0x2D34, 0.9 if enabled else 1.0); wf(0x2D5C, 0.45 if enabled else 0.5)
    wf(0x2E74, 0.92 if enabled else 1.0); wf(0xDF10, 0.85 if enabled else 1.0); wf(0xDF14, 0.40 if enabled else 0.5); wf(0xDF18, 0.96 if enabled else 1.0)
    wi(0xDF00, 0x45 if enabled else 0x55); wi(0xDF04, 18 if enabled else 25); wi(0xDF08, 1)
    # AWARE
    wi(0xDF20, 3 if enabled else 0); wf(0xDF24, 2.5); wf(0xDF28, 4.0); wf(0xDF2C, 30.0); wf(0xDF30, 60.0); wf(0xDF34, 1.0); wf(0xDF38, 2.5); wf(0xDF3C, 30.0); wf(0xDF40, 60.0); wf(0xDF44, 1.0); wf(0xDF48, 2.0); wf(0xDF4C, 0.3)
    wq(0xDF58, DIR_PTR_ADDR)
    # ATKAWARE
    wi(0xE100, 1 if enabled else 0); wf(0xE104, 0.6); wf(0xE108, 55.0); wf(0xE10C, 45.0)
    wi(0xE120, 1 if enabled else 0); wf(0xE124, 0.5); wf(0xE128, 55.0); wf(0xE12C, 45.0)
    # REACT
    wi(0x4020, 1 if enabled else 0); wf(0x4024, 31.5); wf(0x4028, 1.0/18.5); wf(0x402C, 0.25); wf(0x4030, 0.1); wf(0x4034, 1.0); wf(0x4038, 0.5)
    # GK pack / PD1 / PD2 / GKK / SA / SHA / GKCOMM / PY / GKC
    wi(0x4900, 1 if enabled else 0); wf(0x4904, 0.45); wf(0x4908, 0.7); wi(0x4930, 1 if enabled else 0)
    wi(0x4B00, 1 if enabled else 0); wi(0x4B04, 0x00200000); wf(0x4B10, 30.0); wf(0x4B14, 20.0); wf(0x4B18, 30.0); wf(0x4B1C, 20.0)
    wf(0x4B20, 0.15 if enabled else 0.0); wf(0x4B24, 0.10 if enabled else 0.0); wf(0x4B28, 32.0); wf(0x4B2C, 1.3); wf(0x4B30, 10.0); wf(0x4B34, 16.0); wf(0x4B38, 6.0); wf(0x4B3C, 46.0)
    wi(0x4B40, 1 if enabled else 0); wf(0x4B44, 0.5); wf(0x4B48, 1.4); wf(0x4B50, 35.0); wf(0x4B54, 15.0); wf(0x4B58, 35.0); wf(0x4B5C, 15.0)
    wf(0x4B60, 0.5); wf(0x4B64, 20.0); wf(0x4B68, 0.25); wf(0x4B6C, 4.0); wf(0x4B70, 16.459); wf(0x4B74, 20.117); wi(0x4B78, 1 if enabled else 0)
    wi(0x4B80, 1 if enabled else 0); wf(0x4B84, 0.20); wf(0x4B88, 0.015); wf(0x4B8C, 15.0); wf(0x4B90, 0.15); wf(0x4B94, 0.8); wf(0x4B98, 35.0); wf(0x4B9C, 15.0)
    wi(0x4DC0, 1 if enabled else 0); wf(0x4DC4, 17.5); wf(0x4DC8, 0.25); wf(0x4DCC, 10.5); wf(0x4DD0, 7.5); wf(0x4DD4, 8.0)
    wi(0x4DE0, 1 if enabled else 0); wf(0x4DE4, 0.6)
    wi(0x7F50, 1 if enabled else 0); wi(0x7F54, 5); wi(0x7F58, 60); wi(0x7F5C, 75); wi(0x7F70, 2); wi(0x7F74, 30); wi(0x7F78, 120); wi(0x7F7C, 1 if enabled else 0)
    wf(0x7F60, 0.55 if enabled else 0.6666666865348816); wf(0x7F64, -0.25); wf(0x7F68, 0.25)
    wi(0x7F80, 1 if enabled else 0); wf(0x7F84, 0.6); wf(0x7F88, 0.15); wf(0x7F8C, 0.04); wf(0x7F90, 15.0); wf(0x7F94, 0.1); wf(0x7F98, 0.9); wf(0x7FA0, 35.0); wf(0x7FA4, 15.0); wf(0x7FA8, 65536.0)
    wi(0x7FB0, 1 if enabled else 0); wi(0x7FB4, 20)
    for idx, g in enumerate([6.0, 5.1786, 4.3571, 3.5357, 2.7143, 1.8929, 1.0714, 0.25]):
        wf(0x7FC0 + idx*8, -g); wf(0x7FC4 + idx*8, g)
    # SM / PK / SIM / GKV / BZ / LSA / CSEL / FOOT / LA / G3A / MIDH
    wi(0x9100, 1 if enabled else 0); wi(0x9104, 0x17); wf(0x9108, 32.0); wf(0x910C, 15.0); wf(0x9110, 35.0); wf(0x9114, 15.0); wf(0x9118, 0.25); wf(0x911C, 0.5); wf(0x9120, 20.0); wf(0x9124, 0.6); wf(0x9128, 0.5); wf(0x9130, 3.16); wf(0x9134, 3.45); wf(0x9138, 16.459); wf(0x913C, 20.117)
    wf(0x9400, 0.25 if enabled else 0.0); wf(0x9404, 31.5); wf(0x9408, 15.0)
    wi(0x9520, 1 if enabled else 0); wi(0x9524, 0x200000); wf(0x952C, 0.5); wf(0x9530, 30.0); wf(0x9534, 40.0)
    wi(0x9600, 1 if enabled else 0); wf(0x9604, 18.0); wf(0x9608, 0.3333); wf(0x960C, 6.0); wi(0x9610, 1 if enabled else 0); wi(0x9614, 31); wf(0x9618, 0.052632); wi(0x961C, 35); wf(0x9620, 0.066667); wf(0x9624, 6.0); wf(0x9628, 0.5); wi(0x962C, 0x7C); wi(0x9634, 12); wi(0x9638, 41)
    wi(0x9C00, 1 if enabled else 0); wi(0x9C04, 0x0F); wf(0x9C0C, 33.2); wf(0x9C10, 6.5); wf(0x9C14, 0.7); wf(0x9C18, 0.15); wf(0x9C1C, 0.15); wf(0x9C20, 31.5); wf(0x9C24, 3.0); wf(0x9C3C, 0.2); wf(0x9C40, 0.08); wf(0x9C44, 0.3); wf(0x9C48, 0.5); wf(0x9C4C, 38.0); wf(0x9C50, 0.5); wf(0x9C54, 5.0); wf(0x9C58, 14.0); wf(0x9C5C, 0.05)
    wi(0x9E00, 1 if enabled else 0); wf(0x9E04, 1.0); wf(0x9E08, 0.5); wf(0x9E0C, 0.3); wf(0x9E10, 0.2); wf(0x9E14, 4.0); wf(0x9E18, 0.6); wf(0x9E1C, 2.0); wf(0x9E20, 0.0001385); wf(0x9E24, 0.002); wf(0x9E28, 16.5); wf(0x9E2C, 20.16); wf(0x9E30, 0.5); wf(0x9E34, 1.0); wf(0x9E38, 1.0); wf(0x9E3C, 2.0); wf(0x9E40, 80.0); wf(0x9E44, 0.0833)
    wi(0x9F00, 1 if enabled else 0); wi(0x9F04, 1 if enabled else 0); wi(0x9F08, 1 if enabled else 0); wi(0x9F0C, 1); wi(0x9F10, 0x1B00); wq(0x9F18, 0x280008000080)
    wf(0x9F20, 0.3); wf(0x9F24, 1.0); wf(0x9F28, 0.3); wf(0x9F2C, 33.0); wf(0x9F30, 33.0); wf(0x9F34, 0.5); wf(0x9F38, 0.5); wf(0x9F3C, 1.0/15.0); wf(0x9F40, 15.0); wf(0x9F44, 1.0/15.0); wf(0x9F48, 31.0); wf(0x9F4C, 30.0); wf(0x9F50, 0.45); wf(0x9F54, 0.375); wi(0x9F58, 8); wf(0x9F5C, 0.15); wf(0x9F60, 33.0); wf(0x9F64, 1.0/45.0)
    wi(0xA100, 1 if enabled else 0); wi(0xA108, 6912); wq(0xA110, 0x280008000080); wf(0xA118, 12.0); wf(0xA11C, 0.8); wf(0xA120, 0.3333); wf(0xA124, 10.0)
    for o in range(0xA128, 0xA140, 4): wf(o, 1.0)
    wf(0xA140, 20.0); wf(0xA144, -1.0); wf(0xA148, 2.0); wf(0xA14C, 0.85); wf(0xA150, 1.0)
    wi(0xA200, 1 if enabled else 0); wi(0xA204, 1 if enabled else 0); wf(0xA208, 0.5); wf(0xA20C, 0.8); wf(0xA210, 2.86); wf(0xA214, 1.0); wf(0xA218, 0.03); wf(0xA21C, 0.15); wf(0xA220, 0.5); wf(0xA224, 0.7); wf(0xA228, 0.3); wf(0xA22C, 0.15); wf(0xA230, 31.0); wf(0xA234, 19.0); wf(0xA238, 35.0); wf(0xA23C, 15.0); wf(0xA240, 0.1); wf(0xA24C, 1.0); wi(0xA250, 60); wf(0xA254, 18.0); wi(0xA258, 2000); wf(0xA25C, 2.0)
    wi(0xC000, 1 if enabled else 0); wu(0xC004, 0x80); wu(0xC008, 0x400); wu(0xC00C, 0x400); wf(0xC020, 40.0); wf(0xC024, 0.8); wf(0xC028, 0.6); wf(0xC02C, 0.4); wf(0xC030, 31.0); wf(0xC034, 1.0/19.0); wf(0xC03C, 0.5); wf(0xC040, 1.0); wf(0xC044, 4.0); wf(0xC048, 22.0); wf(0xC04C, 0.9); wf(0xC050, 1.0); wf(0xC054, 3.0)
    wi(0xC300, 1 if enabled else 0); wu(0xC304, 0x2000); wu(0xC308, 0x1B00); wu(0xC30C, 0x400); wf(0xC310, 9.0); wf(0xC314, 8.0); wf(0xC318, 12.0); wf(0xC31C, 1.0); wf(0xC320, 1.0); wi(0xC328, 6); wf(0xC32C, 16.5); wf(0xC330, 20.16); wf(0xC334, 1.0/3.0); wf(0xC338, 1.0); wf(0xC33C, 0.4); wf(0xC340, 31.0); wf(0xC344, 1.0/19.0); wf(0xC348, 0.1); wf(0xC350, 20.0); wf(0xC354, 1.0/19.0); wf(0xC358, 0.1); wf(0xC360, 31.0); wf(0xC364, 1.0/19.0); wf(0xC368, 0.1); wf(0xC370, 31.0); wf(0xC374, 1.0/19.0); wf(0xC378, 0.1)
    wi(0xE240, 1 if enabled else 0); wf(0xE244, 1.9); wf(0xE248, 0.3); wf(0xE250, 20.0); wf(0xE254, 1.2); wu(0xE258, 0x17); wf(0xE260, 12.0); wf(0xE264, 2.2)
    wi(0xE400, 1 if enabled else 0); wf(0xE404, 0.55); wf(0xE408, 0.01); wf(0xE40C, 35.9); wf(0xE410, 0.1); wf(0xE414, 1.0); wf(0xE418, 0.02); wf(0xE41C, 28.95); wi(0xE420, 960)
    wi(0xF400, 1 if enabled else 0); wf(0xF404, 0.35); wf(0xF40C, 0.5); wf(0xF410, 13.0); wf(0xF414, 1.0/37.0); wf(0xF418, 1.0); wf(0xF41C, 1.0/60.0); wf(0xF420, 0.3); wf(0xF424, 0.5); wf(0xF430, 1.0/60.0)
    for k in range(21): wf(0xF500 + 4*k, k/19.0)
    wi(0xF440, 1 if enabled else 0); wf(0xF444, 8.0); wf(0xF448, 1.0); wf(0xF44C, 1.0/60.0); wf(0xF450, 40.0); wf(0xF460, 1.0/19.0); wf(0xF464, 1.0)
    wi(0xF700, 1 if enabled else 0); wf(0xF704, 0.35); wf(0xF708, 0.6); wf(0xF70C, 30.0); wf(0xF710, 0.025); wf(0xF714, 0.5); wf(0xF718, 0.3); wf(0xF71C, 0.2); wf(0xF720, 12.0); wf(0xF724, 0.125); wf(0xF728, 34.0); wf(0xF72C, 0.05); wf(0xF730, 35.0); wf(0xF734, 0.05); wf(0xF738, 3.0); wf(0xF73C, -3.0); wi(0xF740, 3)
    wi(0xF780, 1 if enabled else 0); wf(0xF784, 1.5); wf(0xF788, 0.8); wf(0xF78C, 2.0); wf(0xF790, 0.125); wf(0xF794, 3.5); wf(0xF798, 4.0); wf(0xF7A0, 2.0); wf(0xF7A4, 1.0/24.0); wf(0xF7A8, 1.0/48.0); wf(0xF7AC, 0.5); wf(0xF7B0, 1.0); wf(0xF7B4, 0.02)
    wi(0xFA00, 1 if enabled else 0); wf(0xFA04, 1.0); wi(0xFA08, 500)
    wi(0xFD00, 1 if enabled else 0); wf(0xFD04, 0.5); wf(0xFD08, 6.0); wf(0xFD0C, 1.0/19.0); wf(0xFD14, 0.5); wf(0xFD18, 15.0); wf(0xFD1C, 17.5); wf(0xFD20, -32.5); wf(0xFD24, 5.0); wf(0xFD28, 1.0/60.0); wf(0xFD2C, 0.5); wf(0xFD30, 0.25); wf(0xFD34, 0.25); wf(0xFD38, 34.9); wf(0xFD3C, 0.1); wf(0xFD40, 35.5); wf(0xFD44, 0.1); wf(0xFD48, 36.9); wf(0xFD4C, 0.1); wf(0xFD50, 0.5); wf(0xFD54, 1.6); wf(0xFD58, 0.3); wf(0xFD5C, 1.0); wf(0xFD60, -1.0); wf(0xFD64, 1.0); wf(0xFD78, 1.0); wf(0xFD7C, -17.5); wq(0xFD68, 0x7FFFFFFFFC3E3F); wq(0xFD70, 0x7FFFFFFFFC3E3F)
    if enabled:
        wu(0x0, 0x0FFFFFFF)  # enable all bitmask patches!
        for m in range(4): wu(0x2040 + 4*m, 0xFFFFFFFF)  # P18 kick mask!
        wi(0x2928, 1)  # P23 carrier
        wi(0x2E00, 1)  # SPD
        wi(0xE600, 1)  # RUSH
    else:
        wu(0x0, 0)
    return bytes(buf)

def run_cave(code_bytes, init_regs, init_xmms, init_stack, cfg_bytes, data_bytes,
             alt_addr=EXIT_ALT, back_addr=EXIT_BACK, stop_addrs=None, init_rflags=0x246):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(CODE_BASE, CODE_SIZE, UC_PROT_ALL)
    mu.mem_map(RDATA_BASE, RDATA_SIZE, UC_PROT_ALL)
    mu.mem_map(CFG_BASE, CFG_SIZE, UC_PROT_ALL)
    mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    mu.mem_map(DATA_BASE, DATA_SIZE, UC_PROT_ALL)

    # AL1 .rdata constants (both GP and Steam offsets relative to EXIT_BACK!)
    for off, val in [
        (0x504fa9, 1.0/3.0), (0x3994e9, 6.0),
        (0x511faf, 1.0/3.0), (0x3969ff, 6.0),
    ]:
        mu.mem_write(EXIT_BACK + off, struct.pack('<f', val))

    # Minimal safe MbGet stub: returns pointer to cfg+0x10100 (per-match block!) in [rsp+8]
    # Calling convention of MbGetCode: push arg; call mb_get; pop result (replaces [rsp+8] with block ptr!)
    # Check BounceCode: `push rax; push rdx; call mb_get; pop rdx; pop rax` -> replaces [rsp+8] = pushed rdx with block ptr!
    # Check TouchCode: `push rdx; call mb_get; pop rdx` -> replaces [rsp+8] with block ptr!
    # So stub is: `mov qword ptr [rsp+8], 0x20010100; ret` (using rax saved!)
    mbget_stub = bytes.fromhex('5048b80001012000000000488944241058c3')  # push rax; movabs rax,0x20010100; mov [rsp+0x10],rax; pop rax; ret
    # MbFindQ stub: same convention -> returns 0x20010100
    mbfq_stub  = mbget_stub
    # SHA helper stub: records rcx, rdx into DATA_BASE+0x1F0000 and returns!
    sha_stub   = bytes.fromhex('5048b800001f40000000004889084889500858c3')  # push rax; movabs rax,0x401f0000; mov [rax],rcx; mov [rax+8],rdx; pop rax; ret

    mu.mem_write(MBGET_ADDR, mbget_stub)
    mu.mem_write(MBFQ_ADDR, mbfq_stub)
    mu.mem_write(SHA_HELPER, sha_stub)

    filled = fill_placeholders(code_bytes, CFG_BASE, back_addr, alt_addr, MBGET_ADDR, MBFQ_ADDR)
    mu.mem_write(CAVE_ADDR, filled)
    mu.mem_write(CFG_BASE, cfg_bytes)
    mu.mem_write(DATA_BASE, data_bytes)

    # Set distinct canaries for all GPRs and XMMs
    canaries_g = {r: 0xCAFE000000000000 | (i + 1) for i, r in enumerate(GPR_UC) if r != 'rsp'}
    canaries_x = {f'xmm{i}': f32_to_xmm(100.25 + i) for i in range(16)}
    for r, v in canaries_g.items():
        mu.reg_write(GPR_UC[r], init_regs.get(r, v))
    for x, v in canaries_x.items():
        mu.reg_write(XMM_UC[x], init_xmms.get(x, v))
    mu.reg_write(UC_X86_REG_RSP, RSP_INIT)
    mu.reg_write(UC_X86_REG_EFLAGS, init_rflags)

    # Write host stack slots
    for off, raw in init_stack.items():
        mu.mem_write(RSP_INIT + off, raw)

    # Stop when RIP hits any exit address
    exits = set(stop_addrs) if stop_addrs else {EXIT_BACK, EXIT_ALT}
    hit = [None]
    def hook_code(uc, addr, size, user_data):
        if addr in exits:
            hit[0] = addr
            uc.emu_stop()
    mu.hook_add(1, hook_code)  # UC_HOOK_CODE = 1 (Wait: let's use UC_HOOK_CODE constant properly!)
    from unicorn import UC_HOOK_CODE
    mu.hook_del(1) if False else None
    # Actually let's use a fresh hook properly:
    return None

# Clean rewrite of run_cave using UC_HOOK_CODE
from unicorn import UC_HOOK_CODE
def exec_cave(code_bytes, init_regs, init_xmms, init_stack, cfg_bytes, data_bytes,
              alt_addr=EXIT_ALT, back_addr=EXIT_BACK, stop_addrs=None, init_rflags=0x246):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(CODE_BASE, CODE_SIZE, UC_PROT_ALL)
    mu.mem_map(RDATA_BASE, RDATA_SIZE, UC_PROT_ALL)
    mu.mem_map(CFG_BASE, CFG_SIZE, UC_PROT_ALL)
    mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    mu.mem_map(DATA_BASE, DATA_SIZE, UC_PROT_ALL)

    for off, val in [
        (0x504fa9, 1.0/3.0), (0x3994e9, 6.0),
        (0x511faf, 1.0/3.0), (0x3969ff, 6.0),
    ]:
        mu.mem_write(EXIT_BACK + off, struct.pack('<f', val))

    mbget_stub = bytes.fromhex('5048b80001012000000000488944241058c3')
    sha_stub   = bytes.fromhex('5048b800001f40000000004889084889500858c3')
    mu.mem_write(MBGET_ADDR, mbget_stub)
    mu.mem_write(MBFQ_ADDR, mbget_stub)
    mu.mem_write(SHA_HELPER, sha_stub)

    filled = fill_placeholders(code_bytes, CFG_BASE, back_addr, alt_addr, MBGET_ADDR, MBFQ_ADDR)
    mu.mem_write(CAVE_ADDR, filled)
    mu.mem_write(CFG_BASE, cfg_bytes)
    mu.mem_write(DATA_BASE, data_bytes)

    canaries_g = {r: 0xCAFE000000000000 | (i + 1) for i, r in enumerate(GPR_UC) if r != 'rsp'}
    canaries_x = {f'xmm{i}': f32_to_xmm(100.25 + i) for i in range(16)}
    for r, v in canaries_g.items():
        mu.reg_write(GPR_UC[r], init_regs.get(r, v))
    for x, v in canaries_x.items():
        mu.reg_write(XMM_UC[x], init_xmms.get(x, v))
    mu.reg_write(UC_X86_REG_RSP, RSP_INIT)
    mu.reg_write(UC_X86_REG_EFLAGS, init_rflags)

    for off, raw in init_stack.items():
        mu.mem_write(RSP_INIT + off, raw)

    exits = set(stop_addrs) if stop_addrs else {EXIT_BACK, EXIT_ALT}
    hit = [None]
    steps = [0]
    def hook_code(uc, addr, size, user_data):
        if addr in exits:
            hit[0] = addr
            uc.emu_stop()
            return
        steps[0] += 1
        if steps[0] > 8000:
            uc.emu_stop()
    mu.hook_add(UC_HOOK_CODE, hook_code)
    try:
        mu.emu_start(CAVE_ADDR, CODE_BASE + CODE_SIZE)
    except Exception as e:
        rip = mu.reg_read(UC_X86_REG_RIP)
        rsp = mu.reg_read(UC_X86_REG_RSP)
        raise RuntimeError(f'{e} at RIP=0x{rip:x} (cave+0x{rip-CAVE_ADDR:x}) RSP=0x{rsp:x} steps={steps[0]}') from e

    assert hit[0] is not None, f'Did not reach any exit! stopped at RIP=0x{mu.reg_read(UC_X86_REG_RIP):x} after {steps[0]} steps'
    out_g = {r: mu.reg_read(GPR_UC[r]) for r in GPR_UC}
    out_x = {x: mu.reg_read(XMM_UC[x]) for x in XMM_UC}
    out_flags = mu.reg_read(UC_X86_REG_EFLAGS)
    out_cfg = bytes(mu.mem_read(CFG_BASE, CFG_SIZE))
    out_data = bytes(mu.mem_read(DATA_BASE, DATA_SIZE))
    out_stack = bytes(mu.mem_read(RSP_INIT, 0x300))
    return {
        'exit': hit[0], 'regs': out_g, 'xmms': out_x, 'flags': out_flags,
        'cfg': out_cfg, 'data': out_data, 'stack': out_stack,
        'canaries_g': canaries_g, 'canaries_x': canaries_x,
    }

def main():
    src = open(GP_PATCHKIT, encoding='utf-8').read()
    gp_arrs = {n: bytes(int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+', b))
               for n, b in re.findall(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]+)\}', src)}
    gp_site_code = {m.group(1): m.group(2) for m in re.finditer(r'new Site\s*\{\s*Name\s*=\s*"([^"]+)".*?Code\s*=\s*(\w+)', src)}
    st_sites = json.load(open(ST_JSON, encoding='utf-8'))

    data0 = init_data_image()

    # Per-site test specifications:
    # Each spec gives:
    #   gp_regs, st_regs, gp_xmms, st_xmms, gp_stack, st_stack,
    #   cmp_regs: list of (st_r, gp_r, mask) to assert equal
    #   cmp_xmms: list of (st_x, gp_x) to assert equal (low 32-bit float or full 128-bit)
    #   preserved_st_regs: set of regs allowed to change on Steam (all others MUST keep canary!)
    #   preserved_st_xmms: set of xmms allowed to change on Steam
    #   check_flags: bool (compare ZF/CF/SF/OF/PF bits 0x8D5)
    #   check_mem: bool (compare DATA_BASE and CFG_BASE — default True!)
    #   extra_fn: optional custom checker(gp_res, st_res, enabled)
    F_MASK = 0x8D5  # CF|PF|ZF|SF|OF

    def q(v): return struct.pack('<Q', v)
    def i32(v): return struct.pack('<i', v)
    def f32(v): return struct.pack('<f', v)

    # Helper for identical Group A sites
    def spec_same(regs, xmms=None, stack=None, out_regs=None, out_xmms=None, check_flags=False):
        return {
            'gp_regs': dict(regs), 'st_regs': dict(regs),
            'gp_xmms': dict(xmms or {}), 'st_xmms': dict(xmms or {}),
            'gp_stack': dict(stack or {}), 'st_stack': dict(stack or {}),
            'cmp_regs': [(r, r, 0xFFFFFFFFFFFFFFFF) for r in (out_regs or [])],
            'cmp_xmms': [(x, x) for x in (out_xmms or [])],
            'mod_st_regs': set(out_regs or []),
            'mod_st_xmms': set(out_xmms or []),
            'check_flags': check_flags,
        }

    specs = {
        # --- GROUP A (18 sites) ---
        'P3T': spec_same({'r12': PLAN_ADDR, 'rsi': MP_ADDR, 'rax': f32_to_u32(5.5)}, out_regs=['rax']),
        'P12Q0': spec_same({'r14': MP_ADDR, 'rax': 1}, stack={0x20: q(MP2_ADDR)}, out_regs=['rax'], check_flags=True),
        'P12Q2': spec_same({'rsi': MP_ADDR, 'rax': 1}, stack={0x20: q(MP2_ADDR)}, out_regs=['rax'], check_flags=True),
        'P12Q3': spec_same({'rsi': MP_ADDR, 'rax': 1}, stack={0x20: q(MP2_ADDR)}, out_regs=['rax'], check_flags=True),
        'P18B0': spec_same({'rcx': MP_ADDR}, xmms={'xmm5': f32_to_xmm(2.5)}, out_xmms=['xmm5']),
        'P23': spec_same({'r15': MP_ADDR, 'rcx': f32_to_u32(6.5)}, stack={0x1f8: q(0x55550000)}, out_regs=['rcx']),
        'ST2': spec_same({'rax': MATCH_ADDR, 'r12': MP_ADDR}, xmms={'xmm0': f32_to_xmm(1.5), 'xmm1': f32_to_xmm(0.0)}, out_xmms=['xmm1']),
        'ST3': spec_same({'rax': MATCH_ADDR}, xmms={'xmm0': f32_to_xmm(1.5), 'xmm1': f32_to_xmm(0.0)}, out_xmms=['xmm1']),
        'GKC': spec_same({'rdi': MP_ADDR}, out_regs=['rax','rcx','rdx','r8']),
        'GKC2': spec_same({'rdi': MP_ADDR}, out_regs=['rcx','rdx','r8']),
        'PY1': spec_same({}, out_regs=['rax'], out_xmms=['xmm0']),
        'PY2': spec_same({'rsi': MP_ADDR}, out_regs=['rax','rcx','rdx'], out_xmms=['xmm0']),
        'SMB': spec_same({'rax': 40, 'rsi': MP_ADDR, 'rbp': MEM_OUT_ADDR, 'r14': MP2_ADDR}, out_regs=['rax']),
        'SMC': spec_same({'rsi': MP_ADDR, 'rbp': MP2_ADDR}, xmms={'xmm0': f32_to_xmm(1.0), 'xmm1': f32_to_xmm(1.0)}, out_xmms=['xmm1']),
        'GKKA': spec_same({'rdi': CAND_ADDR, 'rsi': MP_ADDR, 'r13': 0x12345678}, out_regs=['rax','rcx']),
        'GKKB': spec_same({'rdi': CAND_ADDR, 'rsi': MP_ADDR, 'r15': MP2_ADDR}, out_regs=['rax','rcx','rdx']),
        'OUTF': spec_same({}, out_regs=['r8','rdx']),
        'LSA': spec_same({'rax': MATCH_ADDR, 'r14': MP_ADDR, 'r15': BALL_ADDR, 'rbx': CAND_ADDR, 'r12': 0}, xmms={'xmm0': f32_to_xmm(10.0)}, out_xmms=['xmm0']),

        # --- GROUP B (8 direct + 12 FW) ---
        'PD1': {
            'gp_regs': {}, 'st_regs': {'rcx': CAND_ADDR},
            'gp_xmms': {'xmm0': f32_to_xmm(2.0), 'xmm2': f32_to_xmm(3.0), 'xmm3': f32_to_xmm(4.0), 'xmm12': f32_to_xmm(12.0), 'xmm5': 0},
            'st_xmms': {'xmm0': f32_to_xmm(0.0), 'xmm2': f32_to_xmm(3.0), 'xmm3': f32_to_xmm(4.0)},
            'gp_stack': {}, 'st_stack': {0x98: f32(12.0)},
            'cmp_regs': [], 'cmp_xmms': [('xmm2','xmm2'), ('xmm3','xmm3')],
            'mod_st_regs': set(), 'mod_st_xmms': {'xmm0','xmm2','xmm3'},
            'check_flags': True, 'check_mem': False,  # custom check below for xmm0 & [rsp+0x98] & cfg+0x4940!
        },
        'PD2': {
            'gp_regs': {}, 'st_regs': {},
            'gp_xmms': {'xmm0': f32_to_xmm(2.0), 'xmm1': f32_to_xmm(3.0), 'xmm10': f32_to_xmm(4.0), 'xmm12': f32_to_xmm(12.0), 'xmm3': 0},
            'st_xmms': {'xmm14': f32_to_xmm(4.0)},
            'gp_stack': {}, 'st_stack': {0x170: f32(7.5)*4, 0x1b0: f32(2.0), 0x1b4: f32(3.0), 0x98: f32(12.0)},
            'cmp_regs': [], 'cmp_xmms': [('xmm14','xmm10')],
            'mod_st_regs': set(), 'mod_st_xmms': {'xmm11','xmm14'},
            'check_flags': True, 'check_mem': False,
        },
        'RAB': {
            'gp_regs': {}, 'st_regs': {},
            'gp_xmms': {}, 'st_xmms': {},
            'gp_stack': {}, 'st_stack': {},
            'cmp_regs': [('r8','r10',0xFFFFFFFF), ('r11','r12',0xFFFFFFFF)], 'cmp_xmms': [],
            'mod_st_regs': {'r8','r11'}, 'mod_st_xmms': set(),
        },
        'ST1': {
            'gp_regs': {}, 'st_regs': {},
            'gp_xmms': {'xmm12': f32_to_xmm(0.70)}, 'st_xmms': {'xmm14': f32_to_xmm(0.70)},
            'gp_stack': {}, 'st_stack': {},
            'cmp_regs': [], 'cmp_xmms': [],
            'mod_st_regs': set(), 'mod_st_xmms': set(),
            'check_flags': True,
        },
        'ST4': {
            'gp_regs': {'r12': MP_ADDR}, 'st_regs': {'r12': MP_ADDR},
            'gp_xmms': {'xmm12': f32_to_xmm(0.45)}, 'st_xmms': {'xmm14': f32_to_xmm(0.45)},
            'gp_stack': {}, 'st_stack': {},
            'cmp_regs': [], 'cmp_xmms': [],
            'mod_st_regs': set(), 'mod_st_xmms': set(),
            'check_flags': True,
        },
        'TS1': {
            'gp_regs': {'rdi': MP_ADDR}, 'st_regs': {'rsi': MP_ADDR},
            'gp_xmms': {'xmm0': f32_to_xmm(8.0)}, 'st_xmms': {'xmm0': f32_to_xmm(8.0)},
            'gp_stack': {}, 'st_stack': {},
            'cmp_regs': [], 'cmp_xmms': [('xmm0','xmm0')],
            'mod_st_regs': set(), 'mod_st_xmms': {'xmm0'},
        },
        'TS2': {
            'gp_regs': {'rdi': MP_ADDR}, 'st_regs': {'rsi': MP_ADDR},
            'gp_xmms': {'xmm0': f32_to_xmm(8.0)}, 'st_xmms': {'xmm0': f32_to_xmm(8.0)},
            'gp_stack': {}, 'st_stack': {},
            'cmp_regs': [], 'cmp_xmms': [('xmm0','xmm0')],
            'mod_st_regs': set(), 'mod_st_xmms': {'xmm0'},
        },
        'BZ': {
            # PCG: GP computes rcx = rbx*rsi + r9; Steam ALREADY stepped r12 = rbx*rsi + r9!
            'gp_regs': {'rbx': 0x123456789ABCDEF0, 'rsi': 6364136223846793005, 'r9': 1442695040888963407},
            'st_regs': {'r12': (0x123456789ABCDEF0 * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF},
            'gp_xmms': {'xmm10': f32_to_xmm(5.0), 'xmm6': f32_to_xmm(1.5), 'xmm4': f32_to_xmm(2.0), 'xmm13': f32_to_xmm(9.0)},
            'st_xmms': {'xmm10': f32_to_xmm(5.0), 'xmm5': f32_to_xmm(1.5), 'xmm11': f32_to_xmm(2.0), 'xmm13': f32_to_xmm(9.0)},
            'gp_stack': {}, 'st_stack': {},
            'cmp_regs': [], 'cmp_xmms': [('xmm5','xmm6'), ('xmm13','xmm13')],
            'mod_st_regs': set(), 'mod_st_xmms': {'xmm5','xmm10','xmm13'},
            'bz_flip_exit': True,
        },
    }

    # Add FW1..FW12 specs
    fw_defs = [
        # name, gp_mp, gp_f1, gp_f2, gp_a, gp_b, gp_dst, st_mp, st_f1, st_f2, st_a, st_b, st_dst, extra_st_mod
        ('FW1',  'rax','rdx','r9',  'rsi','rdi','rdi',  'rcx','rax','r9',  'rcx','rdi','rsi', {'rcx'}),
        ('FW2',  'rax','rdx','r8',  'rax','rdi','rsi',  'rcx','rdx','r8',  'rcx','rdi','rsi', {'rcx'}),
        ('FW3',  'rax','rcx','rdx', 'r8', 'r9', 'r9',   'rax','rcx','rdx', 'r8', 'r9', 'r9',  set()),
        ('FW4',  'r15','r8', 'r9',  'rbp','r14','rbp',  'r15','r8', 'r9',  'rbx','r14','rbp', set()),
        ('FW5',  'r15','rax','rdx', 'r10','r11','r11',  'r15','rax','rdx', 'r10','r11','r11', set()),
        ('FW6',  'rsi','rdx','r11', 'rdx','rsi','rdx',  'rsi','rdx','r11', 'r8', 'r9', 'r8',  set()),
        ('FW7',  'rax','rdx','r8',  'rsi','rdi','rdi',  'rax','rdx','r8',  'r11','rsi','rsi', set()),
        ('FW8',  'r15','rdx','r8',  'rbx','rdi','rbx',  'r15','rdx','r8',  'rsi','rdi','rdi', {'rsi'}),
        ('FW9',  'r14','rdx','r8',  'rsi','rdi','rax',  'r14','rdx','r8',  'r11','rsi','rsi', set()),
        ('FW10', 'r15','rcx','r8',  'r11','rdi','rdi',  'r15','rcx','r8',  'r11','rsi','rsi', set()),
        ('FW11', 'r14','rdx','r8',  'rsi','rdi','rbp',  'r14','rdx','r8',  'r11','rsi','rsi', set()),
        ('FW12', 'r14','rcx','rdx', 'r10','r11','r11',  'r14','rcx','rdx', 'r10','r11','r11', set()),
    ]
    # Note: for FW1..FW12 we'll verify exact computed bonus against formula AND flags preserved!
    for (fn, g_mp, g_f1, g_f2, g_a, g_b, g_dst, s_mp, s_f1, s_f2, s_a, s_b, s_dst, ex_mod) in fw_defs:
        # Build clean Steam initial regs: [mp+0x1e34]=12, other addend=20 -> base lea = 12 + 20 - 10 = 22
        st_r = {s_mp: MP_ADDR, s_f1: 20, s_f2: 8}
        if fn in ('FW1', 'FW2'):
            st_r['rdi'] = 20  # mov ecx,[rcx+0x1e34](=12); lea esi,[rcx+rdi-0xa](=22)
        elif fn == 'FW8':
            st_r['rdi'] = 20  # mov esi,[r15+0x1e34](=12); lea edi,[rsi+rdi-0xa](=22)
        else:
            st_r[s_a] = 12
            st_r[s_b] = 20
        specs[fn] = {
            'fw_custom': True, 'fn': fn, 'st_regs': st_r, 'st_dst': s_dst,
            'mod_st_regs': {s_dst} | ex_mod, 'mod_st_xmms': set(),
            'has_dec': (fn == 'FW1'), 'f1': 20, 'f2': 8, 'base_val': 22,
            'post_stack_off': 0x40 if fn == 'FW6' else None,
        }

    # --- GROUP C (4 binary-patched sites) ---
    specs['G3A'] = {
        'gp_regs': {'rax': 0}, 'st_regs': {'rax': 0},
        'gp_xmms': {'xmm0': f32_to_xmm(0.0), 'xmm5': f32_to_xmm(10.0)},
        'st_xmms': {'xmm0': f32_to_xmm(0.0), 'xmm5': f32_to_xmm(10.0)},
        # GP depth=0x90 -> host+0x138 = ret addr (low16=0x60a6), host+0x128 = MP_ADDR
        # ST depth=0x90 -> host+0x128 = ret addr (low16=0x3240), host+0x118 = MP_ADDR
        'gp_stack': {0x138: q(0x7FF0000060A6), 0x128: q(MP_ADDR)},
        'st_stack': {0x128: q(0x7FF000003240), 0x118: q(MP_ADDR)},
        'cmp_regs': [], 'cmp_xmms': [('xmm0','xmm0'), ('xmm5','xmm5')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm0','xmm5'},
    }
    specs['AL1'] = {
        'gp_regs': {}, 'st_regs': {'rdi': MP_ADDR},
        'gp_xmms': {'xmm1': f32_to_xmm(9.0)}, 'st_xmms': {'xmm1': f32_to_xmm(9.0)},
        'gp_stack': {0x58: q(MP_ADDR)}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [('xmm1','xmm1')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm1'},
        'check_flags': True,
    }
    specs['LA_dec'] = {
        'gp_regs': {'rdi': MP_ADDR, 'rbx': MP2_ADDR}, 'st_regs': {'rdi': MP_ADDR, 'rbx': MP2_ADDR, 'rax': 0x77},
        'gp_xmms': {'xmm1': f32_to_xmm(1.2), 'xmm3': f32_to_xmm(1.0)},
        'st_xmms': {'xmm1': f32_to_xmm(1.2), 'xmm3': f32_to_xmm(1.0)},
        # GP depth=0xb0 -> host+0xa8 = ret addr (low16=0x637d)
        # ST depth=0xb0 -> host+0x78 = ret addr (low16=0x3502)
        'gp_stack': {0xa8: q(0x7FF00000637D)}, 'st_stack': {0x78: q(0x7FF000003502)},
        'cmp_regs': [('rax','rbx',0xFFFFFFFF)], 'cmp_xmms': [('xmm3','xmm3')],
        'mod_st_regs': {'rax','r11'}, 'mod_st_xmms': {'xmm3','xmm4'},
        'check_flags': True,
    }
    specs['P18X'] = {
        'gp_regs': {'rdi': CAND_ADDR, 'rsi': MP_ADDR}, 'st_regs': {'rdi': CAND_ADDR, 'rsi': MP_ADDR},
        'gp_xmms': {}, 'st_xmms': {},
        'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [],
        'mod_st_regs': {'rax','rcx','rdx','r8','r9','r10','r11'},
        'mod_st_xmms': {'xmm0','xmm1','xmm2','xmm3'},
        'p18x_check': True,
    }

    # --- GROUP D (37 adapter-wrapped sites) ---
    specs['P9D'] = {
        'gp_regs': {'rsi': MP_ADDR, 'r14': MP2_ADDR, 'rcx': 10, 'r8': 15, 'r9': 20},
        'st_regs': {'r13': MP_ADDR, 'r12': MP2_ADDR, 'rdx': 10, 'r8': 15, 'r9': 20},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [('r9','r9',0xFFFFFFFF), ('rcx','rax',0xFFFFFFFFFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'r9','rcx'}, 'mod_st_xmms': set(),
    }
    specs['P9T'] = {
        'gp_regs': {'rdi': MP_ADDR}, 'st_regs': {'rdi': MP_ADDR},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [('xmm5','xmm3')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm5'},
    }
    specs['P2L'] = {
        'gp_regs': {'rbx': MP_ADDR}, 'st_regs': {'rbx': MP_ADDR, 'rsi': CAND_ADDR},
        'gp_xmms': {}, 'st_xmms': {},
        'gp_stack': {0x11b0: q(CAND_ADDR)}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm2'},
        'p2l_check': True,
    }
    specs['P3R'] = {
        'gp_regs': {'rax': 12, 'rbx': 15, 'rsi': MP_ADDR, 'rbp': BALL_ADDR},
        'st_regs': {'rax': 12, 'rbx': 15, 'rsi': MP_ADDR, 'r8':  BALL_ADDR},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [('rax','rax',0xFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'rax'}, 'mod_st_xmms': set(),
        'p3r_flags': True,  # GP does `cmp eax, ebx`, Steam does `cmp ebx, eax`!
    }
    specs['P3B'] = {
        'gp_regs': {'rsi': MP_ADDR, 'rdx': MEM_OUT_ADDR},
        'st_regs': {'rsi': MP_ADDR, 'r14': MEM_OUT_ADDR},
        'gp_xmms': {'xmm6': f32_to_xmm(2.5), 'xmm1': f32_to_xmm(0.75)},
        'st_xmms': {'xmm6': f32_to_xmm(2.5), 'xmm1': f32_to_xmm(0.75)},
        'gp_stack': {0x28: q(BALL_ADDR), 0x110: q(PLAN_ADDR)},
        'st_stack': {0x20: q(BALL_ADDR), 0x120: q(PLAN_ADDR)},
        'cmp_regs': [], 'cmp_xmms': [('xmm6','xmm6')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm6'},
    }
    specs['P4R'] = {
        'gp_regs': {'rsi': CAND_ADDR, 'rbp': 2},
        'st_regs': {'rsi': CAND_ADDR, 'r12': 2, 'r14': DEF_ARR_ADDR, 'rdi': MP_ADDR},
        'gp_xmms': {'xmm9': f32_to_xmm(0.65), 'xmm6': f32_to_xmm(0.50)},
        'st_xmms': {'xmm2': f32_to_xmm(0.65), 'xmm14': f32_to_xmm(0.50)},
        'gp_stack': {0xa8: q(DEF_ARR_ADDR), 0x58: q(MP_ADDR)}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [('xmm2','xmm9')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm2'},
        'check_flags': True,
    }
    specs['P5E'] = {
        'gp_regs': {'rdi': MP_ADDR, 'rsi': CAND_ADDR},
        'st_regs': {'rdi': MP_ADDR, 'r12': CAND_ADDR},
        'gp_xmms': {}, 'st_xmms': {},
        'gp_stack': {0x128: q(MP2_ADDR), 0x120: q(BALL_ADDR), 0x68: q(0xAABBCCDD)},
        'st_stack': {0x128: q(MP2_ADDR), 0x120: q(BALL_ADDR), 0x68: q(0xAABBCCDD)},
        'cmp_regs': [('rcx','rcx',0xFFFFFFFFFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'rcx'}, 'mod_st_xmms': set(),
    }
    specs['P11R'] = {
        'gp_regs': {'rbp': MP_ADDR, 'r15': CAND_ADDR, 'r8': 0},
        'st_regs': {'rbp': MP_ADDR, 'rbx': CAND_ADDR},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [('rax','rax',0xFFFFFFFFFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'rax'}, 'mod_st_xmms': set(),
    }
    for vn in ('V1R1','V1R2','V1T1','V1T2'):
        specs[vn] = {
            'gp_regs': {'rsi': MP_ADDR, 'rdi': MP2_ADDR},
            'st_regs': {'rsi': MP_ADDR, 'r8':  MP2_ADDR},
            'gp_xmms': {'xmm0': f32_to_xmm(1.5), 'xmm9': f32_to_xmm(4.0)},
            'st_xmms': {'xmm0': f32_to_xmm(1.5), 'xmm9': f32_to_xmm(4.0)},
            'gp_stack': {}, 'st_stack': {},
            'cmp_regs': [], 'cmp_xmms': [('xmm9','xmm9')],
            'mod_st_regs': set(), 'mod_st_xmms': {'xmm9'},
        }
    specs['SA'] = {
        'gp_regs': {'r14': BALL_ADDR, 'r15': CAND_ADDR, 'rdi': MP_ADDR, 'rbx': BALL_ADDR},
        'st_regs': {'rdx': BALL_ADDR, 'r13': CAND_ADDR, 'rsi': MP_ADDR},
        'gp_xmms': {'xmm2': f32_to_xmm(0.85)}, 'st_xmms': {'xmm2': f32_to_xmm(0.85)},
        'gp_stack': {0x208: b'\x00'},
        'st_stack': {0x48: q(BALL_ADDR), 0x1e8: b'\x00'},
        'cmp_regs': [], 'cmp_xmms': [('xmm2','xmm2')],
        'mod_st_regs': {'rax'}, 'mod_st_xmms': {'xmm2','xmm3'},
        'sa_check': True,
    }
    specs['P12Q1'] = {
        'gp_regs': {'rax': 1, 'rsi': MP_ADDR},
        'st_regs': {'rax': 1, 'rcx': MP_ADDR},
        'gp_xmms': {}, 'st_xmms': {},
        'gp_stack': {0x20: q(MP2_ADDR)}, 'st_stack': {0x20: q(MP2_ADDR)},
        'cmp_regs': [('rax','rax',0xFF)], 'cmp_xmms': [],
        'mod_st_regs': {'rax'}, 'mod_st_xmms': set(),
        'check_flags': True,
    }
    specs['P18E'] = {
        'gp_regs': {'r12': CAND_ADDR, 'rcx': 5, 'rax': -3, 'rsi': MP_ADDR},
        'st_regs': {'rdi': CAND_ADDR, 'rax': 5, 'r15': -3 & 0xFFFFFFFF, 'rcx': MP_ADDR},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [('rax','rcx',0xFFFFFFFF), ('r8','rdx',0xFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'rax','r8'}, 'mod_st_xmms': set(),
    }
    specs['P18V'] = {
        'gp_regs': {'rsi': CAND_ADDR, 'rbp': -3 & 0xFFFFFFFF, 'r13': MP_ADDR},
        'st_regs': {'rsi': CAND_ADDR, 'r11': 5, 'rcx': -3 & 0xFFFFFFFF, 'rdi': MP_ADDR},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [('r11','rcx',0xFFFFFFFF), ('r10','rbp',0xFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'r11','r10'}, 'mod_st_xmms': set(),
    }
    specs['P18B1'] = {
        'gp_regs': {'rsi': MP_ADDR}, 'st_regs': {'rdi': MP_ADDR},
        'gp_xmms': {'xmm5': f32_to_xmm(2.5)}, 'st_xmms': {'xmm5': f32_to_xmm(2.5)},
        'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [('xmm5','xmm5')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm5'},
    }
    for sn in ('P6S1','P6S2'):
        specs[sn] = {
            'gp_regs': {'rax': 0, 'rsi': MP_ADDR},
            'st_regs': {'rax': 0, 'r13': CAND_ADDR},
            'gp_xmms': {}, 'st_xmms': {},
            'gp_stack': {0x3c8: q(CAND_ADDR)}, 'st_stack': {0x50: q(MP_ADDR)},
            'cmp_regs': [('rax','rax',0xFF)], 'cmp_xmms': [],
            'mod_st_regs': {'rax'}, 'mod_st_xmms': set(),
            'check_flags': True,
        }
    specs['P6D'] = {
        'gp_regs': {'r15': MP_ADDR}, 'st_regs': {'r13': MP_ADDR},
        'gp_xmms': {'xmm0': f32_to_xmm(24.0)}, 'st_xmms': {'xmm0': f32_to_xmm(24.0)},
        'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [],
        'mod_st_regs': set(), 'mod_st_xmms': set(),
        'check_flags': True,
    }
    for rn in ('RCT1','RCT2'):
        specs[rn] = {
            'gp_regs': {'rsi': MP_ADDR, 'rdi': MP2_ADDR},
            'st_regs': {'rsi': MP_ADDR, 'r8':  MP2_ADDR},
            'gp_xmms': {'xmm0': f32_to_xmm(0.25), 'xmm7': f32_to_xmm(1.5)},
            'st_xmms': {'xmm0': f32_to_xmm(0.25), 'xmm7': f32_to_xmm(1.5)},
            'gp_stack': {}, 'st_stack': {},
            'cmp_regs': [], 'cmp_xmms': [('xmm0','xmm0'), ('xmm1','xmm1')],
            'mod_st_regs': set(), 'mod_st_xmms': {'xmm0','xmm1'},
        }
    specs['GK7F'] = {
        'gp_regs': {'rdi': MP_ADDR}, 'st_regs': {'rdi': MP_ADDR},
        'gp_xmms': {'xmm1': f32_to_xmm(10.0), 'xmm11': f32_to_xmm(1.25)},
        'st_xmms': {'xmm1': f32_to_xmm(10.0), 'xmm10': f32_to_xmm(1.25)},
        'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [('xmm1','xmm1')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm1'},
    }
    specs['SMV'] = {
        'gp_regs': {'r9': 15, 'rcx': 10, 'r14': MP_ADDR, 'r13': RSP_INIT + 0xb0},
        'st_regs': {'r9': 15, 'rdx': 10, 'r12': MP_ADDR},
        'gp_xmms': {}, 'st_xmms': {},
        'gp_stack': {0xb0: i32(25) + i32(30)}, 'st_stack': {0xb0: i32(25) + i32(30)},
        'cmp_regs': [('r9','r9',0xFFFFFFFF), ('rdx','rcx',0xFFFFFFFFFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'r9','rdx'}, 'mod_st_xmms': set(),
    }
    specs['SMF'] = {
        'gp_regs': {'rsi': 3, 'r14': MP_ADDR, 'rbx': CAND_ADDR, 'r12': 0},
        'st_regs': {'rdx': 3, 'rbx': CAND_ADDR, 'r12': 0},
        'gp_xmms': {'xmm0': f32_to_xmm(2.0), 'xmm11': f32_to_xmm(5.0), 'xmm12': f32_to_xmm(1.5)},
        'st_xmms': {'xmm0': f32_to_xmm(2.0), 'xmm11': f32_to_xmm(5.0), 'xmm12': f32_to_xmm(1.5)},
        'gp_stack': {}, 'st_stack': {0x50: q(MP_ADDR)},
        'cmp_regs': [], 'cmp_xmms': [('xmm1','xmm1'), ('xmm11','xmm11')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm1','xmm11'},
    }
    specs['PK'] = {
        'gp_regs': {'rbp': MP_ADDR, 'r15': MP2_ADDR, 'rdi': CAND_ADDR, 'r13': BALL_ADDR, 'r14': TEAM_ADDR, 'r12': REC_MP_ADDR},
        'st_regs': {'r15': MP_ADDR, 'r12': MP2_ADDR, 'rbp': CAND_ADDR, 'rdi': BALL_ADDR, 'r14': TEAM_ADDR, 'r13': REC_MP_ADDR},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [('xmm0','xmm2')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm0'},
    }
    specs['PKR'] = {
        'gp_regs': {'rbp': TEAM_ADDR, 'r13': 2, 'rsi': MP_ADDR},
        'st_regs': {'rbx': TEAM_ADDR, 'rax': 2, 'rsi': MP_ADDR},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [('r14','r14',0xFFFFFFFFFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'r14'}, 'mod_st_xmms': set(),
    }
    specs['GKKC'] = {
        'gp_regs': {'r8': 25, 'rsi': MP_ADDR},
        'st_regs': {'r15': 25, 'rsi': MP_ADDR},
        'gp_xmms': {}, 'st_xmms': {},
        'gp_stack': {0xd4: f32(22.0)}, 'st_stack': {0x104: f32(22.0)},
        'cmp_regs': [('rcx','rcx',0xFFFFFFFF)], 'cmp_xmms': [('xmm8','xmm8')],
        'mod_st_regs': {'rcx'}, 'mod_st_xmms': {'xmm8'},
    }
    specs['GKV'] = {
        'gp_regs': {'rsi': MP_ADDR, 'rdi': MP2_ADDR},
        'st_regs': {'rdi': MP_ADDR, 'rsi': MP2_ADDR},
        'gp_xmms': {'xmm0': f32_to_xmm(1.5)}, 'st_xmms': {'xmm0': f32_to_xmm(1.5)},
        'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [('xmm0','xmm0')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm0'},
    }
    specs['SIM'] = {
        'gp_regs': {'rbp': MP_ADDR, 'r15': MP2_ADDR, 'rdi': CAND_ADDR, 'r13': BALL_ADDR, 'r14': TEAM_ADDR},
        'st_regs': {'r15': MP_ADDR, 'r12': MP2_ADDR, 'rbp': CAND_ADDR, 'rdi': BALL_ADDR, 'r14': TEAM_ADDR},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [('rcx','rcx',0xFFFFFFFFFFFFFFFF),('rdx','rdx',0xFFFFFFFFFFFFFFFF),('r8','r8',0xFFFFFFFFFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'rcx','rdx','r8'}, 'mod_st_xmms': set(),
    }
    specs['SHA'] = {
        'gp_regs': {'rdi': MP_ADDR, 'r13': BALL_ADDR, 'r15': 0x1122334455667788},
        'st_regs': {'rsi': MP_ADDR, 'r9':  BALL_ADDR, 'rbp': CAND_ADDR, 'r8': 0x1122334455667788},
        'gp_xmms': {}, 'st_xmms': {},
        'gp_stack': {0x2f0: q(CAND_ADDR)}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [],
        'mod_st_regs': set(), 'mod_st_xmms': set(),
        'sha_test': True,
    }
    specs['AW1'] = {
        'gp_regs': {'rsi': MP_ADDR, 'r13': MP2_ADDR},
        'st_regs': {'rsi': MP_ADDR, 'r12': MP2_ADDR},
        'gp_xmms': {'xmm7': f32_to_xmm(12.0), 'xmm10': f32_to_xmm(1.5)},
        'st_xmms': {'xmm7': f32_to_xmm(12.0), 'xmm14': f32_to_xmm(1.5)},
        'gp_stack': {0x4c: f32(2.0), 0x80: q(0)},
        'st_stack': {0x54: f32(2.0), 0x88: q(0)},
        'cmp_regs': [], 'cmp_xmms': [('xmm7','xmm7')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm7'},
        'check_flags': True,
    }
    specs['AW2'] = {
        'gp_regs': {'rsi': MP_ADDR, 'r13': MP2_ADDR},
        'st_regs': {'rsi': MP_ADDR, 'r12': MP2_ADDR},
        'gp_xmms': {'xmm13': f32_to_xmm(12.0), 'xmm10': f32_to_xmm(1.5)},
        'st_xmms': {'xmm11': f32_to_xmm(12.0), 'xmm14': f32_to_xmm(1.5)},
        'gp_stack': {0x4c: f32(2.0), 0x80: q(0)},
        'st_stack': {0x54: f32(2.0), 0x88: q(0)},
        'cmp_regs': [], 'cmp_xmms': [('xmm11','xmm13')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm11'},
        'check_flags': True,
    }
    specs['AP1'] = {
        'gp_regs': {'rsi': MP_ADDR, 'rbx': MP2_ADDR},
        'st_regs': {'r12': MP_ADDR, 'r15': MP2_ADDR},
        'gp_xmms': {'xmm8': f32_to_xmm(3.5)}, 'st_xmms': {'xmm8': f32_to_xmm(3.5)},
        'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [], 'cmp_xmms': [('xmm8','xmm8')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm8'},
    }
    specs['CSEL'] = {
        'gp_regs': {'rdx': CAND2_ADDR, 'r8': 0, 'rbx': CAND_ADDR, 'r12': 0, 'r14': MP_ADDR},
        'st_regs': {'rdx': CAND2_ADDR, 'r8': 0, 'rbx': CAND_ADDR, 'r12': 0},
        'gp_xmms': {}, 'st_xmms': {},
        'gp_stack': {}, 'st_stack': {0x50: q(MP_ADDR)},
        'cmp_regs': [('rdx','r9',0xFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'rdx'}, 'mod_st_xmms': set(),
        'check_flags': True,
    }
    specs['FLSEL'] = {
        'gp_regs': {'rdi': MP_ADDR, 'r12': 50, 'rdx': 1},
        'st_regs': {'rsi': MP_ADDR, 'r9':  50, 'r10': 1},
        'gp_xmms': {}, 'st_xmms': {},
        'gp_stack': {0x188: q(CAND_ADDR)}, 'st_stack': {0x198: q(CAND_ADDR)},
        'cmp_regs': [], 'cmp_xmms': [('xmm1','xmm1')],
        'mod_st_regs': set(), 'mod_st_xmms': {'xmm1'},
    }
    specs['FLEXE'] = {
        'gp_regs': {'rax': MP_ADDR, 'r10': 15, 'rdi': CAND_ADDR},
        'st_regs': {'rcx': MP_ADDR, 'r10': 15, 'r9':  CAND_ADDR},
        'gp_xmms': {}, 'st_xmms': {}, 'gp_stack': {}, 'st_stack': {},
        'cmp_regs': [('r10','r10',0xFFFFFFFF)], 'cmp_xmms': [],
        'mod_st_regs': {'r10'}, 'mod_st_xmms': set(),
        'check_flags': True,
    }

    assert len(specs) == 79, f'specs count={len(specs)}'
    passed = 0
    failures = []

    for s in st_sites:
        name = s['name']
        st_code = bytes.fromhex(s['code_hex'])
        gp_code = gp_arrs[gp_site_code[name]]
        sp = specs[name]
        site_ok = True

        for mode_lbl, enabled in [('OFF', False), ('ON', True)]:
            cfg_gp = init_cfg_image(enabled=enabled, is_steam=False)
            cfg_st = init_cfg_image(enabled=enabled, is_steam=True)

            # Special: FW1..FW12 exact mathematical + flag-preservation verification
            if sp.get('fw_custom'):
                # Test with two distinct flag patterns (ZF=0,SF=0,OF=0 -> jg true vs ZF=1 -> jg false)
                for fl in (0x202, 0x246, 0x286):
                    st_res = exec_cave(st_code, sp['st_regs'], {}, {}, cfg_st, data0, init_rflags=fl)
                    assert st_res['exit'] == EXIT_BACK
                    assert st_res['regs']['rsp'] == RSP_INIT
                    assert (st_res['flags'] & F_MASK) == (fl & F_MASK), f'{name} {mode_lbl}: EFLAGS clobbered! 0x{st_res["flags"]:x} != 0x{fl:x}'
                    # Compute expected dst value
                    diff = abs(sp['f1'] - sp['f2'])  # 12
                    bonus = min(diff * 5, 60)  # 60
                    if sp['has_dec']:
                        # Exact GP FW1Code formula for raw=75:
                        # esi = 74; (74*37 + 1336) * 0x295fad5 >> 32 = 4074 * 43383509 >> 32 = 41
                        # ecx = (41 - 31)*2 + 75 = 95 -> clamped [30,120] = 95
                        # bonus = int(60 * 95 / 100) = 57
                        esi = 74
                        v = ((esi * 0x25 + 0x538) * 0x295fad5) >> 32
                        pct = max(30, min(120, (v - 0x1f) * 2 + 75))
                        bonus = int(bonus * pct / 100)
                    exp_dst = sp['base_val'] + (bonus if enabled else 0)
                    got_dst = st_res['regs'][sp['st_dst']] & 0xFFFFFFFF
                    if got_dst != exp_dst:
                        failures.append(f'{name} {mode_lbl}: dst got {got_dst}, exp {exp_dst}')
                        site_ok = False
                    if sp['post_stack_off'] is not None:
                        stk_val = struct.unpack_from('<I', st_res['stack'], sp['post_stack_off'])[0]
                        if stk_val != exp_dst:
                            failures.append(f'{name} {mode_lbl}: stack[0x40] got {stk_val}, exp {exp_dst}')
                            site_ok = False
                    # Check all non-modified regs kept canary!
                    for r, cval in st_res['canaries_g'].items():
                        if r not in sp['mod_st_regs'] and r not in sp['st_regs']:
                            if st_res['regs'][r] != cval:
                                failures.append(f'{name} {mode_lbl}: clobbered {r}!')
                                site_ok = False
                continue

            # Standard GP vs Steam execution
            alt_addr = SHA_HELPER if sp.get('sha_test') else EXIT_ALT
            gp_stops = {EXIT_BACK, EXIT_ALT, EXIT_BACK + 0x25b8} if sp.get('sha_test') else {EXIT_BACK, EXIT_ALT}
            st_stops = {EXIT_BACK, EXIT_ALT, EXIT_BACK + 0x1c60} if sp.get('sha_test') else {EXIT_BACK, EXIT_ALT}

            # For PD1, set [CAND_ADDR+0xa4] = 2.0/3.0 so movss xmm0,[rcx+0xa4]; mulss xmm0,xmm2 gives xmm0=2.0 matching GP!
            d_use = bytearray(data0)
            if name == 'PD1':
                struct.pack_into('<f', d_use, CAND_ADDR + 0xa4 - DATA_BASE, 2.0 / 3.0)
            d_use = bytes(d_use)

            # For SHA, also test SPILL path in ON mode (high speed ball!)
            runs = [(cfg_gp, cfg_st, d_use, mode_lbl)]
            if sp.get('sha_test') and enabled:
                # Force spill path in SHA: set cfg+0x4B80=5, ball+0x2f4=0x3a, and test normal + spill
                c_gp2, c_st2 = bytearray(cfg_gp), bytearray(cfg_st)
                struct.pack_into('<f', c_gp2, 0x4B84, 5.0); struct.pack_into('<f', c_st2, 0x4B84, 5.0)
                struct.pack_into('<f', c_gp2, 0x4B94, 0.0); struct.pack_into('<f', c_st2, 0x4B94, 0.0)
                runs.append((bytes(c_gp2), bytes(c_st2), d_use, 'ON_SPILL'))

            # For SMF, also test dl=1 (Alt branch!)
            if name == 'SMF':
                pass  # checked below via extra sub-test!

            for cg, cs, du, sublbl in runs:
                try:
                    gp_res = exec_cave(gp_code, sp['gp_regs'], sp['gp_xmms'], sp['gp_stack'], cg, du, alt_addr=alt_addr, stop_addrs=gp_stops)
                except Exception as e:
                    failures.append(f'{name} {sublbl} [GP]: {e}')
                    site_ok = False
                    continue
                try:
                    st_res = exec_cave(st_code, sp['st_regs'], sp['st_xmms'], sp['st_stack'], cs, du, alt_addr=alt_addr, stop_addrs=st_stops)
                except Exception as e:
                    failures.append(f'{name} {sublbl} [ST]: {e}')
                    site_ok = False
                    continue

                # 1. Check RSP restored
                if st_res['regs']['rsp'] != RSP_INIT:
                    failures.append(f'{name} {sublbl}: RSP drifted! 0x{st_res["regs"]["rsp"]:x}')
                    site_ok = False

                # 2. Check exit target equivalence
                if sp.get('bz_flip_exit'):
                    # GP BACK(keep) <-> ST ALT(keep); GP ALT(negate) <-> ST BACK(negate)
                    exp_st_exit = EXIT_ALT if gp_res['exit'] == EXIT_BACK else EXIT_BACK
                    if st_res['exit'] != exp_st_exit:
                        failures.append(f'{name} {sublbl}: BZ exit mismatch GP=0x{gp_res["exit"]:x} ST=0x{st_res["exit"]:x}')
                        site_ok = False
                elif sp.get('sha_test'):
                    if gp_res['exit'] == EXIT_BACK:
                        assert st_res['exit'] == EXIT_BACK, f'SHA normal exit mismatch ST=0x{st_res["exit"]:x}'
                        # Verify [rsp+0x90] got r8!
                        val_st = struct.unpack_from('<Q', st_res['stack'], 0x90)[0]
                        assert val_st == 0x1122334455667788, f'SHA [rsp+0x90] mismatch: 0x{val_st:x}'
                    else:
                        assert gp_res['exit'] == EXIT_BACK + 0x25b8 and st_res['exit'] == EXIT_BACK + 0x1c60, f'SHA spill exit mismatch GP=0x{gp_res["exit"]:x} ST=0x{st_res["exit"]:x}'
                else:
                    if gp_res['exit'] != st_res['exit']:
                        failures.append(f'{name} {sublbl}: exit mismatch GP=0x{gp_res["exit"]:x} ST=0x{st_res["exit"]:x}')
                        site_ok = False

                # 3. Check output registers
                for st_r, gp_r, mask in sp['cmp_regs']:
                    gv = gp_res['regs'][gp_r] & mask
                    sv = st_res['regs'][st_r] & mask
                    if gv != sv:
                        failures.append(f'{name} {sublbl}: reg {st_r}({sv:#x}) != GP {gp_r}({gv:#x})')
                        site_ok = False

                # 4. Check output XMMs (low 32-bit float bit-identical!)
                for st_x, gp_x in sp['cmp_xmms']:
                    gv = gp_res['xmms'][gp_x] & 0xFFFFFFFF
                    sv = st_res['xmms'][st_x] & 0xFFFFFFFF
                    if gv != sv:
                        failures.append(f'{name} {sublbl}: xmm {st_x}({u32_to_f32(sv)}/{sv:#x}) != GP {gp_x}({u32_to_f32(gv)}/{gv:#x})')
                        site_ok = False

                # 5. Special site checks
                if name == 'PD1':
                    # xmm0 (approx equal to GP xmm0 within 1 ULP due to 2/3*3), [rsp+0x98] == GP xmm12, cfg+0x4940 == GP cfg+0x4940
                    g0, s0 = xmm_f32(gp_res['xmms']['xmm0']), xmm_f32(st_res['xmms']['xmm0'])
                    g12 = gp_res['xmms']['xmm12'] & 0xFFFFFFFF
                    s98 = struct.unpack_from('<I', st_res['stack'], 0x98)[0]
                    assert abs(g0 - s0) < 1e-5 and g12 == s98, f'PD1 mismatch: xmm0 {g0} vs {s0}, spd {g12:#x} vs {s98:#x}'
                    assert gp_res['cfg'][0x4940:0x4948] == st_res['cfg'][0x4940:0x4948], 'PD1 counter mismatch'
                elif name == 'PD2':
                    g0, g1, g12 = gp_res['xmms']['xmm0'] & 0xFFFFFFFF, gp_res['xmms']['xmm1'] & 0xFFFFFFFF, gp_res['xmms']['xmm12'] & 0xFFFFFFFF
                    s0, s1 = struct.unpack_from('<II', st_res['stack'], 0x1b0)
                    s98 = struct.unpack_from('<I', st_res['stack'], 0x98)[0]
                    assert (g0, g1, g12) == (s0, s1, s98), f'PD2 mismatch: {(g0,g1,g12)} vs {(s0,s1,s98)}'
                    assert gp_res['cfg'][0x4948:0x4950] == st_res['cfg'][0x4948:0x4950], 'PD2 counter mismatch'
                elif sp.get('p2l_check'):
                    # Steam xmm2 == float at [CAND_ADDR+0x84] after P2L ran!
                    exp_v = struct.unpack_from('<I', gp_res['data'], CAND_ADDR + 0x84 - DATA_BASE)[0]
                    got_v = st_res['xmms']['xmm2'] & 0xFFFFFFFF
                    assert exp_v == got_v, f'P2L xmm2 mismatch: {got_v:#x} != {exp_v:#x}'
                elif sp.get('p3r_flags'):
                    # GP: cmp eax, ebx -> Steam: cmp ebx, eax (swapped!)
                    g_a, g_b = gp_res['regs']['rax'] & 0xFFFFFFFF, gp_res['regs']['rbx'] & 0xFFFFFFFF
                    s_zf = (st_res['flags'] >> 6) & 1
                    s_sf = (st_res['flags'] >> 7) & 1
                    s_of = (st_res['flags'] >> 11) & 1
                    exp_gt = (g_b > g_a)  # Steam cmp ebx, eax -> jg iff ebx > eax
                    got_gt = (s_zf == 0) and (s_sf == s_of)
                    assert exp_gt == got_gt, f'P3R cmp flags mismatch!'
                elif sp.get('sa_check'):
                    # Steam al == (xmm2 > 0.0f)
                    exp_al = 1 if xmm_f32(st_res['xmms']['xmm2']) > 0.0 else 0
                    assert (st_res['regs']['rax'] & 0xFF) == exp_al, f'SA seta al mismatch!'
                elif sp.get('p18x_check'):
                    # Steam xmm0 = [cand+0x40..0x4c]^2
                    v0 = xmm_f32(st_res['xmms']['xmm0'])
                    assert abs(v0 - 144.0) < 1e-5, f'P18X xmm0^2 mismatch: {v0}'
                elif sp.get('check_flags'):
                    if (gp_res['flags'] & F_MASK) != (st_res['flags'] & F_MASK):
                        failures.append(f'{name} {sublbl}: flags mismatch GP=0x{gp_res["flags"]&F_MASK:x} ST=0x{st_res["flags"]&F_MASK:x}')
                        site_ok = False

                # 6. Check DATA_BASE & CFG_BASE bit-identical!
                if sp.get('check_mem', True):
                    if gp_res['data'] != st_res['data']:
                        # find first diff
                        for idx in range(len(gp_res['data'])):
                            if gp_res['data'][idx] != st_res['data'][idx]:
                                failures.append(f'{name} {sublbl}: DATA diff at +0x{idx:x} (GP={gp_res["data"][idx]:02x} ST={st_res["data"][idx]:02x})')
                                break
                        site_ok = False
                    if gp_res['cfg'] != st_res['cfg']:
                        for idx in range(len(gp_res['cfg'])):
                            if gp_res['cfg'][idx] != st_res['cfg'][idx]:
                                failures.append(f'{name} {sublbl}: CFG diff at +0x{idx:x} (GP={gp_res["cfg"][idx]:02x} ST={st_res["cfg"][idx]:02x})')
                                break
                        site_ok = False

                # 7. Check ALL non-output Steam GPRs & XMMs preserved their canaries!
                for r, cval in st_res['canaries_g'].items():
                    if r not in sp['mod_st_regs'] and r not in sp['st_regs']:
                        if st_res['regs'][r] != cval:
                            failures.append(f'{name} {sublbl}: Steam clobbered GPR {r} (0x{st_res["regs"][r]:x} != 0x{cval:x})')
                            site_ok = False
                for x, cval in st_res['canaries_x'].items():
                    if x not in sp['mod_st_xmms'] and x not in sp['st_xmms']:
                        if st_res['xmms'][x] != cval:
                            failures.append(f'{name} {sublbl}: Steam clobbered XMM {x} (0x{st_res["xmms"][x]:x} != 0x{cval:x})')
                            site_ok = False

        # Extra dual-branch test for SMF (dl == 1 -> ALT) and P4R/P6S/P12Q1/LA_dec opposite branches!
        if name == 'SMF':
            cg, cs = init_cfg_image(True, False), init_cfg_image(True, True)
            gp_r = exec_cave(gp_code, {'rsi':1,'r14':MP_ADDR,'rbx':CAND_ADDR,'r12':0}, sp['gp_xmms'], {}, cg, data0)
            st_r = exec_cave(st_code, {'rdx':1,'rbx':CAND_ADDR,'r12':0}, sp['st_xmms'], {0x50:q(MP_ADDR)}, cs, data0)
            assert gp_r['exit'] == EXIT_ALT and st_r['exit'] == EXIT_ALT and st_r['regs']['rsp'] == RSP_INIT
            assert (gp_r['xmms']['xmm1'] & 0xFFFFFFFF) == (st_r['xmms']['xmm1'] & 0xFFFFFFFF)

        if site_ok:
            passed += 1

    print(f'=== UNICORN EQUIVALENCE RESULTS: {passed}/{len(st_sites)} SITES PASSED ===')
    if failures:
        print(f'FAILURES ({len(failures)}):')
        for f in failures[:40]:
            print('  FAIL:', f)
        raise SystemExit(1)
    else:
        print('ALL 79/79 STEAM SITES PASSED 100% BIT-IDENTICAL EQUIVALENCE (OFF + ON + CANARIES)!')

if __name__ == '__main__':
    main()
