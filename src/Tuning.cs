using System.Collections.Generic;

namespace FM27Meta
{
    /// 1203 Tuning: the original engine (every PatchKit Default = off) plus the pieces listed below. Key format: patch.bits = enable bits, patch.i.<hex> = int at cfg offset, patch.f.<hex> = float at cfg offset.
    internal static class Tuning
    {
        // ---- Base meta (always applied unless the master setting is off) ----
        public static readonly (string, double)[] BaseMeta =
        {
            // pass / first touch group: P2L (0x4) P3R (0x8) P3B (0x10) P3T (0x20) P5E (0x100, its own block 0x1000 stays off) P6D (0x800); P4R (0x200) and P6S (0x400) off. 0x93C = 2364
            ("patch.bits", 2364), ("patch.f.128", 0.0184), ("patch.f.138", 0),
            // anchors (neutral attribute): pass 0x258 = 38.0 (screen 12, raw 60, P = 38; 12-04, was 27.0 = screen 5) (engine cache formula floor((floor(0.6*raw)+40+1)/2) at raw 5*5-2 = 23), first touch 0x154 = 24.47 (measured cache 0.3112*raw + 16.69 at raw 25)
            ("patch.f.258", 38.0), ("patch.f.154", 24.47),
            // goalkeeper side volley + quick distribution; penalty kicks
            ("patch.i.4B00", 1.0), ("patch.i.9520", 1), ("patch.i.9C00", 1),
            // cross kick technique (P18)
            ("patch.i.2040", 262592), ("patch.i.2044", 0), ("patch.f.2058", 0), ("patch.f.205C", 1), ("patch.f.2088", 0.8),
            ("patch.i.20D0", 0), ("patch.i.2060", 45), ("patch.f.20D4", 1000000000), ("patch.f.20D8", 1000000000),
            ("patch.i.20E0", 0), ("patch.i.20E4", 0),
            // flair + XPH cross physics: B800 27 = S2 S3 S4 S5; outside-foot cross range DF00, outside-foot pass/shot threshold DF04 back to the engine 25, spin cap B804 (28 = 9.9 rev/s)
            ("patch.i.B800", 27), ("patch.i.DF00", 60), ("patch.i.DF04", 25), ("patch.i.B804", 28),
            ("patch.f.BAB4", 0.2), ("patch.f.BAB8", 0.22857143), ("patch.f.BABC", 0.25714287), ("patch.f.BAC0", 0.2857143), ("patch.f.BAC4", 0.31428573), ("patch.f.BAC8", 0.34285715),
            ("patch.f.BACC", 0.37142858), ("patch.f.BAD0", 0.4), ("patch.f.206C", 20.0), ("patch.f.B82C", 18.0), ("patch.f.B8D4", 0.0), ("patch.f.B8D8", 0.0),
            ("patch.f.B8DC", 0.02), ("patch.f.B8E0", 0.0372), ("patch.f.B8E4", 0.0888), ("patch.f.B8E8", 0.1748), ("patch.f.B8EC", 0.2952), ("patch.f.B8F0", 0.45),
            ("patch.i.B934", 59), ("patch.i.B938", 59), ("patch.i.B93C", 59), ("patch.i.B940", 59), ("patch.i.B944", 59), ("patch.i.B948", 59),
            ("patch.i.B94C", 59), ("patch.i.B950", 59), ("patch.f.B994", 25.0), ("patch.f.B998", 25.0), ("patch.f.B99C", 25.0), ("patch.f.B9A0", 25.0),
            ("patch.f.B9A4", 25.0), ("patch.f.B9A8", 25.0), ("patch.f.B9AC", 25.0), ("patch.f.B9B0", 25.0), ("patch.f.BA54", 1.0), ("patch.f.BA58", 1.0),
            ("patch.f.BA5C", 1.0), ("patch.f.BA60", 1.0), ("patch.f.BA64", 1.0), ("patch.f.BA68", 1.0), ("patch.f.BA6C", 1.0), ("patch.f.BA70", 1.0),
            ("patch.f.BA80", 0.2), ("patch.f.BA84", 0.2), ("patch.f.BA88", 0.2), ("patch.f.BA8C", 0.2), ("patch.f.BA90", 0.2), ("patch.f.BA94", 0.2),
            ("patch.f.BA98", 0.2), ("patch.f.BA9C", 0.2), ("patch.f.BAA0", 0.2), ("patch.f.BAA4", 0.2), ("patch.f.BAA8", 0.2), ("patch.f.BAAC", 0.2),
            ("patch.f.BAB0", 0.2), ("patch.f.BB74", 1.0), ("patch.f.BB78", 1.0), ("patch.f.BB7C", 1.03), ("patch.f.BB80", 1.074), ("patch.f.BB84", 1.118),
            ("patch.f.BB88", 1.162), ("patch.f.BB8C", 1.206), ("patch.f.BB90", 1.25),
            ("patch.i.BBA0", 7),
            // shooting accuracy + corner aim
            ("patch.i.4B40", 1), ("patch.f.4B48", 1.0), ("patch.i.4B78", 1), ("patch.i.9100", 1), ("patch.f.912C", 1), ("patch.f.9130", 2.9),
            // SIM gain (FA04, read by the SIM site) and corner aim spread (FA40): the shot-height-symmetry cells FA00 / FA08 were removed in r2 together with their site
            ("patch.f.FA04", 1.0),
            ("patch.i.FA40", 0.0), ("patch.f.FA44", 2.9), ("patch.f.FA48", 1.0), ("patch.f.FA4C", 0.5), ("patch.i.FA50", 0.0), ("patch.f.FA54", 3.0),
            // long-shot blocker cone (LSA)
            ("patch.i.A200", 0), ("patch.f.A220", 0.7), ("patch.f.A244", 16.5), ("patch.f.E200", 0.3), ("patch.f.E204", 20), ("patch.f.E208", 15),
            // FB box-only: bit 0x10 of 4AE4 = the correction (SA, SIM, FA40 spread, fusion included) is full strength inside the rectangle box (16.5 m deep, +-20.16 m) and ramps to 0 over 1.5 m outside; old shot-distance ramp when the bit is clear. Was: shot-distance ramp on the shooting accuracy / corner aim / spread correction (SADIST+SIMDIST: all three bits, D0 16.5 m, D1 25 m, K_FAR 0) from lab arm a; LSA stays off via 0xA200 above
            ("patch.i.4AE4", 23),
            ("patch.f.4AE8", 16.5),
            ("patch.f.4AEC", 25.0),
            ("patch.f.4AF0", 0.0),
            ("patch.f.4AF8", 20.16),
            ("patch.f.4AFC", 1.5),
            // FB finishing slope / zero points / corner aim T0 (tilt_cells.json): attribute gains and zero points of SA / SIM
            ("patch.f.4B44", 0.5), ("patch.f.9124", 0.6), ("patch.f.9128", 0.5), ("patch.f.4B50", 37.2), ("patch.f.4B58", 39.8), ("patch.f.9108", 37.2), ("patch.f.9110", 39.8),
            // strong-foot window (FOOTWIN)
            ("patch.i.7F50", 1), ("patch.i.7F54", 5), ("patch.i.7F58", 60),
            // weak-foot avoidance (FLSEL)
            ("patch.i.F400", 1.0), ("patch.f.F404", 1.9), ("patch.f.F420", 0.05), ("patch.f.F418", 0.5), ("patch.f.F42C", 0.0), ("patch.f.F430", 0.02), ("patch.i.F434", 1.0), ("patch.f.F500", 0.0),
            ("patch.f.F504", 0.0), ("patch.f.F508", 0.0), ("patch.f.F50C", 0.0), ("patch.f.F510", 0.1435872943746294), ("patch.f.F514", 0.23325824788420188), ("patch.f.F518", 0.30981389406680654),
            ("patch.f.F51C", 0.37892914162759955), ("patch.f.F520", 0.4429911144274634), ("patch.f.F524", 0.503294155760441), ("patch.f.F528", 0.5606407229149319), ("patch.f.F52C", 0.6155722066724582),
            ("patch.f.F530", 0.6684759217372512), ("patch.f.F534", 0.719641188516453), ("patch.f.F538", 0.7692914253594119), ("patch.f.F53C", 0.8176037681770133), ("patch.f.F540", 0.8647217022284341),
            ("patch.f.F544", 0.9107635413650914), ("patch.f.F548", 0.9558283189018475), ("patch.f.F54C", 1.0), ("patch.f.F550", 0.0),
            // A1 pass master: C6 gate (36000) + C1 pass value (36100) + C2 reception (36300) + C3 candidate magnet (36400) + C4 press escape (36480) + C5 pass quality (36580) + C7a role bit (36780) + C7b PM multiplier (3678C, 12-04: 0 = off; 36790 = 2.0); gate_bypass (36004) 0; fusion F1/F2/F3 (36680/366C0/36700) stay off
            ("patch.i.36000", 1), ("patch.i.36004", 0), ("patch.i.36100", 1), ("patch.i.36300", 1), ("patch.i.36400", 1), ("patch.i.36480", 1), ("patch.i.36580", 1),
            ("patch.i.36780", 1), ("patch.i.3678C", 0), ("patch.f.36790", 2.0),
            // C7a OR switch: players that pass the B1 K1 gate (cfg 0x38040..) also get the playmaker role bit 39 (36794; needs 36780 = 1)
            ("patch.i.36794", 1),
            // C5 execution accuracy 0.7 bundle: error scales 36590 / 36594 = 0.7, 36588 = 5.0, 3658C = 0.5
            ("patch.f.36590", 0.7), ("patch.f.36594", 0.7), ("patch.f.36588", 5.0), ("patch.f.3658C", 0.5),
            // B1 Beckham-type early crosser: K2 38000, K3 38004, K4 38008, ZONE 38018, ZONEF 3801C, GEN 38020, CSEL 38024 on; TGT 38028 off (user 12-03); RECL (3802C) and RISK (38030) off; gate role C_ROLE_REQ 38048 = 0x40 (wide midfielder, duty free)
            ("patch.i.38000", 1), ("patch.i.38004", 1), ("patch.i.38008", 1), ("patch.i.38018", 1), ("patch.i.3801C", 1), ("patch.i.38020", 1), ("patch.i.38024", 1), ("patch.i.38028", 0),
            ("patch.i.3802C", 0), ("patch.i.38030", 0), ("patch.i.38048", 64),
            // PHY attribute remap (RealFootball style, at the engine read points): PHY-A (pace / acceleration gap), PHY-B (jump fusion), PHY-D (defence fusion, limited to the phase without the ball by PHYP bit 128) are on; PHYP phase limit (bit 128) OFF by user decision 12-04 evening (3A000 = 11). Bits: 1 A, 2 B jump fusion, 4 C stamina fusion, 8 D defence fusion, 16 E stamina multiplier, 32 D spread, 64 D incl. goalkeepers
            ("patch.i.3A000", 11),
            // defence: REACT (RCT, reaction delay by anticipation / decisions / concentration: 4020 on, g 4034 = 1.0, w_antic 402C = 0.30, w_dec 4030 = 0.15, w_conc 403C = 0.10) and JKY (pressing mix w by marking / concentration, mean-preserving: A_mark 29.0, A_conc 32.5, k_up 1.0, k_dn 0.25)
            ("patch.i.4020", 1), ("patch.f.4034", 1.0), ("patch.f.402C", 0.3), ("patch.f.4030", 0.15), ("patch.f.403C", 0.1),
            ("patch.i.FB00", 1), ("patch.f.FB04", 30.7), ("patch.f.FB0C", 34.2), ("patch.f.FB1C", 1.0), ("patch.f.FB20", 0.25),
            // JKY position mask (cfg 0xFB3C JKY_POSMASK, P & mask != 0 applies): CB 0x10, FB DR/DL/WBR/WBL 0x6C, DM 0x80, MR/ML 0x300, MC 0x400 = 0x7FC; AM (0x1800, 0x2000), ST (0x1C000), GK (0x1) keep the engine value. 0x7FC = 2044
            ("patch.i.FB3C", 2044),
            // DUEL outcome: tackle poke width W3 W2, speed S3 S2, roll gate R3 on; foul term F off (user 12-03); bits 31, defaults kW 0.6 kV 0.35 kR 8 kF -6 c0 -10.3 invS 0.05
            ("patch.i.3C000", 31),
            // H hold-position Role Table + Capacity Limit v3 (with (e) DefTrans, (f) AttTrans, (g) Severe Exhaust Ceiling)
            ("patch.i.3B000", 0), ("patch.i.3B004", 5), ("patch.f.3B008", 20.0), ("patch.f.3B00C", 0.1), ("patch.f.3B044", 0.5), ("patch.f.3B100", 0.05),
            ("patch.f.3B104", 0.12), ("patch.f.3B108", 0.49), ("patch.f.3B10C", 0.5), ("patch.f.3B110", 0.39), ("patch.f.3B114", 0.61), ("patch.f.3B118", 0.66),
            ("patch.f.3B11C", 0.56), ("patch.f.3B120", 0.8), ("patch.f.3B124", 0.5), ("patch.f.3B140", 0.0), ("patch.f.3B144", 0.0), ("patch.f.3B148", 0.0),
            ("patch.f.3B14C", 0.0), ("patch.f.3B150", 1.0), ("patch.f.3B154", 1.0), ("patch.f.3B158", 1.0), ("patch.f.3B15C", 1.0), ("patch.f.3B160", 0.5),
            ("patch.f.3B164", 0.0), ("patch.f.3B180", 1.5), ("patch.f.3B184", 1.5), ("patch.f.3B188", 1.5), ("patch.f.3B18C", 1.5), ("patch.f.3B190", 0.7),
            ("patch.f.3B194", 0.7), ("patch.f.3B198", 0.7), ("patch.f.3B19C", 1.5), ("patch.f.3B1A0", 1.5), ("patch.f.3B1A4", 1.5), ("patch.f.3B1C0", 1.0),
            ("patch.f.3B1C4", 1.35), ("patch.f.3B1C8", 1.0), ("patch.f.3B1CC", 1.15), ("patch.f.3B1D0", 2.0), ("patch.f.3B1D4", 0.95), ("patch.f.3B1D8", 0.95),
            ("patch.f.3B1DC", 1.45), ("patch.f.3B1E0", 2.1), ("patch.f.3B1E4", 1.0), ("patch.f.3B200", 0.0), ("patch.f.3B204", -0.03), ("patch.f.3B208", 0.0),
            ("patch.f.3B20C", 0.02), ("patch.f.3B210", 1.0), ("patch.f.3B214", 1.05), ("patch.f.3B218", 1.0), ("patch.f.3B21C", 0.9), ("patch.f.3B220", 1.0),
            ("patch.f.3B224", 1.0), ("patch.f.3B228", 1.0), ("patch.f.3B22C", 1.0), ("patch.f.3B300", 0.0), ("patch.f.3B304", 0.0), ("patch.f.3B308", 0.0),
            ("patch.f.3B30C", 0.0), ("patch.f.3B310", -0.03), ("patch.f.3B314", 0.0), ("patch.f.3B318", -0.08), ("patch.f.3B31C", -0.02), ("patch.f.3B324", 0.01),
            ("patch.f.3B328", 0.0), ("patch.f.3B32C", 0.0), ("patch.f.3B330", 0.0), ("patch.f.3B338", 0.0), ("patch.f.3B33C", -0.03), ("patch.f.3B340", 0.05),
            ("patch.f.3B344", -0.02), ("patch.f.3B348", 0.0), ("patch.f.3B34C", 0.0), ("patch.f.3B360", 0.0), ("patch.f.3B36C", 0.05), ("patch.f.3B374", 0.0),
            ("patch.f.3B37C", 0.0), ("patch.f.3B380", 0.02), ("patch.f.3B38C", -0.06), ("patch.f.3B398", 0.0), ("patch.f.3B3A0", 0.0), ("patch.f.3B3A4", -0.08),
            ("patch.f.3B3AC", -0.03), ("patch.f.3B3B0", 0.0), ("patch.f.3B3B4", 0.06), ("patch.f.3B3B8", 0.03), ("patch.f.3B3C0", 0.01), ("patch.f.3B3C4", 0.01),
            ("patch.f.3B3CC", 0.0), ("patch.f.3B3D0", 0.0), ("patch.f.3B3D4", 0.0), ("patch.f.3B3D8", 0.0), ("patch.f.3B3DC", 0.0), ("patch.f.3B3E0", 0.06),
            ("patch.f.3B3E4", 0.0), ("patch.f.3B400", 1.0), ("patch.f.3B404", 1.0), ("patch.f.3B408", 1.0), ("patch.f.3B40C", 1.0), ("patch.f.3B410", 1.0),
            ("patch.f.3B414", 1.0), ("patch.f.3B418", 1.0), ("patch.f.3B41C", 0.85), ("patch.f.3B424", 0.85), ("patch.f.3B428", 1.0), ("patch.f.3B42C", 1.0),
            ("patch.f.3B430", 1.0), ("patch.f.3B438", 1.0), ("patch.f.3B43C", 1.0), ("patch.f.3B440", 0.55), ("patch.f.3B444", 1.0), ("patch.f.3B448", 1.0),
            ("patch.f.3B44C", 1.0), ("patch.f.3B460", 1.0), ("patch.f.3B46C", 0.45), ("patch.f.3B474", 1.0), ("patch.f.3B47C", 1.0), ("patch.f.3B480", 0.35),
            ("patch.f.3B48C", 1.0), ("patch.f.3B498", 1.0), ("patch.f.3B4A0", 1.0), ("patch.f.3B4A4", 1.0), ("patch.f.3B4AC", 0.9), ("patch.f.3B4B0", 1.0),
            ("patch.f.3B4B4", 0.4), ("patch.f.3B4B8", 0.7), ("patch.f.3B4C0", 0.9), ("patch.f.3B4C4", 0.7), ("patch.f.3B4CC", 1.0), ("patch.f.3B4D0", 1.0),
            ("patch.f.3B4D4", 1.0), ("patch.f.3B4D8", 1.0), ("patch.f.3B4DC", 1.0), ("patch.f.3B4E0", 0.55), ("patch.f.3B4E4", 0.9), ("patch.f.3B500", 1.0),
            ("patch.f.3B504", 1.0), ("patch.f.3B508", 1.0), ("patch.f.3B50C", 1.0), ("patch.f.3B510", 1.0), ("patch.f.3B514", 1.0), ("patch.f.3B518", 1.0),
            ("patch.f.3B51C", 1.0), ("patch.f.3B524", 1.0), ("patch.f.3B528", 1.0), ("patch.f.3B52C", 1.0), ("patch.f.3B530", 1.0), ("patch.f.3B538", 1.0),
            ("patch.f.3B53C", 1.0), ("patch.f.3B540", 1.0), ("patch.f.3B544", 1.0), ("patch.f.3B548", 1.0), ("patch.f.3B54C", 1.0), ("patch.f.3B560", 1.0),
            ("patch.f.3B56C", 1.0), ("patch.f.3B574", 1.0), ("patch.f.3B57C", 1.0), ("patch.f.3B580", 1.0), ("patch.f.3B58C", 1.0), ("patch.f.3B598", 1.0),
            ("patch.f.3B5A0", 1.0), ("patch.f.3B5A4", 1.0), ("patch.f.3B5AC", 1.0), ("patch.f.3B5B0", 1.0), ("patch.f.3B5B4", 1.0), ("patch.f.3B5B8", 1.0),
            ("patch.f.3B5C0", 1.0), ("patch.f.3B5C4", 1.0), ("patch.f.3B5CC", 1.0), ("patch.f.3B5D0", 1.0), ("patch.f.3B5D4", 1.0), ("patch.f.3B5D8", 1.0),
            ("patch.f.3B5DC", 1.0), ("patch.f.3B5E0", 1.0), ("patch.f.3B5E4", 1.0),
            ("patch.i.3C800", 61),
            // 12-04 release: cross accuracy ramp (XR-E 3F400) and cross speed ramp (XR-V 3F440) on; general pass speed ramp P2L stays on (DF08 default 1, kS 0x128 = 0.0184 shared with XR-V, anchor 0x258 = 38); first touch ramp 12..20 (3D000 = 7: P3R P3B P3T) and finishing + composure fusion (3D040 = 3: SA SIM)
            ("patch.i.3F400", 1), ("patch.i.3F440", 1), ("patch.i.3D000", 7), ("patch.i.3D040", 3), ("patch.f.3D00C", 1.35), ("patch.f.3D010", -0.625), ("patch.f.3D024", 5.0),
            // LSIMPL: 27.2 long-shot decision (candidate A carry-value supplement) switches
            ("patch.i.3E000", 1),
            // RB1 (gen_cs_v7.py): run piece b1 vacated-space bonus, on values (window group RB1); d1 (3EC04) is never written, code default 0
            ("patch.f.3EC10", 8), ("patch.i.3EC00", 1),
            // KAH1 (gen_tuning_ka.py): K-A anchor role correction + H-1 hold pull offset, tuned values (everything else = code defaults)
            ("patch.f.3A504", -0.25117), ("patch.f.3A508", 0.01586), ("patch.f.3A50C", -0.01975), ("patch.f.3A510", 0.07797), ("patch.f.3A514", 0.02858), ("patch.f.3A518", -0.18991),
            ("patch.f.3A51C", 0.02365), ("patch.f.3A520", -0.0648), ("patch.f.3A544", 1.10041), ("patch.f.3A548", 1.95375), ("patch.f.3A54C", 0.82441), ("patch.f.3A550", 1.46934),
            ("patch.f.3A554", 0.95628), ("patch.f.3A558", 0.90281), ("patch.f.3A55C", 1.02594), ("patch.f.3A604", 0.08464), ("patch.f.3A608", -0.02708), ("patch.f.3A60C", -0.1003),
            ("patch.f.3A614", 1.18907), ("patch.f.3A618", 1.25124), ("patch.f.3A624", 2.5839), ("patch.f.3A704", -0.06617), ("patch.f.3A708", 0.02444), ("patch.f.3A70C", 0.06092),
            ("patch.f.3A710", -0.03482), ("patch.f.3A714", -0.02122), ("patch.f.3A718", -0.2819), ("patch.f.3A71C", -0.06292), ("patch.f.3A724", -0.07017), ("patch.f.3A728", -0.00097),
            ("patch.f.3A72C", -0.05078), ("patch.f.3A738", 0.0254), ("patch.f.3A73C", 0.05379), ("patch.f.3A740", 0.03469), ("patch.f.3A744", -0.1041), ("patch.f.3A748", 0.10296),
            ("patch.f.3A74C", 0.12738), ("patch.f.3A760", -0.03048), ("patch.f.3A76C", 0.09488), ("patch.f.3A774", -0.07603), ("patch.f.3A77C", 0.06605), ("patch.f.3A780", 0.06099),
            ("patch.f.3A78C", -0.056), ("patch.f.3A798", -0.0211), ("patch.f.3A7A0", -0.24537), ("patch.f.3A7A4", 0.19538), ("patch.f.3A7AC", 0.07152), ("patch.f.3A7B0", 0.03345),
            ("patch.f.3A7B4", 0.11472), ("patch.f.3A7B8", 0.00093), ("patch.f.3A7C0", -0.05125), ("patch.f.3A7C4", 0.06045), ("patch.f.3A7CC", -0.02395), ("patch.f.3A7D0", -0.04516),
            ("patch.f.3A7D8", 0.15712), ("patch.f.3A7DC", -0.05182), ("patch.f.3A7E0", 0.02999), ("patch.f.3A7E4", -0.0227), ("patch.f.3A804", 0.96676), ("patch.f.3A808", 0.89919),
            ("patch.f.3A80C", 0.87489), ("patch.f.3A810", 1.07549), ("patch.f.3A814", 1.04696), ("patch.f.3A818", 0.89829), ("patch.f.3A81C", 1.07683), ("patch.f.3A824", 0.92779),
            ("patch.f.3A838", 0.94842), ("patch.f.3A83C", 0.96774), ("patch.f.3A840", 0.98854), ("patch.f.3A844", 0.94542), ("patch.f.3A860", 0.98911), ("patch.f.3A874", 0.9593),
            ("patch.f.3A880", 0.99947), ("patch.f.3A88C", 0.93018), ("patch.f.3A898", 1.18912), ("patch.f.3A8AC", 1.0813), ("patch.f.3A8B0", 1.02757), ("patch.f.3A8B8", 0.96511),
            ("patch.f.3A8C0", 1.04728), ("patch.f.3A8C4", 1.13468), ("patch.f.3A8CC", 1.03118), ("patch.f.3A8D0", 0.88232), ("patch.f.3A8D8", 1.14874), ("patch.f.3A8DC", 1.55091),
            ("patch.f.3A8E0", 1.21616), ("patch.f.3A8E4", 1.01013), ("patch.f.3A924", 0.0317), ("patch.f.3A928", 0.836), ("patch.f.3A9A0", 0.3446), ("patch.f.3A9AC", 0.1157),
            ("patch.f.3A9E0", 0.3304), ("patch.i.3A400", 1), ("patch.i.3A404", 1), ("patch.i.3A408", 3),
            // TFAM hybrid (gen_tf.py; window group TFAM): skill slots (first touch, technique, composure, tackling, pass roll) lose the familiarity penalty; mental slots get the penalty chance x m(A), A = teamwork/decisions weighted 2:1; bonus untouched
            ("patch.i.3F100", 3), ("patch.i.3F104", 0), ("patch.f.3F108", 2.0), ("patch.f.3F10C", 1.0), ("patch.f.3F110", 0.6), ("patch.f.3F114", 5.0), ("patch.f.3F118", 0.06666666666666667),
            // CARD1 (gen_cards.py; window group CARD): referee card coefficient on, c = 0.63 for yellow and red (C_PM per mille; CRED_PM -1 = same as C_PM is the code default)
            ("patch.i.3F200", 1), ("patch.i.3F204", 630),
            // F9F (gen_fade.py; window group ROLE): false-nine anchor release after an own pass, T = 12 s, TMAX 15 s; EN 3AC00 = 0 -> v8
            ("patch.i.3AC00", 1), ("patch.i.3AC04", 1), ("patch.f.3AC08", 15), ("patch.f.3AC10", 1), ("patch.f.3AC14", 0.2), ("patch.f.3AC18", 12), ("patch.f.3ACC0", 1),
            // CROWD (gen_cs_cf.py + gen_cs_hc3.py; window group CROWD): crowd-term correction mode 1 on, crowd strength s on, s = 0.85, KFX = 0
            ("patch.i.3F800", 1), ("patch.i.3F840", 1), ("patch.f.3F844", 0.85), ("patch.f.3F870", 0),
            // LSD (gen_lsd.py; window group MID): shot re-choice on; lines AMC/DM/MC/WB weight 1, ST/W/FB/CB 0 (code defaults), N0 3, KA 2, MP 3, MC 2
            ("patch.i.3F300", 1),
            // RCH (gen_rchy.py L1 + FLT 3; window group AERC): aerial-ball contact height cap when the contact point is unpressured, outside the own penalty box (1.5 m ramp), goalkeepers excluded (FLT 0 = v9 L1)
            ("patch.i.3FB00", 1), ("patch.f.3FB04", 1.350000023841858), ("patch.f.3FB08", 5.0), ("patch.f.3FB0C", 0.25), ("patch.f.3FB10", 1.0), ("patch.f.3FB14", 40.0), ("patch.f.3FB18", 52.5), ("patch.f.3FB1C", 0.0), ("patch.f.3FB20", 1.0), ("patch.f.3FB24", 120.0), ("patch.f.3FB28", 0.1111111119389534), ("patch.f.3FB2C", 0.10000000149011612), ("patch.f.3FB30", 0.0), ("patch.f.3FB34", 1.0), ("patch.i.3FB38", 3), ("patch.f.3FB3C", 25.0),
            // PKN (gen921/pkn.py; window group PKN): Panenka block on (SCALE 0 = kind 0x48 never chosen); 3D600 = 0 -> the engine original branch (= v9.2)
            ("patch.i.3D600", 1),
            // GKB (v9.3-pre1, generated by gen_cs_v93.py): on values = lab base_meta + cfg overrides of the lab bundle; window group GKB, off = the off cells of the group table
            ("patch.i.39600", 3), ("patch.i.39604", 1), ("patch.f.39608", 40.6), ("patch.f.3960C", 0.1667), ("patch.f.39610", 1), ("patch.f.39614", -1), ("patch.f.39618", 0), ("patch.f.39620", 0.3), ("patch.f.39624", 0.1), ("patch.f.39628", 0), ("patch.f.3962C", 1), ("patch.f.39630", 12), ("patch.f.39634", 2.4), ("patch.f.39638", -0.25), ("patch.f.3963C", 14), ("patch.f.39640", 1), ("patch.f.39644", 0), ("patch.f.39648", 0.2), ("patch.f.3964C", 2), ("patch.f.39650", 1), ("patch.f.39654", 0), ("patch.f.39658", 0.3), ("patch.f.3965C", 2), ("patch.i.39660", 0), ("patch.i.31800", 1), ("patch.i.31804", 0), ("patch.f.31808", 40.6), ("patch.f.3180C", 0.1667), ("patch.f.31810", 0.25), ("patch.f.31814", 0.45), ("patch.f.31818", 0.12592), ("patch.f.3181C", 1.1), ("patch.f.31820", 1), ("patch.f.31824", 22), ("patch.f.31828", 0.25), ("patch.f.3182C", 0), ("patch.f.31830", 2), ("patch.f.31834", 0.25), ("patch.f.31838", 0.3), ("patch.f.3183C", 1), ("patch.f.31840", 0.6), ("patch.f.31844", 1), ("patch.f.31848", 0), ("patch.f.3184C", 0.9), ("patch.f.31850", 1), ("patch.f.31854", 1), ("patch.f.31858", 2.7), ("patch.f.3185C", 1.25), ("patch.f.31860", 0), ("patch.f.31870", 1), ("patch.f.31874", -1), ("patch.f.31878", 0), ("patch.f.3187C", 1.5), ("patch.f.31880", -1.5), ("patch.f.31884", 0.001), ("patch.f.31890", 0), ("patch.f.31894", 0), ("patch.f.31898", 0), ("patch.f.3189C", 0), ("patch.f.318A0", 0), ("patch.f.318A4", 0), ("patch.f.318A8", -0.3), ("patch.f.318AC", 0), ("patch.f.318B0", 0), ("patch.f.318B4", 0), ("patch.f.318B8", 0), ("patch.f.318BC", 0), ("patch.f.318C0", 0), ("patch.f.318C4", 0), ("patch.f.318C8", 0), ("patch.f.318CC", 0), ("patch.f.318D0", 0), ("patch.f.318D4", 0), ("patch.i.39C40", 1), ("patch.i.39C44", 15), ("patch.f.39C48", 40.1), ("patch.f.39C4C", 0.11363637), ("patch.f.39C50", 36.8), ("patch.f.39C54", 0.14285715), ("patch.f.39C58", 1), ("patch.f.39C5C", -1), ("patch.f.39C60", 0), ("patch.f.39C64", 0.12), ("patch.f.39C68", 0.12), ("patch.f.39C6C", 0), ("patch.f.39C70", 0), ("patch.f.39C74", 1), ("patch.f.39C78", 5), ("patch.f.39C80", 1.05), ("patch.f.39C84", 0.7), ("patch.f.39C88", 1.66666667), ("patch.f.39C8C", 18), ("patch.f.39C90", 0.1), ("patch.f.39C94", 0.5), ("patch.f.39C98", 22), ("patch.f.39C9C", 0.083333333), ("patch.f.39CA0", 1), ("patch.f.39CA4", 1.1), ("patch.f.39CA8", 1.5), ("patch.f.39CAC", 1), ("patch.f.39CB0", 1.7), ("patch.f.39CB4", 2.6), ("patch.f.39CB8", 0.6666667), ("patch.f.39CBC", 0.3), ("patch.f.39CD4", 1.5), ("patch.f.39CD8", 0), ("patch.f.39CDC", 1e+01), ("patch.f.39CE0", 3.66), ("patch.f.39CE4", 2.44), ("patch.f.39CE8", 1), ("patch.f.39CEC", 52.5), ("patch.f.39CF0", 0), ("patch.i.39CF4", 0), ("patch.i.39CF8", 0), ("patch.f.39CFC", 0), ("patch.f.39D00", 1), ("patch.f.39D04", 0), ("patch.f.39D08", 1),
            // DRB (v9.3-pre1, generated by gen_cs_v93.py): on values = lab base_meta + cfg overrides of the lab bundle; window group DRB, off = the off cells of the group table
            ("patch.f.35808", 0.5), ("patch.f.3580C", 3.7e+02), ("patch.f.35810", 0.0333333333), ("patch.f.35814", 262), ("patch.f.35818", 0.0208333333), ("patch.f.3581C", 1), ("patch.f.35820", -1), ("patch.f.35824", 0), ("patch.f.3584C", 6.25), ("patch.i.35850", 1), ("patch.f.35854", 1), ("patch.f.35858", 8), ("patch.i.3585C", 10), ("patch.f.35860", 1e+09), ("patch.f.35864", 34), ("patch.f.35868", -34), ("patch.f.3586C", 52.5), ("patch.f.35870", -52.5), ("patch.f.35874", 5.9604645e-08), ("patch.i.3587C", 1), ("patch.i.35880", 138), ("patch.i.35884", 0), ("patch.i.35888", 455), ("patch.f.3588C", 3), ("patch.f.35828", 0), ("patch.f.3582C", 0.55), ("patch.f.35830", 6), ("patch.f.35834", 0.1),
            // PMB + KP (v9.3-pre2, generated by gen_cs_pre2.py; v9.3-pre3: PMB = parts A + C only, the B cells 0x37020 0x37024 0x37058 (teammate runs OTBB) left BaseMeta and stay at their Defaults() values = off; values = pmbac cfg_ACkp): window groups PMB / KP, off = the enable cells of the group table
            ("patch.i.37000", 1), ("patch.i.37010", 1), ("patch.f.37014", 1), ("patch.i.37100", 1), ("patch.f.37104", 1), ("patch.i.37400", 1), ("patch.f.37404", 0.5), ("patch.f.37408", 12), ("patch.f.37410", 1), ("patch.f.37414", 1.5), ("patch.f.37418", 1.5), ("patch.f.3741C", 0.5), ("patch.f.37420", 1), ("patch.i.37480", 1), ("patch.f.37484", 0),
            // AIR no-flop piece (v9.3-pre4test, generated by gen_cs_noflop.py): on value = the group enable EN_AIR 0x7E008 (the TRG enable 0x7E014 was removed in r2); window group AIR, off = the enable cell of the group table
            ("patch.i.7E008", 1),
            // O8 open-lane box carry (v9.3-pre4test-noflop-o8, generated by gen_cs_o8.py): on value = the group enable EN 0x3BE00; window group O8, off = the enable cell of the group table
            ("patch.i.3BE00", 1),
            // OTB / DOWN (v9.3-pre4test-o8-otb-down, generated by gen_cs_otbdown.py): on values = the group enables OTB 0x3BFC4 and DOWN 0x7E200; window groups, off = the enable cell of the group table
            // OTB (v9.3-pre4test-otbelite): same enable 0x3BFC4 (on value 1); only the cave and the coefficient cells changed
            ("patch.i.3BFC4", 1), ("patch.i.7E200", 1),
            // LSF / CTR5 (v9.3-pre4test-o8-otb-down-lsf-ctr5, generated by gen_cs_lsfctr5.py): on values = the group enables LSF 0x7E400 and CTR5 0x7E100; off = the enable cell of the group table
            ("patch.i.7E400", 1), ("patch.i.7E100", 1),
            // OFK (v9.3-pre4test-otbelite-o8-r5c, generated by gen_cs_ofk.py): on value = the group enable 0x7E900; off = the enable cell of the group table (distance^2 cell 0x7E904 keeps its Defaults() value 16 in both states)
            ("patch.i.7E900", 1),
        };

        public static Dictionary<string, double> Build(bool engineOriginal)
        {
            var d = new Dictionary<string, double>();
            if (engineOriginal) return d;
            foreach (var (k, v) in BaseMeta) d[k] = v;
            return d;
        }
    }
}
