using System;
using System.Collections.Generic;
using System.Text;

namespace FM27Meta
{
    internal enum CellOp : byte { Set, ClearBits }

    /// One cell a group writes when it is switched off. Set = the patch key gets Value; ClearBits = Mask is cleared from the shared patch.bits value.
    internal readonly struct Cell
    {
        public readonly string Key; public readonly CellOp Op; public readonly double Value, OnValue; public readonly uint Mask;
        Cell(string key, CellOp op, double value, double onValue, uint mask) { Key = key; Op = op; Value = value; OnValue = onValue; Mask = mask; }
        public static Cell Set(string key, double offValue, double onValue) => new Cell(key, CellOp.Set, offValue, onValue, 0);
        public static Cell Clear(string key, uint mask) => new Cell(key, CellOp.ClearBits, 0, 0, mask);
    }

    /// One option of a choice group (e.g. role positions: old / new / off). Every option writes all of its cells (explicit values), so it does not depend on the base values.
    internal sealed class Choice
    {
        public readonly string Id, NameKo, NameEn, DescKo, DescEn; public readonly Cell[] Cells;
        public Choice(string id, string nameKo, string nameEn, string descKo, string descEn, Cell[] cells) { Id = id; NameKo = nameKo; NameEn = nameEn; DescKo = descKo; DescEn = descEn; Cells = cells; }
        public bool IsOff => Id == "off";
    }

    /// One switchable group (rows come from Groups.g.cs, generated from groups_272.json). A plain group is on/off (state 0/1, off writes OffCells);
    /// a choice group (Choices != null) has one state per option (state = index into Choices).
    internal sealed class GroupDef
    {
        public readonly string Id, NameKo, NameEn, ChangeKo, ChangeEn, NoteKo, NoteEn;
        public readonly bool DefaultOn; public readonly int SiteCount; public readonly Cell[] OffCells; public readonly string[] AlsoOff;
        public readonly Choice[] Choices; public readonly int DefaultChoice;
        public GroupDef(string id, string nameKo, string nameEn, string changeKo, string changeEn, bool defaultOn, int siteCount, Cell[] offCells, string[] alsoOff, string noteKo, string noteEn, Choice[] choices = null, int defaultChoice = 0)
        { Id = id; NameKo = nameKo; NameEn = nameEn; ChangeKo = changeKo; ChangeEn = changeEn; DefaultOn = defaultOn; SiteCount = siteCount; OffCells = offCells; AlsoOff = alsoOff; NoteKo = noteKo; NoteEn = noteEn; Choices = choices; DefaultChoice = defaultChoice; }
        public bool IsChoice => Choices != null;
        public int DefaultState => IsChoice ? DefaultChoice : (DefaultOn ? 1 : 0);
        /// does this state count as "on" (a plain group: on; a choice group: any option but "off")
        public bool IsOn(int state) => IsChoice ? !Choices[Math.Max(0, Math.Min(state, Choices.Length - 1))].IsOff : state != 0;
        public int ChoiceIndex(string id) { if (Choices != null) for (int i = 0; i < Choices.Length; i++) if (string.Equals(Choices[i].Id, id, StringComparison.OrdinalIgnoreCase)) return i; return -1; }
        /// the state "everything off" (plain: 0, choice: the option with id off)
        public int OffState { get { if (!IsChoice) return 0; int i = ChoiceIndex("off"); return i >= 0 ? i : 0; } }
        public int OnState => IsChoice ? DefaultChoice : 1;
    }

    /// Pure logic (no game or Unity types): which patch cells are written for a given set of group states.
    /// Order: 1 Tuning.BaseMeta (every cell of the installed build), 2 the off cells of every group that is switched off
    /// (Set cells overwrite the value; ClearBits cells are read-clear-written into the one shared patch.bits value, so FT and VIS only touch their own bits),
    /// 3 the master switch (off = no cell at all, the original engine).
    internal static class GroupLogic
    {
        public static int IndexOf(string id) { for (int i = 0; i < Groups.All.Length; i++) if (Groups.All[i].Id == id) return i; return -1; }

        /// r5: groups that are switched off (and cannot be switched on) because another mod already changed one of their sites (PatchKit.Install / Probe). Empty = nothing is changed compared with r4.
        static readonly HashSet<string> _disabled = new();
        public static void SetDisabled(IEnumerable<string> ids) { _disabled.Clear(); foreach (var id in ids) _disabled.Add(id); }
        public static bool IsDisabled(int i) => _disabled.Count > 0 && _disabled.Contains(Groups.All[i].Id);
        /// changes whenever the disabled set changes (window layout refresh); "" when nothing is disabled
        public static string ConflictKey { get { var sb = new StringBuilder(); for (int i = 0; i < Groups.All.Length; i++) if (IsDisabled(i)) sb.Append(Groups.All[i].Id).Append(','); return sb.ToString(); } }
        /// the state with every disabled group at its off state
        public static int[] Effective(IReadOnlyList<int> st) { var a = new int[st.Count]; for (int i = 0; i < a.Length; i++) a[i] = IsDisabled(i) ? Groups.All[i].OffState : st[i]; return a; }

        /// state per group: plain group 1 = on / 0 = off; choice group = index of the option
        public static int[] Defaults() { var a = new int[Groups.All.Length]; for (int i = 0; i < a.Length; i++) a[i] = Groups.All[i].DefaultState; return a; }
        /// cfg text of a choice group -> option index: an option id (old/new/off, any case), or the legacy on/off value of builds before the choice (true = the first-built default option, false = off); anything else = default
        public static int ParseChoice(GroupDef g, string text)
        {
            string t = (text ?? "").Trim();
            int i = g.ChoiceIndex(t); if (i >= 0) return i;
            if (t.Equals("true", StringComparison.OrdinalIgnoreCase)) return g.DefaultChoice;
            if (t.Equals("false", StringComparison.OrdinalIgnoreCase)) return g.OffState;
            return g.DefaultChoice;
        }
        /// Groups whose cfg value used to be text (v5: ROLE = old / new / off). Read once at start by CfgCompat; saved back as a plain bool.
        public static bool IsLegacyTextGroup(string id) => id == "ROLE";
        /// legacy cfg text of such a group -> on/off: off / false = off; old, new, true, empty or anything unknown = on (the default)
        public static bool ParseLegacyBool(string text)
        {
            string t = (text ?? "").Trim();
            return !(t.Equals("off", StringComparison.OrdinalIgnoreCase) || t.Equals("false", StringComparison.OrdinalIgnoreCase));
        }
        /// true when the raw cfg text is not a plain bool, i.e. BepInEx could not read it and would silently fall back to the default
        public static bool NeedsLegacyRead(string text)
        {
            string t = (text ?? "").Trim();
            return !(t.Equals("true", StringComparison.OrdinalIgnoreCase) || t.Equals("false", StringComparison.OrdinalIgnoreCase));
        }
        public static int[] AllOn() { var a = new int[Groups.All.Length]; for (int i = 0; i < a.Length; i++) a[i] = Groups.All[i].OnState; return a; }
        public static int[] AllOff() { var a = new int[Groups.All.Length]; for (int i = 0; i < a.Length; i++) a[i] = Groups.All[i].OffState; return a; }

        /// Returns the dictionary PatchKit.Apply gets. groupCells = number of cells overwritten by switched-off groups (bit clears count one per group).
        public static Dictionary<string, double> Build(bool masterOn, IReadOnlyList<int> st, out int groupCells)
        {
            groupCells = 0; st = Effective(st);
            var d = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            if (!masterOn) return d;                                           // 3. master off: original engine, nothing written
            foreach (var (k, v) in Tuning.BaseMeta) d[k] = v;                  // 1. base meta
            for (int i = 0; i < Groups.All.Length; i++)                        // 2. switched-off groups
            {
                var g = Groups.All[i];
                IEnumerable<Cell> cells;
                if (g.IsChoice) cells = g.Choices[Math.Max(0, Math.Min(st[i], g.Choices.Length - 1))].Cells;   // a choice group always writes the cells of its option
                else if (st[i] != 0) continue;
                else cells = g.OffCells;
                foreach (var c in cells)
                {
                    if (c.Op == CellOp.Set) d[c.Key] = c.Value;
                    else { uint cur = d.TryGetValue(c.Key, out var cv) ? (uint)cv : 0u; d[c.Key] = cur & ~c.Mask; }
                    groupCells++;
                }
            }
            return d;
        }

        public static Dictionary<string, double> Build(bool masterOn, IReadOnlyList<int> st) => Build(masterOn, st, out _);

        /// "on=[FT,VIS,...] off=[SHH,...]" for the log
        public static string Summary(bool masterOn, IReadOnlyList<int> st)
        {
            st = Effective(st);
            var a = new StringBuilder(); var b = new StringBuilder(); var c = new StringBuilder();
            for (int i = 0; i < Groups.All.Length; i++)
            {
                var g = Groups.All[i]; var sb = g.IsOn(st[i]) ? a : b; if (sb.Length > 0) sb.Append(','); sb.Append(g.Id);
                if (g.IsChoice) { if (c.Length > 0) c.Append(','); c.Append(g.Id).Append('=').Append(g.Choices[Math.Max(0, Math.Min(st[i], g.Choices.Length - 1))].Id); }
            }
            return $"master={(masterOn ? "on" : "OFF")} on=[{a}] off=[{b}]" + (c.Length > 0 ? $" choice=[{c}]" : "");
        }

        public static int CountOn(IReadOnlyList<int> st) { st = Effective(st); int n = 0; for (int i = 0; i < Groups.All.Length; i++) if (Groups.All[i].IsOn(st[i])) n++; return n; }
    }
}
