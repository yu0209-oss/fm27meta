using System;
using System.Collections.Generic;
using System.Text;

namespace FM27Meta
{
    /// Everything the patch memory depends on: master switch and group states (index = Groups.All index). r3: no slope / level values any more; every strength is fixed at its default.
    internal sealed class Snapshot
    {
        public bool Master; public int[] St;
        public Snapshot Clone() => new Snapshot { Master = Master, St = (int[])St.Clone() };
        public string Key
        {
            get { var sb = new StringBuilder(Master ? "1" : "0"); foreach (var s in St) sb.Append(s); return sb.ToString(); }
        }
    }

    /// Pure state logic (no game, Unity or BepInEx types).
    internal static class StateLogic
    {
        public static Snapshot Defaults(bool master = true) => new Snapshot { Master = master, St = GroupLogic.Defaults() };
        public static Snapshot Original() { var s = Defaults(); s.St = GroupLogic.AllOff(); return s; }

        /// Groups whose cave builds a per-match cache: a hot reload of their state waits for the next match start (only the home crowd group).
        public static bool IsMatchRead(int i) => Groups.All[i].Id == "CROWD";

        /// All cells for a snapshot = GroupLogic.Build (base values, then the off cells of every switched-off group; master off = no cell).
        public static Dictionary<string, double> Build(Snapshot s, out int groupCells) => GroupLogic.Build(s.Master, s.St, out groupCells);
        public static Dictionary<string, double> Build(Snapshot s) => Build(s, out _);

        /// Hot reload: groups whose cave reads a per-match cache keep the applied state until the next match starts; everything else takes the wanted state at once.
        public static Snapshot MergeLive(Snapshot applied, Snapshot wanted)
        {
            var m = wanted.Clone();
            for (int i = 0; i < m.St.Length; i++) if (IsMatchRead(i)) m.St[i] = applied.St[i];
            return m;
        }

        /// "master on -> off; SHOT on -> off" (empty = nothing changed)
        public static string Diff(Snapshot a, Snapshot b)
        {
            var sb = new StringBuilder(); void add(string t) { if (sb.Length > 0) sb.Append("; "); sb.Append(t); }
            if (a.Master != b.Master) add($"master {(a.Master ? "on" : "off")} -> {(b.Master ? "on" : "off")}");
            for (int i = 0; i < Groups.All.Length; i++)
            {
                var g = Groups.All[i];
                if (a.St[i] != b.St[i]) add($"{g.Id} {(g.IsChoice ? g.Choices[a.St[i]].Id + " -> " + g.Choices[b.St[i]].Id : (a.St[i] != 0 ? "on" : "off") + " -> " + (b.St[i] != 0 ? "on" : "off"))}");
            }
            return sb.ToString();
        }
    }

    /// Decision logic of the cfg-file hot reload (pure: the plugin gives it the wanted snapshot and the lock state; tested outside the game).
    /// Rules: nothing changed -> nothing. Locked (a match runs, or a game is open with LockMode = menu) -> remember "pending", applied at the next save load (always) or match start (only if unlocked by LockMode = idle).
    /// Unlocked -> apply now, except the groups whose cave builds a per-match cache (Read = match): those keep the applied values and stay pending until the next match start.
    internal sealed class HotReloadCore
    {
        public Func<Snapshot> GetApplied = () => null;                 // snapshot written into the patch memory last (null = nothing applied yet)
        public Action<Snapshot, string> Apply = (s, r) => { };         // write a snapshot into the patch memory
        public Action<string> Log = m => { };
        public bool Pending;
        public void OnChanged(Snapshot wanted, bool installed, bool canEdit, string lockWhy)
        {
            var applied = GetApplied();
            string diff = StateLogic.Diff(applied ?? StateLogic.Defaults(), wanted);
            if (diff == "") { Pending = false; return; }
            Log("cfg file changed: " + diff);
            if (!installed) { Log("patch not installed yet; the new values are written at the first save load or match"); Pending = true; return; }
            if (!canEdit) { Pending = true; Log($"cfg change waits ({lockWhy}); applied at the next save load or (LockMode = idle) match start"); return; }
            var merged = applied != null ? StateLogic.MergeLive(applied, wanted) : wanted;
            Apply(merged, "cfg file changed");
            Pending = merged.Key != wanted.Key;
            if (Pending) { var ids = new List<string>(); for (int i = 0; i < Groups.All.Length; i++) if (StateLogic.IsMatchRead(i)) ids.Add(Groups.All[i].Id); Log("groups that build a per-match cache (" + string.Join(",", ids) + ") take the new values at the next match start"); }
        }
        /// returns true when it applied something
        public bool OnMatchStart(bool inGame, string lockMode, Func<Snapshot> current)
        {
            if (!Pending) return false;
            if (inGame && lockMode != "idle") return false;
            Pending = false; Apply(current(), "pending cfg change at match start"); return true;
        }
        public void OnLoad() { Pending = false; }
    }
}
