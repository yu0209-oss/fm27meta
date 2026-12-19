using System.Linq;
using System;
using System.IO;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
using BepInEx;
using BepInEx.Configuration;
using BepInEx.Unity.IL2CPP;
using HarmonyLib;
using Il2CppInterop.Runtime.InteropTypes;
using FM.GamePlugin;
using SI.Interop;
using SI.Core;

namespace FM27Meta
{
    [BepInPlugin("local.fm27.meta", "FM27 Meta", "1.4.0")]
    public class Plugin : BasePlugin
    {
        const string Section = "FM27 엔진 개선";
        /* 1.3.0: per-group on/off. New sections (never used by older builds, so the 1129e orphan clean-up cannot touch them): "Groups" (one bool per group id), "UI" (window settings). */
        const string GroupSection = "Groups";
        internal static Plugin Instance;
        static ConfigEntry<bool> _master;
        static ConfigEntry<bool>[] _groupCfg;            // plain on/off groups (null entry for a choice group)
        static ConfigEntry<string>[] _choiceCfg;         // choice groups, e.g. ROLE = old | new | off (null entry for a plain group)

        static readonly HashSet<uint> _loadEvents = new(), _matchEvents = new();
        static readonly Dictionary<uint, string> _eventNames = new();                          // InteropEventIDs value -> name (for the diagnostic log)
        static readonly System.Collections.Concurrent.ConcurrentDictionary<uint, byte> _seenEvents = new();
        const int MaxEventLog = 200;
        static readonly Dictionary<uint, MenuState.Kind> _stateEvents = new();   // events that tell the on/off window whether a game or a match is open
        static bool _installAttempted, _installed;

        [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandleW(string name);

        public override void Load()
        {
            Instance = this;
            /* Switches, the install checklist and the skip-site list were removed in 1129e: every patch is always installed. Since 1.3.0 the cells of the groups the user switched off are written as their
               original-engine values (GroupLogic), so installing stays the same for every choice. Old keys left in the .cfg file are never read (BepInEx keeps orphan entries untouched). */
            _master = Config.Bind(Section, "매치엔진 수정 패치", true, "true = 매치엔진 수정 패치를 켬, false = 모든 수정을 끄고 원래 엔진으로 동작(아래 [Groups] 선택은 무시). 메인 메뉴(세이브를 불러오기 전)에서 바꾸면 바로 반영됩니다. / false = original engine.");
            /* one bool per group id. Bind BEFORE ClearOrphanedConfigEntries, which removes every entry no Bind claimed yet. */
            _groupCfg = new ConfigEntry<bool>[Groups.All.Length]; _choiceCfg = new ConfigEntry<string>[Groups.All.Length];
            for (int i = 0; i < Groups.All.Length; i++)
            {
                var g = Groups.All[i];
                if (g.IsChoice)
                {
                    // plain string (no AcceptableValueList): an old "true"/"false" value from a build before the choice is kept as written and read by GroupLogic.ParseChoice
                    _choiceCfg[i] = Config.Bind(GroupSection, g.Id, g.Choices[g.DefaultChoice].Id,
                        $"{g.NameKo} / {g.NameEn}\n{g.ChangeKo}\nChoose one: {string.Join(", ", g.Choices.Select(c => c.Id))} (default {g.Choices[g.DefaultChoice].Id}).\n{string.Join("\n", g.Choices.Select(c => $"  {c.Id} ({c.NameKo}/{c.NameEn}): {c.DescKo}"))}\nApplied at the main menu, locked once a save is loaded.");
                    continue;
                }
                _groupCfg[i] = CfgCompat.BindGroup(Config, GroupSection, g,   // = Config.Bind(bool); a text value of v5 (ROLE = old / new / off) is converted once
                    $"{g.NameKo} / {g.NameEn}\n{g.ChangeKo}\ntrue = on, false = off (default {(g.DefaultOn ? "true" : "false")}). Applied at the main menu, locked once a save is loaded.");
            }
            /* r3: no [Sliders] section is bound or read. A [Sliders] section left in the cfg file by builds before r3 is an orphan like any other unclaimed entry: never read, removed by ClearOrphanedConfigEntries below. */
            try { UiSettings.Bind(Config); } catch (Exception e) { Log.LogWarning("FM27Meta: window settings not bound (" + e.Message + ")"); }
            ClearOrphanedConfigEntries();
            MenuState.Log = m => { try { Log.LogInfo(m); } catch { } };
            try
            {
                foreach (var n in Enum.GetNames(typeof(InteropEventIDs)))
                {
                    uint v = Convert.ToUInt32(Enum.Parse(typeof(InteropEventIDs), n));
                    _eventNames[v] = n;
                    if (n == "EventFmxLoadGame") _loadEvents.Add(v);
                    if (n == "EventFmxRequestInstantResult" || n == "EventFmxMatchStart" || n == "EventFmxRequestQuickMatch") _matchEvents.Add(v);
                    switch (n)
                    {
                        case "EventFmxLoadGame": case "EventFmxCreateGame": case "EventFmxNewGameCreated": case "EventFmxLoadedSaveGame": case "EventFmxIsInGameWorldScene": case "EventFmxGoToGameWorld":
                            _stateEvents[v] = MenuState.Kind.Enter; break;
                        case "EventFmxGoToMatch": case "EventFmxMatchStart": _stateEvents[v] = MenuState.Kind.MatchStart; break;
                        case "EventFmxRequestQuickMatch": case "EventFmxRequestInstantResult": _stateEvents[v] = MenuState.Kind.MatchQuick; break;
                        case "EventFmxExitMatch": _stateEvents[v] = MenuState.Kind.MatchEnd; break;
                        case "EventFmxClearGame": case "EventFmxQuitGame": _stateEvents[v] = MenuState.Kind.Leave; break;
                    }
                }
                var target = AccessTools.Method(typeof(GamePlugin), "SendEvent", new[] { typeof(uint), typeof(InteropReference), typeof(TypedValue) });
                if (target == null) { Log.LogWarning("FM27Meta: GamePlugin.SendEvent not found; patches disabled"); return; }
                new Harmony("local.fm27.meta").Patch(target, prefix: new HarmonyMethod(typeof(Plugin), nameof(PrefixSendEvent)));
            }
            catch (Exception e) { Log.LogWarning("FM27Meta: hook failed (" + e.Message + "); patches disabled"); }
            { var snap0 = CurrentSnapshot(); var planned = StateLogic.Build(snap0, out int pg); Log.LogInfo("FM27Meta: groups at start " + GroupLogic.Summary(_master.Value, GroupState()) + $" cells to write={planned.Count} (cells of switched-off groups={pg}) (cfg {Config.ConfigFilePath})"); }
            StartWatcher();
            try { ToggleUi.Start(this); }   // window (F8); a failure (also in the type initializer) only costs the window, the cfg file keeps working
            catch (Exception e) { try { Log.LogWarning("FM27Meta: window not started (" + e.Message + ")"); } catch { } }
        }

        /* BepInEx keeps every .cfg entry that no Bind() claims ("orphaned entries") and writes it back on every Save(), so the switches, the install checklist and the skip-site
           list of builds before 1129e stayed visible in the .cfg file and in the plugin manager although nothing reads them. ConfigFile.OrphanedEntries is a private property in
           BepInEx 6.0.0-be.793, so it is reached by reflection. Runs once at plugin start (Load), right after the Bind above; any failure is logged and ignored. */
        void ClearOrphanedConfigEntries()
        {
            try
            {
                const BindingFlags bf = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
                var prop = typeof(ConfigFile).GetProperty("OrphanedEntries", bf);
                var dict = (prop != null ? prop.GetValue(Config) : typeof(ConfigFile).GetField("<OrphanedEntries>k__BackingField", bf)?.GetValue(Config)) as System.Collections.IDictionary;
                if (dict == null) { Log.LogInfo("FM27Meta: orphaned config entries not reachable; left as is"); return; }
                int n = dict.Count;
                if (n == 0) return;
                dict.Clear();
                Config.Save();
                Log.LogInfo($"FM27Meta: removed {n} unused (orphaned) entries from the config file");
            }
            catch (Exception e) { try { Log.LogWarning("FM27Meta: could not clean orphaned config entries (" + e.Message + ")"); } catch { } }
        }

        public static void PrefixSendEvent(uint __0)
        {
            try
            {
                if (_seenEvents.Count < MaxEventLog && _seenEvents.TryAdd(__0, 0))
                    Instance.Log.LogInfo($"FM27Meta: event first seen: {(_eventNames.TryGetValue(__0, out var en) ? en : "#" + __0)} (id {__0}, {_seenEvents.Count}/{MaxEventLog}) phase={MenuState.Current} scenes=[{MenuState.SceneList}]");
                if (_stateEvents.TryGetValue(__0, out var kind)) MenuState.OnEvent(kind, _eventNames.TryGetValue(__0, out var kn) ? kn : null);
                if (_loadEvents.Contains(__0)) { EnsureInstalled(); ApplyConfig(true); }
                else if (_matchEvents.Contains(__0)) { EnsureInstalled(); if (_installed) PatchKit.ResetMatchState(); /* v9.3-pre1: per-player state slots of the DRB caves start every match empty */ if (!_applied) ApplyConfig(false); else if (_pending) ApplyPendingAtMatchStart(); }
            }
            catch (Exception e) { try { Instance.Log.LogWarning("FM27Meta: " + e.Message); } catch { } }
        }

        /// r5: called every frame from the window; once game_plugin.dll is loaded, checks the sites (read-only) so that the window can show a conflict group before the first install
        static bool _probed; static long _probeAt;
        internal static void EarlyProbe()
        {
            if (_probed || _installAttempted) return;
            long now = Environment.TickCount64; if (now < _probeAt) return; _probeAt = now + 1000;
            var mod = GetModuleHandleW("game_plugin.dll"); if (mod == IntPtr.Zero) return;
            _probed = true;
            PatchKit.Probe(mod);
            if (GroupLogic.ConflictKey.Length > 0) Instance.Log.LogInfo("FM27Meta: site check before the install: group(s) " + GroupLogic.ConflictKey.TrimEnd(',') + " conflict with another mod (shown as disabled in the window)");
        }

        static bool _warnedNoModule;
        static void EnsureInstalled()
        {
            if (_installAttempted) return;
            var mod = GetModuleHandleW("game_plugin.dll");
            if (mod == IntPtr.Zero) { if (!_warnedNoModule) { _warnedNoModule = true; Instance.Log.LogWarning("FM27Meta: game_plugin.dll not loaded yet; will retry"); } return; }   // 1.3.0: the window may ask before the first load event, so a missing module is retried
            _installAttempted = true;
            PatchKit.SetSkip("");   // nothing is skipped: every site is installed
            _installed = PatchKit.Install(mod, Instance.Log);
        }

        /// Re-reads the .cfg file, then resets the patch settings and writes the enabled ones into the patch memory.
        static bool _applied; static string _lastKey = ""; static Snapshot _appliedSnap; static volatile bool _pending;
        /* Writes the patch settings only when they changed, and only from a save-load event (no match is being simulated then) or from the on/off window while it is unlocked (main menu, or between matches in LockMode idle).
           Match events never rewrite them: the game simulates the watched match, highlights and the result on several threads at once,
           and a reset in the middle of a running match made every replay come out different. */
        static void ApplyConfig(bool fromLoad, bool force = false, string reason = null, Snapshot snap = null)
        {
            if (!_installed) return;
            if (fromLoad) { try { Instance.Config.Reload(); } catch { } _pending = false; _hot.OnLoad(); }
            var s = snap ?? CurrentSnapshot();
            bool masterOn = s.Master;
            var on = s.St;
            var key = s.Key;
            if (!force && _applied && key == _lastKey) return;
            var set = StateLogic.Build(s, out int groupCells);
            /* counters are cleared first; clearing after Apply used to wipe the lever settings written at cfg 0xF000 and above */
            if (!_applied) PatchKit.ResetCounters();
            PatchKit.ResetDefaults();
            PatchKit.Apply(set, _ => { });
            _applied = true; _lastKey = key; _appliedSnap = s;
            Instance.Log.LogInfo($"FM27Meta: applied ({reason ?? (fromLoad ? "save load" : "match start")}) {GroupLogic.Summary(masterOn, on)} cells written={set.Count} (cells of switched-off groups={groupCells}) sites installed={PatchKit.Installed.Count}/{PatchKit.SiteCount}");
        }

        // ---- group state, used by the window (ToggleUi) ----
        internal static bool Master => _master.Value;
        /// state of group i: plain group 1 = on / 0 = off; choice group = option index
        internal static int GroupValue(int i) => GroupLogic.IsDisabled(i) ? Groups.All[i].OffState : Groups.All[i].IsChoice ? GroupLogic.ParseChoice(Groups.All[i], _choiceCfg[i].Value) : (_groupCfg[i].Value ? 1 : 0);
        internal static int[] GroupState() { var a = new int[Groups.All.Length]; for (int i = 0; i < a.Length; i++) a[i] = GroupValue(i); return a; }
        internal static bool Installed => _installed;

        internal static Snapshot CurrentSnapshot()
        {
            return new Snapshot { Master = _master.Value, St = GroupState() };
        }
        internal static bool SetSnapshot(Snapshot s, string reason, out string why) => SetState(s.Master, s.St, reason, out why);

        // ---- hot reload of the .cfg file (edited by hand): FileSystemWatcher -> debounce -> reload -> apply when no match runs ----
        static FileSystemWatcher _fsw; static long _dirtyAt; static volatile bool _dirty; static string _selfHash = "";
        const long DebounceMs = 400;
        static string FileHash()
        {
            try { using var fs = new FileStream(Instance.Config.ConfigFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); using var sha = System.Security.Cryptography.SHA256.Create(); return Convert.ToHexString(sha.ComputeHash(fs)); }
            catch { return ""; }
        }
        static void StartWatcher()
        {
            try
            {
                string path = Instance.Config.ConfigFilePath; _selfHash = FileHash();
                _fsw = new FileSystemWatcher(Path.GetDirectoryName(path), Path.GetFileName(path)) { NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName | NotifyFilters.CreationTime };
                FileSystemEventHandler h = (s, e) => { _dirtyAt = Environment.TickCount64; _dirty = true; };
                _fsw.Changed += h; _fsw.Created += h; _fsw.Renamed += (s, e) => { _dirtyAt = Environment.TickCount64; _dirty = true; };
                _fsw.EnableRaisingEvents = true;
                Instance.Log.LogInfo("FM27Meta: watching " + path + " for changes (hot reload)");
            }
            catch (Exception e) { try { Instance.Log.LogWarning("FM27Meta: cfg file watcher not started (" + e.Message + ")"); } catch { } }
        }
        /// called every frame from ToggleUi.Tick (main thread)
        internal static void PollReload()
        {
            if (!_dirty || Environment.TickCount64 - _dirtyAt < DebounceMs) return;
            _dirty = false;
            try { DoReload(); } catch (Exception e) { try { Instance.Log.LogWarning("FM27Meta: cfg reload failed: " + e.Message); } catch { } }
        }
        static readonly HotReloadCore _hot = new();
        static void DoReload()
        {
            string h = FileHash(); if (h == "" || h == _selfHash) return;     // our own save, or the file is not readable right now (the app is renaming it)
            _selfHash = h;
            try { Instance.Config.Reload(); } catch (Exception e) { Instance.Log.LogWarning("FM27Meta: cfg reload: file not readable (" + e.Message + ")"); return; }
            _hot.GetApplied = () => _applied ? _appliedSnap : null;
            _hot.Apply = (sn, why) => ApplyConfig(false, true, why, sn);
            _hot.Log = m => Instance.Log.LogInfo("FM27Meta: " + m);
            bool ce = MenuState.CanEdit(out string why2);
            _hot.OnChanged(CurrentSnapshot(), _installed, ce, why2);
            _pending = _hot.Pending;
        }
        static void ApplyPendingAtMatchStart()
        {
            _hot.Pending = _pending; _hot.Apply = (sn, why) => ApplyConfig(false, true, why, sn);
            _hot.OnMatchStart(MenuState.Current == MenuState.Phase.InGame, MenuState.LockMode, CurrentSnapshot);
            _pending = _hot.Pending;
        }

        /// Sets the master switch and/or group states (null = keep), stores them in the .cfg file and writes the cells into the patch memory right away.
        /// Refused while MenuState says the settings are locked (a save is loaded or a match runs). Returns false with the reason when refused.
        internal static bool SetState(bool? master, int[] on, string reason, out string why)
        {
            if (!MenuState.CanEdit(out why)) { try { Instance.Log.LogInfo($"FM27Meta: change refused ({reason}): locked, {why}"); } catch { } return false; }
            try
            {
                bool save = Instance.Config.SaveOnConfigSet; Instance.Config.SaveOnConfigSet = false;
                try
                {
                    if (master.HasValue) _master.Value = master.Value;
                    if (on != null) for (int i = 0; i < on.Length; i++) { if (GroupLogic.IsDisabled(i)) continue; /* r5: the cfg value of a conflict group stays as the user wrote it */ if (Groups.All[i].IsChoice) _choiceCfg[i].Value = Groups.All[i].Choices[Math.Max(0, Math.Min(on[i], Groups.All[i].Choices.Length - 1))].Id; else _groupCfg[i].Value = on[i] != 0; }
                }
                finally { Instance.Config.SaveOnConfigSet = save; }
                Instance.Config.Save(); _selfHash = FileHash();
                EnsureInstalled();
                if (_installed) ApplyConfig(false, true, "window: " + reason);
                else Instance.Log.LogInfo($"FM27Meta: saved ({reason}) {GroupLogic.Summary(_master.Value, GroupState())}; patch not installed yet, written at the first save load or match");
                return true;
            }
            catch (Exception e) { why = "error"; try { Instance.Log.LogWarning("FM27Meta: state change failed: " + e.Message); } catch { } return false; }
        }
    }
}
