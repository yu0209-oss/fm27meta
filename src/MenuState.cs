using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using UnityEngine;
using UnityEngine.SceneManagement;

namespace FM27Meta
{
    /// Tells whether the game is at the main menu (before a save is loaded), in a loaded game, or running a match, so the on/off window can lock itself.
    /// Signals (none of them could be tried in the running game when this was written; every transition is written to the log with the scene list so the next run can confirm them):
    ///  1. Unity scenes. The addressables catalog of the game lists the scenes InitScene, IntroScene, GameWorld, LoadingTransition, ManagerCreator, MatchPlayback, FantasyDraftScene, EnvironmentSelector and
    ///     changing rooms, and no separate main-menu scene, so the main menu is UI inside Init/Intro scene. "GameWorld loaded" = a game (save) is open; "MatchPlayback loaded" = a match is shown.
    ///  2. The UI events the plugin already sees in the GamePlugin.SendEvent hook (the same hook that applies the patch on EventFmxLoadGame):
    ///     EventFmxLoadGame / CreateGame / NewGameCreated / LoadedSaveGame / IsInGameWorldScene / GoToGameWorld = a game is being opened (locks before the scene appears, so the window cannot be changed while the save loads);
    ///     EventFmxGoToMatch / MatchStart / RequestQuickMatch / RequestInstantResult = a match is starting, EventFmxExitMatch = it ended;
    ///     EventFmxClearGame / QuitGame = back to the menu (used only when the scene signal never confirmed a game world).
    /// Phase: Menu -> InGame on an enter event or a game-world scene; InGame -> Menu when the game-world scene was seen and has been gone for GoneSeconds (or the fallback event rule).
    internal static class MenuState
    {
        public enum Kind : byte { None, Enter, MatchStart, MatchQuick, MatchEnd, Leave }
        public enum Phase : byte { Menu, InGame }

        const double GoneSeconds = 2.0, FallbackSeconds = 30.0, QuickMatchSeconds = 15.0, MatchStaleSeconds = 7200.0;
        public static volatile Phase Current = Phase.Menu;
        static volatile bool _matchSticky; static double _matchAt, _matchUntil;
        static bool _sawWorld, _eventLeave; static double _enterAt, _goneSince = -1, _lastPoll;
        static Regex _worldRx = new Regex("gameworld", RegexOptions.IgnoreCase), _matchRx = new Regex("matchplayback|fantasydraft", RegexOptions.IgnoreCase);
        static readonly Regex _holdRx = new Regex("loadingtransition", RegexOptions.IgnoreCase);   // a loading screen between scenes (match <-> game world) must not count as "the game world is gone"
        static bool _sceneApiBroken; static int _sceneErr;
        public static string SceneList = "";            // for the window footer and the log
        public static string LastReason = "start", LastEvent = "";
        public static bool WorldScene, MatchScene;
        public static string LockMode = "menu";         // "menu" = only before a save is loaded, "idle" = also in a game while no match runs (applies from the next match)
        public static Action<string> Log = _ => { };

        internal static Func<double> Clock = () => Environment.TickCount64 / 1000.0;   // thread-safe clock (no Unity call: events may arrive on another thread); replaceable for the state-machine test
        static double Now => Clock();

        public static void Configure(string worldPattern, string matchPattern, string lockMode)
        {
            try { if (!string.IsNullOrWhiteSpace(worldPattern)) _worldRx = new Regex(worldPattern, RegexOptions.IgnoreCase); } catch { }
            try { if (!string.IsNullOrWhiteSpace(matchPattern)) _matchRx = new Regex(matchPattern, RegexOptions.IgnoreCase); } catch { }
            LockMode = lockMode == "idle" ? "idle" : "menu";
        }

        public static bool MatchBusy { get { double t = Now; return t < _matchUntil || MatchScene || (_matchSticky && t - _matchAt < MatchStaleSeconds); } }

        /// true = the on/off settings may be changed now
        public static bool CanEdit(out string why)
        {
            if (MatchBusy) { why = "match"; return false; }
            if (LockMode == "menu" && Current == Phase.InGame) { why = "game"; return false; }
            why = ""; return true;
        }

        /// called from the SendEvent hook (any thread that sends UI events; only simple flag writes)
        public static void OnEvent(Kind k, string name = null)
        {
            double t = Now;
            if (k != Kind.None) { LastEvent = name ?? k.ToString(); try { Log($"FM27Meta: state event {LastEvent} -> {k} (phase={Current}, matchBusy={MatchBusy}, scenes=[{SceneList}])"); } catch { } }
            switch (k)
            {
                case Kind.Enter: if (Current == Phase.Menu) Go(Phase.InGame, "event: game opened"); break;
                case Kind.MatchStart: _matchSticky = true; _matchAt = t; break;
                case Kind.MatchQuick: _matchUntil = t + QuickMatchSeconds; break;
                case Kind.MatchEnd: _matchSticky = false; break;
                case Kind.Leave: if (Current == Phase.InGame && !_sawWorld) _eventLeave = true; break;
            }
        }

        static void Go(Phase p, string why)
        {
            if (p == Current) return;
            Current = p; LastReason = why; _goneSince = -1; _eventLeave = false;
            if (p == Phase.InGame) { _sawWorld = WorldScene; _enterAt = Now; }
            else { _sawWorld = false; }
            try { Log($"FM27Meta: phase {(p == Phase.Menu ? "MENU (settings open)" : "IN GAME (settings read-only)")} - {why}; scenes=[{SceneList}]"); } catch { }
        }

        /// once per frame from Update; scans the scene list at most every 0.25 s
        public static void Poll()
        {
            double t = Now; if (t - _lastPoll < 0.25) return; _lastPoll = t;
            bool world = false, match = false, hold = false;
            if (!_sceneApiBroken)
            {
                try
                {
                    int n = SceneManager.sceneCount; var names = new List<string>(n);
                    for (int i = 0; i < n; i++)
                    {
                        string raw = SceneManager.GetSceneAt(i).name ?? "";
                        string nm = SceneNames.Resolve(raw);          // the game names scenes by the GUID of the scene asset; SceneNames.g.cs (from the addressables catalog) gives the readable name
                        names.Add(nm == raw ? raw : nm + "(" + (raw.Length > 8 ? raw.Substring(0, 8) : raw) + ")");
                        // the cfg patterns are tried on the readable name and on the raw name (a cfg pattern may be a GUID)
                        if (_worldRx.IsMatch(nm) || _worldRx.IsMatch(raw)) world = true;
                        if (_matchRx.IsMatch(nm) || _matchRx.IsMatch(raw)) match = true;
                        if (_holdRx.IsMatch(nm) || _holdRx.IsMatch(raw)) hold = true;
                    }
                    string list = string.Join(",", names);
                    if (list != SceneList) { SceneList = list; try { Log($"FM27Meta: scenes [{list}] phase={Current} world={world} match={match}"); } catch { } }
                }
                catch (Exception e) { if (++_sceneErr >= 3) { _sceneApiBroken = true; try { Log("FM27Meta: scene list not readable (" + e.Message + "); relying on UI events only"); } catch { } } }
            }
            WorldScene = world; MatchScene = match;
            if (world) { _sawWorld = true; _goneSince = -1; if (Current == Phase.Menu) Go(Phase.InGame, "scene: game world loaded"); return; }
            if (Current != Phase.InGame) return;
            if (_sawWorld)
            {
                if (hold) _goneSince = -1;
                else if (_goneSince < 0) _goneSince = t;
                else if (t - _goneSince >= GoneSeconds && !match) Go(Phase.Menu, "scene: game world gone");
            }
            else if (_eventLeave && t - _enterAt >= FallbackSeconds && !MatchBusy) Go(Phase.Menu, "fallback: leave event, game-world scene was never seen");
        }
    }
}
