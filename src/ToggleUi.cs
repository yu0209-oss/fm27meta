using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using BepInEx;
using BepInEx.Configuration;
using BepInEx.Unity.IL2CPP;
using HarmonyLib;
using Il2CppInterop.Runtime.Injection;
using UnityEngine;

namespace FM27Meta
{
    /// The behaviour Unity calls every frame (Update) and for IMGUI events (OnGUI). Registered once with ClassInjector (same pattern the FM27SkipIntro plugin uses for its clock helper).
    public class ToggleUiBehaviour : MonoBehaviour
    {
        public ToggleUiBehaviour(IntPtr ptr) : base(ptr) { }
        void Update() { ToggleUi.Tick(); }
        void OnGUI() { ToggleUi.OnGui(); }
    }

    /// Controller of the group on/off window. Two interchangeable views draw it:
    ///   UitkView  (UI Toolkit, main): our elements are added on top of the game's own UIDocument panel (second choice: a UIDocument with a PanelSettings of our own).
    ///   ImguiView (IMGUI, alternative): Rect based GUI.Box/Label/Button/Toggle only; the calls this game build has stripped (GUI.DrawTexture, ScrollView) are not used.
    /// cfg [UI] Backend = auto | uitk | imgui. auto = UI Toolkit first, IMGUI if UI Toolkit cannot be set up or keeps failing.
    /// Opens by itself at the main menu, F8 (cfg UI/Hotkey) opens/closes it, the title bar drags it, [-] folds it. Read-only once a save is loaded or a match runs (MenuState).
    internal static class ToggleUi
    {
        public enum Be : byte { None, Uitk, Imgui }

        static BasePlugin _plugin; static bool _dead;
        public static Be Backend = Be.None;
        public static bool Visible, Collapsed; static MenuState.Phase _lastPhase = MenuState.Phase.Menu;
        static KeyCode _keyCode = KeyCode.F8; public static string KeyName = "F8"; static bool _inputSysBroken, _legacyKeyBroken;
        static double _lastToggle; static bool _keyPrev, _lastCan = true; static string _lastWhy = "";
        public static float WinX = -1f, WinY = 24f;          // window position in view units; WinX < 0 = default (right edge)
        static bool _uitkFailedOver; static double _beNext, _beStart = -1; static int _uitkErrs, _imguiErrs; static string _beMode = "auto";

        public static void Start(BasePlugin plugin)
        {
            _plugin = plugin;
            try
            {
                MenuState.Configure(UiSettings.GameScene.Value, UiSettings.MatchScene.Value, UiSettings.Lock.Value);
                KeyName = (UiSettings.Key.Value ?? "F8").Trim();
                if (!Enum.TryParse(KeyName, true, out _keyCode)) { _keyCode = KeyCode.F8; KeyName = "F8"; }
                Collapsed = UiSettings.Collapsed.Value; Visible = UiSettings.ShowAtMenu.Value;
                _beMode = (UiSettings.Backend.Value ?? "auto").Trim().ToLowerInvariant();
                if (_beMode != "uitk" && _beMode != "imgui") _beMode = "auto";
                ClassInjector.RegisterTypeInIl2Cpp<ToggleUiBehaviour>();
                plugin.AddComponent<ToggleUiBehaviour>();
                plugin.Log.LogInfo($"FM27Meta: window ready (hotkey {KeyName}, language {UiSettings.Lang.Value}, lock {MenuState.LockMode}, backend {_beMode})");
            }
            catch (Exception e) { _dead = true; try { plugin.Log.LogWarning("FM27Meta: window could not start (" + Where(e) + "); groups can still be set in the .cfg file"); } catch { } }
        }

        public static void Log(string s) { try { _plugin.Log.LogInfo("FM27Meta: " + s); } catch { } }
        public static void Warn(string s) { try { _plugin.Log.LogWarning("FM27Meta: " + s); } catch { } }

        /// "Type: message @ first stack lines" so the log names the failing method (e.g. the stripped Unity call that threw "Method unstripping failed").
        public static string Where(Exception e)
        {
            string st = ""; try { st = e.StackTrace ?? ""; } catch { }
            var lines = st.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Take(2).ToArray();
            var inner = e.InnerException != null ? $" (inner {e.InnerException.GetType().Name}: {e.InnerException.Message})" : "";
            return $"{e.GetType().Name}: {e.Message}{inner}" + (lines.Length > 0 ? " @ " + string.Join(" <- ", lines) : " @ (no stack)");
        }

        // ---- IMGUI click-through block: UI Toolkit reads the mouse in DefaultEventSystem.Update; skipped while the pointer is over the IMGUI window (IMGUI backend only) ----
        static bool _blockInstalled;
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void InstallClickBlock()
        {
            if (_blockInstalled || !UiSettings.Block.Value) return; _blockInstalled = true;
            try
            {
                var ms = AccessTools.GetDeclaredMethods(typeof(UnityEngine.UIElements.DefaultEventSystem)).Where(m => m.Name == "Update").ToList();
                if (ms.Count != 1) { Log($"click-through block skipped (DefaultEventSystem.Update overloads: {ms.Count})"); return; }
                new Harmony("local.fm27.meta.ui").Patch(ms[0], prefix: new HarmonyMethod(typeof(ToggleUi), nameof(ClickBlockPrefix)));
                Log("click-through block installed (IMGUI backend: DefaultEventSystem.Update skipped while the pointer is over the window)");
            }
            catch (Exception e) { Warn("click-through block not installed (" + Where(e) + ")"); }
        }
        public static bool ClickBlockPrefix()
        {
            try { return !(Visible && !_dead && Backend == Be.Imgui && ImguiView.PointerOver()); } catch { return true; }
        }

        // ---- backend selection ----
        static void ChooseBackend()
        {
            double now = Environment.TickCount64 / 1000.0; if (now < _beNext) return; _beNext = now + 0.5;
            if (_beStart < 0) _beStart = now;
            if (_beMode == "imgui") { UseImgui("cfg Backend=imgui"); return; }
            UitkView.Result r;
            try { r = UitkView.TryAttach(now - _beStart); }
            catch (Exception e) { Warn("UI Toolkit setup failed: " + Where(e)); try { UitkView.Teardown(); } catch { } r = UitkView.Result.Failed; }
            if (r == UitkView.Result.Attached) { Backend = Be.Uitk; Log("window backend: UI Toolkit (" + UitkView.Mode + ")"); }
            else if (r == UitkView.Result.Failed)
            {
                if (_beMode == "auto") UseImgui("UI Toolkit unavailable");
                else { _dead = true; Warn("Backend=uitk but UI Toolkit failed; window off (set Backend=auto or imgui, or edit the groups in the .cfg file)"); }
            }
        }

        static void UseImgui(string why)
        {
            Backend = Be.Imgui; _uitkFailedOver = true;
            Log("window backend: IMGUI (" + why + ")");
            InstallClickBlock();
        }

        // ---- per frame ----
        public static void Tick()
        {
            if (_dead) return;
            try
            {
                MenuState.Poll();
                var ph = MenuState.Current;
                if (ph != _lastPhase)
                {
                    _lastPhase = ph;
                    if (ph == MenuState.Phase.Menu) { if (UiSettings.ShowAtMenu.Value) Visible = true; }
                    else Visible = false;           // a save was opened: hide; F8 shows it again, read-only
                }
                bool ce = MenuState.CanEdit(out string cw);
                if (ce != _lastCan || cw != _lastWhy)
                {
                    Log($"settings {(ce ? "UNLOCKED" : "LOCKED (" + cw + ")")}: phase={ph} reason='{MenuState.LastReason}' lastEvent='{MenuState.LastEvent}' matchScene={MenuState.MatchScene} worldScene={MenuState.WorldScene} scenes=[{MenuState.SceneList}]");
                    _lastCan = ce; _lastWhy = cw;
                }
                try { Plugin.EarlyProbe(); } catch { }
                try { Plugin.PollReload(); } catch { }
                PollHotkey();
                if (Backend == Be.None) ChooseBackend();
                else if (Backend == Be.Uitk) TickUitk();
            }
            catch (Exception e) { Warn("window error in Tick: " + Where(e)); }
        }

        static void TickUitk()
        {
            try { UitkView.Update(); _uitkErrs = 0; }
            catch (Exception e)
            {
                _uitkErrs++; Warn($"window error in UI Toolkit view [{UitkView.Step}] ({_uitkErrs}/3): " + Where(e));
                if (_uitkErrs >= 3)
                {
                    try { UitkView.Teardown(); } catch { }
                    if (_beMode == "auto" && !_uitkFailedOver) UseImgui("UI Toolkit view kept failing");
                    else { _dead = true; Visible = false; Warn("window switched off after repeated errors; use the .cfg file"); }
                }
            }
        }

        public static void OnGui()
        {
            if (_dead) return;
            var ev = Event.current;
            try
            {
                if (Backend == Be.Imgui) ImguiView.OnGui(ev);
                else if (Backend == Be.None && ev != null && ev.type == EventType.KeyDown && _keyCode != KeyCode.None && ev.keyCode == _keyCode) ToggleVisible();
            }
            catch (Exception e)
            {
                ImguiView.Reset(); _imguiErrs++; Warn($"window error in IMGUI view [{ImguiView.Step}] ({_imguiErrs}/5): " + Where(e));
                if (_imguiErrs >= 5) { _dead = true; Visible = false; Warn("window switched off after repeated errors; use the .cfg file"); }
            }
        }

        // ---- hotkey: new Input System first (works with either backend), legacy Input as a second source, IMGUI key event as a third (IMGUI backend) ----
        static void PollHotkey()
        {
            if (!_inputSysBroken)
            {
                try { PollInputSystem(); return; }
                catch (Exception e) { _inputSysBroken = true; Log("Input System key polling off (" + Where(e) + ")"); }
            }
            if (!_legacyKeyBroken && Backend != Be.Imgui)
            {
                try { PollLegacy(); }
                catch (Exception e) { _legacyKeyBroken = true; Log("legacy Input key polling off (" + Where(e) + ")"); }
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void PollInputSystem()
        {
            var kb = UnityEngine.InputSystem.Keyboard.current; if (kb == null) return;
            if (!Enum.TryParse<UnityEngine.InputSystem.Key>(KeyName, true, out var k)) { _inputSysBroken = true; return; }
            var kc = kb[k]; bool down = kc.isPressed; if (kc.wasPressedThisFrame || (down && !_keyPrev)) ToggleVisible(); _keyPrev = down;
        }
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void PollLegacy() { if (_keyCode != KeyCode.None && Input.GetKeyDown(_keyCode)) ToggleVisible(); }

        public static void ToggleVisible()
        {
            double t = Environment.TickCount64 / 1000.0; if (t - _lastToggle < 0.25) return; _lastToggle = t;
            Visible = !Visible; Log("window " + (Visible ? "opened" : "closed"));
        }

        // ---- text ----
        public static bool Ko => UiSettings.Lang.Value != "en";
        public static string T(string ko, string en) => Ko ? ko : en;
        public static string Title(GroupDef g, int i) => $"{i + 1}. {(Ko ? g.NameKo : g.NameEn)}" + (g.DefaultOn ? "" : T("  [기본 꺼짐]", "  [off by default]")) + (GroupLogic.IsDisabled(i) ? "  [" + T(ConflictText.TitleKo, ConflictText.TitleEn) + "]" : "");
        /// window title (r5: with the short version tag)
        public static string WindowTitle => T("FM27 패치 설정", "FM27 patch settings") + " " + PatchKit.ShortTag + $"  [{KeyName}]";
        public static string ChoiceName(Choice c) => Ko ? c.NameKo : c.NameEn;
        /// description of a group; a choice group lists every option
        public static string DescFull(GroupDef g) => (g.IsChoice ? Desc(g) + "\n" + string.Join("\n", g.Choices.Select(c => $"[{ChoiceName(c)}] {(Ko ? c.DescKo : c.DescEn)}")) : Desc(g));
        public static string Desc(GroupDef g) => Ko ? g.ChangeKo : g.ChangeEn;
        public static string Note(GroupDef g)
        {
            if (GroupLogic.IsDisabled(GroupLogic.IndexOf(g.Id))) return "※ " + T(ConflictText.NoteKo, ConflictText.NoteEn);
            string n = Ko ? g.NoteKo : g.NoteEn; if (n.Length > 0) return "※ " + n;
            if (g.AlsoOff.Length == 0) return "";
            var names = string.Join(", ", g.AlsoOff.Select(id => { var o = Groups.All[GroupLogic.IndexOf(id)]; return Ko ? o.NameKo : o.NameEn; }));
            return Ko ? $"※ 이 묶음만 꺼도 일부 동작이 남습니다. 완전히 원래대로 하려면 함께 끄세요: {names}" : $"Note: some behaviour stays if only this group is off. To restore it fully also turn off: {names}";
        }
        public static string Status(bool canEdit, string why)
        {
            bool idle = MenuState.LockMode == "idle" && MenuState.Current == MenuState.Phase.InGame;
            return canEdit
                ? (idle ? T("게임 중(경기 사이): 바꿀 수 있습니다. 다음 경기부터 적용됩니다.", "In a game, between matches: you can change it; applies from the next match.")
                        : T("메인 메뉴: 체크로 켜고 끌 수 있습니다. 세이브를 불러오면 잠깁니다.", "Main menu: tick to turn on, untick to turn off. Locks once a save is loaded."))
                : (why == "match" ? T("경기 진행 중: 읽기 전용입니다.", "A match is running: read-only.")
                                  : T("세이브를 불러온 상태: 읽기 전용입니다. 메인 메뉴로 나가면 바꿀 수 있습니다.", "A save is loaded: read-only. Go back to the main menu to change it."));
        }
        public static string MasterText => T("패치 전체 사용 (끄면 원래 엔진)", "Patch enabled as a whole (off = original engine)");
        public static string CountText(int cnt, int n) => T($"켜짐 {cnt} / {n}  (마스터 {(Plugin.Master ? "켬" : "끔")})", $"On {cnt} / {n}  (master {(Plugin.Master ? "on" : "off")})");

        // ---- actions shared by both views (every one is checked again by Plugin.SetState against the lock) ----
        public static void SetMaster(bool v) => Plugin.SetState(v, null, "master " + (v ? "on" : "off"), out _);
        public static void SetGroup(int i, int v) { if (GroupLogic.IsDisabled(i)) { Log($"group {Groups.All[i].Id}: change refused (disabled, conflicts with another mod)"); return; } var on = Plugin.GroupState(); on[i] = v; var g = Groups.All[i]; Plugin.SetState(null, on, $"{g.Id} {(g.IsChoice ? g.Choices[v].Id : v != 0 ? "on" : "off")}", out _); }
        public static void AllOn() => Plugin.SetState(true, GroupLogic.AllOn(), "all on", out _);
        /// presets of the basic view: Original = every group off, Realistic = the default group states (all on)
        public static void AllOff() => Plugin.SetSnapshot(StateLogic.Original(), "preset original", out _);
        public static void Defaults() => Plugin.SetSnapshot(StateLogic.Defaults(), "preset realistic (defaults)", out _);
        public static void ToggleLang() { UiSettings.Lang.Value = Ko ? "en" : "ko"; }
        public static void CycleFont() { UiSettings.Font.Value = UiSettings.Font.Value == "auto" ? "os" : UiSettings.Font.Value == "os" ? "fallback" : UiSettings.Font.Value == "fallback" ? "default" : "auto"; }
        public static void SetCollapsed(bool v) { Collapsed = v; try { UiSettings.Collapsed.Value = v; } catch { } }
        public static string Dbg => $"{(Backend == Be.Uitk ? UitkFont.Info : FontInfo)} | {MenuState.Current} | scenes: {MenuState.SceneList}";

        // ---- fonts (shared) ----
        static Font _osFont; static bool _osHasHangul, _defHasHangul, _fontsBuilt;
        public static string FontInfo = "";
        public static void EnsureFonts()
        {
            if (_fontsBuilt) return; _fontsBuilt = true;
            string mode = UiSettings.Font.Value;
            if (_osFont == null)
            {
                try { _osFont = Font.CreateDynamicFontFromOSFont(UiSettings.OsFont.Value, 16); } catch (Exception e) { Log("OS font '" + UiSettings.OsFont.Value + "' not created: " + Where(e)); }
            }
            Font def = null;
            try { def = Resources.GetBuiltinResource<Font>("LegacyRuntime.ttf"); } catch { }
            if (def == null) { try { def = Resources.GetBuiltinResource<Font>("Arial.ttf"); } catch { } }
            try { _defHasHangul = def != null && def.HasCharacter('한'); } catch { _defHasHangul = false; }
            try { _osHasHangul = _osFont != null && _osFont.HasCharacter('한'); } catch { _osHasHangul = false; }
            FontInfo = $"font: Unity default Hangul={(def == null ? "n/a" : _defHasHangul ? "yes" : "NO")}, OS '{UiSettings.OsFont.Value}'={(_osFont == null ? "not loaded" : _osHasHangul ? "Hangul yes" : "Hangul NO")}, mode={mode}";
            Log(FontInfo);
        }
        /// IMGUI: the font to put on the styles (null = skin default).
        public static Font ImguiFont()
        {
            EnsureFonts();
            switch (UiSettings.Font.Value)
            {
                case "os": return _osFont;
                case "default": return null;
                default: return !_defHasHangul && _osFont != null && _osHasHangul ? _osFont : null;   // auto
            }
        }
    }
}
