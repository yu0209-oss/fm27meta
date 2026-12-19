using System;
using System.Linq;
using UnityEngine;

namespace FM27Meta
{
    /// IMGUI view of the window (alternative backend). Only calls this game build still has are used:
    ///   GUI.Box / Label / Button / Toggle (Rect based, String + GUIStyle overloads), BeginGroup / EndGroup (clip), GUI.color / enabled / matrix, GUIStyle setters,
    ///   Texture2D(1x1) + SetPixel + Apply for the fill, Event getters.
    /// Not used (stripped in the game's interop, "Method unstripping failed"): GUI.DrawTexture, GUI.BeginScrollView/EndScrollView, GUILayout.*, GUI.Window and text fields.
    /// The list is clipped with BeginGroup and scrolled by hand (mouse wheel, [^] [v] buttons, drag on the bar).
    internal static class ImguiView
    {
        public static string Step = "";
        static bool _init; static string _fontKey = "";
        static GUIStyle _sLabel, _sSmall, _sNote, _sTitle, _sBtn, _sToggle, _sStatusOk, _sStatusLock, _sFill, _sTitle2;
        static Texture2D _white;
        static float[] _rowH; static string[] _tTitle, _tDesc, _tNote; static string _layoutKey = "";
        static float _scroll; static bool _dragging, _sbDrag; static Vector2 _dragOff;
        static int _overFrame = -100;                // frame of the last OnGUI pass in which the pointer was over the window
        static Rect _win = new Rect(-1, 24, 640, 100);
        static readonly Color Ink = new Color(0.90f, 0.92f, 0.95f, 1f), Dim = new Color(0.62f, 0.66f, 0.72f, 1f), Amber = new Color(1f, 0.78f, 0.35f, 1f), Green = new Color(0.55f, 0.92f, 0.62f, 1f);

        public static bool PointerOver() => Time.frameCount - _overFrame <= 2;      // the 2-frame expiry frees the UI if OnGUI ever stops
        public static void Reset() { _overFrame = -100; _dragging = false; _sbDrag = false; }

        static void Paint(GUIStyle s, Color c) { s.normal.textColor = c; s.hover.textColor = c; s.active.textColor = c; s.focused.textColor = c; s.onNormal.textColor = c; s.onHover.textColor = c; s.onActive.textColor = c; s.onFocused.textColor = c; }

        static void InitStyles()
        {
            string key = UiSettings.Font.Value + "|" + UiSettings.OsFont.Value;
            if (_init && key == _fontKey && _white != null && _sFill != null) return;
            Step = "InitStyles";
            _fontKey = key; _init = true;
            var f = ToggleUi.ImguiFont(); var sk = GUI.skin;
            /* the interop has no GUIStyle copy constructor: text styles start blank (new GUIStyle(), colours set below), button and toggle reuse the skin's own styles and are changed in place */
            GUIStyle Mk(GUIStyle src, int size, Color c, bool wrap, FontStyle fs = FontStyle.Normal)
            { var s = src ?? new GUIStyle(); s.font = f; s.fontSize = size; s.wordWrap = wrap; s.fontStyle = fs; s.richText = false; Paint(s, c); return s; }
            _sLabel = Mk(null, 14, Ink, true); _sSmall = Mk(null, 12, Dim, true); _sNote = Mk(null, 12, Amber, true);
            _sTitle = Mk(null, 16, Ink, false, FontStyle.Bold); _sBtn = Mk(sk.button, 13, Ink, false); _sToggle = Mk(sk.toggle, 14, Ink, false, FontStyle.Bold);
            _sTitle2 = Mk(null, 14, Ink, false, FontStyle.Bold); _sStatusOk = Mk(null, 13, Green, true); _sStatusLock = Mk(null, 13, Amber, true);
            _sBtn.alignment = TextAnchor.MiddleCenter; _layoutKey = "";
            // fill: a style whose background is a 1x1 white texture; the colour comes from GUI.color (GUI.DrawTexture is stripped in this build)
            if (_white == null)
            {
                _white = new Texture2D(1, 1); _white.SetPixel(0, 0, Color.white); _white.Apply();
                try { _white.hideFlags = HideFlags.HideAndDontSave; } catch { }
            }
            _sFill = new GUIStyle(); _sFill.normal.background = _white;
        }

        static void Fill(Rect r, Color c) { var old = GUI.color; GUI.color = c; GUI.Box(r, "", _sFill); GUI.color = old; }

        static void Relayout(float width)
        {
            string key = $"{UiSettings.Lang.Value}|{_fontKey}|{(int)width}|{GroupLogic.ConflictKey}";
            if (key == _layoutKey && _rowH != null) return;
            Step = "Relayout";
            _layoutKey = key; int n = Groups.All.Length;
            _rowH = new float[n]; _tTitle = new string[n]; _tDesc = new string[n]; _tNote = new string[n];
            for (int i = 0; i < n; i++)
            {
                var g = Groups.All[i]; _tTitle[i] = ToggleUi.Title(g, i); _tDesc[i] = ToggleUi.DescFull(g); _tNote[i] = ToggleUi.Note(g);
                float h = 26f + _sSmall.CalcHeight(new GUIContent(_tDesc[i]), width - 28f);
                if (_tNote[i].Length > 0) h += 2f + _sNote.CalcHeight(new GUIContent(_tNote[i]), width - 28f);
                _rowH[i] = h + 12f;
            }
        }

        public static void OnGui(Event ev)
        {
            Step = "OnGui";
            if (ev.type == EventType.KeyDown && ev.keyCode != KeyCode.None && ev.keyCode.ToString() == ToggleUi.KeyName) { ToggleUi.ToggleVisible(); ev.Use(); }
            if (!ToggleUi.Visible) return;
            InitStyles();
            float sc = UiSettings.Scale.Value > 0.1f ? UiSettings.Scale.Value : Mathf.Clamp(Screen.height / 1080f, 1f, 3f);
            float sw = Screen.width / sc, sh = Screen.height / sc;
            var oldM = GUI.matrix; GUI.matrix = Matrix4x4.TRS(Vector3.zero, Quaternion.identity, new Vector3(sc, sc, 1f));
            var oldDepth = GUI.depth; GUI.depth = -10000;
            try { DrawWindow(ev, sw, sh); }
            finally { GUI.matrix = oldM; GUI.depth = oldDepth; GUI.color = Color.white; GUI.enabled = true; }
        }

        static void DrawWindow(Event ev, float sw, float sh)
        {
            const float M = 10f, W = 640f, SB = 14f;
            int n = Groups.All.Length; bool canEdit = MenuState.CanEdit(out string why);
            float inner = W - 2 * M - SB - 4f;
            Relayout(inner);
            float listFull = 0; for (int i = 0; i < n; i++) listFull += _rowH[i];
            float chrome = 30f + 28f + 34f + 36f + 72f;                     // header, status, master row, buttons, footer
            float listH = Mathf.Max(120f, Mathf.Min(listFull, sh - chrome - 70f));
            bool collapsed = ToggleUi.Collapsed;
            float winW = collapsed ? 330f : W, winH = collapsed ? 30f : chrome + listH + 2 * M;
            if (_win.x < 0) _win.x = ToggleUi.WinX >= 0 ? ToggleUi.WinX : Mathf.Max(8f, sw - winW - 16f);
            _win.width = winW; _win.height = winH;
            _win.x = Mathf.Clamp(_win.x, 0f, Mathf.Max(0f, sw - 60f)); _win.y = Mathf.Clamp(_win.y, 0f, Mathf.Max(0f, sh - 30f));
            var r = _win; var mp = ev.mousePosition;
            bool over = r.Contains(mp);
            if (over && (ev.type == EventType.Repaint || ev.type == EventType.Layout || ev.type == EventType.MouseDown || ev.type == EventType.MouseUp || ev.type == EventType.MouseDrag || ev.type == EventType.ScrollWheel)) _overFrame = Time.frameCount;

            Step = "frame"; Fill(new Rect(r.x - 1, r.y - 1, r.width + 2, r.height + 2), new Color(0.35f, 0.55f, 0.85f, 1f));
            Fill(r, new Color(0.075f, 0.085f, 0.105f, 0.97f));

            // title bar: drag, fold, close
            Step = "title bar";
            var bar = new Rect(r.x, r.y, r.width, 30f); Fill(bar, new Color(0.13f, 0.17f, 0.24f, 1f));
            GUI.Label(new Rect(r.x + M, r.y + 4f, r.width - 100f, 24f), ToggleUi.WindowTitle, _sTitle);
            if (GUI.Button(new Rect(r.xMax - 70f, r.y + 4f, 28f, 22f), collapsed ? "[+]" : "[-]", _sBtn)) ToggleUi.SetCollapsed(!collapsed);
            if (GUI.Button(new Rect(r.xMax - 38f, r.y + 4f, 28f, 22f), "[X]", _sBtn)) ToggleUi.Visible = false;
            if (ev.type == EventType.MouseDown && ev.button == 0 && new Rect(r.x, r.y, r.width - 76f, 30f).Contains(mp)) { _dragging = true; _dragOff = mp - new Vector2(_win.x, _win.y); ev.Use(); }
            else if (_dragging && ev.type == EventType.MouseDrag) { _win.x = mp.x - _dragOff.x; _win.y = mp.y - _dragOff.y; ev.Use(); }
            else if (ev.type == EventType.MouseUp) { _dragging = false; _sbDrag = false; }

            if (!collapsed)
            {
                float y = r.y + 34f;
                Step = "status";
                GUI.Label(new Rect(r.x + M, y, r.width - 2 * M, 28f), ToggleUi.Status(canEdit, why), canEdit ? _sStatusOk : _sStatusLock); y += 30f;

                GUI.enabled = canEdit;
                Step = "master + buttons";
                bool master = Plugin.Master;
                bool nm = GUI.Toggle(new Rect(r.x + M, y, r.width - 2 * M, 24f), master, ToggleUi.MasterText, _sToggle); y += 30f;
                if (nm != master && canEdit) ToggleUi.SetMaster(nm);
                float bw = (r.width - 2 * M - 8f) / 2f;
                if (GUI.Button(new Rect(r.x + M, y, bw, 26f), ToggleUi.T("순정(원본)", "Original"), _sBtn) && canEdit) ToggleUi.AllOff();
                if (GUI.Button(new Rect(r.x + M + bw + 8f, y, bw, 26f), ToggleUi.T("현실적(권장)", "Realistic"), _sBtn) && canEdit) ToggleUi.Defaults();
                y += 32f;
                GUI.enabled = true;

                // list: clipped with BeginGroup, scrolled by hand (toggles are greyed while locked, texts and the bar stay readable)
                Step = "list";
                var area = new Rect(r.x + M, y, r.width - 2 * M, listH);
                float maxScroll = Mathf.Max(0f, listFull - listH);
                if (ev.type == EventType.ScrollWheel && area.Contains(mp)) { _scroll += ev.delta.y * 24f; ev.Use(); }
                var track = new Rect(area.xMax - SB, area.y, SB, listH);
                if (maxScroll > 0f)
                {
                    if (ev.type == EventType.MouseDown && ev.button == 0 && track.Contains(mp)) { _sbDrag = true; ev.Use(); }
                    if (_sbDrag && (ev.type == EventType.MouseDown || ev.type == EventType.MouseDrag)) { _scroll = ((mp.y - area.y) / listH - listH / listFull * 0.5f) * listFull; ev.Use(); }
                }
                _scroll = Mathf.Clamp(_scroll, 0f, maxScroll);
                GUI.BeginGroup(new Rect(area.x, area.y, area.width - SB - 2f, listH));
                try
                {
                    float ry = -_scroll;
                    for (int i = 0; i < n; i++)
                    {
                        var g = Groups.All[i]; int st = Plugin.GroupValue(i); bool v = st != 0; bool nv = v;
                        if (i % 2 == 0) Fill(new Rect(0, ry, inner + 6f, _rowH[i]), new Color(1f, 1f, 1f, 0.035f));
                        if (g.IsChoice)
                        {   // title line: label + one button per option, the chosen one tinted
                            GUI.Label(new Rect(6f, ry + 2f, inner - 12f - 3 * 54f, 24f), _tTitle[i], _sTitle2);
                            GUI.enabled = canEdit;
                            for (int k = 0; k < g.Choices.Length; k++)
                            {
                                var old = GUI.color; if (k == st) GUI.color = new Color(0.45f, 0.65f, 1f, 1f);
                                bool hit = GUI.Button(new Rect(inner - 6f - (g.Choices.Length - k) * 54f + 6f, ry + 2f, 50f, 22f), ToggleUi.ChoiceName(g.Choices[k]), _sBtn);
                                GUI.color = old;
                                if (hit && canEdit && k != st) ToggleUi.SetGroup(i, k);
                            }
                            GUI.enabled = true;
                        }
                        else
                        {
                            GUI.enabled = canEdit;
                            nv = GUI.Toggle(new Rect(6f, ry + 2f, inner - 12f, 24f), v, _tTitle[i], _sToggle);
                            GUI.enabled = true;
                        }
                        float dh = _sSmall.CalcHeight(new GUIContent(_tDesc[i]), inner - 28f);
                        GUI.Label(new Rect(26f, ry + 26f, inner - 28f, dh), _tDesc[i], _sSmall);
                        if (_tNote[i].Length > 0) GUI.Label(new Rect(26f, ry + 28f + dh, inner - 28f, _rowH[i] - 30f - dh), _tNote[i], _sNote);
                        if (!g.IsChoice && nv != v && canEdit) ToggleUi.SetGroup(i, nv ? 1 : 0);
                        ry += _rowH[i];
                    }
                }
                finally { GUI.EndGroup(); }
                // scroll bar: track, thumb, page buttons
                Fill(track, new Color(1f, 1f, 1f, 0.06f));
                if (maxScroll > 0f)
                {
                    float th = Mathf.Max(24f, listH * listH / listFull); float ty = track.y + (listH - th) * (_scroll / maxScroll);
                    Fill(new Rect(track.x + 2f, ty, SB - 4f, th), new Color(0.45f, 0.62f, 0.9f, 0.9f));
                }
                y += listH + 6f;
                GUI.enabled = true;

                // footer: counts, language, font, status line
                Step = "footer";
                int cnt = GroupLogic.CountOn(Plugin.GroupState());
                GUI.Label(new Rect(r.x + M, y, 300f, 22f), ToggleUi.CountText(cnt, n), _sSmall);
                if (GUI.Button(new Rect(r.xMax - M - 250f, y - 2f, 120f, 24f), ToggleUi.T("언어: 한국어", "Language: English"), _sBtn)) { ToggleUi.ToggleLang(); _layoutKey = ""; }
                if (GUI.Button(new Rect(r.xMax - M - 124f, y - 2f, 124f, 24f), ToggleUi.T("글꼴: ", "Font: ") + UiSettings.Font.Value, _sBtn)) ToggleUi.CycleFont();
                y += 24f;
                GUI.Label(new Rect(r.x + M, y, r.width - 2 * M, 22f), ToggleUi.T("글꼴 확인: 가나다라 한글 표시 ABC 123", "Font check: 가나다라 한글 표시 ABC 123"), _sSmall); y += 20f;
                GUI.Label(new Rect(r.x + M, y, r.width - 2 * M, 20f), "IMGUI | " + ToggleUi.Dbg, _sSmall);
            }

            // keep clicks, wheel and drags that land on the window away from other IMGUI users
            if (over && (ev.type == EventType.MouseDown || ev.type == EventType.MouseUp || ev.type == EventType.ScrollWheel)) ev.Use();
        }
    }
}
