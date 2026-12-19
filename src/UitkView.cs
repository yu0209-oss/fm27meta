using System;
using System.Collections.Generic;
using UnityEngine;
using UnityEngine.InputSystem;
using UnityEngine.UIElements;

namespace FM27Meta
{
    /// UI Toolkit view of the window (main backend).
    /// Attach: our VisualElement tree is added as the last child of the rootVisualElement of the game's own UIDocument panel (the one with the highest sorting order).
    /// Fallback: if the game has no usable UIDocument after a grace time, a GameObject with a UIDocument and a PanelSettings of our own is created.
    /// Everything is built from absolutely positioned Labels and plain boxes, so it does not depend on a theme style sheet; the check marks are text ("[x]" / "[ ]").
    /// Input is polled from the new Input System (Mouse.current) and mapped onto our own layout, so no UI Toolkit event callbacks or delegates are needed
    /// (Clickable.OnMouseUp and friends are placeholders in this interop). The container is pickable, so UI Toolkit hands clicks over the window to it and not to the menu behind.
    /// All coordinates below are "design units" (640 wide window); the panel scale factor _sc maps them to panel units.
    internal static class UitkView
    {
        public enum Result : byte { Wait, Attached, Failed }
        public static string Step = "", Mode = "";
        const double GraceSeconds = 8.0;           // wait this long for a game UIDocument before using a panel of our own

        // ---- tree ----
        static VisualElement _parent, _win, _head, _body, _viewport, _content, _thumb, _track;
        static UnityEngine.GameObject _ownGo; static PanelSettings _ownPs; static double _ownSince, _lastAttach;
        static Txt _title, _fold, _close, _status, _master, _bAll, _bNone, _count, _bLang, _bFont, _fcheck, _dbg;
        static Row[] _rows; static readonly List<Label> _labels = new List<Label>(); static readonly List<VisualElement> _els = new List<VisualElement>(); static int _hideFrames; static bool _audited; public static PanelSettings GamePanelSettings; static bool _fbTried;
        // ---- state ----
        static float _sc = 1f, _pw, _ph, _scroll, _contentH, _listH, _winW, _winH, _footY;
        static float _lSc, _lPh, _lPw; static bool _lCollapsed, _lLayoutOk; static string _lLang = "";
        static bool _dragging, _sbDrag, _barOn, _clipOk = true, _visInit, _firstLogged; static Vector2 _dragOff; static string _fontKey = "";
        static double _lastCheck, _lastBring;
        static readonly Color Ink = new Color(0.90f, 0.92f, 0.95f, 1f), Dim = new Color(0.62f, 0.66f, 0.72f, 1f), Amber = new Color(1f, 0.78f, 0.35f, 1f), Green = new Color(0.55f, 0.92f, 0.62f, 1f);
        static readonly Color PanelBg = new Color(0.075f, 0.085f, 0.105f, 0.97f), Accent = new Color(0.35f, 0.55f, 0.85f, 1f), HeadBg = new Color(0.13f, 0.17f, 0.24f, 1f), BtnBg = new Color(0.20f, 0.26f, 0.36f, 1f), Zebra = new Color(1f, 1f, 1f, 0.035f);
        const float W = 640f, WC = 330f, HeadH = 30f, M = 10f, SB = 12f, ListTop = 96f, FootH = 72f;   // ListTop and the rest of the body are body-local (below the header)

        sealed class Txt
        {
            public Label L; string _t; Color _c, _b; bool _hasC, _hasB; float _o = 1f;
            public void Set(string s) { if (s == _t) return; _t = s; L.text = s; }
            public void SetColor(Color c) { if (_hasC && c == _c) return; _hasC = true; _c = c; L.style.color = new StyleColor(c); }
            public void SetBg(Color c) { if (_hasB && c == _b) return; _hasB = true; _b = c; L.style.backgroundColor = new StyleColor(c); }
            public void SetOpacity(float o) { if (Math.Abs(o - _o) < 0.001f) return; _o = o; L.style.opacity = new StyleFloat(o); }
        }
        sealed class Row { public VisualElement El; public Txt Title, Desc, Note; public Txt[] Btn; }
        const float ChW = 46f, ChGap = 4f;                                  // choice buttons on the title line of a choice group (design units)
        static float ChoiceX(int k, int n) => (W - 2 * M - SB - 6f) - n * ChW - (n - 1) * ChGap - 6f + k * (ChW + ChGap);   // x inside the list content

        // ---- style helpers ----
        static bool _enumCtorBroken; static string _enumPath = "ctor";
        /// StyleEnum<T>(T) is a generic native constructor; if it fails the struct is filled field by field (no native call at all).
        static StyleEnum<T> En<T>(T v) where T : unmanaged, Enum
        {
            if (!_enumCtorBroken)
            {
                try { return new StyleEnum<T>(v); }
                catch (Exception e) { _enumCtorBroken = true; _enumPath = "fields"; ToggleUi.Warn("UI Toolkit: StyleEnum constructor failed [" + ToggleUi.Where(e) + "]; filling the struct directly"); }
            }
            var s = new StyleEnum<T>(); s.m_Value = v; s.m_Keyword = StyleKeyword.Undefined; return s;
        }
        static StyleLength Len(float v) => new StyleLength(v);
        static void Abs(VisualElement e, float x, float y, float w, float h)
        {
            var s = e.style; s.position = En(Position.Absolute);
            s.left = Len(x * _sc); s.top = Len(y * _sc);
            if (w > 0) s.width = Len(w * _sc);
            if (h > 0) s.height = Len(h * _sc);
        }
        static void Place(VisualElement e, float x, float y, float w, float h)
        {
            var s = e.style; s.left = Len(x * _sc); s.top = Len(y * _sc);
            if (w > 0) s.width = Len(w * _sc);
            if (h > 0) s.height = Len(h * _sc);
        }
        static VisualElement Box(VisualElement parent, float x, float y, float w, float h, Color bg)
        {
            var e = new VisualElement(); Abs(e, x, y, w, h); e.style.backgroundColor = new StyleColor(bg); parent.Add(e); _els.Add(e); return e;
        }
        /// Absolute label; h > 0 = fixed box height, h = 0 = automatic height.
        static Txt Text(VisualElement parent, float x, float y, float w, float h, float size, Color c, bool bold = false, bool button = false)
        {
            var l = new Label(""); Abs(l, x, y, w, h);
            var s = l.style; s.fontSize = Len(size * _sc); s.color = new StyleColor(c);
            if (bold) s.unityFontStyleAndWeight = En(FontStyle.Bold);
            if (button) { s.backgroundColor = new StyleColor(BtnBg); s.paddingLeft = Len(6f * _sc); s.paddingTop = Len(3f * _sc); }
            parent.Add(l); _labels.Add(l); _els.Add(l);
            var t = new Txt { L = l }; t.Set(""); return t;
        }
        static Txt RowLabel(VisualElement parent, float size, Color c, bool bold, float padL)
        {
            var l = new Label(""); var s = l.style; s.fontSize = Len(size * _sc); s.color = new StyleColor(c); s.paddingLeft = Len(padL * _sc); s.paddingRight = Len(4f * _sc);
            if (bold) s.unityFontStyleAndWeight = En(FontStyle.Bold);
            parent.Add(l); _labels.Add(l); _els.Add(l); return new Txt { L = l };
        }

        // ---- attach ----
        public static Result TryAttach(double elapsed)
        {
            if (_win != null) return Result.Attached;
            Step = "find UIDocument";
            UIDocument best = null; float bestKey = float.MinValue; int total = 0; string seen = "";
            var docs = UnityEngine.Object.FindObjectsOfType<UIDocument>();
            for (int i = 0; i < docs.Length; i++)
            {
                var d = docs[i]; if (d == null) continue; total++;
                VisualElement root = null; try { root = d.rootVisualElement; } catch { }
                float key = 0f; bool screen = true;
                try { var ps = d.panelSettings; if (ps != null) { key = ps.sortingOrder * 1000f; if ((int)ps.renderMode != 0 || ps.targetTexture != null) screen = false; } } catch { }
                try { key += d.sortingOrder; } catch { }
                float rw = 0f, rh = 0f; if (root != null) { var rl = root.layout; rw = rl.width; rh = rl.height; }
                bool ok = screen && rw > 8f && rh > 8f;
                if (seen.Length < 400) seen += $"[{d.gameObject.name} root={(root == null ? "null" : $"{rw:0}x{rh:0}")} sort={key:0}{(screen ? "" : " not-screen-space")}] ";
                if (ok && key > bestKey) { best = d; bestKey = key; }
            }
            if (best != null)
            {
                _parent = best.rootVisualElement; Mode = $"on the game's UIDocument '{best.gameObject.name}'";
                try { GamePanelSettings = best.panelSettings; } catch { }
                if (_ownGo != null && best.gameObject != _ownGo) { try { UnityEngine.Object.Destroy(_ownGo); } catch { } _ownGo = null; }   // an empty panel of our own made while waiting is not needed any more
                if (_ownGo != null) Mode = "own UIDocument + PanelSettings";
                ToggleUi.Log($"UI Toolkit: UIDocuments={total}, chosen '{best.gameObject.name}' sortKey={bestKey:0}; {seen}");
                Build(); return Result.Attached;
            }
            double now = Environment.TickCount64 / 1000.0;
            if (_ownGo != null) return now - _ownSince < 6.0 ? Result.Wait : Result.Failed;     // our own panel gets its size a frame or two after creation
            if (elapsed < GraceSeconds) return Result.Wait;
            ToggleUi.Log($"UI Toolkit: no usable game UIDocument after {elapsed:0}s (found {total}: {seen}); creating a panel of our own");
            _ownSince = now; CreateOwnPanel(); Mode = "own UIDocument + PanelSettings";
            return Result.Wait;       // the new document's root gets its size a frame or two later; the next call attaches to it
        }

        static void CreateOwnPanel()
        {
            Step = "own panel";
            _ownGo = new UnityEngine.GameObject("FM27MetaUI"); UnityEngine.Object.DontDestroyOnLoad(_ownGo);
            _ownPs = ScriptableObject.CreateInstance<PanelSettings>();
            _ownPs.sortingOrder = 32000f;
            try { _ownPs.hideFlags = HideFlags.HideAndDontSave; } catch { }
            // adopt the theme of a game panel if one exists (our look does not need it; it only avoids the "no theme" warning)
            try
            {
                var all = UnityEngine.Object.FindObjectsOfType<UIDocument>();
                for (int i = 0; i < all.Length; i++) { var ps = all[i]?.panelSettings; if (ps != null && ps.themeStyleSheet != null) { _ownPs.themeStyleSheet = ps.themeStyleSheet; break; } }
            }
            catch { }
            var doc = _ownGo.AddComponent<UIDocument>(); doc.panelSettings = _ownPs; doc.sortingOrder = 32000f;
        }

        public static void Teardown()
        {
            try { if (_win != null) _win.RemoveFromHierarchy(); } catch { }
            _win = null; _parent = null; _rows = null; _lLayoutOk = false; _firstLogged = false; _visInit = false; _barInit = false;
            try { if (_ownGo != null) UnityEngine.Object.Destroy(_ownGo); } catch { }
            _ownGo = null;
        }

        // ---- build ----
        static void Build()
        {
            Step = "build"; _labels.Clear(); _els.Clear();
            MeasureParent();
            _sc = UiSettings.Scale.Value > 0.1f ? UiSettings.Scale.Value : Mathf.Clamp(_ph / 1080f, 0.8f, 3f);
            int n = Groups.All.Length;
            Step = "window style";
            _win = new VisualElement(); _win.name = "fm27meta-window"; _els.Add(_win);
            var ws = _win.style; ws.position = En(Position.Absolute);
            ws.backgroundColor = new StyleColor(PanelBg);
            ws.borderTopWidth = new StyleFloat(1f); ws.borderBottomWidth = new StyleFloat(1f); ws.borderLeftWidth = new StyleFloat(1f); ws.borderRightWidth = new StyleFloat(1f);
            ws.borderTopColor = new StyleColor(Accent); ws.borderBottomColor = new StyleColor(Accent); ws.borderLeftColor = new StyleColor(Accent); ws.borderRightColor = new StyleColor(Accent);
            _win.pickingMode = PickingMode.Position;
            ToggleUi.EnsureFonts();

            Step = "header";
            _head = Box(_win, 0, 0, W, HeadH, HeadBg);
            _title = Text(_win, M, 6, W - 100, 0, 16, Ink, true);
            _fold = Text(_win, W - 70, 4, 28, 22, 13, Ink, false, true);
            _close = Text(_win, W - 38, 4, 28, 22, 13, Ink, false, true);

            Step = "body";
            _body = new VisualElement(); Abs(_body, 0, HeadH, W, 0); _win.Add(_body); _els.Add(_body);
            _status = Text(_body, M, 4, W - 2 * M, 28, 13, Green);
            _master = Text(_body, M, 34, W - 2 * M, 24, 14, Ink, true);
            float bw = (W - 2 * M - 8f) / 2f;
            _bAll = Text(_body, M, 64, bw, 26, 13, Ink, false, true);
            _bNone = Text(_body, M + bw + 8f, 64, bw, 26, 13, Ink, false, true);

            Step = "list";
            _viewport = new VisualElement(); Abs(_viewport, M, ListTop, W - 2 * M, 100); _els.Add(_viewport);
            _clipOk = true;
            try { _viewport.style.overflow = En(Overflow.Hidden); }
            catch (Exception e) { _clipOk = false; ToggleUi.Warn("UI Toolkit: overflow:hidden not available [" + ToggleUi.Where(e) + "]; rows that do not fit are hidden instead"); }
            _body.Add(_viewport);
            _content = new VisualElement(); Abs(_content, 0, 0, W - 2 * M - SB - 6f, 0); _viewport.Add(_content); _els.Add(_content);
            _rows = new Row[n];
            for (int i = 0; i < n; i++)
            {
                var r = new Row { El = new VisualElement() }; _els.Add(r.El);
                r.El.style.marginBottom = Len(4f * _sc); r.El.style.paddingTop = Len(3f * _sc); r.El.style.paddingBottom = Len(4f * _sc);
                if (i % 2 == 0) r.El.style.backgroundColor = new StyleColor(Zebra);
                r.Title = RowLabel(r.El, 14, Ink, true, 6f); r.Desc = RowLabel(r.El, 12, Dim, false, 26f); r.Note = RowLabel(r.El, 12, Amber, false, 26f);
                var gd = Groups.All[i];
                if (gd.IsChoice)
                {   // radio-like buttons on the title line: [old][new][off]
                    r.Btn = new Txt[gd.Choices.Length];
                    for (int k = 0; k < r.Btn.Length; k++) r.Btn[k] = Text(r.El, ChoiceX(k, r.Btn.Length), 2, ChW, 22, 12, Ink, false, true);
                }
                _content.Add(r.El); _rows[i] = r;
            }
            _track = Box(_body, W - M - SB, ListTop, SB, 100, new Color(1f, 1f, 1f, 0.06f));
            _thumb = Box(_track, 2, 0, SB - 4, 24, new Color(0.45f, 0.62f, 0.9f, 0.9f));

            Step = "footer";
            _count = Text(_body, M, 0, 300, 22, 12, Dim);
            _bLang = Text(_body, W - M - 250, 0, 120, 24, 13, Ink, false, true);
            _bFont = Text(_body, W - M - 124, 0, 124, 24, 13, Ink, false, true);
            _fcheck = Text(_body, M, 0, W - 2 * M, 22, 12, Dim);
            _dbg = Text(_body, M, 0, W - 2 * M, 20, 12, Dim);

            Step = "add to panel";
            _parent.Add(_win); _win.BringToFront();
            _fontKey = ""; ApplyFont();
            _lLayoutOk = false; _visInit = false; _firstLogged = false; _barInit = false;
            Layout();
            SetShown(ToggleUi.Visible); _lastVis = ToggleUi.Visible; _visInit = true;   // never show a window that is meant to be hidden, not even for one frame
            ToggleUi.Log($"UI Toolkit: window attached ({Mode}); panel {_pw:0}x{_ph:0}, screen {Screen.width}x{Screen.height}, scale {_sc:0.00}, clip {(_clipOk ? "overflow:hidden" : "row-hide")}, style enums via {_enumPath}");
        }

        static void MeasureParent()
        {
            var r = _parent.layout; _pw = r.width; _ph = r.height;
            if (!(_pw > 8f) || !(_ph > 8f)) { _pw = Screen.width; _ph = Screen.height; }
        }

        /// Hangul: the game panel's own FontAsset has no Hangul glyphs, so (mode auto/os) our labels get a FontAsset built from an OS font through style.unityFontDefinition (see UitkFont);
        /// mode fallback appends that asset to the panel's fallback list instead; mode default leaves the game font alone.
        static void ApplyFont()
        {
            string key = UiSettings.Font.Value + "|" + UiSettings.OsFont.Value; if (key == _fontKey) return; _fontKey = key;
            Step = "font";
            string mode = UiSettings.Font.Value;
            UnityEngine.TextCore.Text.FontAsset fa = mode == "default" ? null : UitkFont.Get();
            if (mode == "fallback" && fa != null && !_fbTried) { _fbTried = true; try { UitkFont.AddAsFallback(); } catch (Exception e) { ToggleUi.Warn("UI Toolkit font: fallback list not changed [" + ToggleUi.Where(e) + "]"); } }
            bool define = fa != null && mode != "fallback";
            int n = 0;
            foreach (var l in _labels) { l.style.unityFontDefinition = define ? new StyleFontDefinition(fa) : new StyleFontDefinition(StyleKeyword.Null); n++; }
            _win.style.unityFontDefinition = define ? new StyleFontDefinition(fa) : new StyleFontDefinition(StyleKeyword.Null);
            ToggleUi.Log($"UI Toolkit font: mode={mode}, {(define ? "FontAsset (" + UitkFont.Source + ") set on " + n + " labels" : mode == "fallback" ? "game font + our asset as fallback" : "game font (no Hangul glyphs expected)")}");
        }

        // ---- per frame ----
        public static void Update()
        {
            double now = Environment.TickCount64 / 1000.0; bool vis = ToggleUi.Visible;
            if (_win == null)
            {   // the tree was lost (game rebuilt its UI) and is being re-attached
                if (now - _lastAttach > 0.5) { _lastAttach = now; if (TryAttach(GraceSeconds + 1) == Result.Failed) throw new InvalidOperationException("UI Toolkit panel lost and no new one found"); }
                return;
            }
            if (now - _lastCheck > 0.5)
            {
                _lastCheck = now; Step = "attached check";
                if (_win.parent == null || _win.panel == null || _parent.panel == null) { Reattach(); if (_win == null) return; }
                else if (vis && now - _lastBring > 1.0) { _lastBring = now; _win.BringToFront(); }
            }
            if (!_visInit || vis != _lastVis) { Step = "visibility"; _lastVis = vis; _visInit = true; SetShown(vis); _hideFrames = 0; _audited = false; }
            if (!vis) { _dragging = false; _sbDrag = false; if (!_audited && ++_hideFrames >= 3) { _audited = true; AuditHidden(); } return; }
            Step = "layout"; Layout();
            Step = "texts"; Refresh();
            Step = "input"; Poll();
            if (!_firstLogged) { _firstLogged = true; ToggleUi.Log($"UI Toolkit: first frame drawn; window at {ToggleUi.WinX:0},{ToggleUi.WinY:0} size {_winW:0}x{_winH:0} design units (panel {_pw:0}x{_ph:0}); list content h={_contentH:0}"); }
        }
        static bool _lastVis, _prevDown, _barInit;

        /// THE one place that shows or hides the window. UI Toolkit visibility is inherited, but a child that sets "visible" itself overrides the parent (the scroll bar track did that and stayed on screen
        /// after F8 / [X]). So no child ever sets "visible"; the window root is hidden with display:none (nothing below it is laid out or drawn) plus visibility hidden and no picking.
        /// build_all.py checks in the compiled DLL that VisualElement.set_visible is called from this method only.
        static void SetShown(bool shown)
        {
            _win.style.display = new StyleEnum<DisplayStyle>(shown ? DisplayStyle.Flex : DisplayStyle.None);
            _win.visible = shown;
            _win.pickingMode = shown ? PickingMode.Position : PickingMode.Ignore;
        }

        /// after the window has been hidden for a few frames: the root must be display:none, and the elements that still resolve to "visibility: visible" are listed (info; they are not drawn because the root is not)
        static void AuditHidden()
        {
            Step = "hide audit";
            bool rootHidden = _win.resolvedStyle.display == DisplayStyle.None, rootVis = _win.resolvedStyle.visibility == Visibility.Visible;
            // identity by native pointer: Il2CppInterop returns a NEW managed wrapper for every e.parent call, so "p == _win" (reference equality) was never true and every element
            // counted as "outside" (v5..v7 logs: outside=99) -> the old failure path set display:none on all children while SetShown(true) restores the root only = empty window.
            IntPtr winPtr = _win.Pointer;
            int vis = 0, outside = 0; string names = "", outNames = "";
            foreach (var e in _els)
            {
                if (e.Pointer == winPtr) continue;
                if (e.resolvedStyle.visibility == Visibility.Visible) { vis++; if (names.Length < 160) names += (string.IsNullOrEmpty(e.name) ? e.GetType().Name : e.name) + " "; }
                var p = e.parent; bool under = false; for (int d = 0; p != null && d < 30; d++, p = p.parent) if (p.Pointer == winPtr) { under = true; break; }
                if (!under) { outside++; if (outNames.Length < 160) outNames += (string.IsNullOrEmpty(e.name) ? e.GetType().Name : e.name) + " "; }
            }
            ToggleUi.Log($"UI Toolkit: hide audit: root display:none={rootHidden}, root visibility visible={rootVis}, elements={_els.Count}, elements resolving visible={vis} {names}, elements outside the window tree={outside} {outNames}");
            if (!rootHidden || rootVis)
            {   // only the root is hidden again. Children are never given display:none here: SetShown restores the root only, so hidden children would leave an empty window on the next open.
                SetShown(false);
                ToggleUi.Warn("UI Toolkit: hide audit failed; the window root was hidden again");
            }
            if (outside > 0) ToggleUi.Warn($"UI Toolkit: hide audit: {outside} element(s) of ours are not under the window root (info only, nothing changed)");
        }

        static void Reattach()
        {
            // the game rebuilt its UI tree (scene change / menu rebuilt): look for a root again
            try { _win.RemoveFromHierarchy(); } catch { }
            _win = null; _rows = null; _firstLogged = false; _visInit = false;
            _lastAttach = Environment.TickCount64 / 1000.0;
            if (TryAttach(GraceSeconds + 1) == Result.Failed) throw new InvalidOperationException("UI Toolkit panel lost and no new one found");
        }

        static void Layout()
        {
            MeasureParent();
            float sc = UiSettings.Scale.Value > 0.1f ? UiSettings.Scale.Value : Mathf.Clamp(_ph / 1080f, 0.8f, 3f);
            bool collapsed = ToggleUi.Collapsed; string lang = UiSettings.Lang.Value + "|" + GroupLogic.ConflictKey;
            if (_lLayoutOk && Math.Abs(sc - _lSc) > 0.001f) { var old = _win; _win = null; try { old.RemoveFromHierarchy(); } catch { } _rows = null; Build(); return; }   // font sizes depend on the scale: rebuild
            if (!_lLayoutOk || _lPh != _ph || _lPw != _pw || _lCollapsed != collapsed || _lLang != lang)
            {
                Step = "layout apply";
                _lLayoutOk = true; _lSc = sc; _lPh = _ph; _lPw = _pw; _lCollapsed = collapsed; _lLang = lang;
                float dh = _ph / _sc;
                _listH = Mathf.Clamp(dh - ToggleUi.WinY - HeadH - ListTop - 6f - FootH - 12f, 120f, 640f);
                _footY = ListTop + _listH + 6f;
                _winW = collapsed ? WC : W; _winH = collapsed ? HeadH : HeadH + _footY + FootH - 4f;
                if (ToggleUi.WinX < 0) ToggleUi.WinX = Mathf.Max(8f, _pw / _sc - _winW - 16f);
                ClampWin();
                Place(_win, ToggleUi.WinX, ToggleUi.WinY, _winW, _winH);
                Place(_head, 0, 0, _winW, HeadH);
                Place(_fold.L, _winW - 70, 4, 28, 22); Place(_close.L, _winW - 38, 4, 28, 22);
                _body.style.display = new StyleEnum<DisplayStyle>(collapsed ? DisplayStyle.None : DisplayStyle.Flex);
                Place(_viewport, M, ListTop, W - 2 * M, _listH);
                Place(_track, W - M - SB, ListTop, SB, _listH);
                Place(_count.L, M, _footY, 300, 22); Place(_bLang.L, W - M - 250, _footY - 2f, 120, 24); Place(_bFont.L, W - M - 124, _footY - 2f, 124, 24);
                Place(_fcheck.L, M, _footY + 26f, W - 2 * M, 22); Place(_dbg.L, M, _footY + 46f, W - 2 * M, 20);
                for (int i = 0; i < Groups.All.Length; i++)
                {
                    var g = Groups.All[i]; var r = _rows[i];
                    r.Desc.Set(ToggleUi.DescFull(g)); string note = ToggleUi.Note(g); r.Note.Set(note);
                    r.Note.L.style.display = new StyleEnum<DisplayStyle>(note.Length > 0 ? DisplayStyle.Flex : DisplayStyle.None);
                }
                _title.Set(ToggleUi.WindowTitle);
                _fold.Set(collapsed ? "[+]" : "[-]"); _close.Set("[X]");
            }
            Step = "scroll"; ApplyDynamic();
        }

        static void ClampWin()
        {
            float vw = _pw / _sc, vh = _ph / _sc;
            ToggleUi.WinX = Mathf.Clamp(ToggleUi.WinX, 0f, Mathf.Max(0f, vw - 60f)); ToggleUi.WinY = Mathf.Clamp(ToggleUi.WinY, 0f, Mathf.Max(0f, vh - 30f));
        }

        /// content height from the real layout of the last row; scroll offset, thumb, and (only if overflow:hidden failed) hiding of rows that do not fit
        static void ApplyDynamic()
        {
            if (_collapsedNow()) return;
            if (_rows != null && _rows.Length > 0)
            {
                var last = _rows[_rows.Length - 1].El.layout; float y1 = last.y + last.height;
                if (!float.IsNaN(y1) && y1 > 0f) _contentH = y1 / _sc + 4f;
            }
            float max = Mathf.Max(0f, _contentH - _listH); _scroll = Mathf.Clamp(_scroll, 0f, max);
            _content.style.top = Len(-_scroll * _sc);
            bool bar = max > 0f; if (bar != _barOn || !_barInit) { _barOn = bar; _barInit = true; _track.style.display = new StyleEnum<DisplayStyle>(bar ? DisplayStyle.Flex : DisplayStyle.None); }
            if (bar) { float th = Mathf.Max(24f, _listH * _listH / _contentH); _thumb.style.height = Len(th * _sc); _thumb.style.top = Len((_listH - th) * (_scroll / max) * _sc); }
            if (!_clipOk)
                for (int i = 0; i < _rows.Length; i++)
                {
                    var l = _rows[i].El.layout; float y0 = l.y / _sc - _scroll, y1 = (l.y + l.height) / _sc - _scroll;
                    _rows[i].El.style.display = new StyleEnum<DisplayStyle>(y0 >= -1f && y1 <= _listH + 1f ? DisplayStyle.Flex : DisplayStyle.None);
                }
        }
        static bool _collapsedNow() => ToggleUi.Collapsed;

        // ---- text state ----
        static void Refresh()
        {
            ApplyFont();
            if (ToggleUi.Collapsed) return;
            bool canEdit = MenuState.CanEdit(out string why);
            int n = Groups.All.Length; float op = canEdit ? 1f : 0.5f;
            _status.Set(ToggleUi.Status(canEdit, why)); _status.SetColor(canEdit ? Green : Amber);
            bool master = Plugin.Master;
            _master.Set((master ? "[x] " : "[ ] ") + ToggleUi.MasterText); _master.SetColor(master ? Ink : Dim); _master.SetOpacity(op);
            _bAll.Set(ToggleUi.T("순정(원본)", "Original")); _bNone.Set(ToggleUi.T("현실적(권장)", "Realistic"));
            _bAll.SetOpacity(op); _bNone.SetOpacity(op);
            for (int i = 0; i < n; i++)
            {
                int st = Plugin.GroupValue(i); var gd = Groups.All[i]; var r = _rows[i]; bool v = gd.IsOn(st);
                if (gd.IsChoice)
                {
                    r.Title.Set(ToggleUi.Title(gd, i)); r.Title.SetColor(v ? Ink : Dim); r.Title.SetOpacity(1f);
                    for (int k = 0; k < r.Btn.Length; k++)
                    {
                        bool sel = k == st; var b = r.Btn[k];
                        b.Set(ToggleUi.ChoiceName(gd.Choices[k])); b.SetBg(sel ? Accent : BtnBg); b.SetColor(sel ? Ink : Dim); b.SetOpacity(op);
                    }
                    continue;
                }
                r.Title.Set((v ? "[x] " : "[ ] ") + ToggleUi.Title(gd, i)); r.Title.SetColor(v ? Ink : Dim); r.Title.SetOpacity(op);
            }
            int cnt = GroupLogic.CountOn(Plugin.GroupState());
            _count.Set(ToggleUi.CountText(cnt, n));
            _bLang.Set(ToggleUi.T("언어: 한국어", "Language: English")); _bFont.Set(ToggleUi.T("글꼴: ", "Font: ") + UiSettings.Font.Value);
            _fcheck.Set(ToggleUi.T("글꼴 확인: 가나다라 한글 표시 ABC 123", "Font check: 가나다라 한글 표시 ABC 123"));
            _dbg.Set("UITK | " + ToggleUi.Dbg);
        }

        // ---- input (Input System polling) ----
        static bool In(float px, float py, float x, float y, float w, float h) => px >= x && px < x + w && py >= y && py < y + h;

        static void Poll()
        {
            var mouse = Mouse.current; if (mouse == null) return;
            Vector2 sp = mouse.position.ReadValue();
            float kx = _pw / Mathf.Max(1, Screen.width), ky = _ph / Mathf.Max(1, Screen.height);
            float dx = sp.x * kx / _sc, dy = (Screen.height - sp.y) * ky / _sc;      // design units, origin top-left of the panel
            bool down = mouse.leftButton.isPressed, pressed = down && !_prevDown; _prevDown = down;   // own edge detection (wasPressedThisFrame can stay true for several frames in some Input System update modes)
            bool collapsed = ToggleUi.Collapsed;
            float lx = dx - ToggleUi.WinX, ly = dy - ToggleUi.WinY;                  // window-local
            float bx = lx, by = ly - HeadH;                                          // body-local

            if (_dragging)
            {
                if (!down) _dragging = false;
                else { ToggleUi.WinX = dx - _dragOff.x; ToggleUi.WinY = dy - _dragOff.y; ClampWin(); Place(_win, ToggleUi.WinX, ToggleUi.WinY, 0, 0); }
                return;
            }
            if (_sbDrag) { if (!down) _sbDrag = false; else SetScrollFromBar(by - ListTop); return; }
            if (!In(lx, ly, 0, 0, _winW, _winH)) return;

            if (!collapsed && In(bx, by, M, ListTop, W - 2 * M, _listH))
            {
                float wheel = 0f; try { wheel = mouse.scroll.ReadValue().y; } catch { }
                if (wheel != 0f) { _scroll -= Mathf.Sign(wheel) * 56f; ApplyDynamic(); }
            }
            if (!pressed) return;

            if (ly < HeadH)
            {
                if (In(lx, ly, _winW - 38, 4, 28, 22)) { ToggleUi.Visible = false; return; }
                if (In(lx, ly, _winW - 70, 4, 28, 22)) { ToggleUi.SetCollapsed(!collapsed); return; }
                _dragging = true; _dragOff = new Vector2(lx, ly); return;
            }
            if (collapsed) return;
            bool canEdit = MenuState.CanEdit(out _);
            if (In(bx, by, M, 34, W - 2 * M, 24)) { if (canEdit) ToggleUi.SetMaster(!Plugin.Master); return; }
            float bw = (W - 2 * M - 8f) / 2f;
            if (In(bx, by, M, 64, bw, 26)) { if (canEdit) ToggleUi.AllOff(); return; }          // preset 1: Original
            if (In(bx, by, M + bw + 8f, 64, bw, 26)) { if (canEdit) ToggleUi.Defaults(); return; }   // preset 2: Realistic (calibrated defaults)
            if (_barOn && In(bx, by, W - M - SB, ListTop, SB, _listH)) { _sbDrag = true; SetScrollFromBar(by - ListTop); return; }
            if (In(bx, by, M, ListTop, W - 2 * M - SB, _listH))
            {
                float cy = by - ListTop + _scroll;                                   // content-local y (design units)
                for (int i = 0; i < _rows.Length; i++)
                {
                    var rl = _rows[i].El.layout; var tl = _rows[i].Title.L.layout;
                    float y0 = (rl.y + tl.y) / _sc, h = tl.height / _sc; if (float.IsNaN(y0) || float.IsNaN(h)) continue;
                    if (cy >= y0 && cy < y0 + h)
                    {
                        var gd = Groups.All[i];
                        if (gd.IsChoice)
                        {
                            float cx = bx - M;                                              // content-local x
                            for (int k = 0; k < gd.Choices.Length; k++) { float x0 = ChoiceX(k, gd.Choices.Length); if (cx >= x0 && cx < x0 + ChW) { if (canEdit) ToggleUi.SetGroup(i, k); break; } }
                        }
                        else if (canEdit) ToggleUi.SetGroup(i, Plugin.GroupValue(i) != 0 ? 0 : 1);
                        return;
                    }
                }
                return;
            }
            if (In(bx, by, W - M - 250, _footY - 2f, 120, 24)) { ToggleUi.ToggleLang(); return; }
            if (In(bx, by, W - M - 124, _footY - 2f, 124, 24)) { ToggleUi.CycleFont(); return; }
        }

        static void SetScrollFromBar(float yInTrack)
        {
            float max = Mathf.Max(0f, _contentH - _listH); if (max <= 0f) return;
            float th = Mathf.Max(24f, _listH * _listH / _contentH);
            _scroll = Mathf.Clamp((yInTrack - th * 0.5f) / (_listH - th), 0f, 1f) * max; ApplyDynamic();
        }
    }
}
