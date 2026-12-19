using System;
using System.IO;
using UnityEngine;
using UnityEngine.TextCore.LowLevel;
using UnityEngine.TextCore.Text;
using UnityEngine.UIElements;

namespace FM27Meta
{
    /// Hangul for the UI Toolkit window. The text engine of the game's panel has no Hangul glyphs in its default FontAsset (the IMGUI "Hangul=yes" line says nothing about it),
    /// so a dynamic FontAsset is built from an OS font and set on our labels with style.unityFontDefinition. Every attempt and the result (glyph check for U+D55C) go to the log.
    ///   1. FontAsset.CreateFontAsset(file path) - C:\Windows\Fonts\malgun.ttf, then gulim.ttc, NotoSansKR, NanumGothic (the cfg OsFontName first)
    ///   2. FontAsset.CreateFontAsset(Font) from Font.CreateDynamicFontFromOSFont
    ///   3. FontAsset.CreateFontAsset(family, style, size)
    /// Second choice, cfg Font = fallback: the asset is appended to the fallback list of the game panel's text settings (affects the whole game UI).
    internal static class UitkFont
    {
        public static FontAsset Asset; public static string Info = "font asset: not built yet", Source = "";
        static bool _tried, _fallbackDone;
        const int Sample = 40, Pad = 5, Atlas = 2048;

        static readonly string[][] Known =   // family (as given in cfg OsFontName), then candidate file names in the Windows fonts folder
        {
            new[] { "Malgun Gothic", "malgun.ttf", "malgunsl.ttf" },
            new[] { "Gulim", "gulim.ttc" }, new[] { "굴림", "gulim.ttc" }, new[] { "Batang", "batang.ttc" }, new[] { "Dotum", "gulim.ttc" },
            new[] { "Noto Sans KR", "NotoSansKR-Regular.otf", "NotoSansKR-Regular.ttf", "NotoSansCJKkr-Regular.otf", "NotoSansKR-VF.ttf" },
            new[] { "NanumGothic", "NanumGothic.ttf" },
        };

        public static FontAsset Get()
        {
            if (_tried) return Asset; _tried = true;
            try { Build(); } catch (Exception e) { Info = "font asset: failed (" + ToggleUi.Where(e) + ")"; ToggleUi.Warn("UI Toolkit font: " + Info); }
            return Asset;
        }

        static bool Hangul(FontAsset fa, out string detail)
        {
            bool a = fa.HasCharacter('한', false, true), b = fa.HasCharacter('가', false, true), c = fa.HasCharacter('A', false, true);
            detail = $"U+D55C={(a ? "yes" : "NO")} U+AC00={(b ? "yes" : "NO")} 'A'={(c ? "yes" : "NO")}";
            return a && b;
        }

        static bool Accept(FontAsset fa, string how)
        {
            if (fa == null) { ToggleUi.Log($"UI Toolkit font: {how}: CreateFontAsset returned null"); return false; }
            try { fa.hideFlags = HideFlags.HideAndDontSave; } catch { }
            bool ok = Hangul(fa, out string det);
            ToggleUi.Log($"UI Toolkit font: {how}: FontAsset '{SafeName(fa)}' created, glyphs {det} -> {(ok ? "accepted" : "rejected")}");
            if (!ok) return false;
            Asset = fa; Source = how; Info = $"font asset: {how}, {det}"; return true;
        }
        static string SafeName(FontAsset fa) { try { return fa.name; } catch { return "?"; } }

        static void Build()
        {
            GameFontReport();
            string fonts = Environment.GetFolderPath(Environment.SpecialFolder.Windows); fonts = string.IsNullOrEmpty(fonts) ? @"C:\Windows" : fonts; fonts = Path.Combine(fonts, "Fonts");
            string want = (UiSettings.OsFont.Value ?? "").Trim();
            // candidate list: the configured family first, then the known Korean fonts
            var order = new System.Collections.Generic.List<string[]>();
            foreach (var k in Known) if (string.Equals(k[0], want, StringComparison.OrdinalIgnoreCase)) order.Add(k);
            foreach (var k in Known) if (!order.Contains(k)) order.Add(k);
            string tried = "";
            foreach (var k in order)
            {
                for (int i = 1; i < k.Length; i++)
                {
                    string path = Path.Combine(fonts, k[i]);
                    if (!File.Exists(path)) { tried += k[i] + "(missing) "; continue; }
                    try { if (Accept(FontAsset.CreateFontAsset(path, 0, Sample, Pad, GlyphRenderMode.SDFAA, Atlas, Atlas, AtlasPopulationMode.Dynamic, true), "file " + path)) return; }
                    catch (Exception e) { ToggleUi.Warn($"UI Toolkit font: file {path}: {ToggleUi.Where(e)}"); }
                }
            }
            ToggleUi.Log("UI Toolkit font: no font file worked (" + tried + "); trying the OS font by family name");
            foreach (var k in order)
            {
                try
                {
                    var f = Font.CreateDynamicFontFromOSFont(k[0], 16);
                    if (f != null && Accept(FontAsset.CreateFontAsset(f, Sample, Pad, GlyphRenderMode.SDFAA, Atlas, Atlas, AtlasPopulationMode.Dynamic, true), "Font object '" + k[0] + "'")) return;
                }
                catch (Exception e) { ToggleUi.Warn($"UI Toolkit font: Font object '{k[0]}': {ToggleUi.Where(e)}"); }
                try { if (Accept(FontAsset.CreateFontAsset(k[0], "Regular", Sample), "family '" + k[0] + "'")) return; }
                catch (Exception e) { ToggleUi.Warn($"UI Toolkit font: family '{k[0]}': {ToggleUi.Where(e)}"); }
            }
            Info = "font asset: none could be built (Hangul stays blank; Font=default shows the game font)";
            ToggleUi.Warn("UI Toolkit font: " + Info);
        }

        /// what the game panel's own default FontAsset can show (diagnostic only)
        static void GameFontReport()
        {
            try
            {
                var ps = UitkView.GamePanelSettings; var ts = ps?.textSettings;
                if (ts == null) { ToggleUi.Log("UI Toolkit font: game panel has no text settings object"); return; }
                var def = ts.defaultFontAsset; int fb = 0; try { fb = ts.fallbackFontAssets?.Count ?? 0; } catch { }
                string han = "n/a"; if (def != null) { try { han = def.HasCharacter('한', true, false) ? "yes" : "NO"; } catch { han = "?"; } }
                ToggleUi.Log($"UI Toolkit font: game default FontAsset '{(def == null ? "none" : SafeName(def))}' Hangul(U+D55C, with fallbacks)={han}; panel fallback assets={fb}");
            }
            catch (Exception e) { ToggleUi.Log("UI Toolkit font: game font report failed (" + ToggleUi.Where(e) + ")"); }
        }

        /// second choice: put the asset into the game panel's fallback list (global for that panel)
        public static bool AddAsFallback()
        {
            if (_fallbackDone) return true;
            var fa = Get(); var ts = UitkView.GamePanelSettings?.textSettings; if (fa == null || ts == null) return false;
            var list = ts.fallbackFontAssets; if (list == null) { ToggleUi.Warn("UI Toolkit font: fallback list is null"); return false; }
            if (!list.Contains(fa)) list.Add(fa);
            _fallbackDone = true; ToggleUi.Log($"UI Toolkit font: added '{SafeName(fa)}' to the panel's fallback font list (now {list.Count} entries)"); return true;
        }
    }
}
