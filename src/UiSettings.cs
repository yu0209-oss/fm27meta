using BepInEx.Configuration;

namespace FM27Meta
{
    /// Settings of the on/off window, section [UI] of local.fm27.meta.cfg (no Unity types here, so the binding can be tested outside the game).
    internal static class UiSettings
    {
        const string Sec = "UI";
        public static ConfigEntry<string> Lang, Key, Font, OsFont, Lock, GameScene, MatchScene, Backend;
        public static ConfigEntry<bool> ShowAtMenu, Collapsed, Block;
        public static ConfigEntry<float> Scale;

        public static void Bind(ConfigFile c)
        {
            Backend = c.Bind(Sec, "Backend", "auto", new ConfigDescription("Which UI the window uses. auto = UI Toolkit first (on top of the game's own UI panel), IMGUI only if UI Toolkit fails; uitk = UI Toolkit only; imgui = IMGUI only (Unity OnGUI, restricted to the calls this game build still has). / 창 방식", new AcceptableValueList<string>("auto", "uitk", "imgui")));
            Lang = c.Bind(Sec, "Language", "ko", new ConfigDescription("Window language / 창 언어: ko = 한국어, en = English", new AcceptableValueList<string>("ko", "en")));
            Key = c.Bind(Sec, "Hotkey", "F8", "Key that opens/closes the window (a Unity KeyCode name, e.g. F8, F9, G). / 창을 열고 닫는 키");
            ShowAtMenu = c.Bind(Sec, "ShowAtMenu", true, "true = the window opens by itself at the main menu (and again when you return to it). / 메인 메뉴에서 창을 자동으로 연다");
            Collapsed = c.Bind(Sec, "StartCollapsed", false, "true = the window starts folded to its title bar. / 접은 상태로 시작");
            Font = c.Bind(Sec, "Font", "auto", new ConfigDescription("Hangul font. auto and os = a font built from the OS font (OsFontName), used for the window text (UI Toolkit: dynamic FontAsset, IMGUI: OS font if the Unity font has no Hangul); fallback = UI Toolkit only: the OS font is added to the game panel's fallback fonts (affects the whole game UI); default = the game's own font (Hangul stays blank in UI Toolkit). / 글꼴 선택", new AcceptableValueList<string>("auto", "os", "fallback", "default")));
            OsFont = c.Bind(Sec, "OsFontName", "Malgun Gothic", "OS font used for Korean text when Font is auto/os (Windows: Malgun Gothic). / 한글용 OS 글꼴 이름");
            Lock = c.Bind(Sec, "LockMode", "menu", new ConfigDescription("menu = changes only at the main menu, before a save is loaded (default). idle = also inside a game while no match is running (applies from the next match). / 잠금 방식", new AcceptableValueList<string>("menu", "idle")));
            Block = c.Bind(Sec, "BlockClickThrough", true, "IMGUI backend only: true = while the pointer is over the window, the game's UI Toolkit input update is skipped so clicks do not reach the menu behind (the UI Toolkit backend needs no such hook). / IMGUI 방식에서만: 창 위 클릭이 뒤 메뉴로 새지 않게 막는다");
            Scale = c.Bind(Sec, "Scale", 0f, "Window scale; 0 = automatic from the screen height (1.0 at 1080p). / 창 크기 배율, 0 = 자동");
            GameScene = c.Bind(Sec, "GameSceneRegex", "gameworld", "Regex (case-insensitive) of the Unity scene name that means 'a save is open'. / 세이브가 열린 장면 이름");
            MatchScene = c.Bind(Sec, "MatchSceneRegex", "matchplayback|fantasydraft", "Regex of scene names that mean 'a match is running'. / 경기 장면 이름");
        }

    }
}
