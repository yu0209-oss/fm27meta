using System;
using System.Collections;
using System.Reflection;
using BepInEx.Configuration;

namespace FM27Meta
{
    /// Reads a group's cfg value written by an older build in another form. v5 stored ROLE as text (old / new / off); v6 stores a plain bool like every other group.
    /// BepInEx cannot convert "old" or "off" to a bool: it logs a warning, drops the text and keeps the default (on), so "off" would silently turn into "on".
    /// So the raw text is read from ConfigFile.OrphanedEntries (still there before the Bind), the entry is bound as a bool, and its value is corrected afterwards.
    internal static class CfgCompat
    {
        static IDictionary Orphans(ConfigFile cfg)
        {
            const BindingFlags bf = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
            var prop = typeof(ConfigFile).GetProperty("OrphanedEntries", bf);
            return (prop != null ? prop.GetValue(cfg) : typeof(ConfigFile).GetField("<OrphanedEntries>k__BackingField", bf)?.GetValue(cfg)) as IDictionary;
        }

        /// raw cfg text of an entry nobody has bound yet, or null
        public static string PeekRaw(ConfigFile cfg, string section, string key)
        {
            try { return Orphans(cfg)?[new ConfigDefinition(section, key)] as string; } catch { return null; }
        }

        /// Binds the plain on/off entry of a group. A legacy text value (see GroupLogic.IsLegacyTextGroup) is converted once and the file is rewritten in the bool form.
        public static ConfigEntry<bool> BindGroup(ConfigFile cfg, string section, GroupDef g, string description)
        {
            string raw = GroupLogic.IsLegacyTextGroup(g.Id) ? PeekRaw(cfg, section, g.Id) : null;
            var e = cfg.Bind(section, g.Id, g.DefaultOn, description);
            if (raw != null && GroupLogic.NeedsLegacyRead(raw))
            {
                e.Value = GroupLogic.ParseLegacyBool(raw);
                cfg.Save();   // the setter does not save when the value did not change (old -> true): write the bool form now
            }
            return e;
        }
    }
}
