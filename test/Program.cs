using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using FM27Meta;

// usage: GroupsTest table | combos <combos.json>
// table : dumps Groups.All as json (for the comparison with groups_272.json)
// combos: [{name, master, off:[ids]}] -> {name: {cells:{key:value}, groupCells:n}} using GroupLogic.Build (the exact code the plugin runs)
static class P
{
    static int Main(string[] a)
    {
        var opt = new JsonSerializerOptions { WriteIndented = false, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
        if (a[0] == "table")
        {
            var rows = Groups.All.Select(g => new Dictionary<string, object>
            {
                ["id"] = g.Id, ["name_ko"] = g.NameKo, ["name_en"] = g.NameEn, ["change_ko"] = g.ChangeKo, ["change_en"] = g.ChangeEn, ["default_on"] = g.DefaultOn, ["sites"] = g.SiteCount,
                ["also"] = g.AlsoOff, ["note_ko"] = g.NoteKo, ["note_en"] = g.NoteEn,
                ["cells"] = g.OffCells.Select(c => new Dictionary<string, object> { ["key"] = c.Key, ["op"] = c.Op == CellOp.Set ? "set" : "clear_bits", ["value"] = c.Value, ["on_value"] = c.OnValue, ["mask"] = c.Mask }).ToList(),
                ["default_state"] = g.DefaultState,
                ["choices"] = g.Choices == null ? null : g.Choices.Select(o => new Dictionary<string, object> { ["id"] = o.Id, ["name_ko"] = o.NameKo, ["name_en"] = o.NameEn, ["desc_ko"] = o.DescKo, ["desc_en"] = o.DescEn,
                    ["cells"] = o.Cells.ToDictionary(c => c.Key, c => c.Value) }).ToList()
            }).ToList();
            var baseMeta = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase); foreach (var (k, v) in Tuning.BaseMeta) baseMeta[k] = v;
            Console.OutputEncoding = new System.Text.UTF8Encoding(false);
            Console.WriteLine(JsonSerializer.Serialize(new Dictionary<string, object> { ["tag"] = Groups.SourceTag, ["groups"] = rows, ["base_meta"] = baseMeta, ["base_meta_count"] = Tuning.BaseMeta.Length }, opt));
            return 0;
        }
        if (a[0] == "parse")
        {   // legacy cfg text of ROLE (v5: old / new / off, or true / false of earlier builds) -> on/off, and whether BepInEx's own bool read would have failed on it
            var o = new Dictionary<string, object>();
            foreach (var t in new[] { "old", "NEW", " off ", "true", "False", "", "garbage", null }) o[t ?? "<null>"] = new object[] { GroupLogic.ParseLegacyBool(t), GroupLogic.NeedsLegacyRead(t) };
            o["legacy_group_ids"] = Groups.All.Where(g => GroupLogic.IsLegacyTextGroup(g.Id)).Select(g => g.Id).ToArray();
            o["choice_groups"] = Groups.All.Where(g => g.IsChoice).Select(g => g.Id).ToArray();
            Console.WriteLine(JsonSerializer.Serialize(o, opt)); return 0;
        }
        if (a[0] == "combos")
        {
            var combos = JsonSerializer.Deserialize<List<Combo>>(File.ReadAllText(a[1]));
            var res = new Dictionary<string, object>();
            foreach (var c in combos)
            {
                // state: plain group 1 = on / 0 = off; choice group = option index (c.choice gives an option id, default = the group's default option, "off" in c.off = the off option)
                var on = new int[Groups.All.Length];
                for (int i = 0; i < on.Length; i++)
                {
                    var g = Groups.All[i]; bool isOn = c.on != null ? c.on.Contains(g.Id) : !c.off.Contains(g.Id);
                    if (!g.IsChoice) { on[i] = isOn ? 1 : 0; continue; }
                    if (!isOn) { on[i] = g.OffState; continue; }
                    on[i] = c.choice != null && c.choice.TryGetValue(g.Id, out var oid) ? g.ChoiceIndex(oid) : g.DefaultChoice;
                }
                var d = GroupLogic.Build(c.master, on, out int gc);
                res[c.name] = new Dictionary<string, object> { ["cells"] = d, ["groupCells"] = gc, ["summary"] = GroupLogic.Summary(c.master, on) };
            }
            Console.OutputEncoding = new System.Text.UTF8Encoding(false);
            Console.WriteLine(JsonSerializer.Serialize(res, opt));
            return 0;
        }
        return 2;
    }
    public class Combo { public string name { get; set; } public bool master { get; set; } = true; public List<string> off { get; set; } = new(); public List<string> on { get; set; } public Dictionary<string, string> choice { get; set; } }
}
