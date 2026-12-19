namespace MrSecScan.Engines.DotNet;

/// <summary>CWE mapping for .NET security analyzer rules (CA2xxx, CA3xxx, CA5xxx).</summary>
internal static class RoslynCwes
{
    private static readonly Dictionary<string, string> Map = new(StringComparer.OrdinalIgnoreCase)
    {
        ["CA2100"] = "CWE-89",
        ["CA3001"] = "CWE-89",
        ["CA3002"] = "CWE-79",
        ["CA3003"] = "CWE-22",
        ["CA3004"] = "CWE-209",
        ["CA3005"] = "CWE-90",
        ["CA3006"] = "CWE-78",
        ["CA3007"] = "CWE-601",
        ["CA3008"] = "CWE-643",
        ["CA3009"] = "CWE-91",
        ["CA3010"] = "CWE-94",
        ["CA3011"] = "CWE-427",
        ["CA3012"] = "CWE-1333",
        ["CA3061"] = "CWE-611",
        ["CA3075"] = "CWE-611",
        ["CA3076"] = "CWE-91",
        ["CA3077"] = "CWE-611",
        ["CA3147"] = "CWE-352",
        ["CA5350"] = "CWE-327",
        ["CA5351"] = "CWE-327",
        ["CA5358"] = "CWE-327",
        ["CA5359"] = "CWE-295",
        ["CA5360"] = "CWE-502",
        ["CA5361"] = "CWE-757",
        ["CA5362"] = "CWE-502",
        ["CA5363"] = "CWE-20",
        ["CA5364"] = "CWE-326",
        ["CA5365"] = "CWE-113",
        ["CA5366"] = "CWE-611",
        ["CA5367"] = "CWE-502",
        ["CA5368"] = "CWE-1021",
        ["CA5369"] = "CWE-611",
        ["CA5370"] = "CWE-611",
        ["CA5371"] = "CWE-611",
        ["CA5372"] = "CWE-611",
        ["CA5373"] = "CWE-327",
        ["CA5374"] = "CWE-611",
        ["CA5375"] = "CWE-732",
        ["CA5376"] = "CWE-614",
        ["CA5377"] = "CWE-732",
        ["CA5378"] = "CWE-757",
        ["CA5379"] = "CWE-916",
        ["CA5380"] = "CWE-295",
        ["CA5381"] = "CWE-295",
        ["CA5382"] = "CWE-614",
        ["CA5383"] = "CWE-614",
        ["CA5384"] = "CWE-326",
        ["CA5385"] = "CWE-326",
        ["CA5386"] = "CWE-757",
        ["CA5387"] = "CWE-916",
        ["CA5388"] = "CWE-916",
        ["CA5389"] = "CWE-22",
        ["CA5390"] = "CWE-321",
        ["CA5391"] = "CWE-352",
        ["CA5392"] = "CWE-427",
        ["CA5393"] = "CWE-427",
        ["CA5394"] = "CWE-338",
        ["CA5395"] = "CWE-352",
        ["CA5396"] = "CWE-1004",
        ["CA5397"] = "CWE-326",
        ["CA5398"] = "CWE-757",
        ["CA5399"] = "CWE-299",
        ["CA5400"] = "CWE-299",
        ["CA5401"] = "CWE-329",
        ["CA5402"] = "CWE-329",
        ["CA5403"] = "CWE-798",
        ["CA5404"] = "CWE-347",
        ["CA5405"] = "CWE-347",
    };

    public static IReadOnlyList<string> For(string ruleId)
    {
        if (Map.TryGetValue(ruleId, out var cwe))
        {
            return [cwe];
        }

        // CA2300-CA2330 and CA2350-CA2362: insecure deserialization.
        return ruleId.StartsWith("CA23", StringComparison.OrdinalIgnoreCase) ? ["CWE-502"] : [];
    }

    public static bool IsKnown(string ruleId) => For(ruleId).Count > 0;
}
