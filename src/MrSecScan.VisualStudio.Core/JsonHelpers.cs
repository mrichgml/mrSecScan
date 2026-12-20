using System.Text.Json;

namespace MrSecScan.VisualStudio.Core;

internal static class JsonHelpers
{
    public static JsonElement? Obj(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Object ? value : null;

    public static IEnumerable<JsonElement> Array(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array
            ? value.EnumerateArray()
            : [];

    public static IEnumerable<JsonElement> Array(this JsonElement? element, string name) =>
        element is { } e ? e.Array(name) : [];

    public static string? Str(this JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out var value))
        {
            return null;
        }

        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString(),
            JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => value.GetRawText(),
            _ => null,
        };
    }

    public static string? Str(this JsonElement? element, string name) => element is { } e ? e.Str(name) : null;

    public static int? Int(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number)
            ? number
            : null;

    public static int? Int(this JsonElement? element, string name) => element is { } e ? e.Int(name) : null;

    public static IReadOnlyList<string> Strings(this JsonElement element, string name) =>
        element.Array(name).Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!).ToList();

    public static IReadOnlyList<string> Strings(this JsonElement? element, string name) => element is { } e ? e.Strings(name) : [];
}
