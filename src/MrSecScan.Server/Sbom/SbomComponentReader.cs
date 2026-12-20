using System.Text.Json;

namespace MrSecScan.Server.Sbom;

/// <summary>Reads the component list of a stored CycloneDX SBOM for the inventory tables.</summary>
public static class SbomComponentReader
{
    public sealed record InventoryComponent(string Name, string? Version, string? Purl, string? Licence, string? Scope);

    public static IReadOnlyList<InventoryComponent> Read(string cycloneDxJson)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cycloneDxJson);
        using var document = JsonDocument.Parse(cycloneDxJson);
        if (!document.RootElement.TryGetProperty("components", out var components) || components.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var result = new List<InventoryComponent>();
        foreach (var component in components.EnumerateArray())
        {
            var name = Text(component, "name");
            if (name is null)
            {
                continue;
            }

            var group = Text(component, "group");
            var fullName = group is null || name.StartsWith(group, StringComparison.Ordinal) ? name : $"{group}:{name}";
            result.Add(new InventoryComponent(fullName, Text(component, "version"), Text(component, "purl"), Licence(component), Text(component, "scope")));
        }

        return result;
    }

    private static string? Licence(JsonElement component)
    {
        if (!component.TryGetProperty("licenses", out var licences) || licences.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var parts = new List<string>();
        foreach (var licence in licences.EnumerateArray())
        {
            if (Text(licence, "expression") is { } expression)
            {
                parts.Add(expression);
            }
            else if (licence.TryGetProperty("license", out var body))
            {
                if (Text(body, "id") is { } id)
                {
                    parts.Add(id);
                }
                else if (Text(body, "name") is { } licenceName)
                {
                    parts.Add(licenceName);
                }
            }
        }

        return parts.Count == 0 ? null : string.Join(" AND ", parts.Distinct(StringComparer.Ordinal));
    }

    private static string? Text(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(value.GetString())
            ? value.GetString()
            : null;
}
