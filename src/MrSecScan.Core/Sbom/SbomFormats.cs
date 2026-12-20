using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace MrSecScan.Core.Sbom;

/// <summary>Detects CycloneDX and SPDX SBOM JSON and converts between them for storage and download.</summary>
public static class SbomFormats
{
    public const string CycloneDxMediaType = "application/vnd.cyclonedx+json";
    public const string SpdxMediaType = "application/spdx+json";

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static bool IsSpdx(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            return IsSpdx(document.RootElement);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public static bool IsCycloneDx(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            return IsCycloneDx(document.RootElement);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>Returns SPDX JSON. CycloneDX is converted; an SPDX document is returned unchanged.</summary>
    public static string ToSpdx(string json)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(json);
        using var document = JsonDocument.Parse(json);
        if (IsSpdx(document.RootElement))
        {
            return json;
        }

        if (IsCycloneDx(document.RootElement))
        {
            return SpdxWriter.FromCycloneDx(json);
        }

        throw new FormatException("The stored SBOM is neither CycloneDX nor SPDX JSON.");
    }

    /// <summary>
    /// Normalises an uploaded SBOM to CycloneDX so NOTICE and evidence packs keep reading one format.
    /// CycloneDX is stored as uploaded. SPDX is converted. Other JSON is stored unchanged.
    /// </summary>
    public static string ForStorage(string json)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(json);
        using var document = JsonDocument.Parse(json);
        if (IsSpdx(document.RootElement) && !IsCycloneDx(document.RootElement))
        {
            return ToCycloneDx(document.RootElement);
        }

        return json;
    }

    private static bool IsSpdx(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object
        && root.TryGetProperty("spdxVersion", out var version)
        && version.ValueKind == JsonValueKind.String
        && version.GetString()?.StartsWith("SPDX-", StringComparison.Ordinal) == true;

    private static bool IsCycloneDx(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object
        && root.TryGetProperty("bomFormat", out var format)
        && format.GetString() == "CycloneDX";

    private static string ToCycloneDx(JsonElement root)
    {
        var name = Text(root, "name") ?? "sbom";
        var created = DateTimeOffset.UtcNow;
        var toolVersion = "0.0.0";
        if (root.TryGetProperty("creationInfo", out var creation) && creation.ValueKind == JsonValueKind.Object)
        {
            if (Text(creation, "created") is { } timestamp
                && DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed))
            {
                created = parsed;
            }

            if (creation.TryGetProperty("creators", out var creators) && creators.ValueKind == JsonValueKind.Array)
            {
                foreach (var creator in creators.EnumerateArray())
                {
                    var text = creator.GetString();
                    const string prefix = "Tool: mrSecScan-";
                    if (text is not null && text.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        toolVersion = text[prefix.Length..];
                    }
                }
            }
        }

        var documentId = Guid.NewGuid();
        if (Text(root, "documentNamespace") is { } ns)
        {
            var marker = ns.LastIndexOf("mrsecscan-", StringComparison.Ordinal);
            if (marker >= 0 && Guid.TryParse(ns[(marker + "mrsecscan-".Length)..], out var parsedId))
            {
                documentId = parsedId;
            }
        }

        string? rootId = null;
        if (root.TryGetProperty("documentDescribes", out var describes) && describes.ValueKind == JsonValueKind.Array && describes.GetArrayLength() > 0)
        {
            rootId = describes[0].GetString();
        }

        var components = new JsonArray();
        var refs = new Dictionary<string, string>(StringComparer.Ordinal);
        if (rootId is not null)
        {
            refs[rootId] = "root-component";
        }

        if (root.TryGetProperty("packages", out var packages) && packages.ValueKind == JsonValueKind.Array)
        {
            foreach (var package in packages.EnumerateArray())
            {
                var id = Text(package, "SPDXID");
                if (id is not null && id == rootId)
                {
                    name = Text(package, "name") ?? name;
                    continue;
                }

                if (Text(package, "primaryPackagePurpose") == "APPLICATION" && rootId is null)
                {
                    name = Text(package, "name") ?? name;
                    if (id is not null)
                    {
                        refs[id] = "root-component";
                        rootId = id;
                    }

                    continue;
                }

                var component = ToCycloneComponent(package);
                components.Add(component);
                if (id is not null && component["bom-ref"]?.GetValue<string>() is { } bomRef)
                {
                    refs[id] = bomRef;
                }
            }
        }

        var depends = new Dictionary<string, JsonArray>(StringComparer.Ordinal);
        var sawDependsOn = false;
        if (root.TryGetProperty("relationships", out var relationships) && relationships.ValueKind == JsonValueKind.Array)
        {
            foreach (var relationship in relationships.EnumerateArray())
            {
                if (Text(relationship, "relationshipType") != "DEPENDS_ON")
                {
                    continue;
                }

                var fromId = Text(relationship, "spdxElementId");
                var toId = Text(relationship, "relatedSpdxElement");
                if (fromId is null || toId is null || !refs.TryGetValue(fromId, out var fromRef) || !refs.TryGetValue(toId, out var toRef))
                {
                    continue;
                }

                sawDependsOn = true;
                if (!depends.TryGetValue(fromRef, out var list))
                {
                    list = [];
                    depends[fromRef] = list;
                }

                list.Add(toRef);
            }
        }

        var bom = new JsonObject
        {
            ["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json",
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = CycloneDxWriter.SpecVersion,
            ["serialNumber"] = "urn:uuid:" + documentId.ToString("D", CultureInfo.InvariantCulture),
            ["version"] = 1,
            ["metadata"] = new JsonObject
            {
                ["timestamp"] = created.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                ["tools"] = new JsonObject
                {
                    ["components"] = new JsonArray
                    {
                        new JsonObject { ["type"] = "application", ["name"] = "mrSecScan", ["version"] = toolVersion },
                    },
                },
                ["authors"] = new JsonArray { new JsonObject { ["name"] = "mrSecScan (automated)" } },
                ["component"] = new JsonObject { ["type"] = "application", ["bom-ref"] = "root-component", ["name"] = name },
                ["properties"] = new JsonArray
                {
                    new JsonObject { ["name"] = "mrsecscan:dependencyGraph", ["value"] = sawDependsOn ? "present" : "not-available" },
                },
            },
            ["components"] = components,
        };

        if (sawDependsOn)
        {
            var dependencyArray = new JsonArray();
            foreach (var reference in depends.Keys.OrderBy(k => k == "root-component" ? "" : k, StringComparer.Ordinal))
            {
                dependencyArray.Add(new JsonObject
                {
                    ["ref"] = reference,
                    ["dependsOn"] = depends[reference],
                });
            }

            bom["dependencies"] = dependencyArray;
        }

        return bom.ToJsonString(Options);
    }

    private static JsonObject ToCycloneComponent(JsonElement package)
    {
        var name = Text(package, "name") ?? "unknown";
        var group = Group(Text(package, "supplier"));
        var shortName = group is not null && name.StartsWith(group + ":", StringComparison.Ordinal) ? name[(group.Length + 1)..] : name;
        var purl = Purl(package);
        var node = new JsonObject
        {
            ["type"] = "library",
            ["bom-ref"] = purl ?? Text(package, "SPDXID") ?? shortName,
            ["name"] = shortName,
        };
        if (Text(package, "versionInfo") is { } version)
        {
            node["version"] = version;
        }

        if (purl is not null)
        {
            node["purl"] = purl;
        }

        if (group is not null)
        {
            node["group"] = group;
        }

        var licence = Text(package, "licenseDeclared") ?? Text(package, "licenseConcluded");
        if (licence is not null && licence is not ("NOASSERTION" or "NONE"))
        {
            node["licenses"] = new JsonArray
            {
                licence.Contains(' ', StringComparison.Ordinal)
                    ? new JsonObject { ["expression"] = licence }
                    : new JsonObject { ["license"] = new JsonObject { ["id"] = licence } },
            };
        }

        var comment = Text(package, "comment");
        if (comment is not null && comment.Contains("CycloneDX scope: excluded", StringComparison.Ordinal))
        {
            node["scope"] = "excluded";
        }

        return node;
    }

    private static string? Purl(JsonElement package)
    {
        if (!package.TryGetProperty("externalRefs", out var refs) || refs.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        foreach (var reference in refs.EnumerateArray())
        {
            if (Text(reference, "referenceType") == "purl")
            {
                return Text(reference, "referenceLocator");
            }
        }

        return null;
    }

    private static string? Group(string? supplier)
    {
        const string prefix = "Organization: ";
        if (supplier is null || !supplier.StartsWith(prefix, StringComparison.Ordinal))
        {
            return null;
        }

        return supplier[prefix.Length..];
    }

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
