using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using MrSecScan.Core.Model;

namespace MrSecScan.Core.Sbom;

/// <summary>
/// Writes an SPDX 2.3 JSON SBOM from scan results, and converts a stored CycloneDX SBOM to SPDX.
/// Known vulnerabilities stay in the CycloneDX document. DEPENDS_ON relationships are written when
/// the scan recorded a dependency graph. See docs/sbom.md and ADR 0003.
/// </summary>
public static class SpdxWriter
{
    public const string SpecVersion = "SPDX-2.3";
    public const string DataLicense = "CC0-1.0";
    public const string DocumentId = "SPDXRef-DOCUMENT";
    public const string NoAssertion = "NOASSERTION";

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static string Write(ScanResult result, string toolVersion, string? productName = null, Guid? documentId = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentException.ThrowIfNullOrWhiteSpace(toolVersion);

        var packages = new List<PackageRecord>(result.Components.Count);
        foreach (var component in result.Components)
        {
            packages.Add(FromComponent(component));
        }

        var hasVulnerabilities = result.Findings.Any(f => f.Raw.Kind == FindingKind.DependencyVulnerability);
        var edges = EdgesFromGraph(result.Graph, result.Components);
        return WriteDocument(
            productName ?? new DirectoryInfo(result.Root).Name,
            result.FinishedAt,
            toolVersion,
            documentId ?? Guid.NewGuid(),
            packages,
            hasVulnerabilities,
            edges);
    }

    /// <summary>Converts a CycloneDX JSON SBOM to SPDX 2.3 JSON. Throws <see cref="FormatException"/> if the input is not CycloneDX.</summary>
    public static string FromCycloneDx(string cycloneDxJson)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cycloneDxJson);
        using var document = JsonDocument.Parse(cycloneDxJson);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("bomFormat", out var format)
            || format.GetString() != "CycloneDX")
        {
            throw new FormatException("The SBOM is not CycloneDX JSON.");
        }

        var name = "sbom";
        var created = DateTimeOffset.UtcNow;
        var toolVersion = "0.0.0";
        var documentId = Guid.NewGuid();
        if (root.TryGetProperty("serialNumber", out var serial) && serial.GetString() is { } serialText)
        {
            var uuid = serialText.StartsWith("urn:uuid:", StringComparison.OrdinalIgnoreCase) ? serialText["urn:uuid:".Length..] : serialText;
            if (Guid.TryParse(uuid, out var parsed))
            {
                documentId = parsed;
            }
        }

        if (root.TryGetProperty("metadata", out var metadata) && metadata.ValueKind == JsonValueKind.Object)
        {
            if (metadata.TryGetProperty("component", out var component) && Text(component, "name") is { } product)
            {
                name = product;
            }

            if (Text(metadata, "timestamp") is { } timestamp
                && DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedTime))
            {
                created = parsedTime;
            }

            toolVersion = ToolVersion(metadata) ?? toolVersion;
        }

        var packages = new List<PackageRecord>();
        var refs = new Dictionary<string, string>(StringComparer.Ordinal);
        if (root.TryGetProperty("metadata", out var meta) && meta.ValueKind == JsonValueKind.Object
            && meta.TryGetProperty("component", out var rootComponent))
        {
            refs[Text(rootComponent, "bom-ref") ?? "root-component"] = "root";
        }
        else
        {
            refs["root-component"] = "root";
        }

        if (root.TryGetProperty("components", out var components) && components.ValueKind == JsonValueKind.Array)
        {
            foreach (var component in components.EnumerateArray())
            {
                var record = FromCycloneComponent(component);
                packages.Add(record);
                var bomRef = Text(component, "bom-ref") ?? record.Purl;
                if (bomRef is not null)
                {
                    refs[bomRef] = record.Purl ?? record.Name;
                }
            }
        }

        var edges = new List<(string? From, string To)>();
        if (root.TryGetProperty("dependencies", out var dependencies) && dependencies.ValueKind == JsonValueKind.Array)
        {
            foreach (var dependency in dependencies.EnumerateArray())
            {
                var fromRef = Text(dependency, "ref");
                if (fromRef is null || !refs.TryGetValue(fromRef, out var fromKey))
                {
                    continue;
                }

                if (!dependency.TryGetProperty("dependsOn", out var dependsOn) || dependsOn.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var child in dependsOn.EnumerateArray())
                {
                    var childRef = child.GetString();
                    if (childRef is not null && refs.TryGetValue(childRef, out var toKey) && toKey != "root")
                    {
                        edges.Add((fromKey == "root" ? null : fromKey, toKey));
                    }
                }
            }
        }

        var hasVulnerabilities = root.TryGetProperty("vulnerabilities", out var vulnerabilities)
            && vulnerabilities.ValueKind == JsonValueKind.Array
            && vulnerabilities.GetArrayLength() > 0;
        return WriteDocument(name, created, toolVersion, documentId, packages, hasVulnerabilities, edges);
    }

    private static string WriteDocument(
        string productName,
        DateTimeOffset created,
        string toolVersion,
        Guid documentId,
        IReadOnlyList<PackageRecord> packages,
        bool hasVulnerabilities,
        List<(string? From, string To)> edges)
    {
        var rootId = "SPDXRef-RootPackage";
        var used = new HashSet<string>(StringComparer.Ordinal) { DocumentId, rootId };
        var packageNodes = new JsonArray
        {
            Package(
                rootId,
                productName,
                version: null,
                licence: NoAssertion,
                purl: null,
                supplier: NoAssertion,
                purpose: "APPLICATION",
                comment: "Product described by this SBOM. Component files were not analysed."),
        };

        var describes = new JsonArray { rootId };
        var relationships = new JsonArray
        {
            Relationship(DocumentId, "DESCRIBES", rootId),
        };
        var ids = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["root"] = rootId };

        foreach (var package in packages)
        {
            var id = UniqueId(package.Purl ?? package.Name, used);
            packageNodes.Add(Package(
                id,
                package.Name,
                package.Version,
                package.Licence,
                package.Purl,
                package.Supplier,
                "LIBRARY",
                package.Comment));
            describes.Add(id);
            relationships.Add(Relationship(DocumentId, "DESCRIBES", id));
            if (package.Purl is not null)
            {
                ids[package.Purl] = id;
            }

            ids[package.Name] = id;
        }

        foreach (var edge in edges)
        {
            var fromId = edge.From is null ? rootId : Lookup(ids, edge.From);
            var toId = Lookup(ids, edge.To);
            if (fromId is null || toId is null)
            {
                continue;
            }

            relationships.Add(Relationship(fromId, "DEPENDS_ON", toId));
        }

        var comment = edges.Count > 0
            ? "Dependency relationships are recorded as DEPENDS_ON."
            : "Dependency relationships are not recorded yet; packages are listed flat.";
        if (hasVulnerabilities)
        {
            comment += " Known vulnerabilities are recorded in the CycloneDX SBOM, not in this SPDX document.";
        }

        var document = new JsonObject
        {
            ["spdxVersion"] = SpecVersion,
            ["dataLicense"] = DataLicense,
            ["SPDXID"] = DocumentId,
            ["name"] = productName,
            ["documentNamespace"] = "https://spdx.org/spdxdocs/mrsecscan-" + documentId.ToString("D", CultureInfo.InvariantCulture),
            ["creationInfo"] = new JsonObject
            {
                ["created"] = created.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                ["creators"] = new JsonArray { "Tool: mrSecScan-" + toolVersion },
                ["comment"] = "Generated by mrSecScan.",
            },
            ["documentDescribes"] = describes,
            ["packages"] = packageNodes,
            ["relationships"] = relationships,
            ["comment"] = comment,
        };

        return document.ToJsonString(Options);
    }

    private static JsonObject Package(
        string id,
        string name,
        string? version,
        string licence,
        string? purl,
        string supplier,
        string purpose,
        string? comment)
    {
        var node = new JsonObject
        {
            ["SPDXID"] = id,
            ["name"] = name,
            ["downloadLocation"] = NoAssertion,
            ["filesAnalyzed"] = false,
            ["licenseConcluded"] = licence,
            ["licenseDeclared"] = licence,
            ["copyrightText"] = NoAssertion,
            ["supplier"] = supplier,
            ["primaryPackagePurpose"] = purpose,
        };
        if (!string.IsNullOrWhiteSpace(version))
        {
            node["versionInfo"] = version;
        }

        if (!string.IsNullOrWhiteSpace(purl))
        {
            node["externalRefs"] = new JsonArray
            {
                new JsonObject
                {
                    ["referenceCategory"] = "PACKAGE-MANAGER",
                    ["referenceType"] = "purl",
                    ["referenceLocator"] = purl,
                },
            };
        }

        if (!string.IsNullOrWhiteSpace(comment))
        {
            node["comment"] = comment;
        }

        return node;
    }

    private static List<(string? From, string To)> EdgesFromGraph(DependencyGraph graph, IReadOnlyList<Component> components)
    {
        var edges = new List<(string? From, string To)>();
        if (!graph.IsPresent)
        {
            return edges;
        }

        foreach (var edge in graph.Edges)
        {
            var to = SbomGraph.Match(edge.ToPurl, components);
            if (to is null)
            {
                continue;
            }

            if (edge.FromPurl is null)
            {
                edges.Add((null, to));
                continue;
            }

            var from = SbomGraph.Match(edge.FromPurl, components);
            if (from is not null)
            {
                edges.Add((from, to));
            }
        }

        return edges;
    }

    private static string? Lookup(Dictionary<string, string> ids, string key)
    {
        if (ids.TryGetValue(key, out var id))
        {
            return id;
        }

        foreach (var pair in ids)
        {
            if (SbomGraph.SamePurl(pair.Key, key))
            {
                return pair.Value;
            }
        }

        return null;
    }

    private static JsonObject Relationship(string from, string type, string to) => new()
    {
        ["spdxElementId"] = from,
        ["relationshipType"] = type,
        ["relatedSpdxElement"] = to,
    };

    private static PackageRecord FromComponent(Component component)
    {
        var name = DisplayName(component.Group, component.Name);
        var notes = new List<string> { "Source: " + component.SourcePath };
        if (component.DependencyGroups.Count > 0)
        {
            notes.Add("Dependency groups: " + string.Join(',', component.DependencyGroups));
        }

        if (Excluded(component.DependencyGroups))
        {
            notes.Add("CycloneDX scope: excluded");
        }

        return new PackageRecord(
            name,
            component.Version,
            Licence(component.Licences),
            component.Purl,
            Supplier(component.Group),
            string.Join(". ", notes) + ".");
    }

    private static PackageRecord FromCycloneComponent(JsonElement component)
    {
        var rawName = Text(component, "name") ?? "unknown";
        var group = Text(component, "group");
        var notes = new List<string>();
        if (component.TryGetProperty("properties", out var properties) && properties.ValueKind == JsonValueKind.Array)
        {
            foreach (var property in properties.EnumerateArray())
            {
                var key = Text(property, "name");
                var value = Text(property, "value");
                if (key == "mrsecscan:sourceFile" && value is not null)
                {
                    notes.Add("Source: " + value);
                }
                else if (key == "mrsecscan:dependencyGroups" && value is not null)
                {
                    notes.Add("Dependency groups: " + value);
                }
            }
        }

        if (Text(component, "scope") == "excluded")
        {
            notes.Add("CycloneDX scope: excluded");
        }

        return new PackageRecord(
            DisplayName(group, rawName),
            Text(component, "version"),
            CycloneLicence(component),
            Text(component, "purl"),
            Supplier(group),
            notes.Count == 0 ? null : string.Join(". ", notes) + ".");
    }

    private static string CycloneLicence(JsonElement component)
    {
        if (!component.TryGetProperty("licenses", out var licenses) || licenses.ValueKind != JsonValueKind.Array)
        {
            return NoAssertion;
        }

        var values = new List<string>();
        foreach (var entry in licenses.EnumerateArray())
        {
            if (Text(entry, "expression") is { } expression)
            {
                values.Add(expression);
            }
            else if (entry.TryGetProperty("license", out var license))
            {
                values.Add(Text(license, "id") ?? Text(license, "name") ?? NoAssertion);
            }
        }

        return Licence(values);
    }

    private static string Licence(IReadOnlyList<string> licences)
    {
        var values = licences.Where(l => !string.IsNullOrWhiteSpace(l) && l != NoAssertion).Distinct(StringComparer.Ordinal).ToList();
        return values.Count switch
        {
            0 => NoAssertion,
            1 => values[0],
            _ => string.Join(" AND ", values),
        };
    }

    private static string DisplayName(string? group, string name) =>
        group is null || name.StartsWith(group, StringComparison.Ordinal) ? name : group + ":" + name;

    private static string Supplier(string? group) =>
        string.IsNullOrWhiteSpace(group) ? NoAssertion : "Organization: " + group;

    private static bool Excluded(IReadOnlyList<string> groups) =>
        groups.Contains("dev") || groups.Contains("test");

    private static string UniqueId(string seed, HashSet<string> used)
    {
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(seed)))[..16];
        var id = "SPDXRef-Package-" + hash;
        var suffix = 2;
        while (!used.Add(id))
        {
            id = "SPDXRef-Package-" + hash + "-" + suffix.ToString(CultureInfo.InvariantCulture);
            suffix++;
        }

        return id;
    }

    private static string? ToolVersion(JsonElement metadata)
    {
        if (!metadata.TryGetProperty("tools", out var tools))
        {
            return null;
        }

        if (tools.ValueKind == JsonValueKind.Object
            && tools.TryGetProperty("components", out var components)
            && components.ValueKind == JsonValueKind.Array)
        {
            foreach (var tool in components.EnumerateArray())
            {
                if (Text(tool, "name") == "mrSecScan")
                {
                    return Text(tool, "version");
                }
            }
        }

        if (tools.ValueKind == JsonValueKind.Array)
        {
            foreach (var tool in tools.EnumerateArray())
            {
                if (Text(tool, "name") == "mrSecScan")
                {
                    return Text(tool, "version");
                }
            }
        }

        return null;
    }

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private sealed record PackageRecord(
        string Name,
        string? Version,
        string Licence,
        string? Purl,
        string Supplier,
        string? Comment);
}
