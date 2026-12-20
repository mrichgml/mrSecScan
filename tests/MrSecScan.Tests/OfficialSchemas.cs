using System.Text.Json;
using Json.Schema;

namespace MrSecScan.Tests;

/// <summary>Loads the vendored official schemas and validates JSON against them.</summary>
internal static class OfficialSchemas
{
    private static readonly Lazy<Loaded> Schemas = new(Load);

    public static JsonSchema Sarif => Schemas.Value.Sarif;

    public static JsonSchema CycloneDx => Schemas.Value.CycloneDx;

    public static JsonSchema Csaf => Schemas.Value.Csaf;

    public static JsonSchema Spdx => Schemas.Value.Spdx;

    public static void AssertValid(JsonSchema schema, string json)
    {
        using var document = JsonDocument.Parse(json);
        var results = schema.Evaluate(document.RootElement, new EvaluationOptions
        {
            OutputFormat = OutputFormat.List,
            RequireFormatValidation = true,
        });
        Assert.True(results.IsValid, json + "\n" + Describe(results));
    }

    public static void AssertInvalid(JsonSchema schema, string json)
    {
        using var document = JsonDocument.Parse(json);
        var results = schema.Evaluate(document.RootElement, new EvaluationOptions
        {
            OutputFormat = OutputFormat.List,
            RequireFormatValidation = true,
        });
        Assert.False(results.IsValid, "Expected the document to fail schema validation.");
    }

    private static Loaded Load()
    {
        var directory = Path.Combine(Repo.Root, "tests", "schemas");
        Register(directory, "spdx.schema.json", "http://cyclonedx.org/schema/spdx.schema.json");
        Register(directory, "jsf-0.82.schema.json", "http://cyclonedx.org/schema/jsf-0.82.schema.json");
        Register(directory, "bom-1.6.schema.json", "http://cyclonedx.org/schema/bom-1.6.schema.json");
        Register(directory, "cvss-v2.0.json", "https://www.first.org/cvss/cvss-v2.0.json", "https://www.first.org/cvss/cvss-v2.0.json?20170531");
        Register(directory, "cvss-v3.0.json", "https://www.first.org/cvss/cvss-v3.0.json", "https://www.first.org/cvss/cvss-v3.0.json?20170531");
        Register(directory, "cvss-v3.1.json", "https://www.first.org/cvss/cvss-v3.1.json", "https://www.first.org/cvss/cvss-v3.1.json?20211103");
        Register(directory, "csaf_json_schema.json", "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json");
        Register(directory, "sarif-schema-2.1.0.json", "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json");
        Register(directory, "spdx-2.3.schema.json", "http://spdx.org/rdf/terms/2.3");

        return new Loaded(
            SchemaRegistry.Global.Get(new Uri("https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json")) as JsonSchema
                ?? throw new InvalidOperationException("SARIF schema was not registered."),
            SchemaRegistry.Global.Get(new Uri("http://cyclonedx.org/schema/bom-1.6.schema.json")) as JsonSchema
                ?? throw new InvalidOperationException("CycloneDX schema was not registered."),
            SchemaRegistry.Global.Get(new Uri("https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json")) as JsonSchema
                ?? throw new InvalidOperationException("CSAF schema was not registered."),
            SchemaRegistry.Global.Get(new Uri("http://spdx.org/rdf/terms/2.3")) as JsonSchema
                ?? throw new InvalidOperationException("SPDX 2.3 schema was not registered."));
    }

    private static void Register(string directory, string file, params string[] uris)
    {
        // JsonSchema.Net 8 does not ship the draft-04 dialect. The vendored SARIF and CVSS
        // files stay unmodified; draft-04 is evaluated as draft-07, which accepts the same
        // keywords used by these schemas. Draft-07 also allows annotation keywords such as
        // the FIRST "license" field. Other files keep the dialect they declare.
        var text = File.ReadAllText(Path.Combine(directory, file));
        var dialect = DialectFor(text);
        if (text.Contains("http://json-schema.org/draft-04/schema#", StringComparison.Ordinal))
        {
            text = text.Replace("http://json-schema.org/draft-04/schema#", "http://json-schema.org/draft-07/schema#", StringComparison.Ordinal);
            dialect = Dialect.Draft07;
        }

        var schema = JsonSchema.FromText(text, new BuildOptions { Dialect = dialect }, new Uri(uris[0]));
        foreach (var uri in uris)
        {
            SchemaRegistry.Global.Register(new Uri(uri), schema);
        }
    }

    private static Dialect DialectFor(string schemaText)
    {
        if (schemaText.Contains("https://json-schema.org/draft/2020-12/schema", StringComparison.Ordinal)
            || schemaText.Contains("https://json-schema.org/draft/2020-12/schema#", StringComparison.Ordinal))
        {
            return Dialect.Draft202012;
        }

        if (schemaText.Contains("http://json-schema.org/draft-07/schema#", StringComparison.Ordinal)
            || schemaText.Contains("http://json-schema.org/draft-04/schema#", StringComparison.Ordinal))
        {
            return Dialect.Draft07;
        }

        throw new InvalidOperationException("Unrecognised JSON Schema dialect in a vendored schema.");
    }

    private static string Describe(EvaluationResults results)
    {
        var lines = new List<string>();
        Collect(results, lines);
        return lines.Count == 0 ? "Schema validation failed." : string.Join('\n', lines);
    }

    private static void Collect(EvaluationResults results, List<string> lines)
    {
        if (results.Errors is not null)
        {
            foreach (var error in results.Errors)
            {
                lines.Add($"{results.InstanceLocation}: {error.Key}: {error.Value}");
            }
        }

        if (results.Details is null)
        {
            return;
        }

        foreach (var detail in results.Details)
        {
            Collect(detail, lines);
        }
    }

    private sealed record Loaded(JsonSchema Sarif, JsonSchema CycloneDx, JsonSchema Csaf, JsonSchema Spdx);
}
