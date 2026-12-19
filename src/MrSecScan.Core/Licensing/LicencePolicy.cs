using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace MrSecScan.Core.Licensing;

/// <summary>Outcome for a licence or component. Ordered from best to worst.</summary>
public enum LicenceDecision
{
    Allowed = 0,
    Review = 1,
    Unknown = 2,
    Forbidden = 3,
}

/// <summary>A per-component override, e.g. a commercial licence was bought or legal approved a specific use.</summary>
public sealed class LicenceOverride
{
    /// <summary>Package URL prefix, normally without version (e.g. pkg:maven/org.example/lib).</summary>
    public string Purl { get; set; } = string.Empty;

    public LicenceDecision Decision { get; set; } = LicenceDecision.Allowed;

    public string Reason { get; set; } = string.Empty;

    /// <summary>Exceptions must expire so they get reviewed again.</summary>
    public DateOnly? Expires { get; set; }

    public bool AppliesTo(string purl, DateOnly today) =>
        purl.StartsWith(Purl, StringComparison.OrdinalIgnoreCase) && (Expires is null || Expires >= today);
}

/// <summary>
/// Licence policy applied to third-party components found in scanned projects. Load from YAML
/// (see docs/licence-policy.md) or use <see cref="Default"/>.
/// </summary>
public sealed class LicencePolicy
{
    private static readonly string[] LinkingExceptions = ["Classpath-exception-2.0", "LLVM-exception", "GCC-exception-3.1", "Universal-FOSS-exception-1.0"];

    public int Version { get; set; } = 1;

    public List<string> Allowed { get; set; } = [];

    public List<string> Review { get; set; } = [];

    public List<string> Forbidden { get; set; } = [];

    /// <summary>Decision for licences that are known SPDX ids but in no list.</summary>
    public LicenceDecision Unlisted { get; set; } = LicenceDecision.Review;

    /// <summary>Decision when no licence could be determined.</summary>
    public LicenceDecision Unknown { get; set; } = LicenceDecision.Unknown;

    /// <summary>Dependency scopes that are not distributed and so not checked (dev, test, and Maven "provided", which the runtime supplies).</summary>
    public List<string> IgnoreScopes { get; set; } = ["dev", "test", "provided"];

    public List<LicenceOverride> Overrides { get; set; } = [];

    /// <summary>
    /// Conservative default for software that is distributed: permissive licences allowed, weak copyleft
    /// needs review, strong copyleft and source-available licences forbidden. Not legal advice.
    /// </summary>
    public static LicencePolicy Default => new()
    {
        Allowed =
        [
            "MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Zlib", "BSL-1.0",
            "Unlicense", "CC0-1.0", "PostgreSQL", "Python-2.0", "X11", "Unicode-DFS-2016", "Unicode-3.0",
            "BlueOak-1.0.0", "NCSA", "OFL-1.1", "MS-PL",
        ],
        Review =
        [
            "MPL-2.0", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1", "LGPL-2.0-only", "LGPL-2.0-or-later",
            "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "CC-BY-4.0",
            "CC-BY-SA-4.0", "Artistic-2.0", "MS-RL", "JSON", "CPL-1.0", "EUPL-1.2",
        ],
        Forbidden =
        [
            "GPL-1.0-only", "GPL-1.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
            "AGPL-1.0-only", "AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0", "BUSL-1.1", "Elastic-2.0",
            "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0", "Commons-Clause",
        ],
    };

    public static LicencePolicy LoadYaml(string yaml)
    {
        var deserializer = new DeserializerBuilder()
            .WithNamingConvention(CamelCaseNamingConvention.Instance)
            .WithTypeConverter(new DateOnlyConverter())
            .Build();
        var policy = deserializer.Deserialize<LicencePolicy>(yaml) ?? throw new FormatException("Empty licence policy.");
        if (policy.Version != 1)
        {
            throw new FormatException($"Unsupported licence policy version {policy.Version}.");
        }

        return policy;
    }

    public static LicencePolicy Load(string path) => LoadYaml(File.ReadAllText(path));

    /// <summary>Evaluates an expression: OR takes the best branch, AND the worst.</summary>
    public LicenceDecision Evaluate(SpdxExpression expression) => expression switch
    {
        SpdxExpression.AnyOf or => (LicenceDecision)Math.Min((int)Evaluate(or.Left), (int)Evaluate(or.Right)),
        SpdxExpression.AllOf and => (LicenceDecision)Math.Max((int)Evaluate(and.Left), (int)Evaluate(and.Right)),
        SpdxExpression.Licence licence => EvaluateLicence(licence),
        _ => Unknown,
    };

    private LicenceDecision EvaluateLicence(SpdxExpression.Licence licence)
    {
        if (licence.Exception is not null)
        {
            var full = licence.ToString();
            if (Lookup(full) is { } explicitDecision)
            {
                return explicitDecision;
            }

            // A linking exception relaxes strong copyleft to "needs review" rather than "forbidden".
            var baseDecision = Lookup(licence.Id) ?? Unlisted;
            return baseDecision == LicenceDecision.Forbidden && LinkingExceptions.Contains(licence.Exception, StringComparer.OrdinalIgnoreCase)
                ? LicenceDecision.Review
                : baseDecision;
        }

        if (licence.Id.StartsWith("LicenseRef-", StringComparison.OrdinalIgnoreCase) || licence.Id is "NOASSERTION" or "NONE" or "UNKNOWN")
        {
            return Lookup(licence.Id) ?? Unknown;
        }

        return Lookup(licence.Id) ?? Unlisted;
    }

    private LicenceDecision? Lookup(string id)
    {
        if (Forbidden.Contains(id, StringComparer.OrdinalIgnoreCase))
        {
            return LicenceDecision.Forbidden;
        }

        if (Review.Contains(id, StringComparer.OrdinalIgnoreCase))
        {
            return LicenceDecision.Review;
        }

        return Allowed.Contains(id, StringComparer.OrdinalIgnoreCase) ? LicenceDecision.Allowed : null;
    }

    private sealed class DateOnlyConverter : IYamlTypeConverter
    {
        public bool Accepts(Type type) => type == typeof(DateOnly) || type == typeof(DateOnly?);

        public object? ReadYaml(YamlDotNet.Core.IParser parser, Type type, ObjectDeserializer rootDeserializer)
        {
            var scalar = (YamlDotNet.Core.Events.Scalar)parser.Current!;
            parser.MoveNext();
            return string.IsNullOrWhiteSpace(scalar.Value) ? null : DateOnly.Parse(scalar.Value, System.Globalization.CultureInfo.InvariantCulture);
        }

        public void WriteYaml(YamlDotNet.Core.IEmitter emitter, object? value, Type type, ObjectSerializer serializer) =>
            throw new NotSupportedException();
    }
}
