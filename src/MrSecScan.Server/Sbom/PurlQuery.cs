using System.Globalization;

namespace MrSecScan.Server.Sbom;

/// <summary>
/// A component search. <c>purl</c> may be a package prefix, an exact package URL, or a package URL whose version
/// is a range such as <c>&gt;=2.0.0,&lt;2.15.0</c> or <c>[2.0.0,2.15.0)</c>.
/// </summary>
public sealed class PurlQuery
{
    private PurlQuery(string package, VersionMatch? version)
    {
        Package = package;
        Version = version;
    }

    /// <summary>Package URL without the version, qualifiers or subpath.</summary>
    public string Package { get; }

    public VersionMatch? Version { get; }

    public static bool TryParse(string? raw, out PurlQuery? query, out string? error)
    {
        query = null;
        error = null;
        var text = raw?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            error = "purl is required.";
            return false;
        }

        if (text.Length > 1000 || !text.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase))
        {
            error = "purl must be a package URL or a package URL prefix, starting with pkg:.";
            return false;
        }

        var cut = text.IndexOfAny(['?', '#']);
        if (cut >= 0)
        {
            text = text[..cut];
        }

        var at = VersionSeparator(text);
        if (at < 0)
        {
            query = new PurlQuery(text, null);
            return true;
        }

        var package = text[..at];
        var version = text[(at + 1)..];
        if (package.Length == 0 || version.Length == 0)
        {
            error = "purl version is empty.";
            return false;
        }

        if (!VersionMatch.TryParse(version, out var match, out error))
        {
            return false;
        }

        query = new PurlQuery(package, match);
        return true;
    }

    /// <summary>True when <paramref name="purl"/> is this package, ignoring version, and the version constraint matches.</summary>
    public bool Matches(string? purl, string? version)
    {
        if (string.IsNullOrEmpty(purl) || !PackageMatches(purl))
        {
            return false;
        }

        if (Version is null)
        {
            return true;
        }

        var actual = version ?? VersionOf(purl);
        return actual is not null && Version.Matches(actual);
    }

    private bool PackageMatches(string purl)
    {
        var candidate = StripVersion(purl);
        if (candidate.Equals(Package, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // A prefix matches on a package URL boundary: "pkg:npm/" or "pkg:maven/g" matches "pkg:maven/g/a".
        var prefix = Package.EndsWith('/') ? Package : Package + "/";
        return candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    internal static string StripVersion(string purl)
    {
        var cut = purl.IndexOfAny(['?', '#']);
        var text = cut >= 0 ? purl[..cut] : purl;
        var at = VersionSeparator(text);
        return at < 0 ? text : text[..at];
    }

    internal static string? VersionOf(string purl)
    {
        var cut = purl.IndexOfAny(['?', '#']);
        var text = cut >= 0 ? purl[..cut] : purl;
        var at = VersionSeparator(text);
        return at < 0 || at == text.Length - 1 ? null : text[(at + 1)..];
    }

    /// <summary>The version <c>@</c> is the last one that is not the npm scope marker after a slash.</summary>
    private static int VersionSeparator(string purl)
    {
        for (var i = purl.Length - 1; i >= 0; i--)
        {
            if (purl[i] == '@' && (i == 0 || purl[i - 1] != '/'))
            {
                return i;
            }
        }

        return -1;
    }
}

/// <summary>An exact version or a range of versions.</summary>
public sealed class VersionMatch
{
    private readonly string? _exact;
    private readonly IReadOnlyList<Bound> _bounds;

    private VersionMatch(string? exact, IReadOnlyList<Bound> bounds)
    {
        _exact = exact;
        _bounds = bounds;
    }

    public static bool TryParse(string text, out VersionMatch? match, out string? error)
    {
        match = null;
        error = null;
        text = text.Trim();
        if (text.Length == 0)
        {
            error = "Version is empty.";
            return false;
        }

        if (text[0] is '[' or '(')
        {
            return TryParseInterval(text, out match, out error);
        }

        if (text[0] is '>' or '<' or '=' || text.Contains(',', StringComparison.Ordinal))
        {
            var bounds = new List<Bound>();
            foreach (var part in text.Split([',', ' '], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                if (!TryParseComparator(part, out var bound))
                {
                    error = "Version range must use =, >, >=, < or <=, or an interval such as [1.0,2.0).";
                    return false;
                }

                bounds.Add(bound);
            }

            if (bounds.Count == 0)
            {
                error = "Version range is empty.";
                return false;
            }

            match = new VersionMatch(null, bounds);
            return true;
        }

        match = new VersionMatch(text, []);
        return true;
    }

    public bool Matches(string version)
    {
        if (_exact is not null)
        {
            return string.Equals(version, _exact, StringComparison.OrdinalIgnoreCase);
        }

        return _bounds.All(bound => bound.Allows(version));
    }

    private static bool TryParseInterval(string text, out VersionMatch? match, out string? error)
    {
        match = null;
        error = null;
        if (text.Length < 5 || text[^1] is not (']' or ')'))
        {
            error = "Version interval must look like [1.0,2.0) or (1.0,2.0].";
            return false;
        }

        var inner = text[1..^1];
        var comma = inner.IndexOf(',', StringComparison.Ordinal);
        if (comma <= 0 || comma == inner.Length - 1)
        {
            error = "Version interval needs a lower and an upper bound.";
            return false;
        }

        var lower = inner[..comma].Trim();
        var upper = inner[(comma + 1)..].Trim();
        if (lower.Length == 0 || upper.Length == 0)
        {
            error = "Version interval needs a lower and an upper bound.";
            return false;
        }

        match = new VersionMatch(null,
        [
            new Bound(text[0] == '[' ? CompareOp.GreaterOrEqual : CompareOp.Greater, lower),
            new Bound(text[^1] == ']' ? CompareOp.LessOrEqual : CompareOp.Less, upper),
        ]);
        return true;
    }

    private static bool TryParseComparator(string part, out Bound bound)
    {
        bound = default;
        if (part.StartsWith(">=", StringComparison.Ordinal) && part.Length > 2)
        {
            bound = new Bound(CompareOp.GreaterOrEqual, part[2..].Trim());
            return bound.Version.Length > 0;
        }

        if (part.StartsWith("<=", StringComparison.Ordinal) && part.Length > 2)
        {
            bound = new Bound(CompareOp.LessOrEqual, part[2..].Trim());
            return bound.Version.Length > 0;
        }

        if (part.StartsWith('>') && part.Length > 1 && part[1] != '=')
        {
            bound = new Bound(CompareOp.Greater, part[1..].Trim());
            return bound.Version.Length > 0;
        }

        if (part.StartsWith('<') && part.Length > 1 && part[1] != '=')
        {
            bound = new Bound(CompareOp.Less, part[1..].Trim());
            return bound.Version.Length > 0;
        }

        if (part.StartsWith('=') && part.Length > 1)
        {
            bound = new Bound(CompareOp.Equal, part[1..].Trim());
            return bound.Version.Length > 0;
        }

        return false;
    }

    private readonly record struct Bound(CompareOp Op, string Version)
    {
        public bool Allows(string actual)
        {
            var order = VersionOrder.Compare(actual, Version);
            return Op switch
            {
                CompareOp.Equal => order == 0,
                CompareOp.Greater => order > 0,
                CompareOp.GreaterOrEqual => order >= 0,
                CompareOp.Less => order < 0,
                CompareOp.LessOrEqual => order <= 0,
                _ => false,
            };
        }
    }

    private enum CompareOp
    {
        Equal,
        Greater,
        GreaterOrEqual,
        Less,
        LessOrEqual,
    }
}

/// <summary>Orders package versions by numeric segments, then by the remaining text. A pre-release sorts before its release.</summary>
public static class VersionOrder
{
    public static int Compare(string left, string right)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);
        var a = Split(left);
        var b = Split(right);
        var count = Math.Max(a.Count, b.Count);
        for (var i = 0; i < count; i++)
        {
            var leftPart = i < a.Count ? a[i] : "0";
            var rightPart = i < b.Count ? b[i] : "0";
            var order = ComparePart(leftPart, rightPart);
            if (order != 0)
            {
                return order;
            }
        }

        var leftPre = PreRelease(left);
        var rightPre = PreRelease(right);
        if (leftPre is null && rightPre is null)
        {
            return 0;
        }

        if (leftPre is null)
        {
            return 1;
        }

        if (rightPre is null)
        {
            return -1;
        }

        return string.Compare(leftPre, rightPre, StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> Split(string version)
    {
        var core = version.Split(['-', '+'], 2)[0];
        return [.. core.Split('.', StringSplitOptions.RemoveEmptyEntries)];
    }

    private static string? PreRelease(string version)
    {
        var dash = version.IndexOf('-', StringComparison.Ordinal);
        if (dash < 0)
        {
            return null;
        }

        var plus = version.IndexOf('+', dash);
        return plus < 0 ? version[(dash + 1)..] : version[(dash + 1)..plus];
    }

    private static int ComparePart(string left, string right)
    {
        var leftNumeric = long.TryParse(left, NumberStyles.None, CultureInfo.InvariantCulture, out var leftNumber);
        var rightNumeric = long.TryParse(right, NumberStyles.None, CultureInfo.InvariantCulture, out var rightNumber);
        if (leftNumeric && rightNumeric)
        {
            return leftNumber.CompareTo(rightNumber);
        }

        return string.Compare(left, right, StringComparison.OrdinalIgnoreCase);
    }
}
