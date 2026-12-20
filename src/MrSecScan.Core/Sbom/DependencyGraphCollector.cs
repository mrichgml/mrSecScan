using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Processes;

namespace MrSecScan.Core.Sbom;

/// <summary>
/// Builds a dependency graph from NuGet <c>packages.lock.json</c>, <c>Cargo.lock</c>,
/// Maven <c>dependency:tree</c> output and Gradle <c>dependencies</c> output.
/// Maven and Gradle run as separate processes (Apache-2.0). Lock files are parsed directly.
/// </summary>
public sealed partial class DependencyGraphCollector(IProcessRunner runner)
{
    private static readonly TimeSpan ToolTimeout = TimeSpan.FromMinutes(3);
    private static readonly HashSet<string> IgnoredDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", "bin", "obj", "build", "out", "target", ".gradle", "node_modules", ".idea", ".vs", "third_party", "vendor", ".nuget",
    };

    public async Task<DependencyGraph> CollectAsync(string root, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        var edges = new List<DependencyEdge>();
        var sources = new List<string>();
        var warnings = new List<string>();

        foreach (var file in FindNamed(root, "packages.lock.json"))
        {
            try
            {
                var parsed = ParseNuGetLock(await File.ReadAllTextAsync(file, cancellationToken).ConfigureAwait(false));
                if (parsed.Count > 0 || File.Exists(file))
                {
                    edges.AddRange(parsed);
                    sources.Add(Relative(root, file));
                }
            }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
            {
                warnings.Add($"Could not read {Relative(root, file)}: {ex.Message}");
            }
        }

        foreach (var file in FindNamed(root, "Cargo.lock"))
        {
            try
            {
                edges.AddRange(ParseCargoLock(await File.ReadAllTextAsync(file, cancellationToken).ConfigureAwait(false)));
                sources.Add(Relative(root, file));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                warnings.Add($"Could not read {Relative(root, file)}: {ex.Message}");
            }
        }

        foreach (var directory in ProjectDirectories(root, "pom.xml"))
        {
            var tool = FindWrapper(directory, root, "mvnw", "mvnw.cmd") ?? runner.FindExecutable("mvn");
            if (tool is null)
            {
                warnings.Add($"Maven project {Relative(root, directory)}: mvn is not installed, so the dependency tree was not read.");
                continue;
            }

            var outputFile = Path.Combine(Path.GetTempPath(), "mrsecscan-maven-tree-" + Guid.NewGuid().ToString("N") + ".txt");
            try
            {
                var output = await RunToolAsync(tool, MavenArguments(outputFile), directory, cancellationToken).ConfigureAwait(false);
                var tree = File.Exists(outputFile) ? await File.ReadAllTextAsync(outputFile, cancellationToken).ConfigureAwait(false) : output;
                if (tree is null)
                {
                    warnings.Add($"Maven dependency tree failed in {Relative(root, directory)}.");
                    continue;
                }

                edges.AddRange(ParseMavenTree(tree));
                sources.Add(Relative(root, Path.Combine(directory, "pom.xml")));
            }
            finally
            {
                TryDelete(outputFile);
            }
        }

        foreach (var directory in GradleDirectories(root))
        {
            var tool = FindWrapper(directory, root, "gradlew", "gradlew.bat") ?? runner.FindExecutable("gradle");
            if (tool is null)
            {
                warnings.Add($"Gradle project {Relative(root, directory)}: gradle is not installed and no wrapper was found, so the dependency tree was not read.");
                continue;
            }

            var output = await RunToolAsync(tool, GradleArguments(), directory, cancellationToken).ConfigureAwait(false);
            if (output is null)
            {
                warnings.Add($"Gradle dependencies failed in {Relative(root, directory)}.");
                continue;
            }

            edges.AddRange(ParseGradleTree(output));
            sources.Add(Relative(root, directory));
        }

        var distinct = edges
            .DistinctBy(e => (e.FromPurl?.ToUpperInvariant() ?? "", e.ToPurl.ToUpperInvariant()))
            .OrderBy(e => e.FromPurl, StringComparer.OrdinalIgnoreCase)
            .ThenBy(e => e.ToPurl, StringComparer.OrdinalIgnoreCase)
            .ToList();
        sources.Sort(StringComparer.Ordinal);
        return new DependencyGraph(sources.Count > 0, sources, distinct, warnings);
    }

    internal static IReadOnlyList<string> MavenArguments(string outputFile) =>
    [
        "-B",
        "-ntp",
        "-DoutputFile=" + outputFile,
        "org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree",
    ];

    internal static IReadOnlyList<string> GradleArguments() =>
    [
        "--no-daemon",
        "--console=plain",
        "-q",
        "dependencies",
    ];

    /// <summary>Reads parent and child packages from a NuGet <c>packages.lock.json</c>.</summary>
    internal static List<DependencyEdge> ParseNuGetLock(string json)
    {
        using var document = JsonDocument.Parse(json);
        var edges = new List<DependencyEdge>();
        if (!document.RootElement.TryGetProperty("dependencies", out var frameworks) || frameworks.ValueKind != JsonValueKind.Object)
        {
            return edges;
        }

        foreach (var framework in frameworks.EnumerateObject())
        {
            if (framework.Value.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var resolved = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var package in framework.Value.EnumerateObject())
            {
                if (package.Value.ValueKind == JsonValueKind.Object
                    && package.Value.TryGetProperty("resolved", out var version)
                    && version.GetString() is { } resolvedVersion)
                {
                    resolved[package.Name] = resolvedVersion;
                }
            }

            foreach (var package in framework.Value.EnumerateObject())
            {
                if (package.Value.ValueKind != JsonValueKind.Object || !resolved.TryGetValue(package.Name, out var version))
                {
                    continue;
                }

                var purl = NuGetPurl(package.Name, version);
                var direct = package.Value.TryGetProperty("type", out var type)
                    && string.Equals(type.GetString(), "Direct", StringComparison.OrdinalIgnoreCase);
                if (direct)
                {
                    edges.Add(new DependencyEdge(null, purl));
                }

                if (!package.Value.TryGetProperty("dependencies", out var children) || children.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                foreach (var child in children.EnumerateObject())
                {
                    if (resolved.TryGetValue(child.Name, out var childVersion))
                    {
                        edges.Add(new DependencyEdge(purl, NuGetPurl(child.Name, childVersion)));
                    }
                }
            }
        }

        return edges;
    }

    /// <summary>Reads crate dependency edges from a <c>Cargo.lock</c>.</summary>
    internal static List<DependencyEdge> ParseCargoLock(string text)
    {
        var packages = new List<CargoPackage>();
        CargoPackage? current = null;
        var inDependencies = false;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line == "[[package]]")
            {
                current = new CargoPackage();
                packages.Add(current);
                inDependencies = false;
                continue;
            }

            if (current is null)
            {
                continue;
            }

            if (line.StartsWith("name = ", StringComparison.Ordinal))
            {
                current.Name = Unquote(line["name = ".Length..]);
            }
            else if (line.StartsWith("version = ", StringComparison.Ordinal))
            {
                current.Version = Unquote(line["version = ".Length..]);
            }
            else if (line.StartsWith("source = ", StringComparison.Ordinal))
            {
                current.Source = Unquote(line["source = ".Length..]);
            }
            else if (line.StartsWith("dependencies = [", StringComparison.Ordinal))
            {
                inDependencies = !line.Contains(']', StringComparison.Ordinal);
                if (!inDependencies)
                {
                    AddCargoDeps(current, line);
                }
            }
            else if (inDependencies)
            {
                if (line.StartsWith(']'))
                {
                    inDependencies = false;
                }
                else
                {
                    AddCargoDeps(current, line);
                }
            }
        }

        var edges = new List<DependencyEdge>();
        foreach (var package in packages)
        {
            var from = package.Source is null ? null : CargoPurl(package.Name, package.Version);
            foreach (var dependency in package.Dependencies)
            {
                var target = ResolveCargo(packages, dependency);
                if (target?.Source is null)
                {
                    continue;
                }

                edges.Add(new DependencyEdge(from, CargoPurl(target.Name, target.Version)));
            }
        }

        return edges;
    }

    /// <summary>Reads a Maven <c>dependency:tree</c> listing, with or without <c>[INFO]</c> prefixes.</summary>
    internal static List<DependencyEdge> ParseMavenTree(string text)
    {
        var edges = new List<DependencyEdge>();
        var stack = new List<string?>();
        foreach (var raw in text.Split('\n'))
        {
            var line = StripInfo(raw).TrimEnd();
            if (line.Length == 0 || line.StartsWith('['))
            {
                continue;
            }

            var marker = line.IndexOf("- ", StringComparison.Ordinal);
            string coordinate;
            int depth;
            if (marker >= 0 && (line.Contains("+-", StringComparison.Ordinal) || line.Contains("\\-", StringComparison.Ordinal) || line.TrimStart().StartsWith("- ", StringComparison.Ordinal)))
            {
                coordinate = line[(marker + 2)..].Trim();
                depth = marker / 3 + 1;
            }
            else if (!line.Contains(' ') && line.Contains(':'))
            {
                coordinate = line.Trim();
                depth = 0;
            }
            else
            {
                continue;
            }

            var purl = MavenPurl(coordinate);
            // The first line is the Maven project itself. Its children are direct dependencies of the product.
            if (depth == 0)
            {
                stack.Clear();
                stack.Add(null);
                continue;
            }

            if (purl is null)
            {
                continue;
            }

            while (stack.Count > depth)
            {
                stack.RemoveAt(stack.Count - 1);
            }

            var parent = stack.Count == 0 ? null : stack[^1];
            edges.Add(new DependencyEdge(parent, purl));
            if (stack.Count == depth)
            {
                stack.Add(purl);
            }
            else if (stack.Count > depth)
            {
                stack[depth] = purl;
            }
            else
            {
                stack.Add(purl);
            }
        }

        return edges;
    }

    /// <summary>Reads a Gradle <c>dependencies</c> listing.</summary>
    internal static List<DependencyEdge> ParseGradleTree(string text)
    {
        var edges = new List<DependencyEdge>();
        var stack = new List<string?>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var marker = line.IndexOf("--- ", StringComparison.Ordinal);
            if (marker < 0)
            {
                if (line.Contains(" - ", StringComparison.Ordinal) || line.StartsWith("No configurations", StringComparison.Ordinal))
                {
                    stack.Clear();
                }

                continue;
            }

            var depth = marker / 5 + 1;
            var coordinate = CleanGradleCoordinate(line[(marker + 4)..]);
            var purl = GradlePurl(coordinate);
            if (purl is null)
            {
                continue;
            }

            while (stack.Count > depth)
            {
                stack.RemoveAt(stack.Count - 1);
            }

            var parent = depth <= 1 || stack.Count == 0 ? null : stack[^1];
            edges.Add(new DependencyEdge(parent, purl));
            if (stack.Count < depth)
            {
                while (stack.Count < depth - 1)
                {
                    stack.Add(null);
                }

                stack.Add(purl);
            }
            else
            {
                stack[depth - 1] = purl;
                if (stack.Count > depth)
                {
                    stack.RemoveRange(depth, stack.Count - depth);
                }
            }
        }

        return edges;
    }

    internal static string NuGetPurl(string name, string version) =>
        "pkg:nuget/" + Encode(name) + "@" + Encode(version);

    internal static string CargoPurl(string name, string version) =>
        "pkg:cargo/" + Encode(name) + "@" + Encode(version);

    private async Task<string?> RunToolAsync(string fileName, IReadOnlyList<string> arguments, string directory, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ToolTimeout);
        try
        {
            var result = await runner.RunAsync(fileName, arguments, directory, timeout.Token).ConfigureAwait(false);
            if (result.ExitCode != 0)
            {
                return null;
            }

            return result.StandardOutput;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    private static void AddCargoDeps(CargoPackage package, string line)
    {
        foreach (Match match in CargoDependencyRegex().Matches(line))
        {
            package.Dependencies.Add(match.Groups[1].Value);
        }
    }

    private static CargoPackage? ResolveCargo(List<CargoPackage> packages, string dependency)
    {
        var parts = dependency.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return null;
        }

        var matches = packages.Where(p => p.Name == parts[0]).ToList();
        if (parts.Length >= 2)
        {
            matches = matches.Where(p => p.Version == parts[1]).ToList();
        }

        return matches.Count == 1 ? matches[0] : matches.FirstOrDefault(p => p.Source is not null) ?? matches.FirstOrDefault();
    }

    private static string? MavenPurl(string coordinate)
    {
        var parts = coordinate.Split(':');
        if (parts.Length < 4)
        {
            return null;
        }

        string group = parts[0];
        string artifact = parts[1];
        string version;
        if (parts.Length >= 6)
        {
            version = parts[4];
        }
        else
        {
            version = parts[3];
        }

        if (string.IsNullOrWhiteSpace(group) || string.IsNullOrWhiteSpace(artifact) || string.IsNullOrWhiteSpace(version))
        {
            return null;
        }

        return "pkg:maven/" + Encode(group) + "/" + Encode(artifact) + "@" + Encode(version);
    }

    private static string? GradlePurl(string coordinate)
    {
        var parts = coordinate.Split(':');
        if (parts.Length < 3 || parts[0].Length == 0 || parts[1].Length == 0 || parts[2].Length == 0)
        {
            return null;
        }

        var version = parts[2];
        var arrow = version.IndexOf(" -> ", StringComparison.Ordinal);
        if (arrow >= 0)
        {
            version = version[(arrow + 4)..].Trim();
        }

        return "pkg:maven/" + Encode(parts[0]) + "/" + Encode(parts[1]) + "@" + Encode(version);
    }

    private static string CleanGradleCoordinate(string text)
    {
        var value = text.Trim();
        var cut = value.IndexOf(" (", StringComparison.Ordinal);
        if (cut >= 0)
        {
            value = value[..cut];
        }

        if (value.EndsWith("(*)", StringComparison.Ordinal))
        {
            value = value[..^3].TrimEnd();
        }

        return value.Trim();
    }

    private static string StripInfo(string line)
    {
        var trimmed = line.TrimEnd('\r');
        const string prefix = "[INFO] ";
        return trimmed.StartsWith(prefix, StringComparison.Ordinal) ? trimmed[prefix.Length..] : trimmed;
    }

    private static string Unquote(string value)
    {
        value = value.Trim().TrimEnd(',');
        return value.Length >= 2 && value[0] == '"' && value[^1] == '"' ? value[1..^1] : value;
    }

    private static string Encode(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_' or '~')
            {
                builder.Append(ch);
            }
            else
            {
                builder.Append('%');
                builder.Append(((int)ch).ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
            }
        }

        return builder.ToString();
    }

    private static string Relative(string root, string path) => RepoPaths.Relativise(root, path);

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static List<string> FindNamed(string root, string fileName)
    {
        var results = new List<string>();
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            var directory = pending.Pop();
            foreach (var sub in Directory.EnumerateDirectories(directory))
            {
                if (!IgnoredDirectories.Contains(Path.GetFileName(sub)))
                {
                    pending.Push(sub);
                }
            }

            var candidate = Path.Combine(directory, fileName);
            if (File.Exists(candidate))
            {
                results.Add(candidate);
            }
        }

        results.Sort(StringComparer.Ordinal);
        return results;
    }

    private static List<string> ProjectDirectories(string root, string fileName)
    {
        var files = FindNamed(root, fileName);
        var directories = files.Select(f => Path.GetDirectoryName(f)!).ToList();
        return directories.Where(dir => !directories.Any(other => other != dir && IsInside(other, dir))).ToList();
    }

    private static List<string> GradleDirectories(string root)
    {
        var directories = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in new[] { "settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts" })
        {
            foreach (var file in FindNamed(root, name))
            {
                directories.Add(Path.GetDirectoryName(file)!);
            }
        }

        var list = directories.ToList();
        return list.Where(dir => !list.Any(other => other != dir && IsInside(other, dir))).OrderBy(d => d, StringComparer.Ordinal).ToList();
    }

    private static bool IsInside(string parent, string child)
    {
        var prefix = parent.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return child.StartsWith(prefix, StringComparison.Ordinal);
    }

    private static string? FindWrapper(string directory, string root, string unixName, string windowsName)
    {
        var current = directory;
        while (!string.IsNullOrEmpty(current))
        {
            var windows = Path.Combine(current, windowsName);
            var unix = Path.Combine(current, unixName);
            if (OperatingSystem.IsWindows() && File.Exists(windows))
            {
                return windows;
            }

            if (File.Exists(unix))
            {
                return unix;
            }

            if (string.Equals(Path.GetFullPath(current), Path.GetFullPath(root), StringComparison.Ordinal))
            {
                break;
            }

            var parent = Path.GetDirectoryName(current);
            if (parent is null || !IsInside(root, parent) && !string.Equals(Path.GetFullPath(parent), Path.GetFullPath(root), StringComparison.Ordinal))
            {
                break;
            }

            current = parent;
        }

        return null;
    }

    [GeneratedRegex("\"([^\"]+)\"")]
    private static partial Regex CargoDependencyRegex();

    private sealed class CargoPackage
    {
        public string Name { get; set; } = "";
        public string Version { get; set; } = "";
        public string? Source { get; set; }
        public List<string> Dependencies { get; } = [];
    }
}
