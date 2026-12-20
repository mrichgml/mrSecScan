using System.Diagnostics;

namespace MrSecScan.Core.Processes;

/// <summary>Default <see cref="IProcessRunner"/>. Arguments are passed as a list, never through a shell.</summary>
public sealed class ProcessRunner : IProcessRunner
{
    public Task<ProcessResult> RunAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        string workingDirectory,
        CancellationToken cancellationToken) =>
        RunAsync(fileName, arguments, workingDirectory, environment: null, cancellationToken);

    public async Task<ProcessResult> RunAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        string workingDirectory,
        IReadOnlyDictionary<string, string>? environment,
        CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo(fileName)
        {
            WorkingDirectory = workingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        if (environment is not null)
        {
            foreach (var (key, value) in environment)
            {
                startInfo.Environment[key] = value;
            }
        }

        using var process = new Process { StartInfo = startInfo };
        process.Start();
        var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw;
        }

        return new ProcessResult(process.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false));
    }

    public string? FindExecutable(string name) =>
        FindExecutable(
            name,
            Environment.GetEnvironmentVariable("PATH"),
            Environment.GetEnvironmentVariable("PATHEXT"),
            OperatingSystem.IsWindows());

    public IReadOnlyList<string> FindExecutables(string name) =>
        FindExecutables(
            name,
            Environment.GetEnvironmentVariable("PATH"),
            Environment.GetEnvironmentVariable("PATHEXT"),
            OperatingSystem.IsWindows());

    /// <summary>
    /// Looks up <paramref name="name"/> on <paramref name="path"/>. On Windows, a name with no extension
    /// is tried with each <c>PATHEXT</c> suffix, which is how engines installed as <c>.exe</c> or <c>.cmd</c> are found.
    /// </summary>
    internal static string? FindExecutable(string name, string? path, string? pathExt, bool windows)
    {
        var found = FindExecutables(name, path, pathExt, windows);
        return found.Count == 0 ? null : found[0];
    }

    /// <summary>
    /// Every match for <paramref name="name"/> on <paramref name="path"/>, in PATH order.
    /// A later copy is kept so an engine can skip a broken install that appears first.
    /// </summary>
    internal static IReadOnlyList<string> FindExecutables(string name, string? path, string? pathExt, bool windows)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return [];
        }

        var extensions = Extensions(name, pathExt, windows);
        if (name.Contains(Path.DirectorySeparatorChar) || name.Contains(Path.AltDirectorySeparatorChar) || Path.IsPathRooted(name)
            || (windows && name.Length >= 2 && char.IsAsciiLetter(name[0]) && name[1] == ':'))
        {
            var rooted = FirstExisting(name, extensions);
            return rooted is null ? [] : [rooted];
        }

        var found = new List<string>();
        var seen = new HashSet<string>(windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var directory in (path ?? string.Empty).Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var folder = directory.Trim('"');
            if (folder.Length == 0)
            {
                continue;
            }

            var match = FirstExisting(Path.Combine(folder, name), extensions);
            if (match is not null && seen.Add(match))
            {
                found.Add(match);
            }
        }

        return found;
    }

    private static string[] Extensions(string name, string? pathExt, bool windows)
    {
        if (!windows)
        {
            return [string.Empty];
        }

        var suffixes = (string.IsNullOrWhiteSpace(pathExt) ? ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC" : pathExt)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var extension = Path.GetExtension(name);
        if (extension.Length > 0 && suffixes.Any(suffix => extension.Equals(suffix, StringComparison.OrdinalIgnoreCase)))
        {
            return [string.Empty];
        }

        // PATHEXT first: a bare name on Windows is often a Unix script that CreateProcess cannot start.
        return [.. suffixes, string.Empty];
    }

    private static string? FirstExisting(string candidate, string[] extensions)
    {
        foreach (var extension in extensions)
        {
            var path = candidate + extension;
            if (File.Exists(path))
            {
                return path;
            }
        }

        return null;
    }
}
