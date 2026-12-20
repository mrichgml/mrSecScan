namespace MrSecScan.VisualStudio.Core;

/// <summary>Builds the <c>mrsecscan scan</c> command line for a local scan. Kept here so it is unit tested.</summary>
public static class ScanCommand
{
    /// <summary>Arguments for <see cref="System.Diagnostics.ProcessStartInfo.ArgumentList"/>; no shell is involved.</summary>
    public static IReadOnlyList<string> Arguments(string sourceRoot, string output, IReadOnlyList<string>? engines = null)
    {
        var arguments = new List<string> { "scan", sourceRoot, "--output", output, "--no-teamcity" };
        if (engines is { Count: > 0 })
        {
            arguments.Add("--engines");
            arguments.Add(string.Join(",", engines));
        }

        return arguments;
    }

    /// <summary>Exit codes from <c>mrsecscan scan</c>: 0 clean, 1 findings at or above --fail-on. Anything else is a failure.</summary>
    public static bool Succeeded(int exitCode) => exitCode is 0 or 1;
}
