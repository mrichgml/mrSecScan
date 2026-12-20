namespace MrSecScan.Core.Processes;

public sealed record ProcessResult(int ExitCode, string StandardOutput, string StandardError);

/// <summary>Runs external tools. Abstracted so engine adapters can be unit-tested.</summary>
public interface IProcessRunner
{
    Task<ProcessResult> RunAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        string workingDirectory,
        CancellationToken cancellationToken);

    /// <summary>Returns the full path of an executable on PATH, or null.</summary>
    string? FindExecutable(string name);

    /// <summary>Returns every matching executable on PATH, in PATH order.</summary>
    IReadOnlyList<string> FindExecutables(string name);
}
