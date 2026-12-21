using System.Diagnostics;
using System.Text.Json;

namespace MrSecScan.Tests;

public class ReleaseWorkflowTests
{
    private const string ServerDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string ScannerDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    [Fact]
    public void Release_workflow_publishes_signs_and_pins_on_a_version_tag()
    {
        var yaml = File.ReadAllText(Path.Combine(Repo.Root, ".github/workflows/release.yml"));
        Assert.Contains("tags:", yaml, StringComparison.Ordinal);
        Assert.Contains("- \"v*\"", yaml, StringComparison.Ordinal);
        Assert.Contains("packages: write", yaml, StringComparison.Ordinal);
        Assert.Contains("id-token: write", yaml, StringComparison.Ordinal);
        Assert.Contains("cosign sign --yes", yaml, StringComparison.Ordinal);
        Assert.Contains("cosign attest --yes --type cyclonedx", yaml, StringComparison.Ordinal);
        Assert.Contains("cyclonedx-json@1.6", yaml, StringComparison.Ordinal);
        Assert.Contains("pin-release-images.py", yaml, StringComparison.Ordinal);
        Assert.Contains("corresponding-source.py", yaml, StringComparison.Ordinal);
        Assert.Contains("ghcr.io/", yaml, StringComparison.Ordinal);
        Assert.Contains("mrsecscan-scanner-base", yaml, StringComparison.Ordinal);
        Assert.Contains("mrsecscan-scanner-cpp", yaml, StringComparison.Ordinal);
        Assert.Contains("mrsecscan-scanner-dotnet", yaml, StringComparison.Ordinal);
        Assert.Contains("mrsecscan-scanner-java", yaml, StringComparison.Ordinal);
        Assert.Contains("mrsecscan-scanner-rust", yaml, StringComparison.Ordinal);
        Assert.Contains("scanner-cpp", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("cosign attach sbom", yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Helm_chart_pulls_by_digest_when_image_digest_is_set()
    {
        var helpers = File.ReadAllText(Path.Combine(Repo.Root, "deploy/helm/mrsecscan/templates/_helpers.tpl"));
        var deployment = File.ReadAllText(Path.Combine(Repo.Root, "deploy/helm/mrsecscan/templates/deployment.yaml"));
        var schema = File.ReadAllText(Path.Combine(Repo.Root, "deploy/helm/mrsecscan/values.schema.json"));
        Assert.Contains("printf \"%s@%s\" .Values.image.repository .Values.image.digest", helpers, StringComparison.Ordinal);
        Assert.Contains("include \"mrsecscan.image\"", deployment, StringComparison.Ordinal);
        Assert.Contains("\"digest\"", schema, StringComparison.Ordinal);
    }

    [Fact]
    public void Pin_script_writes_digest_references_and_drops_compose_builds()
    {
        var python = FindPython();
        Assert.False(string.IsNullOrEmpty(python), "python3 or python is required for the release pin tests.");

        using var output = new TempDirectory();
        var server = $"ghcr.io/mrichgml/mrsecscan-server@{ServerDigest}";
        var scanner = $"ghcr.io/mrichgml/mrsecscan-scanner@{ScannerDigest}";
        var scannerCpp = "ghcr.io/mrichgml/mrsecscan-scanner-cpp@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        Run(python, [
            Path.Combine(Repo.Root, "tools/ci/pin-release-images.py"),
            "--repo-root", Repo.Root,
            "--server", server,
            "--scanner", scanner,
            "--scanner-base", "ghcr.io/mrichgml/mrsecscan-scanner-base@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "--scanner-cpp", scannerCpp,
            "--scanner-dotnet", "ghcr.io/mrichgml/mrsecscan-scanner-dotnet@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "--scanner-java", "ghcr.io/mrichgml/mrsecscan-scanner-java@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "--scanner-rust", "ghcr.io/mrichgml/mrsecscan-scanner-rust@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "--version", "0.1.0",
            "--out", output.Path,
        ]);

        var compose = File.ReadAllText(Path.Combine(output.Path, "docker-compose.yml"));
        Assert.Contains(server, compose, StringComparison.Ordinal);
        Assert.Contains(scanner, compose, StringComparison.Ordinal);
        Assert.Contains(scannerCpp, compose, StringComparison.Ordinal);
        Assert.DoesNotContain("mrsecscan-server:local", compose, StringComparison.Ordinal);
        Assert.DoesNotContain("mrsecscan-scanner-cpp:local", compose, StringComparison.Ordinal);
        Assert.DoesNotContain("dockerfile:", compose, StringComparison.Ordinal);
        Assert.DoesNotContain("\n    build:", compose, StringComparison.Ordinal);

        var values = File.ReadAllText(Path.Combine(output.Path, "values.release.yaml"));
        Assert.Contains("repository: ghcr.io/mrichgml/mrsecscan-server", values, StringComparison.Ordinal);
        Assert.Contains($"digest: {ServerDigest}", values, StringComparison.Ordinal);
        Assert.Contains("tag: \"0.1.0\"", values, StringComparison.Ordinal);
        Assert.Contains("repository: ghcr.io/mrichgml/mrsecscan-scanner-cpp", values, StringComparison.Ordinal);
        Assert.Contains("image: all", values, StringComparison.Ordinal);

        var images = File.ReadAllText(Path.Combine(output.Path, "IMAGES.txt"));
        Assert.Contains(server, images, StringComparison.Ordinal);
        Assert.Contains(scanner, images, StringComparison.Ordinal);
        Assert.Contains(scannerCpp, images, StringComparison.Ordinal);
    }

    [Fact]
    public void Pin_script_rejects_a_mutable_tag()
    {
        var python = FindPython();
        Assert.False(string.IsNullOrEmpty(python), "python3 or python is required for the release pin tests.");

        using var output = new TempDirectory();
        var start = new ProcessStartInfo
        {
            FileName = python,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
        };
        start.ArgumentList.Add(Path.Combine(Repo.Root, "tools/ci/pin-release-images.py"));
        start.ArgumentList.Add("--repo-root");
        start.ArgumentList.Add(Repo.Root);
        start.ArgumentList.Add("--server");
        start.ArgumentList.Add("ghcr.io/mrichgml/mrsecscan-server:0.1.0");
        start.ArgumentList.Add("--scanner");
        start.ArgumentList.Add($"ghcr.io/mrichgml/mrsecscan-scanner@{ScannerDigest}");
        start.ArgumentList.Add("--scanner-base");
        start.ArgumentList.Add("ghcr.io/mrichgml/mrsecscan-scanner-base@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
        start.ArgumentList.Add("--scanner-cpp");
        start.ArgumentList.Add("ghcr.io/mrichgml/mrsecscan-scanner-cpp@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
        start.ArgumentList.Add("--scanner-dotnet");
        start.ArgumentList.Add("ghcr.io/mrichgml/mrsecscan-scanner-dotnet@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
        start.ArgumentList.Add("--scanner-java");
        start.ArgumentList.Add("ghcr.io/mrichgml/mrsecscan-scanner-java@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        start.ArgumentList.Add("--scanner-rust");
        start.ArgumentList.Add("ghcr.io/mrichgml/mrsecscan-scanner-rust@sha256:1111111111111111111111111111111111111111111111111111111111111111");
        start.ArgumentList.Add("--version");
        start.ArgumentList.Add("0.1.0");
        start.ArgumentList.Add("--out");
        start.ArgumentList.Add(output.Path);

        using var process = Process.Start(start) ?? throw new InvalidOperationException("python did not start");
        process.WaitForExit();
        Assert.NotEqual(0, process.ExitCode);
        Assert.Contains("sha256", process.StandardError.ReadToEnd(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Offline_source_offer_lists_every_gpl_or_lgpl_engine()
    {
        var python = FindPython();
        Assert.False(string.IsNullOrEmpty(python), "python3 or python is required for the release pin tests.");

        using var output = new TempDirectory();
        Run(python, [
            Path.Combine(Repo.Root, "tools/ci/corresponding-source.py"),
            "--repo-root", Repo.Root,
            "--out", output.Path,
            "--version", "0.1.0",
            "--offline",
        ]);

        var offer = File.ReadAllText(Path.Combine(output.Path, "SOURCE-OFFER.md"));
        foreach (var name in new[] { "Cppcheck", "OpenJDK 21", "Opengrep", "SpotBugs", "Find Security Bugs" })
        {
            Assert.Contains(name, offer, StringComparison.Ordinal);
        }

        Assert.Contains("GPL-3.0-or-later", offer, StringComparison.Ordinal);
        Assert.Contains("LGPL-2.1", offer, StringComparison.Ordinal);
        Assert.Contains("Written offer", offer, StringComparison.Ordinal);
        Assert.Contains("3 years", offer, StringComparison.Ordinal);

        using var manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(Repo.Root, "deploy/corresponding-source.json")));
        Assert.Equal(5, manifest.RootElement.GetProperty("components").GetArrayLength());
    }

    private static void Run(string python, string[] arguments)
    {
        var start = new ProcessStartInfo
        {
            FileName = python,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start) ?? throw new InvalidOperationException("python did not start");
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, $"exit {process.ExitCode}\n{stdout}\n{stderr}");
    }

    private static string FindPython()
    {
        foreach (var name in new[] { "python3", "python" })
        {
            var start = new ProcessStartInfo
            {
                FileName = name,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            start.ArgumentList.Add("--version");
            try
            {
                using var process = Process.Start(start);
                if (process is null)
                {
                    continue;
                }

                process.WaitForExit();
                if (process.ExitCode == 0)
                {
                    return name;
                }
            }
            catch (Exception)
            {
                // Try the next executable name.
            }
        }

        return "";
    }
}
