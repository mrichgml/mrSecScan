using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using MrSecScan.Cli;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Engines.Sca;

namespace MrSecScan.Tests;

public class OfflineDatabaseTests
{
    [Fact]
    public void Rejects_unsafe_ecosystem_names()
    {
        Assert.True(OfflineDatabase.IsSafeEcosystem("NuGet"));
        Assert.True(OfflineDatabase.IsSafeEcosystem("crates.io"));
        Assert.True(OfflineDatabase.IsSafeEcosystem("GitHub Actions"));
        Assert.False(OfflineDatabase.IsSafeEcosystem("../NuGet"));
        Assert.False(OfflineDatabase.IsSafeEcosystem("NuGet/all"));
        Assert.False(OfflineDatabase.IsSafeEcosystem(""));
    }

    [Fact]
    public void EnsureReady_requires_an_ecosystem_zip()
    {
        using var dir = new TempDirectory();
        var error = Assert.Throws<InvalidDataException>(() => OfflineDatabase.EnsureReady(dir.Path));
        Assert.Contains("download-db", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Downloader_writes_ecosystem_zips_and_kev()
    {
        using var dir = new TempDirectory();
        using var http = new HttpClient(new StubDatabases());
        using var output = new StringWriter();

        await new OfflineDatabaseDownloader(http).DownloadAsync(dir.Path, ["NuGet"], output, TestContext.Current.CancellationToken);

        OfflineDatabase.EnsureReady(dir.Path);
        Assert.Equal(["NuGet"], OfflineDatabase.Ecosystems(dir.Path));
        Assert.True(File.Exists(OfflineDatabase.KevPath(dir.Path)));
        Assert.Equal(1, KevCatalog.Load(OfflineDatabase.KevPath(dir.Path)).Count);
        Assert.True(File.Exists(Path.Combine(dir.Path, OfflineDatabase.ManifestFileName)));
        Assert.Contains("NuGet", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Download_command_rejects_missing_options()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        using var http = new HttpClient(new StubDatabases());
        var code = await DownloadDbCommand.RunAsync(["--ecosystems", "NuGet"], output, error, http, TestContext.Current.CancellationToken);
        Assert.Equal(CliApp.ExitUsage, code);
    }

    [Fact]
    public async Task Scan_rejects_a_missing_offline_folder()
    {
        using var dir = new TempDirectory();
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = await CliApp.RunAsync(
            ["scan", dir.Path, "-o", Path.Combine(dir.Path, "o.sarif"), "--offline-db", Path.Combine(dir.Path, "missing")],
            output,
            error,
            [new FakeEngine("fake")],
            TestContext.Current.CancellationToken);
        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains("not found", error.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [RequiresToolFact(["osv-scanner"])]
    public async Task Offline_scan_uses_only_the_local_database()
    {
        using var dir = new TempDirectory();
        WriteLocalDatabase(dir.Path);
        var root = Path.Combine(Repo.Root, "fixtures", "deps", "nuget");
        var kev = KevCatalog.Load(OfflineDatabase.KevPath(dir.Path));

        var run = await new OsvScannerAdapter(new ProcessRunner(), kev, dir.Path)
            .RunAsync(new ScanContext(root), TestContext.Current.CancellationToken);

        Assert.True(run.Warnings.Count == 0, string.Join('\n', run.Warnings));
        Assert.Contains(run.Components!, c => c.Name == "Newtonsoft.Json" && c.Version == "12.0.1");
        Assert.Contains(run.Findings, f => f.RuleId == "TEST-OFFLINE-1" || f.Dependency!.Aliases.Contains("CVE-2026-0001"));
        Assert.DoesNotContain(run.Findings, f => f.RuleId == "GHSA-5crp-9r3c-p9vr" || (f.Dependency?.Aliases.Contains("GHSA-5crp-9r3c-p9vr") ?? false));
        Assert.Contains(run.Findings, f => f.Dependency!.KnownExploited && f.Severity == Severity.High);
    }

    [RequiresToolFact(["osv-scanner"])]
    public async Task Cli_offline_scan_reads_kev_from_the_folder()
    {
        using var dir = new TempDirectory();
        WriteLocalDatabase(dir.Path);
        var sarif = Path.Combine(dir.Path, "out.sarif");
        using var output = new StringWriter();
        using var error = new StringWriter();

        var code = await CliApp.RunAsync(
            ["scan", Path.Combine(Repo.Root, "fixtures", "deps", "nuget"), "-e", "osv-scanner", "-o", sarif, "--offline-db", dir.Path, "--strict"],
            output,
            error,
            TestContext.Current.CancellationToken);

        Assert.True(code == CliApp.ExitOk, error.ToString());
        using var document = JsonDocument.Parse(await File.ReadAllTextAsync(sarif, TestContext.Current.CancellationToken));
        var results = document.RootElement.GetProperty("runs")[0].GetProperty("results");
        Assert.Contains(results.EnumerateArray(), r => r.GetProperty("ruleId").GetString() == "TEST-OFFLINE-1");
        Assert.DoesNotContain(results.EnumerateArray(), r => r.GetProperty("ruleId").GetString() == "GHSA-5crp-9r3c-p9vr");
        var match = results.EnumerateArray().Single(r => r.GetProperty("ruleId").GetString() == "TEST-OFFLINE-1");
        Assert.True(match.GetProperty("properties").GetProperty("knownExploited").GetBoolean());
    }

    internal static void WriteLocalDatabase(string folder)
    {
        var zipPath = OfflineDatabase.EcosystemZipPath(folder, "NuGet");
        Directory.CreateDirectory(Path.GetDirectoryName(zipPath)!);
        var advisory = """
            {
              "schema_version": "1.6.0",
              "id": "TEST-OFFLINE-1",
              "modified": "2026-01-01T00:00:00Z",
              "published": "2026-01-01T00:00:00Z",
              "aliases": ["CVE-2026-0001"],
              "summary": "Offline fixture advisory for Newtonsoft.Json",
              "database_specific": { "severity": "MODERATE" },
              "affected": [{
                "package": { "name": "Newtonsoft.Json", "ecosystem": "NuGet", "purl": "pkg:nuget/Newtonsoft.Json" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "13.0.1" }] }]
              }]
            }
            """;
        using (var zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            var entry = zip.CreateEntry("TEST-OFFLINE-1.json");
            using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            writer.Write(advisory);
        }

        File.WriteAllText(OfflineDatabase.KevPath(folder), """{ "vulnerabilities": [ { "cveID": "CVE-2026-0001" } ] }""");
    }

    private sealed class StubDatabases : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            if (url == OfflineDatabase.KevFeedUrl)
            {
                return Task.FromResult(Json("""{ "vulnerabilities": [ { "cveID": "CVE-2021-44228" } ] }"""));
            }

            if (url == OfflineDatabase.DatabaseUrl("NuGet"))
            {
                using var dir = new TempDirectory();
                WriteLocalDatabase(dir.Path);
                var bytes = File.ReadAllBytes(OfflineDatabase.EcosystemZipPath(dir.Path, "NuGet"));
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(bytes),
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage Json(string body) =>
            new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
