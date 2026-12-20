using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using MrSecScan.Core.Model;
using MrSecScan.Core.Sarif;
using MrSecScan.Server.Api;
using MrSecScan.Server.Vex;
using CoreFinding = MrSecScan.Core.Model.Finding;

namespace MrSecScan.Tests;

public sealed class OpenPgpSignerTests
{
    [Fact]
    public void SignsAndVerifiesADetachedSignature()
    {
        var armored = OpenPgpSigner.GenerateArmoredPrivateKey("mrsecscan-test", "test-pass");
        var signer = OpenPgpSigner.Load(armored, "test-pass");
        var content = Encoding.UTF8.GetBytes("{\"document\":true}");
        var signature = signer.SignDetached(content);

        Assert.StartsWith("-----BEGIN PGP SIGNATURE-----", signature, StringComparison.Ordinal);
        Assert.True(signer.VerifyDetached(content, signature));
        Assert.False(signer.VerifyDetached(Encoding.UTF8.GetBytes("changed"), signature));
        Assert.Equal(40, signer.Fingerprint.Length);
        Assert.Contains("BEGIN PGP PUBLIC KEY BLOCK", signer.PublicKeyArmored, StringComparison.Ordinal);
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class CsafProviderTests : IAsyncLifetime
{
    private readonly string _keyFile = Path.Combine(Path.GetTempPath(), "mrsecscan-csaf-" + Guid.NewGuid().ToString("N") + ".asc");
    private readonly string _privateKey;
    private readonly ServerFixture _server;

    public CsafProviderTests()
    {
        _privateKey = OpenPgpSigner.GenerateArmoredPrivateKey("mrsecscan-provider", "provider-pass");
        File.WriteAllText(_keyFile, _privateKey);
        _server = new ServerFixture
        {
            Configure = builder =>
            {
                builder.UseSetting("MrSecScan:Portal:PublicUrl", "https://security.example.com");
                builder.UseSetting("MrSecScan:Portal:OrganisationName", "Example Ltd");
                builder.UseSetting("MrSecScan:Vex:PublisherName", "Example Ltd");
                builder.UseSetting("MrSecScan:Vex:PublisherNamespace", "https://example.com");
                builder.UseSetting("MrSecScan:Csaf:PrivateKeyFile", _keyFile);
                builder.UseSetting("MrSecScan:Csaf:Passphrase", "provider-pass");
                builder.UseSetting("MrSecScan:YouTrack:SyncIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:RiskExpiry:CheckIntervalMinutes", "0");
            },
        };
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        await _server.DisposeAsync().ConfigureAwait(false);
        File.Delete(_keyFile);
    }

    [RequiresPostgresFact]
    public async Task PublishesSignedDirectoryAndSignsTheEvidencePack()
    {
        using var api = _server.CreateAuthorisedClient();
        using var anonymous = _server.CreateClient();
        await ServerApiTests.UploadAsync(api, DependencySarif());
        var project = (await api.GetFromJsonAsync<List<ProjectDto>>(new Uri("/api/projects", UriKind.Relative)))!.Single();
        var findings = await ServerApiTests.FindingsAsync(api, project.Id);
        var minimist = findings.Single(f => f.Purl == "pkg:npm/minimist@1.2.0");
        (await api.PostAsJsonAsync(new Uri($"/api/findings/{minimist.Id}/triage", UriKind.Relative), new TriageRequest("confirmed", "Upgrade minimist", null))).EnsureSuccessStatusCode();

        var security = await anonymous.GetStringAsync(new Uri("/.well-known/security.txt", UriKind.Relative));
        Assert.Contains("CSAF: https://security.example.com/.well-known/csaf/provider-metadata.json\n", security, StringComparison.Ordinal);

        var metadataText = await anonymous.GetStringAsync(new Uri("/.well-known/csaf/provider-metadata.json", UriKind.Relative));
        var metadata = JsonNode.Parse(metadataText)!;
        Assert.Equal("2.0", metadata["metadata_version"]!.GetValue<string>());
        Assert.Equal("csaf_trusted_provider", metadata["role"]!.GetValue<string>());
        Assert.Equal("https://security.example.com/.well-known/csaf/provider-metadata.json", metadata["canonical_url"]!.GetValue<string>());
        Assert.Equal("https://security.example.com/.well-known/csaf/", metadata["distributions"]![0]!["directory_url"]!.GetValue<string>());
        var fingerprint = metadata["public_openpgp_keys"]![0]!["fingerprint"]!.GetValue<string>();
        Assert.Equal(40, fingerprint.Length);

        var index = await anonymous.GetStringAsync(new Uri("/.well-known/csaf/index.txt", UriKind.Relative));
        var relative = index.Split('\n', StringSplitOptions.RemoveEmptyEntries).Single();
        Assert.Matches("^[0-9]{4}/mrsecscan-vex-[0-9a-f]{32}\\.json$", relative);

        var changes = await anonymous.GetStringAsync(new Uri("/.well-known/csaf/changes.csv", UriKind.Relative));
        Assert.StartsWith("\"" + relative + "\",", changes, StringComparison.Ordinal);

        var listing = await anonymous.GetStringAsync(new Uri("/.well-known/csaf/", UriKind.Relative));
        Assert.Contains("index.txt", listing, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", listing, StringComparison.OrdinalIgnoreCase);

        var documentBytes = await anonymous.GetByteArrayAsync(new Uri("/.well-known/csaf/" + relative, UriKind.Relative));
        var again = await anonymous.GetByteArrayAsync(new Uri("/.well-known/csaf/" + relative, UriKind.Relative));
        Assert.Equal(documentBytes, again);
        var document = JsonNode.Parse(documentBytes)!;
        Assert.Equal("csaf_vex", document["document"]!["category"]!.GetValue<string>());
        Assert.Equal(CsafVexWriter.PublishedTrackingId(project.Id), document["document"]!["tracking"]!["id"]!.GetValue<string>());
        Assert.True(int.Parse(document["document"]!["tracking"]!["version"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture) >= 2);
        OfficialSchemas.AssertValid(OfficialSchemas.Csaf, Encoding.UTF8.GetString(documentBytes));

        var hash = await anonymous.GetStringAsync(new Uri("/.well-known/csaf/" + relative + ".sha256", UriKind.Relative));
        Assert.StartsWith(Convert.ToHexStringLower(SHA256.HashData(documentBytes)), hash, StringComparison.Ordinal);

        var signature = await anonymous.GetStringAsync(new Uri("/.well-known/csaf/" + relative + ".asc", UriKind.Relative));
        var signer = OpenPgpSigner.Load(_privateKey, "provider-pass");
        Assert.Equal(fingerprint, signer.Fingerprint);
        Assert.True(signer.VerifyDetached(documentBytes, signature));

        var publicKey = await anonymous.GetStringAsync(new Uri("/.well-known/csaf/openpgp/" + fingerprint + ".asc", UriKind.Relative));
        Assert.Contains("BEGIN PGP PUBLIC KEY BLOCK", publicKey, StringComparison.Ordinal);

        if (Environment.GetEnvironmentVariable("MRSECSCAN_VEX_OUT") is { Length: > 0 } outDir)
        {
            Directory.CreateDirectory(outDir);
            await File.WriteAllBytesAsync(Path.Combine(outDir, "published.csaf.json"), documentBytes);
        }

        var packResponse = await api.GetAsync(new Uri($"/api/projects/{project.Id}/evidence-pack", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, packResponse.StatusCode);
        using var zip = new ZipArchive(await packResponse.Content.ReadAsStreamAsync(), ZipArchiveMode.Read);
        var manifestEntry = zip.GetEntry("manifest.json")!;
        var signatureEntry = zip.GetEntry("manifest.json.asc");
        Assert.NotNull(signatureEntry);
        await using var manifestStream = manifestEntry.Open();
        using var manifestBuffer = new MemoryStream();
        await manifestStream.CopyToAsync(manifestBuffer);
        using var signatureReader = new StreamReader(signatureEntry.Open());
        var packSignature = await signatureReader.ReadToEndAsync();
        Assert.True(signer.VerifyDetached(manifestBuffer.ToArray(), packSignature));

        using var manifest = JsonDocument.Parse(manifestBuffer.ToArray());
        var listed = manifest.RootElement.GetProperty("files").EnumerateArray().Select(f => f.GetProperty("path").GetString()).ToList();
        Assert.DoesNotContain("manifest.json", listed);
        Assert.DoesNotContain("manifest.json.asc", listed);
    }

    private static string DependencySarif()
    {
        var raw = new RawFinding("osv-scanner", "GHSA-35jh-r3h4-6jhm", "minimist", Severity.Critical,
            new SourceLocation("package-lock.json", 1, null, null), ["CWE-1321"],
            FindingKind.DependencyVulnerability, new DependencyDetails("pkg:npm/minimist@1.2.0", ["CVE-2021-44906"], 7.5, ["1.2.6"], false));
        var finding = new CoreFinding(raw, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(raw.RuleId + raw.Dependency!.Purl))), new string('b', 64));
        var now = DateTimeOffset.UtcNow;
        return SarifWriter.Write(new ScanResult("/repo", now, now, [new EngineRun("osv-scanner", "2.8.0", [raw], [], TimeSpan.Zero)], [finding]));
    }
}
