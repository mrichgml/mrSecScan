using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using MrSecScan.Core.Model;
using MrSecScan.Core.Sarif;
using MrSecScan.Server.Api;
using MrSecScan.Server.Data;
using MrSecScan.Server.Vex;
using CoreFinding = MrSecScan.Core.Model.Finding;
using ServerFinding = MrSecScan.Server.Data.Finding;

namespace MrSecScan.Tests;

public sealed class VexDecisionTests
{
    private static ServerFinding Dep(string state, string? reason = null, string? justification = null, params string[] fixedVersions) => new()
    {
        Fingerprint = new string('a', 64), Kind = "dependency_vuln", Engine = "osv-scanner", RuleId = "GHSA-aaaa-bbbb-cccc",
        Title = "Prototype pollution", Severity = "high", Path = "package-lock.json", Purl = "pkg:npm/lodash@4.17.15",
        State = state, StateReason = reason, VexJustification = justification, FixedVersions = [.. fixedVersions],
        AcceptedRiskExpires = state == FindingStates.AcceptedRisk ? new DateOnly(2027, 6, 30) : null,
    };

    [Theory]
    [InlineData("new", "in_triage", "under_investigation")]
    [InlineData("reopened", "in_triage", "under_investigation")]
    [InlineData("fixed", "resolved", "fixed")]
    [InlineData("false_positive", "false_positive", "known_not_affected")]
    [InlineData("wont_fix", "exploitable", "known_affected")]
    [InlineData("accepted_risk", "exploitable", "known_affected")]
    public void Maps_triage_states_without_a_justification(string state, string cdx, string csaf)
    {
        var decision = VexDecision.For(Dep(state, "reason"));
        Assert.Equal(cdx, decision.CdxState);
        Assert.Equal(csaf, decision.CsafStatus);
        Assert.Null(decision.CdxJustification);
    }

    [Fact]
    public void Confirmed_with_a_fixed_version_recommends_the_upgrade()
    {
        var decision = VexDecision.For(Dep("confirmed", null, null, "4.17.21"));
        Assert.Equal(["update"], decision.CdxResponse);
        Assert.Equal("vendor_fix", decision.CsafRemediation);
        Assert.Contains("Upgrade to 4.17.21", decision.Detail, StringComparison.Ordinal);
        Assert.Equal("none_available", VexDecision.For(Dep("confirmed")).CsafRemediation);
    }

    [Theory]
    [InlineData("false_positive")]
    [InlineData("wont_fix")]
    [InlineData("accepted_risk")]
    public void A_justification_makes_it_not_affected(string state)
    {
        var decision = VexDecision.For(Dep(state, "Only used in build scripts", "code_not_reachable"));
        Assert.Equal("not_affected", decision.CdxState);
        Assert.Equal("code_not_reachable", decision.CdxJustification);
        Assert.Equal("known_not_affected", decision.CsafStatus);
        Assert.Equal("vulnerable_code_not_in_execute_path", decision.CsafFlag);
        Assert.Contains("Only used in build scripts", decision.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Accepted_risk_states_its_review_date()
    {
        Assert.Contains("2027-06-30", VexDecision.For(Dep("accepted_risk", "Low exposure")).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Every_justification_has_a_csaf_flag()
    {
        Assert.All(VexJustifications.All, j => Assert.NotNull(VexDecision.CsafFlagFor(j)));
    }

    [Theory]
    [InlineData("pkg:npm/lodash@4.17.15", "lodash", "4.17.15")]
    [InlineData("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "org.apache.logging.log4j/log4j-core", "2.14.1")]
    [InlineData("pkg:npm/%40babel/core@7.0.0?foo=bar", "@babel/core", "7.0.0")]
    [InlineData("pkg:nuget/Newtonsoft.Json", "Newtonsoft.Json", null)]
    public void Splits_purls(string purl, string name, string? version)
    {
        Assert.Equal((name, version), Purls.NameAndVersion(purl));
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class VexApiTests : IAsyncLifetime
{
    private readonly ServerFixture _server = new()
    {
        Configure = b =>
        {
            b.UseSetting("MrSecScan:Vex:PublisherName", "Example Ltd");
            b.UseSetting("MrSecScan:Vex:PublisherNamespace", "https://example.com");
        },
    };

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync() => await _server.DisposeAsync().ConfigureAwait(false);

    private static string DependencySarif()
    {
        RawFinding Dep(string id, string purl, string[] aliases, string[] fixedVersions, Severity severity) =>
            new("osv-scanner", id, $"{id} in {purl}", severity, new SourceLocation("package-lock.json", 1, null, null), ["CWE-1321"],
                FindingKind.DependencyVulnerability, new DependencyDetails(purl, aliases, 7.5, fixedVersions, false));

        var raws = new List<RawFinding>
        {
            Dep("GHSA-p6mc-m468-83gw", "pkg:npm/lodash@4.17.15", ["CVE-2020-8203"], ["4.17.19"], Severity.High),
            Dep("GHSA-jf85-cpcp-j695", "pkg:npm/lodash@4.17.15", ["CVE-2019-10744"], ["4.17.12"], Severity.Critical),
            Dep("GHSA-29mw-wpgm-hmr9", "pkg:npm/lodash@4.17.15", [], [], Severity.Medium),
            Dep("GHSA-p6mc-m468-83gw", "pkg:npm/lodash.merge@4.6.1", ["CVE-2020-8203"], ["4.6.2"], Severity.High),
            Dep("GHSA-35jh-r3h4-6jhm", "pkg:npm/minimist@1.2.0", ["CVE-2021-44906"], ["1.2.6"], Severity.Critical),
        };
        var findings = raws.Select(r => new CoreFinding(r, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(r.RuleId + r.Dependency!.Purl))), new string('b', 64))).ToList();
        var now = DateTimeOffset.UtcNow;
        return SarifWriter.Write(new ScanResult("/repo", now, now, [new EngineRun("osv-scanner", "2.8.0", raws, [], TimeSpan.Zero)], findings));
    }

    [RequiresPostgresFact]
    public async Task Exports_triage_decisions_as_cyclonedx_and_csaf_vex()
    {
        using var client = _server.CreateAuthorisedClient();
        await ServerApiTests.UploadAsync(client, DependencySarif());
        var project = (await client.GetFromJsonAsync<List<ProjectDto>>("/api/projects"))!.Single();
        var findings = await ServerApiTests.FindingsAsync(client, project.Id);
        Assert.Equal(5, findings.Count);
        var minimist = findings.Single(f => f.Purl == "pkg:npm/minimist@1.2.0");
        Assert.Equal(["CVE-2021-44906"], minimist.Aliases);
        Assert.Equal(["1.2.6"], minimist.FixedVersions);

        async Task Triage(FindingDto f, TriageRequest r) =>
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync($"/api/findings/{f.Id}/triage", r)).StatusCode);

        await Triage(minimist, new TriageRequest("confirmed", null, null));
        await Triage(findings.Single(f => f.RuleId == "GHSA-jf85-cpcp-j695"), new TriageRequest("false_positive", "zipObjectDeep is never called", null, "code_not_reachable"));
        await Triage(findings.Single(f => f.Purl == "pkg:npm/lodash.merge@4.6.1"), new TriageRequest("accepted_risk", "Internal tool only", DateOnly.FromDateTime(DateTime.UtcNow).AddDays(90)));

        var bad = await client.PostAsJsonAsync($"/api/findings/{minimist.Id}/triage", new TriageRequest("false_positive", "x", null, "because"));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        var wrongState = await client.PostAsJsonAsync($"/api/findings/{minimist.Id}/triage", new TriageRequest("confirmed", null, null, "code_not_present"));
        Assert.Equal(HttpStatusCode.BadRequest, wrongState.StatusCode);

        // CycloneDX
        var cdxResponse = await client.GetAsync($"/api/projects/{project.Id}/vex");
        Assert.Equal("application/vnd.cyclonedx+json", cdxResponse.Content.Headers.ContentType!.MediaType);
        var cdxText = await cdxResponse.Content.ReadAsStringAsync();
        var cdx = JsonNode.Parse(cdxText)!;
        Assert.Equal("1.6", cdx["specVersion"]!.GetValue<string>());
        Assert.Equal("abc123", cdx["metadata"]!["component"]!["version"]!.GetValue<string>());
        Assert.Equal(3, cdx["components"]!.AsArray().Count);
        var vulns = cdx["vulnerabilities"]!.AsArray();
        Assert.Equal(5, vulns.Count);
        JsonNode Vuln(string id, string purl) => vulns.Single(v => v!["id"]!.GetValue<string>() == id && v["affects"]![0]!["ref"]!.GetValue<string>() == purl)!;
        Assert.Equal("exploitable", Vuln("GHSA-35jh-r3h4-6jhm", "pkg:npm/minimist@1.2.0")["analysis"]!["state"]!.GetValue<string>());
        Assert.Equal("update", Vuln("GHSA-35jh-r3h4-6jhm", "pkg:npm/minimist@1.2.0")["analysis"]!["response"]![0]!.GetValue<string>());
        var notAffected = Vuln("GHSA-jf85-cpcp-j695", "pkg:npm/lodash@4.17.15")["analysis"]!;
        Assert.Equal("not_affected", notAffected["state"]!.GetValue<string>());
        Assert.Equal("code_not_reachable", notAffected["justification"]!.GetValue<string>());
        Assert.Equal("in_triage", Vuln("GHSA-29mw-wpgm-hmr9", "pkg:npm/lodash@4.17.15")["analysis"]!["state"]!.GetValue<string>());
        Assert.Equal(1321, Vuln("GHSA-29mw-wpgm-hmr9", "pkg:npm/lodash@4.17.15")["cwes"]![0]!.GetValue<int>());

        // CSAF
        var csafText = await client.GetStringAsync($"/api/projects/{project.Id}/vex?format=csaf");
        var csaf = JsonNode.Parse(csafText)!;
        Assert.Equal("csaf_vex", csaf["document"]!["category"]!.GetValue<string>());
        Assert.Equal("Example Ltd", csaf["document"]!["publisher"]!["name"]!.GetValue<string>());
        var csafVulns = csaf["vulnerabilities"]!.AsArray();
        Assert.Equal(4, csafVulns.Count); // CVE-2020-8203 affects two packages but appears once
        var shared = csafVulns.Single(v => v!["cve"]?.GetValue<string>() == "CVE-2020-8203")!;
        Assert.Equal(2, shared["product_status"]!["known_affected"]!.AsArray().Count + shared["product_status"]!["under_investigation"]!.AsArray().Count);
        var cve10744 = csafVulns.Single(v => v!["cve"]?.GetValue<string>() == "CVE-2019-10744")!;
        Assert.Equal("vulnerable_code_not_in_execute_path", cve10744["flags"]![0]!["label"]!.GetValue<string>());
        Assert.Equal("impact", cve10744["threats"]![0]!["category"]!.GetValue<string>());
        Assert.Contains(csafVulns, v => v!["cve"] is null && v["ids"]![0]!["text"]!.GetValue<string>() == "GHSA-29mw-wpgm-hmr9");
        Assert.Equal(3, csaf["product_tree"]!["relationships"]!.AsArray().Count);

        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync($"/api/projects/{project.Id}/vex?format=spdx")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/projects/{Guid.NewGuid()}/vex")).StatusCode);

        // CI validates these with the CycloneDX schema and the CSAF validator (tools/ci/validate-vex).
        if (Environment.GetEnvironmentVariable("MRSECSCAN_VEX_OUT") is { Length: > 0 } outDir)
        {
            Directory.CreateDirectory(outDir);
            await File.WriteAllTextAsync(Path.Combine(outDir, "vex.cdx.json"), cdxText);
            await File.WriteAllTextAsync(Path.Combine(outDir, "vex.csaf.json"), csafText);
        }
    }
}
