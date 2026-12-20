using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using MrSecScan.Core.Model;
using MrSecScan.Core.Sarif;
using MrSecScan.Server.Api;
using MrSecScan.Server.Data;
using MrSecScan.Server.Ingestion;
using CoreFinding = MrSecScan.Core.Model.Finding;
using ServerFinding = MrSecScan.Server.Data.Finding;

namespace MrSecScan.Tests;

public sealed class DeduplicatorTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

    private static ServerFinding F(string engine, string path, int line, string severity, params string[] cwes) => new()
    {
        Fingerprint = Guid.NewGuid().ToString("N"), Kind = "sast", Engine = engine, RuleId = engine + "-rule", Title = "t",
        Severity = severity, Path = path, Line = line, Cwes = [.. cwes], FirstSeen = T0,
    };

    [Fact]
    public void Groups_same_place_and_cwe_across_engines_with_the_most_severe_as_primary()
    {
        var clang = F("clang-tidy", "a.cpp", 20, "high", "CWE-476");
        var cppcheck = F("cppcheck", "a.cpp", 20, "critical", "CWE-476", "CWE-690");
        var opengrep = F("opengrep", "a.cpp", 20, "medium", "CWE-690");
        Assert.Equal(2, Deduplicator.Assign([clang, cppcheck, opengrep]));
        Assert.Null(cppcheck.DuplicateOfId);
        Assert.Equal(cppcheck.Id, clang.DuplicateOfId);
        Assert.Equal(cppcheck.Id, opengrep.DuplicateOfId); // linked through cppcheck's second CWE
    }

    [Fact]
    public void Leaves_alone_different_lines_cwes_engines_kinds_and_fixed_findings()
    {
        var a = F("clang-tidy", "a.cpp", 13, "high", "CWE-457");
        var otherCwe = F("cppcheck", "a.cpp", 13, "high", "CWE-788");
        var otherLine = F("cppcheck", "a.cpp", 14, "high", "CWE-457");
        var sameEngine = F("clang-tidy", "a.cpp", 13, "high", "CWE-457");
        var fixedOne = F("opengrep", "a.cpp", 13, "high", "CWE-457");
        fixedOne.State = FindingStates.Fixed;
        var dependency = F("osv-scanner", "a.cpp", 13, "high", "CWE-457");
        dependency.Kind = "dependency_vuln";
        Assert.Equal(0, Deduplicator.Assign([a, otherCwe, otherLine, sameEngine, fixedOne, dependency]));
    }

    [Fact]
    public void Ties_go_to_the_oldest_finding_and_a_regroup_clears_old_links()
    {
        var older = F("spotbugs", "K.java", 9, "medium", "CWE-321");
        var newer = F("pmd", "K.java", 9, "medium", "CWE-321");
        newer.FirstSeen = T0.AddDays(1);
        Deduplicator.Assign([older, newer]);
        Assert.Equal(older.Id, newer.DuplicateOfId);

        older.State = FindingStates.Fixed;
        Deduplicator.Assign([older, newer]);
        Assert.Null(newer.DuplicateOfId);
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class DedupApiTests : IAsyncLifetime
{
    private readonly ServerFixture _server = new();

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync() => await _server.DisposeAsync().ConfigureAwait(false);

    private static string Sarif(params (string Engine, string Rule, int Line, Severity Severity, string Cwe)[] items)
    {
        var raws = items.Select(i => new RawFinding(i.Engine, i.Rule, $"{i.Rule} here", i.Severity, new SourceLocation("src/memory.cpp", i.Line, null, null), [i.Cwe])).ToList();
        var findings = raws.Select(r => new CoreFinding(r, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(r.Engine + r.RuleId + r.Location.StartLine))), new string('b', 64))).ToList();
        var engines = new[] { "clang-tidy", "cppcheck" }.Select(e => new EngineRun(e, "1.0", raws.Where(r => r.Engine == e).ToList(), [], TimeSpan.Zero)).ToList();
        var now = DateTimeOffset.UtcNow;
        return SarifWriter.Write(new ScanResult("/repo", now, now, engines, findings));
    }

    private static readonly (string, string, int, Severity, string) ClangNull = ("clang-tidy", "clang-analyzer-core.NullDereference", 20, Severity.High, "CWE-476");
    private static readonly (string, string, int, Severity, string) CppcheckNull = ("cppcheck", "nullPointer", 20, Severity.High, "CWE-476");
    private static readonly (string, string, int, Severity, string) ClangLeak = ("clang-tidy", "clang-analyzer-unix.Malloc", 15, Severity.High, "CWE-401");
    private static readonly (string, string, int, Severity, string) CppcheckLeak = ("cppcheck", "memleak", 15, Severity.High, "CWE-401");

    [RequiresPostgresFact]
    public async Task Shows_one_finding_per_problem_and_triage_covers_the_group()
    {
        using var client = _server.CreateAuthorisedClient();
        var scan = await ServerApiTests.UploadAsync(client, Sarif(ClangNull, CppcheckNull, ClangLeak));
        Assert.Equal(2, scan.OpenBySeverity["high"]);

        var visible = await ServerApiTests.FindingsAsync(client, scan.ProjectId);
        Assert.Equal(2, visible.Count);
        var all = await ServerApiTests.FindingsAsync(client, scan.ProjectId, "?includeDuplicates=true");
        Assert.Equal(3, all.Count);
        var primary = visible.Single(f => f.Line == 20);
        var duplicate = all.Single(f => f.Line == 20 && f.Id != primary.Id);
        Assert.Equal(primary.Id, duplicate.DuplicateOfId);
        Assert.Equal("clang-tidy", primary.Engine); // equal severity and age: engine name decides
        Assert.Equal(duplicate.Id, (await client.GetFromJsonAsync<List<FindingDto>>($"/api/findings/{primary.Id}/duplicates"))!.Single().Id);

        var triage = await client.PostAsJsonAsync($"/api/findings/{primary.Id}/triage", new TriageRequest("false_positive", "Pointer checked by caller", null));
        Assert.Equal(HttpStatusCode.OK, triage.StatusCode);
        var dupAfter = await client.GetFromJsonAsync<FindingDto>($"/api/findings/{duplicate.Id}");
        Assert.Equal(("false_positive", "Pointer checked by caller"), (dupAfter!.State, dupAfter.StateReason));
        var history = await client.GetFromJsonAsync<List<TriageEventDto>>($"/api/findings/{duplicate.Id}/history");
        Assert.Contains("Same problem as finding", history!.Last().Reason, StringComparison.Ordinal);

        // A later scan where cppcheck also reports the leak: the new duplicate joins the group without showing up twice.
        var second = await ServerApiTests.UploadAsync(client, Sarif(ClangNull, CppcheckNull, ClangLeak, CppcheckLeak));
        Assert.Equal(1, second.New);
        Assert.Equal(2, (await ServerApiTests.FindingsAsync(client, scan.ProjectId)).Count);
        Assert.Equal(4, (await ServerApiTests.FindingsAsync(client, scan.ProjectId, "?includeDuplicates=true")).Count);
    }

    [RequiresPostgresFact]
    public async Task A_new_duplicate_takes_the_decision_already_made_and_splits_off_when_the_primary_is_fixed()
    {
        using var client = _server.CreateAuthorisedClient();
        var scan = await ServerApiTests.UploadAsync(client, Sarif(ClangNull));
        var primary = (await ServerApiTests.FindingsAsync(client, scan.ProjectId)).Single();
        await client.PostAsJsonAsync($"/api/findings/{primary.Id}/triage", new TriageRequest("wont_fix", "Legacy module, replaced in Q3", null));

        await ServerApiTests.UploadAsync(client, Sarif(ClangNull, CppcheckNull));
        var duplicate = (await ServerApiTests.FindingsAsync(client, scan.ProjectId, "?includeDuplicates=true")).Single(f => f.Engine == "cppcheck");
        Assert.Equal(primary.Id, duplicate.DuplicateOfId);
        Assert.Equal(("wont_fix", "Legacy module, replaced in Q3"), (duplicate.State, duplicate.StateReason));

        // clang-tidy no longer reports it: its finding is fixed, and cppcheck's report stands on its own again.
        await ServerApiTests.UploadAsync(client, Sarif(CppcheckNull));
        var after = await ServerApiTests.FindingsAsync(client, scan.ProjectId, "?includeDuplicates=true");
        Assert.Equal("fixed", after.Single(f => f.Engine == "clang-tidy").State);
        Assert.Null(after.Single(f => f.Engine == "cppcheck").DuplicateOfId);
    }
}
