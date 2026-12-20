using MrSecScan.Core;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Fingerprinting;
using MrSecScan.Core.Licensing;
using MrSecScan.Core.Model;

namespace MrSecScan.Tests;

public class SpdxExpressionTests
{
    [Theory]
    [InlineData("MIT", "MIT")]
    [InlineData("MIT OR Apache-2.0", "(MIT OR Apache-2.0)")]
    [InlineData("MIT or Apache-2.0 and BSD-3-Clause", "(MIT OR (Apache-2.0 AND BSD-3-Clause))")]
    [InlineData("(MIT OR Apache-2.0) AND BSD-3-Clause", "((MIT OR Apache-2.0) AND BSD-3-Clause)")]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0")]
    [InlineData("GPL-2.0+", "GPL-2.0-or-later")]
    [InlineData("LGPL-2.1", "LGPL-2.1-only")]
    public void Parses(string text, string expected) => Assert.Equal(expected, SpdxExpression.TryParse(text)!.ToString());

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("MIT AND")]
    [InlineData("(MIT")]
    [InlineData("MIT)")]
    [InlineData("OR MIT")]
    [InlineData("MIT WITH")]
    public void Rejects_invalid(string? text) => Assert.Null(SpdxExpression.TryParse(text));
}

public class LicencePolicyTests
{
    private static LicenceDecision Decide(string expression, LicencePolicy? policy = null) =>
        (policy ?? LicencePolicy.Default).Evaluate(SpdxExpression.TryParse(expression)!);

    [Theory]
    [InlineData("MIT", LicenceDecision.Allowed)]
    [InlineData("GPL-3.0-only", LicenceDecision.Forbidden)]
    [InlineData("GPL-3.0", LicenceDecision.Forbidden)]
    [InlineData("MPL-2.0", LicenceDecision.Review)]
    [InlineData("MIT OR GPL-3.0-only", LicenceDecision.Allowed)]
    [InlineData("MIT AND GPL-2.0-only", LicenceDecision.Forbidden)]
    [InlineData("GPL-2.0-only WITH Classpath-exception-2.0", LicenceDecision.Review)]
    [InlineData("GPL-2.0-only WITH Some-Other-exception", LicenceDecision.Forbidden)]
    [InlineData("Made-Up-1.0", LicenceDecision.Review)]
    [InlineData("LicenseRef-proprietary", LicenceDecision.Unknown)]
    public void Default_policy(string expression, LicenceDecision expected) => Assert.Equal(expected, Decide(expression));

    [Fact]
    public void Loads_yaml_with_overrides()
    {
        var policy = LicencePolicy.LoadYaml("""
            version: 1
            allowed: [MIT]
            forbidden: [GPL-3.0-only]
            review: ["GPL-2.0-only WITH Classpath-exception-2.0"]
            unlisted: forbidden
            ignoreScopes: [test]
            overrides:
              - purl: pkg:maven/com.example/lib
                decision: allowed
                reason: bought
                expires: 2027-01-31
            """);

        Assert.Equal(LicenceDecision.Forbidden, Decide("Apache-2.0", policy));
        Assert.Equal(LicenceDecision.Review, Decide("GPL-2.0-only WITH Classpath-exception-2.0", policy));
        var item = Assert.Single(policy.Overrides);
        Assert.Equal(new DateOnly(2027, 1, 31), item.Expires);
        Assert.Equal(["test"], policy.IgnoreScopes);
    }

    [Fact]
    public void Example_policy_in_docs_loads()
    {
        var policy = LicencePolicy.Load(Path.Combine(Repo.Root, "docs", "examples", "licence-policy.yaml"));
        Assert.Contains("MIT", policy.Allowed);
        Assert.Single(policy.Overrides);
    }

    [Fact]
    public void Rejects_unknown_version() =>
        Assert.Throws<FormatException>(() => LicencePolicy.LoadYaml("version: 2"));
}

public class LicenceEvaluatorTests
{
    private static readonly DateOnly Today = new(2026, 12, 19);

    private static Component C(string name, string[] licences, string[]? groups = null) =>
        new($"pkg:maven/g/{name}@1.0", "Maven", "g", name, "1.0", "pom.xml", groups ?? [], licences);

    [Fact]
    public void Reports_only_non_allowed_components()
    {
        var run = new LicenceEvaluator(LicencePolicy.Default, Today).Evaluate(
        [
            C("ok", ["MIT"]),
            C("gpl", ["GPL-3.0-only"]),
            C("mpl", ["MPL-2.0"]),
            C("none", []),
            C("devgpl", ["GPL-3.0-only"], ["dev"]),
        ]);

        Assert.Equal(["licence-forbidden", "licence-review", "licence-unknown"], run.Findings.Select(f => f.RuleId));
        var gpl = run.Findings[0];
        Assert.Equal(Severity.High, gpl.Severity);
        Assert.Equal(FindingKind.Licence, gpl.Kind);
        Assert.Equal("GPL-3.0-only", gpl.Licence!.Expression);
        Assert.Contains("g:gpl 1.0 [GPL-3.0-only]", gpl.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Multiple_licences_all_apply()
    {
        var run = new LicenceEvaluator(LicencePolicy.Default, Today).Evaluate([C("both", ["MIT", "GPL-2.0-only"])]);
        Assert.Equal("licence-forbidden", Assert.Single(run.Findings).RuleId);
    }

    [Fact]
    public void Overrides_apply_until_they_expire()
    {
        var policy = LicencePolicy.Default;
        policy.Overrides.Add(new LicenceOverride { Purl = "pkg:maven/g/gpl", Decision = LicenceDecision.Allowed, Reason = "bought", Expires = Today });
        policy.Overrides.Add(new LicenceOverride { Purl = "pkg:maven/g/old", Decision = LicenceDecision.Allowed, Reason = "old", Expires = Today.AddDays(-1) });

        var run = new LicenceEvaluator(policy, Today).Evaluate([C("gpl", ["GPL-3.0-only"]), C("old", ["GPL-3.0-only"])]);

        Assert.Equal("pkg:maven/g/old@1.0", Assert.Single(run.Findings).Licence!.Purl);
        Assert.Contains(run.Warnings, w => w.Contains("pkg:maven/g/old", StringComparison.Ordinal));
    }

    [Fact]
    public void Licence_fingerprint_ignores_version()
    {
        using var dir = new TempDirectory();
        var evaluator = new LicenceEvaluator(LicencePolicy.Default, Today);
        var a = evaluator.Evaluate([C("gpl", ["GPL-3.0-only"])]).Findings.Single();
        var b = evaluator.Evaluate([C("gpl", ["GPL-3.0-only"]) with { Purl = "pkg:maven/g/gpl@2.0", Version = "2.0" }]).Findings.Single();

        Assert.Equal(new Fingerprinter(dir.Path).Assign([a]).Single().Fingerprint, new Fingerprinter(dir.Path).Assign([b]).Single().Fingerprint);
    }

    [Fact]
    public async Task Scanner_adds_licence_run_when_components_exist()
    {
        using var dir = new TempDirectory();
        var engine = new FakeEngine("inventory") { Components = [C("gpl", ["GPL-3.0-only"])] };

        var result = await new Scanner([engine], new LicenceEvaluator(LicencePolicy.Default, Today)).ScanAsync(new ScanContext(dir.Path), TestContext.Current.CancellationToken);

        Assert.Contains(result.Runs, r => r.Engine == LicenceEvaluator.EngineName);
        Assert.Contains(result.Findings, f => f.Raw.RuleId == "licence-forbidden");
    }

    [Fact]
    public async Task Scanner_skips_licence_run_without_inventory()
    {
        using var dir = new TempDirectory();
        var result = await new Scanner([new FakeEngine("sast")], new LicenceEvaluator(LicencePolicy.Default, Today)).ScanAsync(new ScanContext(dir.Path), TestContext.Current.CancellationToken);
        Assert.DoesNotContain(result.Runs, r => r.Engine == LicenceEvaluator.EngineName);
    }
}

public class LicenceScopeTests
{
    [Fact]
    public void Default_ignores_maven_provided_scope()
    {
        var component = new Component("pkg:maven/jakarta.servlet/jakarta.servlet-api@6.1.0", "Maven", "jakarta.servlet", "jakarta.servlet-api", "6.1.0", "pom.xml", ["provided"], ["GPL-2.0-only"]);
        Assert.Empty(new LicenceEvaluator(LicencePolicy.Default).Evaluate([component]).Findings);
    }
}
