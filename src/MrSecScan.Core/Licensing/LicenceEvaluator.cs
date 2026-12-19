using MrSecScan.Core.Model;

namespace MrSecScan.Core.Licensing;

/// <summary>Applies a <see cref="LicencePolicy"/> to components and produces licence findings.</summary>
public sealed class LicenceEvaluator(LicencePolicy policy, DateOnly? today = null)
{
    public const string EngineName = "licence-policy";
    private readonly DateOnly _today = today ?? DateOnly.FromDateTime(DateTime.UtcNow);

    public EngineRun Evaluate(IReadOnlyList<Component> components)
    {
        ArgumentNullException.ThrowIfNull(components);
        var findings = new List<RawFinding>();
        var warnings = new List<string>();

        foreach (var expired in policy.Overrides.Where(e => e.Expires is { } date && date < _today))
        {
            warnings.Add($"Licence override for {expired.Purl} expired on {expired.Expires:yyyy-MM-dd} and was ignored.");
        }

        foreach (var component in components)
        {
            if (component.DependencyGroups.Any(g => policy.IgnoreScopes.Contains(g, StringComparer.OrdinalIgnoreCase)))
            {
                continue;
            }

            var expressionText = component.Licences.Count switch
            {
                0 => null,
                1 => component.Licences[0],
                _ => string.Join(" AND ", component.Licences.Select(l => $"({l})")),
            };
            var expression = SpdxExpression.TryParse(expressionText);
            var decision = expression is null ? policy.Unknown : policy.Evaluate(expression);

            var exception = policy.Overrides.FirstOrDefault(e => e.AppliesTo(component.Purl, _today));
            if (exception is not null)
            {
                decision = exception.Decision;
            }

            if (decision == LicenceDecision.Allowed)
            {
                continue;
            }

            var licenceText = expressionText ?? "no licence found";
            var (rule, severity, advice) = decision switch
            {
                LicenceDecision.Forbidden => ("licence-forbidden", Severity.High, "is not allowed by the licence policy"),
                LicenceDecision.Review => ("licence-review", Severity.Medium, "needs legal review before distribution"),
                _ => ("licence-unknown", Severity.Medium, "has no recognisable licence; confirm the licence manually"),
            };
            var name = component.Group is null ? component.Name : $"{component.Group}:{component.Name}";
            var reason = exception is null ? string.Empty : $" (override: {exception.Reason})";

            findings.Add(new RawFinding(
                EngineName,
                rule,
                $"{name} {component.Version} [{licenceText}] {advice}.{reason}",
                severity,
                new SourceLocation(component.SourcePath, 1),
                [],
                FindingKind.Licence,
                Licence: new LicenceDetails(component.Purl, expressionText, decision)));
        }

        return new EngineRun(EngineName, null, findings, warnings, TimeSpan.Zero);
    }
}
