using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Sbom;

/// <summary>Keeps the component tables in step with each project's latest default-branch SBOM, and searches them.</summary>
public sealed class ComponentInventoryService(AppDbContext db)
{
    public const int MaxResults = 500;

    /// <summary>Replaces the project's stored components with those in <paramref name="sbom"/>.</summary>
    public async Task ReplaceAsync(Guid projectId, Guid scanId, string sbom, CancellationToken cancellationToken)
    {
        var existing = await db.SbomComponents.Where(c => c.ProjectId == projectId).ToListAsync(cancellationToken).ConfigureAwait(false);
        db.SbomComponents.RemoveRange(existing);
        foreach (var component in SbomComponentReader.Read(sbom))
        {
            db.SbomComponents.Add(new SbomComponent
            {
                ProjectId = projectId,
                ScanId = scanId,
                Name = Truncate(component.Name, 500)!,
                Version = Truncate(component.Version, 200),
                Purl = Truncate(component.Purl, 1000),
                Licence = Truncate(component.Licence, 500),
                Scope = Truncate(component.Scope, 32),
            });
        }
    }

    /// <summary>
    /// Indexes the latest default-branch SBOM of every project that has no component rows yet.
    /// Used after the migration so scans uploaded before the tables existed become searchable.
    /// </summary>
    public async Task BackfillAsync(CancellationToken cancellationToken)
    {
        var indexed = await db.SbomComponents.Select(c => c.ProjectId).Distinct().ToListAsync(cancellationToken).ConfigureAwait(false);
        var projects = await db.Projects.Where(p => !indexed.Contains(p.Id)).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var project in projects)
        {
            var scan = await db.Scans
                .Where(s => s.ProjectId == project.Id && s.Branch == project.DefaultBranch && s.Sbom != null)
                .OrderByDescending(s => s.UploadedAt)
                .FirstOrDefaultAsync(cancellationToken)
                .ConfigureAwait(false);
            if (scan?.Sbom is { } sbom)
            {
                await ReplaceAsync(project.Id, scan.Id, sbom, cancellationToken).ConfigureAwait(false);
            }
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<ComponentUse>> SearchAsync(PurlQuery query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        var prefix = query.Package;
        var rows = await db.SbomComponents
            .Where(c => c.Purl != null && c.Purl.StartsWith(prefix))
            .Join(db.Projects, c => c.ProjectId, p => p.Id, (c, p) => new { Component = c, Project = p })
            .Join(db.Scans, x => x.Component.ScanId, s => s.Id, (x, s) => new { x.Component, x.Project, Scan = s })
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        return rows
            .Where(row => query.Matches(row.Component.Purl, row.Component.Version))
            .OrderBy(row => row.Project.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(row => row.Component.Purl, StringComparer.OrdinalIgnoreCase)
            .Take(MaxResults)
            .Select(row => new ComponentUse(
                row.Project.Id,
                row.Project.Name,
                row.Component.Name,
                row.Component.Version,
                row.Component.Purl,
                row.Component.Licence,
                row.Component.Scope,
                row.Scan.Id,
                row.Scan.Commit))
            .ToList();
    }

    private static string? Truncate(string? value, int max) =>
        value is null || value.Length <= max ? value : value[..max];
}

public sealed record ComponentUse(
    Guid ProjectId,
    string Project,
    string Name,
    string? Version,
    string? Purl,
    string? Licence,
    string? Scope,
    Guid ScanId,
    string? Commit);
