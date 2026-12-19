using Microsoft.EntityFrameworkCore;

namespace MrSecScan.Server.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<Project> Projects => Set<Project>();

    public DbSet<Scan> Scans => Set<Scan>();

    public DbSet<Finding> Findings => Set<Finding>();

    public DbSet<FindingOccurrence> Occurrences => Set<FindingOccurrence>();

    public DbSet<TriageEvent> TriageEvents => Set<TriageEvent>();

    public DbSet<Disclosure.VulnerabilityReport> VulnerabilityReports => Set<Disclosure.VulnerabilityReport>();

    public DbSet<Disclosure.VulnerabilityReportEvent> VulnerabilityReportEvents => Set<Disclosure.VulnerabilityReportEvent>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.Entity<Disclosure.VulnerabilityReport>(e =>
        {
            e.HasIndex(r => r.TrackingId).IsUnique();
            e.HasIndex(r => new { r.Status, r.ReceivedAt });
            e.Property(r => r.TrackingId).HasMaxLength(20);
            e.Property(r => r.AccessTokenHash).HasMaxLength(64);
            e.Property(r => r.Title).HasMaxLength(Disclosure.ReportLimits.Title);
            e.Property(r => r.Description).HasMaxLength(Disclosure.ReportLimits.Description);
            e.Property(r => r.AffectedProduct).HasMaxLength(Disclosure.ReportLimits.ShortText);
            e.Property(r => r.AffectedVersions).HasMaxLength(Disclosure.ReportLimits.ShortText);
            e.Property(r => r.ReporterSeverity).HasMaxLength(16);
            e.Property(r => r.ReporterName).HasMaxLength(Disclosure.ReportLimits.ShortText);
            e.Property(r => r.ReporterEmail).HasMaxLength(Disclosure.ReportLimits.ShortText);
            e.Property(r => r.CreditAs).HasMaxLength(Disclosure.ReportLimits.ShortText);
            e.Property(r => r.Status).HasMaxLength(32);
            e.Property(r => r.NoteToReporter).HasMaxLength(Disclosure.ReportLimits.Note);
            e.HasOne<Project>().WithMany().HasForeignKey(r => r.ProjectId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<Disclosure.VulnerabilityReportEvent>(e =>
        {
            e.HasIndex(x => new { x.ReportId, x.At });
            e.HasOne<Disclosure.VulnerabilityReport>().WithMany().HasForeignKey(x => x.ReportId).OnDelete(DeleteBehavior.Cascade);
            e.Property(x => x.ToStatus).HasMaxLength(32);
            e.Property(x => x.FromStatus).HasMaxLength(32);
            e.Property(x => x.Actor).HasMaxLength(200);
            e.Property(x => x.NoteToReporter).HasMaxLength(Disclosure.ReportLimits.Note);
            e.Property(x => x.InternalNote).HasMaxLength(Disclosure.ReportLimits.Note);
        });

        modelBuilder.Entity<Project>(e =>
        {
            e.HasIndex(p => p.Name).IsUnique();
            e.Property(p => p.Name).HasMaxLength(200);
            e.Property(p => p.DefaultBranch).HasMaxLength(200);
            e.Property(p => p.YouTrackProject).HasMaxLength(100);
            e.Property(p => p.YouTrackMinSeverity).HasMaxLength(16).HasDefaultValue("high");
        });

        modelBuilder.Entity<Scan>(e =>
        {
            e.HasIndex(s => new { s.ProjectId, s.UploadedAt });
            e.HasOne(s => s.Project).WithMany().HasForeignKey(s => s.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.Property(s => s.Branch).HasMaxLength(200);
            e.Property(s => s.Sarif).HasColumnType("jsonb");
            e.Property(s => s.Sbom).HasColumnType("jsonb");
        });

        modelBuilder.Entity<Finding>(e =>
        {
            e.HasIndex(f => new { f.ProjectId, f.Fingerprint }).IsUnique();
            e.HasIndex(f => new { f.ProjectId, f.State, f.Severity });
            e.HasOne<Project>().WithMany().HasForeignKey(f => f.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.Property(f => f.Fingerprint).HasMaxLength(64);
            e.Property(f => f.State).HasMaxLength(32);
            e.Property(f => f.VexJustification).HasMaxLength(64);
            e.HasIndex(f => f.DuplicateOfId);
            e.Property(f => f.YouTrackPendingCommand).HasMaxLength(200);
            e.Property(f => f.YouTrackPendingComment).HasMaxLength(4000);
            // Defaults so the migration can add these to existing rows.
            e.Property(f => f.Aliases).HasDefaultValueSql("'{}'::text[]");
            e.Property(f => f.FixedVersions).HasDefaultValueSql("'{}'::text[]");
            e.Property(f => f.Severity).HasMaxLength(16);
            e.Property(f => f.Kind).HasMaxLength(32);
            e.Property(f => f.YouTrackIssueId).HasMaxLength(64);
            e.Property(f => f.YouTrackLastState).HasMaxLength(100);
            e.Property(f => f.YouTrackPushedState).HasMaxLength(32);
            e.HasIndex(f => f.YouTrackIssueId);
        });

        modelBuilder.Entity<FindingOccurrence>(e =>
        {
            e.HasIndex(o => new { o.FindingId, o.ScanId });
            e.HasOne<Finding>().WithMany().HasForeignKey(o => o.FindingId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne<Scan>().WithMany().HasForeignKey(o => o.ScanId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<TriageEvent>(e =>
        {
            e.HasIndex(t => new { t.FindingId, t.At });
            e.HasOne<Finding>().WithMany().HasForeignKey(t => t.FindingId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}
