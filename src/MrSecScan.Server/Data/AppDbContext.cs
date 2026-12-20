using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Ingestion;
using MrSecScan.Server.Notifications;

namespace MrSecScan.Server.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<StoredApiKey> ApiKeys => Set<StoredApiKey>();

    public DbSet<ProjectRoleGrant> ProjectRoleGrants => Set<ProjectRoleGrant>();

    public DbSet<Project> Projects => Set<Project>();

    public DbSet<Scan> Scans => Set<Scan>();

    public DbSet<SbomComponent> SbomComponents => Set<SbomComponent>();

    public DbSet<Finding> Findings => Set<Finding>();

    public DbSet<FindingOccurrence> Occurrences => Set<FindingOccurrence>();

    public DbSet<TriageEvent> TriageEvents => Set<TriageEvent>();

    public DbSet<Disclosure.VulnerabilityReport> VulnerabilityReports => Set<Disclosure.VulnerabilityReport>();

    public DbSet<Disclosure.VulnerabilityReportEvent> VulnerabilityReportEvents => Set<Disclosure.VulnerabilityReportEvent>();

    public DbSet<Regulatory.RegulatoryCase> RegulatoryCases => Set<Regulatory.RegulatoryCase>();

    public DbSet<Regulatory.RegulatoryCaseEvent> RegulatoryCaseEvents => Set<Regulatory.RegulatoryCaseEvent>();

    public DbSet<NotificationDigestItem> NotificationDigestItems => Set<NotificationDigestItem>();

    public DbSet<NotificationDigestState> NotificationDigestStates => Set<NotificationDigestState>();

    public DbSet<KevEntry> KevEntries => Set<KevEntry>();

    public DbSet<KevCatalogState> KevCatalogStates => Set<KevCatalogState>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.Entity<Regulatory.RegulatoryCase>(e =>
        {
            e.HasIndex(c => new { c.ClosedAt, c.AwareAt });
            e.HasOne<Project>().WithMany().HasForeignKey(c => c.ProjectId).OnDelete(DeleteBehavior.SetNull);
            e.HasOne<Disclosure.VulnerabilityReport>().WithMany().HasForeignKey(c => c.VulnerabilityReportId).OnDelete(DeleteBehavior.SetNull);
            e.Property(c => c.Kind).HasMaxLength(40);
            e.Property(c => c.Regime).HasMaxLength(10);
            e.Property(c => c.Title).HasMaxLength(Regulatory.CaseLimits.Title);
            e.Property(c => c.ProductName).HasMaxLength(Regulatory.CaseLimits.ShortText);
            e.Property(c => c.ProductVersions).HasMaxLength(Regulatory.CaseLimits.ShortText);
            e.Property(c => c.CveId).HasMaxLength(40);
            e.Property(c => c.EuvdId).HasMaxLength(40);
            e.Property(c => c.MemberStates).HasMaxLength(Regulatory.CaseLimits.ShortText);
            e.Property(c => c.AuthorityReference).HasMaxLength(Regulatory.CaseLimits.ShortText);
            e.Property(c => c.Details).HasMaxLength(Regulatory.CaseLimits.LongText);
            e.Property(c => c.SeverityAndImpact).HasMaxLength(Regulatory.CaseLimits.LongText);
            e.Property(c => c.MaliciousActor).HasMaxLength(Regulatory.CaseLimits.LongText);
            e.Property(c => c.NatureOfExploit).HasMaxLength(Regulatory.CaseLimits.LongText);
            e.Property(c => c.RootCause).HasMaxLength(Regulatory.CaseLimits.LongText);
            e.Property(c => c.Mitigations).HasMaxLength(Regulatory.CaseLimits.LongText);
            e.Property(c => c.CorrectiveMeasure).HasMaxLength(Regulatory.CaseLimits.LongText);
            e.Property(c => c.CloseReason).HasMaxLength(Regulatory.CaseLimits.LongText);

            e.Property(c => c.SentAlerts).HasDefaultValueSql("'{}'::text[]");
        });

        modelBuilder.Entity<Regulatory.RegulatoryCaseEvent>(e =>
        {
            e.HasIndex(x => new { x.CaseId, x.At });
            e.HasOne<Regulatory.RegulatoryCase>().WithMany().HasForeignKey(x => x.CaseId).OnDelete(DeleteBehavior.Cascade);
            e.Property(x => x.Action).HasMaxLength(20);
            e.Property(x => x.Stage).HasMaxLength(20);
            e.Property(x => x.Actor).HasMaxLength(200);
            e.Property(x => x.Note).HasMaxLength(Regulatory.CaseLimits.LongText);
        });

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

        modelBuilder.Entity<StoredApiKey>(e =>
        {
            e.HasIndex(k => k.Sha256).IsUnique();
            e.Property(k => k.Name).HasMaxLength(200);
            e.Property(k => k.Sha256).HasMaxLength(64);
            e.Property(k => k.Role).HasMaxLength(16);
            e.Property(k => k.CreatedBy).HasMaxLength(200);
        });

        modelBuilder.Entity<ProjectRoleGrant>(e =>
        {
            e.HasIndex(g => new { g.ProjectId, g.SubjectKind, g.Subject }).IsUnique();
            e.HasOne<Project>().WithMany().HasForeignKey(g => g.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.Property(g => g.SubjectKind).HasMaxLength(16);
            e.Property(g => g.Subject).HasMaxLength(200);
            e.Property(g => g.Role).HasMaxLength(16);
            e.Property(g => g.CreatedBy).HasMaxLength(200);
        });

        modelBuilder.Entity<Project>(e =>
        {
            e.HasIndex(p => p.Name).IsUnique();
            e.Property(p => p.Name).HasMaxLength(200);
            e.Property(p => p.DefaultBranch).HasMaxLength(BranchNames.MaxLength);
            e.Property(p => p.YouTrackProject).HasMaxLength(100);
            e.Property(p => p.YouTrackMinSeverity).HasMaxLength(16).HasDefaultValue("high");
            e.Property(p => p.NotificationWebhookUrl).HasMaxLength(500);
            e.Property(p => p.NotificationWebhookFormat).HasMaxLength(16);
        });

        modelBuilder.Entity<NotificationDigestItem>(e =>
        {
            e.HasIndex(i => i.CreatedAt);
            e.Property(i => i.Event).HasMaxLength(64);
            e.Property(i => i.Text).HasMaxLength(2000);
            e.Property(i => i.Project).HasMaxLength(200);
            e.Property(i => i.Title).HasMaxLength(500);
            e.Property(i => i.Severity).HasMaxLength(16);
            e.Property(i => i.Path).HasMaxLength(1000);
            e.Property(i => i.YouTrackIssueId).HasMaxLength(64);
        });

        modelBuilder.Entity<NotificationDigestState>(e =>
        {
            e.HasKey(s => s.Id);
        });

        modelBuilder.Entity<Scan>(e =>
        {
            e.HasIndex(s => new { s.ProjectId, s.UploadedAt });
            e.HasOne(s => s.Project).WithMany().HasForeignKey(s => s.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.Property(s => s.Branch).HasMaxLength(BranchNames.MaxLength);
            e.Property(s => s.Sarif).HasColumnType("jsonb");
            e.Property(s => s.Sbom).HasColumnType("jsonb");
        });

        modelBuilder.Entity<SbomComponent>(e =>
        {
            e.HasIndex(c => c.ProjectId);
            e.HasIndex(c => c.Purl);
            e.HasOne<Project>().WithMany().HasForeignKey(c => c.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne<Scan>().WithMany().HasForeignKey(c => c.ScanId).OnDelete(DeleteBehavior.Cascade);
            e.Property(c => c.Name).HasMaxLength(500);
            e.Property(c => c.Version).HasMaxLength(200);
            e.Property(c => c.Purl).HasMaxLength(1000);
            e.Property(c => c.Licence).HasMaxLength(500);
            e.Property(c => c.Scope).HasMaxLength(32);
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

        modelBuilder.Entity<KevEntry>(e =>
        {
            e.HasKey(k => k.CveId);
            e.Property(k => k.CveId).HasMaxLength(40);
        });

        modelBuilder.Entity<KevCatalogState>(e =>
        {
            e.Property(k => k.Source).HasMaxLength(500);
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
