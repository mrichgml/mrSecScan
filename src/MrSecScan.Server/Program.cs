using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Api;
using MrSecScan.Server.Auth;
using MrSecScan.Server.Data;
using MrSecScan.Server.Disclosure;
using MrSecScan.Server.Ingestion;
using MrSecScan.Server.Integrations.YouTrack;
using MrSecScan.Server.Kev;
using MrSecScan.Server.Notifications;
using MrSecScan.Server.Portal;
using MrSecScan.Server.Regulatory;
using MrSecScan.Server.Reports;
using MrSecScan.Server.RiskExpiry;
using MrSecScan.Server.Sbom;
using MrSecScan.Server.Vex;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<ServerOptions>(builder.Configuration.GetSection(ServerOptions.Section));
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("Default")
        ?? throw new InvalidOperationException("ConnectionStrings:Default is not configured.")));
builder.Services.AddScoped<ComponentInventoryService>();
builder.Services.AddScoped<ScanIngestionService>();
builder.Services.AddScoped<TriageService>();
builder.Services.Configure<YouTrackOptions>(builder.Configuration.GetSection(YouTrackOptions.Section));
builder.Services.AddHttpClient<YouTrackClient>(c => c.Timeout = TimeSpan.FromSeconds(30));
builder.Services.AddScoped<YouTrackSyncService>();
builder.Services.Configure<VexOptions>(builder.Configuration.GetSection(VexOptions.Section));
builder.Services.Configure<CsafOptions>(builder.Configuration.GetSection(CsafOptions.Section));
builder.Services.AddSingleton<CsafSigning>();
builder.Services.AddScoped<VexService>();
builder.Services.AddScoped<CsafProviderService>();
builder.Services.AddHostedService<YouTrackSyncWorker>();
builder.Services.Configure<NotificationOptions>(builder.Configuration.GetSection(NotificationOptions.Section));
builder.Services.AddHttpClient<WebhookNotifier>(c => c.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddScoped<IEmailSender, SmtpEmailSender>();
builder.Services.AddScoped<NotificationDispatcher>();
builder.Services.AddHostedService<DigestWorker>();
builder.Services.Configure<RiskExpiryOptions>(builder.Configuration.GetSection(RiskExpiryOptions.Section));
builder.Services.AddScoped<RiskExpiryService>();
builder.Services.AddHostedService<RiskExpiryWorker>();
builder.Services.Configure<KevOptions>(builder.Configuration.GetSection(KevOptions.Section));
builder.Services.AddHttpClient<KevRefreshService>(c => c.Timeout = TimeSpan.FromMinutes(2));
builder.Services.AddHostedService<KevRefreshWorker>();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.Configure<ReportingClockOptions>(builder.Configuration.GetSection(ReportingClockOptions.Section));
builder.Services.AddScoped<ReportingClockService>();
builder.Services.AddScoped<RegulatoryCaseService>();
builder.Services.Configure<ReportOptions>(builder.Configuration.GetSection(ReportOptions.Section));
builder.Services.AddScoped<MetricsService>();
builder.Services.AddScoped<EvidencePackService>();
builder.Services.AddHostedService<ReportingClockWorker>();
builder.Services.Configure<PortalOptions>(builder.Configuration.GetSection(PortalOptions.Section));
builder.Services.AddScoped<ReportService>();
builder.Services.AddSingleton<ReportRateLimiter>();
builder.Services.AddRazorComponents();
builder.Services.AddMrSecScanAuthentication(builder.Configuration);
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddProblemDetails();
builder.Services.AddOpenApi(ApiOpenApi.Configure);
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 200 * 1024 * 1024);

var app = builder.Build();

if (app.Configuration.GetSection(ServerOptions.Section).Get<ServerOptions>()?.MigrateOnStartup ?? true)
{
    using var scope = app.Services.CreateScope();
    await scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.MigrateAsync().ConfigureAwait(false);
    await scope.ServiceProvider.GetRequiredService<ComponentInventoryService>().BackfillAsync(CancellationToken.None).ConfigureAwait(false);
}

var trustedProxies = app.Configuration.GetSection(PortalOptions.Section).Get<PortalOptions>()?.TrustedProxies ?? [];
if (trustedProxies.Count > 0)
{
    var forwarded = new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto };
    forwarded.KnownProxies.Clear();
    forwarded.KnownIPNetworks.Clear();
    foreach (var proxy in trustedProxies)
    {
        forwarded.KnownProxies.Add(System.Net.IPAddress.Parse(proxy));
    }

    app.UseForwardedHeaders(forwarded);
}

app.UseExceptionHandler();
app.UsePortalSecurityHeaders();
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();
app.MapOpenApi();
app.MapMrSecScanApi();
app.MapApiKeys();
app.MapProjectGrants();
app.MapDisclosure();
app.MapCsafProvider();
app.MapRegulatory();
app.MapStaffAuthentication();
app.MapComplianceReports();
if (app.Configuration.GetSection(PortalOptions.Section).Get<PortalOptions>()?.Enabled ?? true)
{
    // Public portal pages (static server-side rendering, no interactivity).
    app.MapStaticAssets();
    app.MapRazorComponents<App>();
}

// Fail at startup when a configured OpenPGP key cannot be loaded.
_ = app.Services.GetRequiredService<CsafSigning>();

await app.RunAsync().ConfigureAwait(false);
