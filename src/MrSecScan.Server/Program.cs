using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Api;
using MrSecScan.Server.Auth;
using MrSecScan.Server.Data;
using MrSecScan.Server.Ingestion;
using MrSecScan.Server.Integrations.YouTrack;
using MrSecScan.Server.Notifications;
using MrSecScan.Server.RiskExpiry;
using MrSecScan.Server.Vex;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<ServerOptions>(builder.Configuration.GetSection(ServerOptions.Section));
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("Default")
        ?? throw new InvalidOperationException("ConnectionStrings:Default is not configured.")));
builder.Services.AddScoped<ScanIngestionService>();
builder.Services.Configure<YouTrackOptions>(builder.Configuration.GetSection(YouTrackOptions.Section));
builder.Services.AddHttpClient<YouTrackClient>(c => c.Timeout = TimeSpan.FromSeconds(30));
builder.Services.AddScoped<YouTrackSyncService>();
builder.Services.Configure<VexOptions>(builder.Configuration.GetSection(VexOptions.Section));
builder.Services.AddScoped<VexService>();
builder.Services.AddHostedService<YouTrackSyncWorker>();
builder.Services.Configure<NotificationOptions>(builder.Configuration.GetSection(NotificationOptions.Section));
builder.Services.AddHttpClient<WebhookNotifier>(c => c.Timeout = TimeSpan.FromSeconds(15));
builder.Services.Configure<RiskExpiryOptions>(builder.Configuration.GetSection(RiskExpiryOptions.Section));
builder.Services.AddScoped<RiskExpiryService>();
builder.Services.AddHostedService<RiskExpiryWorker>();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddAuthentication(ApiKeyAuthenticationHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(ApiKeyAuthenticationHandler.SchemeName, null);
builder.Services.AddAuthorization();
builder.Services.AddProblemDetails();
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 200 * 1024 * 1024);

var app = builder.Build();

if (app.Configuration.GetSection(ServerOptions.Section).Get<ServerOptions>()?.MigrateOnStartup ?? true)
{
    using var scope = app.Services.CreateScope();
    await scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.MigrateAsync().ConfigureAwait(false);
}

app.UseExceptionHandler();
app.UseAuthentication();
app.UseAuthorization();
app.MapMrSecScanApi();

await app.RunAsync().ConfigureAwait(false);
