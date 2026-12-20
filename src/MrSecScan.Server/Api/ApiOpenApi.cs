using Microsoft.AspNetCore.OpenApi;
using Microsoft.OpenApi;
using MrSecScan.Server.Auth;

namespace MrSecScan.Server.Api;

/// <summary>OpenAPI document for the <c>/api</c> routes, including the <c>X-Api-Key</c> security scheme.</summary>
internal static class ApiOpenApi
{
    public const string SchemeName = "ApiKey";

    public static void Configure(OpenApiOptions options)
    {
        options.ShouldInclude = description => IsApiPath(description.RelativePath);
        options.AddDocumentTransformer(AddApiKeySchemeAsync);
    }

    internal static bool IsApiPath(string? relativePath)
    {
        if (string.IsNullOrEmpty(relativePath))
        {
            return false;
        }

        return relativePath.StartsWith("api/", StringComparison.OrdinalIgnoreCase)
            || relativePath.StartsWith("/api/", StringComparison.OrdinalIgnoreCase);
    }

    private static Task AddApiKeySchemeAsync(OpenApiDocument document, OpenApiDocumentTransformerContext context, CancellationToken cancellationToken)
    {
        document.Info ??= new OpenApiInfo();
        document.Info.Title = "mrSecScan API";
        document.Info.Version = "0.1.0";
        document.Info.Description = "Scan upload, findings, triage and related routes. Every /api route needs the X-Api-Key header.";

        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
        document.Components.SecuritySchemes[SchemeName] = new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.ApiKey,
            Name = ApiKeyAuthenticationHandler.HeaderName,
            In = ParameterLocation.Header,
            Description = "API key. GET and HEAD need at least the viewer role; other methods need triager. YouTrack settings need admin.",
        };

        document.Security ??= [];
        document.Security.Add(new OpenApiSecurityRequirement
        {
            [new OpenApiSecuritySchemeReference(SchemeName, document)] = [],
        });

        return Task.CompletedTask;
    }
}
