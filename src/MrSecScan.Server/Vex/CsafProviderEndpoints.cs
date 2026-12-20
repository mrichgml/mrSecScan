using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace MrSecScan.Server.Vex;

/// <summary>CSAF 2.0 directory distribution under <c>/.well-known/csaf/</c>.</summary>
public static partial class CsafProviderEndpoints
{
    public static void MapCsafProvider(this IEndpointRouteBuilder app)
    {
        app.MapGet("/.well-known/csaf/provider-metadata.json", MetadataAsync);
        app.MapGet("/.well-known/csaf", (CsafProviderService provider, CsafSigning signing, CancellationToken ct) =>
            FileAsync(null, provider, signing, ct));
        app.MapGet("/.well-known/csaf/{*path}", FileAsync);
    }

    private static async Task<IResult> MetadataAsync(CsafProviderService provider, CancellationToken ct)
    {
        if (provider.PublicRoot is null)
        {
            return Results.NotFound();
        }

        var documents = await provider.ListAsync(ct).ConfigureAwait(false);
        return Text(provider.MetadataJson(documents), "application/json");
    }

    private static async Task<IResult> FileAsync(string? path, CsafProviderService provider, CsafSigning signing, CancellationToken ct)
    {
        if (provider.PublicRoot is null)
        {
            return Results.NotFound();
        }

        var relative = (path ?? string.Empty).Trim('/');
        var documents = await provider.ListAsync(ct).ConfigureAwait(false);
        if (relative.Length == 0)
        {
            return Html(RootListing(documents, signing.Signer is not null));
        }

        if (relative is "index.txt")
        {
            return Text(CsafProviderService.IndexTxt(documents), "text/plain; charset=utf-8");
        }

        if (relative is "changes.csv")
        {
            return Text(CsafProviderService.ChangesCsv(documents), "text/csv; charset=utf-8");
        }

        if (signing.Signer is { } signer
            && string.Equals(relative, "openpgp/" + signer.Fingerprint + ".asc", StringComparison.Ordinal))
        {
            return Text(signer.PublicKeyArmored, "application/pgp-keys");
        }

        if (relative is "openpgp" or "openpgp/")
        {
            return signing.Signer is { } key
                ? Html(OpenPgpListing(key.Fingerprint))
                : Results.NotFound();
        }

        if (YearFolder().IsMatch(relative))
        {
            var year = relative.TrimEnd('/');
            var inYear = documents.Where(d => d.RelativePath.StartsWith(year + "/", StringComparison.Ordinal)).ToList();
            return inYear.Count == 0 ? Results.NotFound() : Html(YearListing(year, inYear, signing.Signer is not null));
        }

        var match = DocumentPath().Match(relative);
        if (!match.Success)
        {
            return Results.NotFound();
        }

        var documentPath = match.Groups["doc"].Value;
        var document = documents.FirstOrDefault(d => string.Equals(d.RelativePath, documentPath, StringComparison.Ordinal));
        if (document is null)
        {
            return Results.NotFound();
        }

        var suffix = match.Groups["suffix"].Value;
        return suffix switch
        {
            "" => Text(document.Json, "application/json"),
            ".sha256" => Text(CsafProviderService.HashFile(document), "text/plain; charset=utf-8"),
            ".asc" when document.Signature is not null => Text(document.Signature, "application/pgp-signature"),
            _ => Results.NotFound(),
        };
    }

    private static string RootListing(IReadOnlyList<PublishedCsaf> documents, bool signed)
    {
        var years = documents.Select(d => d.InitialRelease.UtcDateTime.Year.ToString("0000", CultureInfo.InvariantCulture))
            .Distinct(StringComparer.Ordinal).OrderDescending(StringComparer.Ordinal);
        var body = new StringBuilder();
        body.Append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>CSAF provider</title></head><body>");
        body.Append("<h1>CSAF provider</h1><ul>");
        body.Append("<li><a href=\"provider-metadata.json\">provider-metadata.json</a></li>");
        body.Append("<li><a href=\"index.txt\">index.txt</a></li>");
        body.Append("<li><a href=\"changes.csv\">changes.csv</a></li>");
        if (signed)
        {
            body.Append("<li><a href=\"openpgp/\">openpgp/</a></li>");
        }

        foreach (var year in years)
        {
            body.Append(CultureInfo.InvariantCulture, $"<li><a href=\"{year}/\">{year}/</a></li>");
        }

        body.Append("</ul></body></html>");
        return body.ToString();
    }

    private static string YearListing(string year, IReadOnlyList<PublishedCsaf> documents, bool signed)
    {
        var body = new StringBuilder();
        body.Append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>CSAF ");
        body.Append(WebUtility.HtmlEncode(year));
        body.Append("</title></head><body><h1>");
        body.Append(WebUtility.HtmlEncode(year));
        body.Append("</h1><ul>");
        foreach (var document in documents.OrderBy(d => d.RelativePath, StringComparer.Ordinal))
        {
            var name = Path.GetFileName(document.RelativePath);
            body.Append("<li><a href=\"");
            body.Append(WebUtility.HtmlEncode(name));
            body.Append("\">");
            body.Append(WebUtility.HtmlEncode(name));
            body.Append("</a>");
            body.Append(" <a href=\"");
            body.Append(WebUtility.HtmlEncode(name));
            body.Append(".sha256\">.sha256</a>");
            if (signed)
            {
                body.Append(" <a href=\"");
                body.Append(WebUtility.HtmlEncode(name));
                body.Append(".asc\">.asc</a>");
            }

            body.Append("</li>");
        }

        body.Append("</ul></body></html>");
        return body.ToString();
    }

    private static string OpenPgpListing(string fingerprint)
    {
        var name = WebUtility.HtmlEncode(fingerprint + ".asc");
        return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>OpenPGP</title></head><body><h1>OpenPGP</h1><ul><li><a href=\""
            + name + "\">" + name + "</a></li></ul></body></html>";
    }

    private static IResult Text(string text, string contentType) =>
        Results.Bytes(Encoding.UTF8.GetBytes(text), contentType);

    private static IResult Html(string html) => Text(html, "text/html; charset=utf-8");

    [GeneratedRegex("^[0-9]{4}/?$")]
    private static partial Regex YearFolder();

    [GeneratedRegex("^(?<doc>[0-9]{4}/mrsecscan-vex-[0-9a-f]{32}\\.json)(?<suffix>\\.sha256|\\.asc)?$")]
    private static partial Regex DocumentPath();
}
