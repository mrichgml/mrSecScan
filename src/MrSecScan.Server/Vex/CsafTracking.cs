namespace MrSecScan.Server.Vex;

/// <summary>Tracking fields for a CSAF document published by the provider.</summary>
public sealed record CsafTracking(
    string Id,
    string Version,
    DateTimeOffset InitialRelease,
    DateTimeOffset CurrentRelease,
    IReadOnlyList<(string Number, string Date, string Summary)> RevisionHistory);
