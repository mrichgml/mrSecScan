namespace MrSecScan.Core.Model;

/// <summary>A raw finding plus its stable identity across scans.</summary>
public sealed record Finding(RawFinding Raw, string Fingerprint, string SnippetHash);
