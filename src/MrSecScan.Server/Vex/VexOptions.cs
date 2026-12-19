namespace MrSecScan.Server.Vex;

/// <summary>Publisher details for CSAF documents. Section <c>MrSecScan:Vex</c>.</summary>
public sealed class VexOptions
{
    public const string Section = "MrSecScan:Vex";

    /// <summary>The organisation that makes the product and issues the VEX statements.</summary>
    public string PublisherName { get; set; } = "Unnamed publisher (set MrSecScan:Vex:PublisherName)";

    /// <summary>A URL that identifies the publisher, usually its website.</summary>
    public string PublisherNamespace { get; set; } = "https://example.invalid";

    /// <summary>CSAF publisher category: vendor (default), coordinator, discoverer, other, translator or user.</summary>
    public string PublisherCategory { get; set; } = "vendor";

    /// <summary>
    /// CSAF 2.0 TLP label: WHITE (default; VEX is usually shared with customers), GREEN, AMBER or RED.
    /// </summary>
    public string TlpLabel { get; set; } = "WHITE";
}
