namespace MrSecScan.Server.Vex;

/// <summary>CSAF provider and OpenPGP signing. Section <c>MrSecScan:Csaf</c>.</summary>
public sealed class CsafOptions
{
    public const string Section = "MrSecScan:Csaf";

    /// <summary>Armoured OpenPGP private key. Prefer <see cref="PrivateKeyFile"/> in containers.</summary>
    public string? PrivateKey { get; set; }

    /// <summary>Path of an armoured OpenPGP private key file.</summary>
    public string? PrivateKeyFile { get; set; }

    /// <summary>Passphrase of the private key. Empty when the key has none.</summary>
    public string? Passphrase { get; set; }
}
