using Microsoft.Extensions.Options;

namespace MrSecScan.Server.Vex;

/// <summary>Loads the configured OpenPGP key once. Null when no key is configured.</summary>
public sealed class CsafSigning
{
    public CsafSigning(IOptions<CsafOptions> options)
    {
        var settings = options.Value;
        string? armored = null;
        if (!string.IsNullOrWhiteSpace(settings.PrivateKeyFile))
        {
            armored = File.ReadAllText(settings.PrivateKeyFile);
        }
        else if (!string.IsNullOrWhiteSpace(settings.PrivateKey))
        {
            armored = settings.PrivateKey.Replace("\\n", "\n", StringComparison.Ordinal);
        }

        Signer = armored is null ? null : OpenPgpSigner.Load(armored, settings.Passphrase);
    }

    public OpenPgpSigner? Signer { get; }
}
