using System.Text;
using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace MrSecScan.Server.Vex;

/// <summary>Detached OpenPGP signatures with BouncyCastle (MIT).</summary>
public sealed class OpenPgpSigner
{
    private readonly PgpSecretKey _secretKey;
    private readonly PgpPrivateKey _privateKey;

    private OpenPgpSigner(PgpSecretKey secretKey, PgpPrivateKey privateKey, string publicKeyArmored)
    {
        _secretKey = secretKey;
        _privateKey = privateKey;
        PublicKeyArmored = publicKeyArmored;
        Fingerprint = Convert.ToHexString(secretKey.PublicKey.GetFingerprint()).ToUpperInvariant();
    }

    /// <summary>Upper-case hex fingerprint, at least 40 characters.</summary>
    public string Fingerprint { get; }

    /// <summary>Armoured public key.</summary>
    public string PublicKeyArmored { get; }

    /// <summary>Loads the first signing key from an armoured secret key ring.</summary>
    public static OpenPgpSigner Load(string armoredPrivateKey, string? passphrase)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(armoredPrivateKey);
        using var input = PgpUtilities.GetDecoderStream(new MemoryStream(Encoding.UTF8.GetBytes(armoredPrivateKey)));
        var bundle = new PgpSecretKeyRingBundle(input);
        foreach (PgpSecretKeyRing ring in bundle.GetKeyRings())
        {
            foreach (PgpSecretKey secret in ring.GetSecretKeys())
            {
                if (!secret.IsSigningKey)
                {
                    continue;
                }

                var password = string.IsNullOrEmpty(passphrase) ? [] : passphrase.ToCharArray();
                var privateKey = secret.ExtractPrivateKey(password);
                return new OpenPgpSigner(secret, privateKey, ArmourPublicKey(secret.PublicKey));
            }
        }

        throw new InvalidOperationException("The OpenPGP key ring has no signing key.");
    }

    /// <summary>Creates a temporary RSA signing key. Used by tests; not for production.</summary>
    public static string GenerateArmoredPrivateKey(string identity, string passphrase)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identity);
        ArgumentNullException.ThrowIfNull(passphrase);
        var generator = new RsaKeyPairGenerator();
        generator.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(0x10001), new SecureRandom(), 2048, 12));
        var pair = generator.GenerateKeyPair();
        var secret = new PgpSecretKey(
            PgpSignature.DefaultCertification,
            PublicKeyAlgorithmTag.RsaGeneral,
            pair.Public,
            pair.Private,
            DateTime.UtcNow,
            identity,
            SymmetricKeyAlgorithmTag.Aes256,
            passphrase.ToCharArray(),
            null,
            null,
            new SecureRandom());
        using var output = new MemoryStream();
        using (var armored = new ArmoredOutputStream(output))
        {
            secret.Encode(armored);
        }

        return Encoding.ASCII.GetString(output.ToArray());
    }

    /// <summary>Armoured detached signature over <paramref name="content"/>.</summary>
    public string SignDetached(byte[] content)
    {
        ArgumentNullException.ThrowIfNull(content);
        var generator = new PgpSignatureGenerator(_secretKey.PublicKey.Algorithm, HashAlgorithmTag.Sha256);
        generator.InitSign(PgpSignature.BinaryDocument, _privateKey);
        using var output = new MemoryStream();
        using (var armored = new ArmoredOutputStream(output))
        {
            generator.GenerateOnePassVersion(false).Encode(armored);
            generator.Update(content, 0, content.Length);
            generator.Generate().Encode(armored);
        }

        // BouncyCastle labels a one-pass signature as a PGP message. CSAF tools expect a signature block.
        return Encoding.ASCII.GetString(output.ToArray())
            .Replace("BEGIN PGP MESSAGE", "BEGIN PGP SIGNATURE", StringComparison.Ordinal)
            .Replace("END PGP MESSAGE", "END PGP SIGNATURE", StringComparison.Ordinal);
    }

    /// <summary>True when <paramref name="armoredSignature"/> is a valid signature of <paramref name="content"/> by this key.</summary>
    public bool VerifyDetached(byte[] content, string armoredSignature)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentException.ThrowIfNullOrWhiteSpace(armoredSignature);
        using var decoded = PgpUtilities.GetDecoderStream(new MemoryStream(Encoding.ASCII.GetBytes(armoredSignature)));
        var factory = new PgpObjectFactory(decoded);
        var next = factory.NextPgpObject();
        if (next is PgpCompressedData compressed)
        {
            factory = new PgpObjectFactory(compressed.GetDataStream());
            next = factory.NextPgpObject();
        }

        if (next is not PgpOnePassSignatureList onePass || onePass.Count == 0)
        {
            return false;
        }

        var signature = onePass[0];
        signature.InitVerify(_secretKey.PublicKey);
        signature.Update(content, 0, content.Length);
        return factory.NextPgpObject() is PgpSignatureList signatures
            && signatures.Count > 0
            && signature.Verify(signatures[0]);
    }

    private static string ArmourPublicKey(PgpPublicKey key)
    {
        using var output = new MemoryStream();
        using (var armored = new ArmoredOutputStream(output))
        {
            key.Encode(armored);
        }

        return Encoding.ASCII.GetString(output.ToArray());
    }
}
