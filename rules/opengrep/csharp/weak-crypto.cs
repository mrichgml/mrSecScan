using System.Security.Cryptography;

class T
{
    void Bad()
    {
        // ruleid: mrsecscan.csharp.weak-crypto
        var md5 = MD5.Create();
        // ruleid: mrsecscan.csharp.weak-crypto
        var sha1 = SHA1.Create();
        // ruleid: mrsecscan.csharp.weak-crypto
        var des = DES.Create();
        // ruleid: mrsecscan.csharp.weak-crypto
        var tdes = new TripleDESCryptoServiceProvider();
    }

    void Good()
    {
        // ok: mrsecscan.csharp.weak-crypto
        var sha = SHA256.Create();
        // ok: mrsecscan.csharp.weak-crypto
        var aes = Aes.Create();
    }
}
