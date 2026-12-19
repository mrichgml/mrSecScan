// Intentionally vulnerable test fixture. Do not copy.
using System;
using System.Security.Cryptography;

namespace VulnerableApp
{
    public static class Crypto
    {
        public static byte[] WeakHash(byte[] data)
        {
            using var md5 = MD5.Create(); // CWE-327: broken hash
            return md5.ComputeHash(data);
        }

        public static SymmetricAlgorithm WeakCipher()
        {
            return DES.Create(); // CWE-327: broken cipher
        }

        public static int Token()
        {
            return new Random().Next(); // CWE-338: insecure randomness for a token
        }

        public static Rfc2898DeriveBytes WeakKdf(string password, byte[] salt)
        {
#pragma warning disable SYSLIB0041
            return new Rfc2898DeriveBytes(password, salt, 1000); // CWE-916: low iteration count
#pragma warning restore SYSLIB0041
        }
    }
}
