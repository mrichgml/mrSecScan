// Intentionally vulnerable test fixture. Do not copy.
using System.Net;
using System.Net.Http;

namespace VulnerableApp
{
    public static class Network
    {
        public static HttpClient TrustEverything()
        {
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true, // CWE-295
            };
            return new HttpClient(handler);
        }

        public static void OldTls()
        {
#pragma warning disable SYSLIB0014
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls; // CWE-326: deprecated protocol
#pragma warning restore SYSLIB0014
        }
    }
}
