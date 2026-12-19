using System.Net;
using System.Net.Http;

class T
{
    void Bad()
    {
        // ruleid: mrsecscan.csharp.cert-validation-disabled
        var h1 = new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => true };
        var h2 = new HttpClientHandler();
        // ruleid: mrsecscan.csharp.cert-validation-disabled
        h2.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        // ruleid: mrsecscan.csharp.cert-validation-disabled
        ServicePointManager.ServerCertificateValidationCallback = (s, c, ch, e) => true;
    }

    void Good()
    {
        // ok: mrsecscan.csharp.cert-validation-disabled
        var h = new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == System.Net.Security.SslPolicyErrors.None };
    }
}
