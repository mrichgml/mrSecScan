using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

class T
{
    async Task Bad(HttpClient client)
    {
        var url = Console.ReadLine();
        // ruleid: mrsecscan.csharp.ssrf-http-request
        await client.GetAsync(url);
        // ruleid: mrsecscan.csharp.ssrf-http-request
        WebRequest.Create(url);
    }

    async Task Good(HttpClient client)
    {
        // ok: mrsecscan.csharp.ssrf-http-request
        await client.GetAsync("https://example.com/health");
        // ok: mrsecscan.csharp.ssrf-http-request
        WebRequest.Create("https://example.com/health");
    }
}
