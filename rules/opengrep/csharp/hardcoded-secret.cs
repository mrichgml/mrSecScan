class T
{
    void Bad()
    {
        // ruleid: mrsecscan.csharp.hardcoded-secret
        var password = "hunter2";
        // ruleid: mrsecscan.csharp.hardcoded-secret
        string apiKey = "abcd1234";
        // ruleid: mrsecscan.csharp.hardcoded-secret
        const string AccessToken = "tokn-value";
    }

    void Good(string fromConfig)
    {
        // ok: mrsecscan.csharp.hardcoded-secret
        var password = fromConfig;
        // ok: mrsecscan.csharp.hardcoded-secret
        var username = "admin";
        // ok: mrsecscan.csharp.hardcoded-secret
        var apiKey = "";
    }
}
