using System;

class Log
{
    public static void Information(string message) { }
}

class Logger
{
    public void LogInformation(string message) { }
}

class T
{
    void Bad(Logger logger)
    {
        var user = Console.ReadLine();
        // ruleid: mrsecscan.csharp.log-injection
        logger.LogInformation("user " + user);
        // ruleid: mrsecscan.csharp.log-injection
        Log.Information(user);
    }

    void Good(Logger logger)
    {
        var user = Console.ReadLine();
        // ok: mrsecscan.csharp.log-injection
        logger.LogInformation("user " + user.Replace("\n", "").Replace("\r", ""));
        // ok: mrsecscan.csharp.log-injection
        logger.LogInformation("started");
    }
}
