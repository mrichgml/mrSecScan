using System;
using System.Diagnostics;
using System.IO;

class T
{
    void Command()
    {
        var input = Console.ReadLine();
        // ruleid: mrsecscan.csharp.command-injection
        Process.Start("cmd.exe", "/c " + input);
        // ok: mrsecscan.csharp.command-injection
        Process.Start("git", "status");
    }

    string Read()
    {
        var name = Console.ReadLine();
        // ruleid: mrsecscan.csharp.path-traversal
        var text = File.ReadAllText(Path.Combine("/data", name));
        // ok: mrsecscan.csharp.path-traversal
        return text + File.ReadAllText(Path.Combine("/data", Path.GetFileName(name)));
    }
}
