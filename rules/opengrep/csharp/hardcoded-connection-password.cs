class T
{
    // ruleid: mrsecscan.csharp.hardcoded-connection-password
    const string Db = "Server=db;Database=app;User Id=sa;Password=Sup3rSecret!;";
    // ok: mrsecscan.csharp.hardcoded-connection-password
    const string Safe = "Server=db;Database=app;Integrated Security=true;";
}
