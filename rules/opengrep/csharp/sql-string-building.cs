using Microsoft.Data.SqlClient;

class T
{
    void Q(SqlConnection conn, string name)
    {
        // ruleid: mrsecscan.csharp.sql-string-building
        var c1 = new SqlCommand("SELECT * FROM users WHERE name = '" + name + "'", conn);
        var c2 = conn.CreateCommand();
        // ruleid: mrsecscan.csharp.sql-string-building
        c2.CommandText = $"DELETE FROM users WHERE name = '{name}'";
        // ruleid: mrsecscan.csharp.sql-string-building
        var c4 = new SqlCommand("SELECT * FROM a WHERE x = '" + name + "' AND y = '" + name + "'", conn);
        // ok: mrsecscan.csharp.sql-string-building
        var c3 = new SqlCommand("SELECT * FROM users WHERE name = @name", conn);
    }
}
