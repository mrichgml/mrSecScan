// Intentionally vulnerable test fixture. Do not copy.
package fixture;

import java.sql.Connection;
import java.sql.DriverManager;

public class Credentials {
    private static final String DB_PASSWORD = "Winter2026!"; // CWE-798: hard-coded password

    public static Connection connect() throws Exception {
        return DriverManager.getConnection("jdbc:postgresql://db/app", "app", DB_PASSWORD);
    }

    public static Process ping(String host) throws Exception {
        return Runtime.getRuntime().exec("ping -c 1 " + host); // CWE-78: command built from a string
    }
}
