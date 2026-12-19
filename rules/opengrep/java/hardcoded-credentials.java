import java.sql.DriverManager;

class T {
    // ruleid: mrsecscan.java.hardcoded-credentials
    private static final String DB_PASSWORD = "hunter2-prod";
    // ok: mrsecscan.java.hardcoded-credentials
    private static final String PASSWORD_PROPERTY = "";

    void connect() throws Exception {
        // ruleid: mrsecscan.java.hardcoded-credentials
        DriverManager.getConnection("jdbc:postgresql://db/app", "app", "s3cret");
        // ok: mrsecscan.java.hardcoded-credentials
        DriverManager.getConnection("jdbc:postgresql://db/app", "app", System.getenv("DB_PASSWORD"));
    }
}
