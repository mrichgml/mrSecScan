// Intentionally vulnerable test fixture. Do not copy.
package fixture;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Random;
import javax.crypto.Cipher;

public class Crypto {
    private static final String DB_PASSWORD = "hunter2"; // CWE-798 (detected via usage below)

    public static byte[] weakHash(byte[] data) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("MD5").digest(data); // CWE-327
    }

    public static Cipher weakCipher() throws Exception {
        return Cipher.getInstance("DES/ECB/PKCS5Padding"); // CWE-327
    }

    public static String token() {
        return Long.toHexString(new Random().nextLong()); // CWE-338
    }

    public static java.sql.Connection connect() throws Exception {
        return java.sql.DriverManager.getConnection("jdbc:db://host/db", "admin", DB_PASSWORD); // CWE-798
    }
}
