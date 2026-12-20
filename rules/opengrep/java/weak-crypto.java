import java.security.MessageDigest;
import javax.crypto.Cipher;

class T {
    void bad() throws Exception {
        // ruleid: mrsecscan.java.weak-crypto
        MessageDigest.getInstance("MD5");
        // ruleid: mrsecscan.java.weak-crypto
        MessageDigest.getInstance("SHA-1");
        // ruleid: mrsecscan.java.weak-crypto
        Cipher.getInstance("DES/ECB/PKCS5Padding");
    }

    void good() throws Exception {
        // ok: mrsecscan.java.weak-crypto
        MessageDigest.getInstance("SHA-256");
        // ok: mrsecscan.java.weak-crypto
        Cipher.getInstance("AES/GCM/NoPadding");
    }
}
