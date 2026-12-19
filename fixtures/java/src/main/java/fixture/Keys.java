// Intentionally vulnerable test fixture. Do not copy.
package fixture;

import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class Keys {
    public static SecretKeySpec key() {
        return new SecretKeySpec(new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, "AES"); // CWE-321
    }

    public static IvParameterSpec iv() {
        return new IvParameterSpec(new byte[] {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); // CWE-329
    }
}
