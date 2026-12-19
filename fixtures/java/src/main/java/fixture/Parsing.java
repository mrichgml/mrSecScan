// Intentionally vulnerable test fixture. Do not copy.
package fixture;

import java.io.InputStream;
import java.io.ObjectInputStream;
import javax.net.ssl.X509TrustManager;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

public class Parsing {
    public static Document parse(InputStream in) throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in); // CWE-611: XXE
    }

    public static Object read(InputStream in) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(in)) {
            return ois.readObject(); // CWE-502: unsafe deserialization
        }
    }

    public static class TrustAll implements X509TrustManager { // CWE-295
        @Override
        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) {
        }

        @Override
        public java.security.cert.X509Certificate[] getAcceptedIssuers() {
            return null;
        }
    }
}
