import java.net.URL;
import javax.servlet.http.HttpServletRequest;

class T {
    void bad(HttpServletRequest request) throws Exception {
        String target = request.getParameter("url");
        // ruleid: mrsecscan.java.ssrf-url
        new URL(target).openConnection();
    }

    void good() throws Exception {
        // ok: mrsecscan.java.ssrf-url
        new URL("https://example.com/health").openConnection();
    }
}
