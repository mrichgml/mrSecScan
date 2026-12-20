import java.io.File;
import java.nio.file.Paths;
import javax.servlet.http.HttpServletRequest;

class T {
    void bad(HttpServletRequest request) {
        String name = request.getParameter("file");
        // ruleid: mrsecscan.java.path-traversal
        File f = new File("/data", name);
        // ruleid: mrsecscan.java.path-traversal
        Paths.get("/data", name);
    }

    void good(HttpServletRequest request) {
        // ok: mrsecscan.java.path-traversal
        File f = new File("/data", "index.html");
        String name = request.getParameter("file");
        // ok: mrsecscan.java.path-traversal
        Paths.get("/data", Paths.get(name).getFileName().toString());
    }
}
