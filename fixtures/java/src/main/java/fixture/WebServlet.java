// Intentionally vulnerable test fixture. Do not copy.
package fixture;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class WebServlet extends HttpServlet {
    private Connection connection;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String user = request.getParameter("user");
        try (Statement statement = connection.createStatement()) {
            ResultSet rs = statement.executeQuery("SELECT * FROM users WHERE name = '" + user + "'"); // CWE-89
            rs.close();
        } catch (SQLException e) {
            throw new IOException(e);
        }

        String cmd = request.getParameter("cmd");
        Runtime.getRuntime().exec(cmd); // CWE-78

        String name = request.getParameter("file");
        new FileInputStream(new File("/data/" + name)).close(); // CWE-22

        response.getWriter().print(request.getParameter("q")); // CWE-79

        response.sendRedirect(request.getParameter("next")); // CWE-601
    }
}
