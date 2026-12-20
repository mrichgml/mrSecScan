import javax.servlet.http.HttpServletRequest;

class Logger {
    void info(String message) { }
    void warn(String message) { }
}

class T {
    Logger logger = new Logger();

    void bad(HttpServletRequest request) {
        String user = request.getParameter("user");
        // ruleid: mrsecscan.java.log-injection
        logger.info("user " + user);
        String header = request.getHeader("X-User");
        // ruleid: mrsecscan.java.log-injection
        logger.warn(header);
    }

    void good(HttpServletRequest request) {
        String user = request.getParameter("user");
        // ok: mrsecscan.java.log-injection
        logger.info("user " + user.replace("\n", "").replace("\r", ""));
        // ok: mrsecscan.java.log-injection
        logger.info("started");
        // ok: mrsecscan.java.log-injection
        other.info(user);
    }

    Other other = new Other();
}

class Other {
    void info(String message) { }
}
