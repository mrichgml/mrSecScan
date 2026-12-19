class T {
    void run(String name) throws Exception {
        // ruleid: mrsecscan.java.command-shell-string
        Runtime.getRuntime().exec("ping " + name);
        // ruleid: mrsecscan.java.command-shell-string
        new ProcessBuilder("sh", "-c", "ls " + name).start();
        // ok: mrsecscan.java.command-shell-string
        new ProcessBuilder("ls", name).start();
    }
}
