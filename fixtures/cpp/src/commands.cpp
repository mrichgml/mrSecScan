// Intentionally vulnerable test fixture. Do not copy.
#include <cstdlib>
#include <string>

void run(const std::string &file) {
    std::string command = "cat " + file;
    system(command.c_str()); // CWE-78: OS command injection
}
