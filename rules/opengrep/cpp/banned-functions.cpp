#include <cstdio>
#include <cstdlib>
#include <string>

void f(const std::string &host) {
    char buf[64];
    // ruleid: mrsecscan.cpp.gets
    gets(buf);
    // ruleid: mrsecscan.cpp.system-dynamic-command
    system(("ping " + host).c_str());
    // ok: mrsecscan.cpp.system-dynamic-command
    system("ls");
}
