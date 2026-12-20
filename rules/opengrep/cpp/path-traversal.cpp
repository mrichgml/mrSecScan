#include <fstream>
#include <stdio.h>

void bad(const char* userPath)
{
    // ruleid: mrsecscan.cpp.path-traversal
    FILE* f = fopen(userPath, "r");
    std::ifstream in;
    // ruleid: mrsecscan.cpp.path-traversal
    in.open(userPath);
    // ruleid: mrsecscan.cpp.path-traversal-stream
    std::ifstream constructed(userPath);
    // ruleid: mrsecscan.cpp.path-traversal-stream
    std::ofstream written(userPath);
}

void good()
{
    // ok: mrsecscan.cpp.path-traversal
    FILE* f = fopen("/etc/app.conf", "r");
    std::ifstream in;
    // ok: mrsecscan.cpp.path-traversal
    in.open("/etc/app.conf");
    // ok: mrsecscan.cpp.path-traversal-stream
    std::ifstream constructed("/etc/app.conf");
    // ok: mrsecscan.cpp.path-traversal-stream
    std::ofstream written("/etc/app.conf");
}
