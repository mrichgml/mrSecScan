// Intentionally vulnerable test fixture. Do not copy.
#include <cstring>

static const char *service_password = "Tr0ub4dor&3"; // CWE-798: hard-coded password

bool check(const char *attempt) {
    return std::strcmp(attempt, service_password) == 0;
}
