// Intentionally vulnerable test fixture. Do not copy.
#include <cstring>
#include <cstdio>

void copy_name(const char *input) {
    char name[8];
    strcpy(name, input); // CWE-120: unbounded copy
    printf("%s\n", name);
}

int out_of_bounds() {
    int values[4] = {1, 2, 3, 4};
    return values[4]; // CWE-788: index past end
}

void format_string(const char *user) {
    printf(user); // CWE-134: user-controlled format string
}
