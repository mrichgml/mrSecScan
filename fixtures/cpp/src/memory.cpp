// Intentionally vulnerable test fixture. Do not copy.
#include <cstdlib>

int use_after_free() {
    int *p = static_cast<int *>(malloc(sizeof(int)));
    if (!p) return 0;
    *p = 1;
    free(p);
    return *p; // CWE-416: use after free
}

void leak() {
    char *buffer = static_cast<char *>(malloc(64));
    buffer[0] = 'a'; // CWE-401: buffer never freed
}

int null_deref(bool flag) {
    int *p = nullptr;
    if (flag) {
        return *p; // CWE-476: null pointer dereference
    }
    return 0;
}

int uninitialised() {
    int x;
    return x + 1; // CWE-457: use of uninitialised variable
}
