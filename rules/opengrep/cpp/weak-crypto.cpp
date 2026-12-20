#include <openssl/md5.h>
#include <openssl/sha.h>
#include <openssl/des.h>

void bad(const unsigned char* data, size_t n, unsigned char* out)
{
    MD5_CTX md5;
    // ruleid: mrsecscan.cpp.weak-crypto
    MD5_Init(&md5);
    SHA_CTX sha1;
    // ruleid: mrsecscan.cpp.weak-crypto
    SHA1_Init(&sha1);
    DES_key_schedule schedule;
    DES_cblock key = {0};
    // ruleid: mrsecscan.cpp.weak-crypto
    DES_set_key(&key, &schedule);
}

void good()
{
    SHA256_CTX sha;
    // ok: mrsecscan.cpp.weak-crypto
    SHA256_Init(&sha);
}
