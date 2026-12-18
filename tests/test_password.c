#include "n_proxy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *nproxy_calloc(size_t n, size_t size)
{
    return calloc(n, size);
}

void nproxy_free(void *ptr)
{
    free(ptr);
}

static int hexcmp(const uint8_t *buf, const char *hex, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; ++i) {
        if (digits[buf[i] >> 4] != hex[i * 2] ||
            digits[buf[i] & 0x0f] != hex[i * 2 + 1]) {
            return -1;
        }
    }
    return 0;
}

int main(void)
{
    uint8_t sha[32];
    uint8_t dk[32];

    nb_sha256((const uint8_t *)"abc", 3, sha);
    if (hexcmp(sha,
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
               32) != 0) {
        printf("sha256 vector failed\n");
        return 1;
    }
    nb_pbkdf2_sha256((const uint8_t *)"password", 8,
                     (const uint8_t *)"salt", 4, 1, dk, sizeof(dk));
    if (hexcmp(dk,
               "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
               32) != 0) {
        printf("pbkdf2 vector failed\n");
        return 1;
    }
    printf("password ok\n");
    return 0;
}
