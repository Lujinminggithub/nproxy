#include "n_proxy.h"

#include <stdlib.h>
#include <string.h>

#define PBKDF2_PREFIX "$pbkdf2-sha256$"
#define PBKDF2_DKLEN 32U
#define PBKDF2_DEFAULT_ITER 100000U

static bool parse_field(const uint8_t *start, const uint8_t *end,
                        const uint8_t **field, size_t *field_len,
                        const uint8_t **next)
{
    const uint8_t *sep;

    if (start >= end) {
        return false;
    }
    sep = memchr(start, '$', (size_t)(end - start));
    if (sep == NULL) {
        return false;
    }
    *field = start;
    *field_len = (size_t)(sep - start);
    *next = sep + 1;
    return true;
}

bool nb_password_verify(const nb_str_t *stored, const nb_str_t *plain)
{
    const uint8_t *p;
    const uint8_t *end;
    const uint8_t *iter_start;
    const uint8_t *salt_start;
    const uint8_t *hash_start;
    size_t iter_len;
    size_t salt_len;
    size_t hash_len;
    char iter_buf[24];
    uint32_t iterations;
    nb_str_t salt_b64;
    nb_str_t hash_b64;
    nb_str_t salt;
    nb_str_t hash;
    uint8_t dk[PBKDF2_DKLEN];
    uint8_t diff = 0;
    size_t i;

    if (stored == NULL || plain == NULL) {
        return false;
    }
    if (stored->len < sizeof(PBKDF2_PREFIX) - 1 ||
        memcmp(stored->data, PBKDF2_PREFIX, sizeof(PBKDF2_PREFIX) - 1) != 0) {
        return nb_str_equals_ct(stored, plain);
    }

    p = stored->data + sizeof(PBKDF2_PREFIX) - 1;
    end = stored->data + stored->len;
    if (!parse_field(p, end, &iter_start, &iter_len, &p) ||
        !parse_field(p, end, &salt_start, &salt_len, &p)) {
        return false;
    }
    hash_start = p;
    hash_len = (size_t)(end - p);
    if (iter_len == 0 || iter_len >= sizeof(iter_buf) || salt_len == 0 ||
        hash_len == 0) {
        return false;
    }
    memcpy(iter_buf, iter_start, iter_len);
    iter_buf[iter_len] = '\0';
    iterations = (uint32_t)strtoul(iter_buf, NULL, 10);
    if (iterations == 0 || iterations > 10000000U) {
        return false;
    }

    salt_b64.data = (uint8_t *)salt_start;
    salt_b64.len = salt_len;
    hash_b64.data = (uint8_t *)hash_start;
    hash_b64.len = hash_len;
    salt.data = NULL;
    salt.len = 0;
    hash.data = NULL;
    hash.len = 0;
    if (ngx_decode_base64(&salt, &salt_b64) != 0 ||
        ngx_decode_base64(&hash, &hash_b64) != 0) {
        nproxy_free(salt.data);
        nproxy_free(hash.data);
        return false;
    }
    if (hash.len != PBKDF2_DKLEN) {
        nproxy_free(salt.data);
        nproxy_free(hash.data);
        return false;
    }

    nb_pbkdf2_sha256(plain->data, plain->len, salt.data, salt.len,
                     iterations, dk, sizeof(dk));
    for (i = 0; i < sizeof(dk); ++i) {
        diff |= (uint8_t)(dk[i] ^ hash.data[i]);
    }
    nproxy_free(salt.data);
    nproxy_free(hash.data);
    return diff == 0;
}
