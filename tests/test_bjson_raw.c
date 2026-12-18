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

bool buf_alloc(buf_t *buf, size_t size)
{
    uint8_t *data = calloc(1, size);
    if (data == NULL) {
        return false;
    }
    buf->start = data;
    buf->end = data + size;
    buf->pos = data;
    buf->last = data;
    return true;
}

int main(void)
{
    buf_t buf = {0};
    bjson_raw_object_ctx_t ctx;
    bjson_str_t key;
    int64_t int_value;
    bjson_str_t str_value;
    uint8_t digest[16];
    static const uint8_t md5_abc[16] = {
        0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
        0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72
    };
    size_t key_lens[] = {1, 1, 2, 2};
    const char *keys[] = {"a", "s", "pa", "ro"};
    int i;

    if (!buf_alloc(&buf, 128)) {
        return 1;
    }
    if (!bjson_raw_write_object_by_array(&buf, 4, key_lens)) {
        return 2;
    }
    if (!bjson_raw_write_object_key(&buf, "a", 1) ||
        !bjson_raw_write_int(&buf, 2) ||
        !bjson_raw_write_object_key(&buf, "s", 1) ||
        !bjson_raw_write_int(&buf, 0x1234567) ||
        !bjson_raw_write_object_key(&buf, "pa", 2) ||
        !bjson_raw_write_int(&buf, 0x0a000001) ||
        !bjson_raw_write_object_key(&buf, "ro", 2) ||
        !bjson_raw_write_string(&buf, "hello", 5)) {
        return 4;
    }

    buf.pos = buf.start;
    if (!bjson_raw_read_object(&buf, &ctx) || ctx.len != 4) {
        fprintf(stderr, "read_object failed len=%lu pos=%ld\n",
                (unsigned long)ctx.len, (long)(buf.pos - buf.start));
        return 5;
    }
    for (i = 0; i < 4; ++i) {
        if (!bjson_raw_read_object_key(&buf, &ctx, &key, false) ||
            key.len != strlen(keys[i]) ||
            memcmp(key.data, keys[i], key.len) != 0) {
            fprintf(stderr, "key %d failed len=%lu got=%.*s pos=%ld\n", i,
                    (unsigned long)key.len, (int)key.len, key.data,
                    (long)(buf.pos - buf.start));
            return 6;
        }
        if (i < 3) {
            if (!bjson_raw_read_int(&buf, &int_value)) {
                return 7;
            }
            if (i == 0 && int_value != 2) {
                return 8;
            }
            if (i == 1 && int_value != 0x1234567) {
                return 9;
            }
            if (i == 2 && int_value != 0x0a000001) {
                return 10;
            }
        } else {
            if (!bjson_raw_read_string(&buf, &str_value, false) ||
                str_value.len != 5 ||
                memcmp(str_value.data, "hello", 5) != 0) {
                return 11;
            }
        }
    }

    nb_md5((const uint8_t *)"abc", 3, digest);
    if (memcmp(digest, md5_abc, sizeof(digest)) != 0) {
        return 12;
    }
    puts("bjson_raw/md5 ok");
    return 0;
}
