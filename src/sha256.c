#include "n_proxy.h"

#include <stdint.h>
#include <string.h>

typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t used;
} sha256_ctx;

static const uint32_t sha256_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x) (ROTR32(x, 2) ^ ROTR32(x, 13) ^ ROTR32(x, 22))
#define BSIG1(x) (ROTR32(x, 6) ^ ROTR32(x, 11) ^ ROTR32(x, 25))
#define SSIG0(x) (ROTR32(x, 7) ^ ROTR32(x, 18) ^ ((x) >> 3))
#define SSIG1(x) (ROTR32(x, 17) ^ ROTR32(x, 19) ^ ((x) >> 10))

static uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void sha256_init(sha256_ctx *c)
{
    c->h[0] = 0x6a09e667U;
    c->h[1] = 0xbb67ae85U;
    c->h[2] = 0x3c6ef372U;
    c->h[3] = 0xa54ff53aU;
    c->h[4] = 0x510e527fU;
    c->h[5] = 0x9b05688cU;
    c->h[6] = 0x1f83d9abU;
    c->h[7] = 0x5be0cd19U;
    c->len = 0;
    c->used = 0;
}

static void sha256_transform(sha256_ctx *c, const uint8_t *block)
{
    uint32_t w[64];
    uint32_t a, b, d, e, f, g, h;
    uint32_t cc;
    int i;

    for (i = 0; i < 16; ++i) {
        w[i] = load_be32(block + (size_t)i * 4);
    }
    for (i = 16; i < 64; ++i) {
        w[i] = SSIG1(w[i - 2]) + w[i - 7] + SSIG0(w[i - 15]) + w[i - 16];
    }
    a = c->h[0];
    b = c->h[1];
    cc = c->h[2];
    d = c->h[3];
    e = c->h[4];
    f = c->h[5];
    g = c->h[6];
    h = c->h[7];
    for (i = 0; i < 64; ++i) {
        uint32_t t1 = h + BSIG1(e) + CH(e, f, g) + sha256_k[i] + w[i];
        uint32_t t2 = BSIG0(a) + MAJ(a, b, cc);

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += h;
}

static void sha256_update(sha256_ctx *c, const void *data, size_t len)
{
    const uint8_t *p = data;

    c->len += len;
    while (len > 0) {
        size_t take = 64 - c->used;

        if (take > len) {
            take = len;
        }
        memcpy(c->buf + c->used, p, take);
        c->used += take;
        p += take;
        len -= take;
        if (c->used == 64) {
            sha256_transform(c, c->buf);
            c->used = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->len * 8U;
    uint8_t pad[72];
    size_t pad_len;
    int i;

    pad[0] = 0x80;
    memset(pad + 1, 0, sizeof(pad) - 1);
    pad_len = c->used < 56 ? 56 - c->used : 120 - c->used;
    sha256_update(c, pad, pad_len);
    for (i = 7; i >= 0; --i) {
        pad[7 - i] = (uint8_t)(bits >> (i * 8));
    }
    sha256_update(c, pad, 8);
    for (i = 0; i < 8; ++i) {
        store_be32(out + (size_t)i * 4, c->h[i]);
    }
}

void nb_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    sha256_ctx c;

    sha256_init(&c);
    sha256_update(&c, data, len);
    sha256_final(&c, out);
}

void nb_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len, uint8_t out[32])
{
    uint8_t k[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];
    sha256_ctx c;
    size_t i;

    memset(k, 0, sizeof(k));
    if (key_len > sizeof(k)) {
        nb_sha256(key, key_len, k);
    } else {
        memcpy(k, key, key_len);
    }
    for (i = 0; i < sizeof(k); ++i) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36U);
        opad[i] = (uint8_t)(k[i] ^ 0x5cU);
    }
    sha256_init(&c);
    sha256_update(&c, ipad, sizeof(ipad));
    sha256_update(&c, data, data_len);
    sha256_final(&c, inner);
    sha256_init(&c);
    sha256_update(&c, opad, sizeof(opad));
    sha256_update(&c, inner, sizeof(inner));
    sha256_final(&c, out);
}

void nb_pbkdf2_sha256(const uint8_t *pass, size_t pass_len,
                      const uint8_t *salt, size_t salt_len,
                      uint32_t iterations, uint8_t *out, size_t out_len)
{
    uint8_t *msg;
    uint32_t block = 1;
    size_t done = 0;

    if (iterations == 0) {
        iterations = 1;
    }
    msg = nproxy_calloc(1, salt_len + 4);
    if (msg == NULL) {
        return;
    }
    memcpy(msg, salt, salt_len);
    while (done < out_len) {
        uint8_t u[32];
        uint8_t t[32];
        uint32_t j;
        size_t take;

        msg[salt_len] = (uint8_t)(block >> 24);
        msg[salt_len + 1] = (uint8_t)(block >> 16);
        msg[salt_len + 2] = (uint8_t)(block >> 8);
        msg[salt_len + 3] = (uint8_t)block;
        nb_hmac_sha256(pass, pass_len, msg, salt_len + 4, u);
        memcpy(t, u, sizeof(t));
        for (j = 1; j < iterations; ++j) {
            size_t i;

            nb_hmac_sha256(pass, pass_len, u, sizeof(u), u);
            for (i = 0; i < sizeof(t); ++i) {
                t[i] ^= u[i];
            }
        }
        take = out_len - done < sizeof(t) ? out_len - done : sizeof(t);
        memcpy(out + done, t, take);
        done += take;
        ++block;
    }
    nproxy_free(msg);
}
