#include "n_proxy.h"

#include <string.h>

typedef struct {
    uint32_t state[4];
    uint64_t bits;
    uint8_t block[64];
    size_t used;
} md5_ctx_t;

static uint32_t md5_rotl(uint32_t value, uint32_t bits)
{
    return (value << bits) | (value >> (32U - bits));
}

static uint32_t md5_f(uint32_t x, uint32_t y, uint32_t z)
{
    return (x & y) | (~x & z);
}

static uint32_t md5_g(uint32_t x, uint32_t y, uint32_t z)
{
    return (x & z) | (y & ~z);
}

static uint32_t md5_h(uint32_t x, uint32_t y, uint32_t z)
{
    return x ^ y ^ z;
}

static uint32_t md5_i(uint32_t x, uint32_t y, uint32_t z)
{
    return y ^ (x | ~z);
}

static const uint32_t md5_k[64] = {
    0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU,
    0xf57c0fafU, 0x4787c62aU, 0xa8304613U, 0xfd469501U,
    0x698098d8U, 0x8b44f7afU, 0xffff5bb1U, 0x895cd7beU,
    0x6b901122U, 0xfd987193U, 0xa679438eU, 0x49b40821U,
    0xf61e2562U, 0xc040b340U, 0x265e5a51U, 0xe9b6c7aaU,
    0xd62f105dU, 0x02441453U, 0xd8a1e681U, 0xe7d3fbc8U,
    0x21e1cde6U, 0xc33707d6U, 0xf4d50d87U, 0x455a14edU,
    0xa9e3e905U, 0xfcefa3f8U, 0x676f02d9U, 0x8d2a4c8aU,
    0xfffa3942U, 0x8771f681U, 0x6d9d6122U, 0xfde5380cU,
    0xa4beea44U, 0x4bdecfa9U, 0xf6bb4b60U, 0xbebfbc70U,
    0x289b7ec6U, 0xeaa127faU, 0xd4ef3085U, 0x04881d05U,
    0xd9d4d039U, 0xe6db99e5U, 0x1fa27cf8U, 0xc4ac5665U,
    0xf4292244U, 0x432aff97U, 0xab9423a7U, 0xfc93a039U,
    0x655b59c3U, 0x8f0ccc92U, 0xffeff47dU, 0x85845dd1U,
    0x6fa87e4fU, 0xfe2ce6e0U, 0xa3014314U, 0x4e0811a1U,
    0xf7537e82U, 0xbd3af235U, 0x2ad7d2bbU, 0xeb86d391U
};

static const uint8_t md5_s[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};

static void md5_transform(md5_ctx_t *ctx, const uint8_t block[64])
{
    uint32_t m[16];
    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t i;

    for (i = 0; i < 16; ++i) {
        m[i] = (uint32_t)block[i * 4] |
               ((uint32_t)block[i * 4 + 1] << 8) |
               ((uint32_t)block[i * 4 + 2] << 16) |
               ((uint32_t)block[i * 4 + 3] << 24);
    }
    for (i = 0; i < 64; ++i) {
        uint32_t f;
        uint32_t g;

        if (i < 16) {
            f = md5_f(b, c, d);
            g = i;
        } else if (i < 32) {
            f = md5_g(b, c, d);
            g = (5 * i + 1) & 15U;
        } else if (i < 48) {
            f = md5_h(b, c, d);
            g = (3 * i + 5) & 15U;
        } else {
            f = md5_i(b, c, d);
            g = (7 * i) & 15U;
        }
        {
            uint32_t tmp = d;
            d = c;
            c = b;
            b = b + md5_rotl(a + f + md5_k[i] + m[g], md5_s[i]);
            a = tmp;
        }
    }
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
}

static void md5_update(md5_ctx_t *ctx, const uint8_t *data, size_t len)
{
    ctx->bits += (uint64_t)len * 8U;
    while (len != 0) {
        size_t take = 64U - ctx->used;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->block + ctx->used, data, take);
        ctx->used += take;
        data += take;
        len -= take;
        if (ctx->used == 64) {
            md5_transform(ctx, ctx->block);
            ctx->used = 0;
        }
    }
}

static void md5_final(md5_ctx_t *ctx, uint8_t digest[16])
{
    uint8_t pad[72];
    size_t pad_len;
    uint32_t i;

    pad_len = ctx->used < 56 ? 56U - ctx->used : 120U - ctx->used;
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    for (i = 0; i < 8; ++i) {
        pad[pad_len + i] = (uint8_t)(ctx->bits >> (i * 8));
    }
    md5_update(ctx, pad, pad_len + 8U);
    for (i = 0; i < 4; ++i) {
        digest[i * 4] = (uint8_t)ctx->state[i];
        digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 8);
        digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 16);
        digest[i * 4 + 3] = (uint8_t)(ctx->state[i] >> 24);
    }
}

void nb_md5(const uint8_t *data, size_t len, uint8_t digest[16])
{
    md5_ctx_t ctx;

    memset(&ctx, 0, sizeof(ctx));
    ctx.state[0] = 0x67452301U;
    ctx.state[1] = 0xefcdab89U;
    ctx.state[2] = 0x98badcfeU;
    ctx.state[3] = 0x10325476U;
    if (data != NULL && len != 0) {
        md5_update(&ctx, data, len);
    }
    md5_final(&ctx, digest);
}
