#include "n_proxy.h"

#include <string.h>

static size_t raw_avail(const buf_t *buf)
{
    return (size_t)(buf->last - buf->pos);
}

static bool raw_reserve(buf_t *buf, size_t extra)
{
    size_t used = (size_t)(buf->last - buf->start);
    size_t pos_off = (size_t)(buf->pos - buf->start);
    size_t cap = (size_t)(buf->end - buf->start);
    size_t need = used + extra;
    size_t next;
    uint8_t *data;

    if (need <= cap) {
        return true;
    }
    next = cap == 0 ? 64 : cap;
    while (next < need) {
        next <<= 1;
    }
    data = nproxy_calloc(1, next);
    if (data == NULL) {
        return false;
    }
    if (used != 0) {
        memcpy(data, buf->start, used);
    }
    nproxy_free(buf->start);
    buf->start = data;
    buf->end = data + next;
    buf->pos = data + pos_off;
    buf->last = data + used;
    return true;
}

static bool raw_put(buf_t *buf, const void *data, size_t len)
{
    if (!raw_reserve(buf, len)) {
        return false;
    }
    if (data != NULL && len != 0) {
        memcpy(buf->last, data, len);
    }
    buf->last += len;
    return true;
}

static bool raw_put_byte(buf_t *buf, uint8_t value)
{
    return raw_put(buf, &value, 1);
}

static bool raw_get(buf_t *buf, void *out, size_t len)
{
    if (raw_avail(buf) < len) {
        return false;
    }
    if (out != NULL && len != 0) {
        memcpy(out, buf->pos, len);
    }
    buf->pos += len;
    return true;
}

static bool raw_get_byte(buf_t *buf, uint8_t *value)
{
    return raw_get(buf, value, 1);
}

/*
 * Packed varint used by the vendor's raw binary JSON:
 *   first byte = marker | low n bits
 *   continuation bit at n-th position, then ordinary 7-bit groups.
 */
static bool raw_write_varint(buf_t *buf, uint8_t marker, uint32_t nbits,
                             uint64_t value)
{
    uint64_t limit = (uint64_t)1 << nbits;
    uint8_t first;

    if (value < limit) {
        return raw_put_byte(buf, (uint8_t)(marker | (uint8_t)value));
    }
    first = (uint8_t)(marker | (uint8_t)limit |
                      (uint8_t)(value & (limit - 1)));
    if (!raw_put_byte(buf, first)) {
        return false;
    }
    value >>= nbits;
    while (value != 0) {
        uint8_t chunk = (uint8_t)(value & 0x7fU);
        value >>= 7;
        if (value != 0) {
            chunk |= 0x80U;
        }
        if (!raw_put_byte(buf, chunk)) {
            return false;
        }
    }
    return true;
}

static bool raw_read_varint_after_first(buf_t *buf, uint8_t first,
                                        uint32_t nbits, uint64_t *value)
{
    uint64_t limit = (uint64_t)1 << nbits;
    uint64_t out = first & (limit - 1);
    uint32_t shift = nbits;
    uint8_t chunk;

    if ((first & limit) == 0) {
        *value = out;
        return true;
    }
    do {
        if (!raw_get_byte(buf, &chunk)) {
            return false;
        }
        out |= (uint64_t)(chunk & 0x7fU) << shift;
        shift += 7;
    } while ((chunk & 0x80U) != 0 && shift < 64);
    *value = out;
    return true;
}

/* Field key lengths use one base-8 digit per packed nibble. */
static bool raw_write_key_lengths(buf_t *buf, size_t count, size_t *lens)
{
    uint8_t packed = 0;
    bool high = true;
    size_t i;

    for (i = 0; i < count; ++i) {
        uint64_t value = lens[i];
        uint8_t nibble;

        do {
            nibble = (uint8_t)(value & 7U);
            value >>= 3;
            if (value != 0) {
                nibble |= 8U;
            }
            if (high) {
                packed = (uint8_t)(nibble << 4);
                high = false;
            } else {
                packed |= nibble;
                if (!raw_put_byte(buf, packed)) {
                    return false;
                }
                packed = 0;
                high = true;
            }
        } while (value != 0);
    }
    if (!high) {
        return raw_put_byte(buf, packed);
    }
    return true;
}

static bool raw_read_key_length(buf_t *buf, uint32_t *cur, int16_t *half_state,
                                uint32_t *len)
{
    uint32_t value = 0;
    uint32_t shift = 0;
    bool high = *half_state < 0;
    uint8_t byte;

    for (;;) {
        uint8_t nibble;

        if (high) {
            if (!raw_get_byte(buf, &byte)) {
                return false;
            }
            nibble = (uint8_t)(byte >> 4);
            *cur = byte;
            *half_state = 0;
        } else {
            nibble = (uint8_t)(*cur & 0x0fU);
            *half_state = -1;
        }
        value |= (uint32_t)(nibble & 7U) << shift;
        if ((nibble & 8U) == 0) {
            *len = value;
            return true;
        }
        shift += 3;
        if (shift > 60) {
            return false;
        }
        high = false;
    }
}

bool bjson_raw_write_object(buf_t *buf, size_t count)
{
    return raw_write_varint(buf, 0x80U, 3, count);
}

bool bjson_raw_write_object_by_array(buf_t *buf, size_t count,
                                     size_t *key_lens)
{
    if (buf == NULL || key_lens == NULL) {
        return false;
    }
    return bjson_raw_write_object(buf, count) &&
           raw_write_key_lengths(buf, count, key_lens);
}

bool bjson_raw_write_object_key(buf_t *buf, const char *key, size_t len)
{
    return buf != NULL && (len == 0 || key != NULL) && raw_put(buf, key, len);
}

bool bjson_raw_write_string(buf_t *buf, const char *val, size_t len)
{
    if (buf == NULL || (len != 0 && val == NULL)) {
        return false;
    }
    return raw_write_varint(buf, 0x40U, 3, len) && raw_put(buf, val, len);
}

bool bjson_raw_write_int(buf_t *buf, int64_t val)
{
    if (buf == NULL) {
        return false;
    }
    if (val >= 0 && val <= 31) {
        return raw_put_byte(buf, (uint8_t)(0x20 | val));
    }
    if (val < 0 && val >= -15) {
        return raw_put_byte(buf, (uint8_t)(0x10 | (uint8_t)(-val)));
    }
    if (val >= INT8_MIN && val <= INT8_MAX) {
        int8_t v = (int8_t)val;
        return raw_put_byte(buf, 0x03U) && raw_put(buf, &v, sizeof(v));
    }
    if (val >= INT16_MIN && val <= INT16_MAX) {
        int16_t v = (int16_t)val;
        return raw_put_byte(buf, 0x04U) && raw_put(buf, &v, sizeof(v));
    }
    if (val >= INT32_MIN && val <= INT32_MAX) {
        int32_t v = (int32_t)val;
        return raw_put_byte(buf, 0x05U) && raw_put(buf, &v, sizeof(v));
    }
    return raw_put_byte(buf, 0x06U) && raw_put(buf, &val, sizeof(val));
}

bool bjson_raw_write_uint(buf_t *buf, uint64_t val)
{
    if (val <= INT64_MAX) {
        return bjson_raw_write_int(buf, (int64_t)val);
    }
    return buf != NULL && raw_put_byte(buf, 0x09U) &&
           raw_put(buf, &val, sizeof(val));
}

bool bjson_raw_write_bool(buf_t *buf, bool val)
{
    return buf != NULL && raw_put_byte(buf, val ? 0x0aU : 0x0bU);
}

bool bjson_raw_write_null(buf_t *buf)
{
    return buf != NULL && raw_put_byte(buf, 0x0cU);
}

bool bjson_raw_read_object(buf_t *buf, bjson_raw_object_ctx_t *ctx)
{
    uint8_t first;
    uint64_t count;
    uint8_t *desc_start;
    uint8_t *desc_end;
    uint32_t i;
    buf_t scan;
    uint32_t scan_cur = 0;
    int16_t scan_half = -1;

    if (buf == NULL || ctx == NULL || !raw_get_byte(buf, &first)) {
        return false;
    }
    if ((first & 0xc0U) != 0x80U) {
        return false;
    }
    if (!raw_read_varint_after_first(buf, first, 3, &count)) {
        return false;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->len = (size_t)count;
    ctx->count = 0;
    ctx->half = -1;
    desc_start = buf->pos;
    scan.start = desc_start;
    scan.end = buf->last;
    scan.pos = desc_start;
    scan.last = buf->last;
    for (i = 0; i < (uint32_t)count; ++i) {
        uint32_t key_len;
        if (!raw_read_key_length(&scan, &scan_cur, &scan_half, &key_len)) {
            return false;
        }
        ctx->key_len += key_len;
    }
    desc_end = scan.pos;
    if (raw_avail(buf) < ctx->key_len) {
        return false;
    }
    buf->pos = desc_end;
    ctx->key_len_buf.start = desc_start;
    ctx->key_len_buf.end = desc_end;
    ctx->key_len_buf.pos = desc_start;
    ctx->key_len_buf.last = desc_end;
    return true;
}

bool bjson_raw_read_object_key(buf_t *buf, bjson_raw_object_ctx_t *ctx,
                               bjson_str_t *val, bool copy)
{
    uint32_t len;

    if (buf == NULL || ctx == NULL || val == NULL || ctx->count >= ctx->len) {
        return false;
    }
    if (!raw_read_key_length(&ctx->key_len_buf, &ctx->c, &ctx->half, &len)) {
        return false;
    }
    if (raw_avail(buf) < len) {
        return false;
    }
    val->len = len;
    if (copy) {
        val->data = nproxy_calloc(1, len + 1U);
        if (val->data == NULL) {
            return false;
        }
        memcpy(val->data, buf->pos, len);
    } else {
        val->data = (char *)buf->pos;
    }
    buf->pos += len;
    ++ctx->count;
    return true;
}

bool bjson_raw_read_string(buf_t *buf, bjson_str_t *val, bool copy)
{
    uint8_t first;
    uint64_t len;

    if (buf == NULL || val == NULL || !raw_get_byte(buf, &first)) {
        return false;
    }
    if ((first & 0xc0U) != 0x40U) {
        return false;
    }
    if (!raw_read_varint_after_first(buf, first, 3, &len)) {
        return false;
    }
    if (raw_avail(buf) < len) {
        return false;
    }
    val->len = (size_t)len;
    if (copy) {
        val->data = nproxy_calloc(1, (size_t)len + 1U);
        if (val->data == NULL) {
            return false;
        }
        memcpy(val->data, buf->pos, (size_t)len);
    } else {
        val->data = (char *)buf->pos;
    }
    buf->pos += len;
    return true;
}

bool bjson_raw_read_int(buf_t *buf, int64_t *val)
{
    uint8_t marker;

    if (buf == NULL || val == NULL || !raw_get_byte(buf, &marker)) {
        return false;
    }
    if ((marker & 0xc0U) != 0) {
        buf->pos--;
        return false;
    }
    switch (marker >> 4) {
    case 1:
        *val = -(int64_t)(marker & 0x0fU);
        return true;
    case 2:
    case 3:
        *val = (int64_t)(marker & 0x1fU);
        return true;
    default:
        break;
    }
    switch (marker & 0x0fU) {
    case 3: {
        int8_t v;
        if (!raw_get(buf, &v, sizeof(v))) {
            return false;
        }
        *val = v;
        return true;
    }
    case 4: {
        int16_t v;
        if (!raw_get(buf, &v, sizeof(v))) {
            return false;
        }
        *val = v;
        return true;
    }
    case 5: {
        int32_t v;
        if (!raw_get(buf, &v, sizeof(v))) {
            return false;
        }
        *val = v;
        return true;
    }
    case 6:
        return raw_get(buf, val, sizeof(*val));
    case 7: {
        float v;
        if (!raw_get(buf, &v, sizeof(v))) {
            return false;
        }
        *val = (int64_t)v;
        return true;
    }
    case 8: {
        double v;
        if (!raw_get(buf, &v, sizeof(v))) {
            return false;
        }
        *val = (int64_t)v;
        return true;
    }
    case 9: {
        uint64_t v;
        if (!raw_get(buf, &v, sizeof(v))) {
            return false;
        }
        *val = (int64_t)v;
        return true;
    }
    default:
        break;
    }
    switch (marker) {
    case 0x0a:
        *val = 1;
        return true;
    case 0x0b:
        *val = 0;
        return true;
    case 0x0c:
        *val = 0;
        return true;
    default:
        return false;
    }
}

bool bjson_raw_read_uint(buf_t *buf, uint64_t *val)
{
    int64_t signed_val;

    if (val == NULL || !bjson_raw_read_int(buf, &signed_val)) {
        return false;
    }
    *val = (uint64_t)signed_val;
    return true;
}

bool bjson_raw_read_bool(buf_t *buf, bool *val)
{
    int64_t int_val;

    if (val == NULL || !bjson_raw_read_int(buf, &int_val)) {
        return false;
    }
    *val = int_val != 0;
    return true;
}

static bool raw_skip_value(buf_t *buf, int depth);

static bool raw_skip_object_body(buf_t *buf, int depth)
{
    bjson_raw_object_ctx_t ctx;
    uint32_t i;

    if (!bjson_raw_read_object(buf, &ctx)) {
        return false;
    }
    for (i = 0; i < (uint32_t)ctx.len; ++i) {
        bjson_str_t key;
        if (!bjson_raw_read_object_key(buf, &ctx, &key, false) ||
            !raw_skip_value(buf, depth + 1)) {
            return false;
        }
    }
    return true;
}

static bool raw_skip_value(buf_t *buf, int depth)
{
    uint8_t first;
    uint64_t len;
    uint64_t i;

    if (depth > 32 || !raw_get_byte(buf, &first)) {
        return false;
    }
    switch (first & 0xc0U) {
    case 0x40U:
        if (!raw_read_varint_after_first(buf, first, 3, &len) ||
            raw_avail(buf) < len) {
            return false;
        }
        buf->pos += len;
        return true;
    case 0x80U:
        buf->pos--;
        return raw_skip_object_body(buf, depth);
    case 0xc0U:
        if (!raw_read_varint_after_first(buf, first, 3, &len)) {
            return false;
        }
        for (i = 0; i < len; ++i) {
            if (!raw_skip_value(buf, depth + 1)) {
                return false;
            }
        }
        return true;
    default:
        break;
    }
    buf->pos--;
    {
        int64_t ignored;
        return bjson_raw_read_int(buf, &ignored);
    }
}

bool bjson_raw_read_skip(buf_t *buf)
{
    return raw_skip_value(buf, 0);
}
