#include "n_proxy.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    BJSON_NULL,
    BJSON_BOOL,
    BJSON_NUMBER,
    BJSON_STRING,
    BJSON_ARRAY,
    BJSON_OBJECT
} bjson_kind_t;

struct bjson_val_s {
    bjson_kind_t kind;
    union {
        bool boolean;
        double number;
        char *string;
        struct {
            bjson_val_t **items;
            size_t count;
        } array;
        struct {
            char **keys;
            bjson_val_t **values;
            size_t count;
        } object;
    } u;
};

typedef struct {
    const char *p;
} json_parser_t;

static void json_skip(json_parser_t *p)
{
    while (*p->p != '\0' && isspace((unsigned char)*p->p)) {
        ++p->p;
    }
}

static bjson_val_t *json_new(bjson_kind_t kind)
{
    bjson_val_t *v = nproxy_calloc(1, sizeof(*v));
    if (v != NULL) {
        v->kind = kind;
    }
    return v;
}

static char *json_parse_string_raw(json_parser_t *p)
{
    size_t cap = 32;
    size_t len = 0;
    char *out;

    if (*p->p != '"') {
        return NULL;
    }
    ++p->p;
    out = nproxy_calloc(1, cap);
    if (out == NULL) {
        return NULL;
    }
    while (*p->p != '\0' && *p->p != '"') {
        char c = *p->p++;
        if (c == '\\') {
            c = *p->p++;
            switch (c) {
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'u': {
                char hex[5];
                long code;
                if (strlen(p->p) < 4) {
                    nproxy_free(out);
                    return NULL;
                }
                memcpy(hex, p->p, 4);
                hex[4] = '\0';
                p->p += 4;
                code = strtol(hex, NULL, 16);
                if (code < 0x80) {
                    c = (char)code;
                } else if (code < 0x800) {
                    if (len + 2 >= cap) {
                        cap *= 2;
                        out = realloc(out, cap);
                        if (out == NULL) {
                            return NULL;
                        }
                    }
                    out[len++] = (char)(0xc0 | (code >> 6));
                    c = (char)(0x80 | (code & 0x3f));
                } else {
                    if (len + 3 >= cap) {
                        cap *= 2;
                        out = realloc(out, cap);
                        if (out == NULL) {
                            return NULL;
                        }
                    }
                    out[len++] = (char)(0xe0 | (code >> 12));
                    out[len++] = (char)(0x80 | ((code >> 6) & 0x3f));
                    c = (char)(0x80 | (code & 0x3f));
                }
                break;
            }
            default:
                break;
            }
        }
        if (len + 1 >= cap) {
            char *new_out;
            cap *= 2;
            new_out = realloc(out, cap);
            if (new_out == NULL) {
                nproxy_free(out);
                return NULL;
            }
            out = new_out;
        }
        out[len++] = c;
    }
    if (*p->p != '"') {
        nproxy_free(out);
        return NULL;
    }
    ++p->p;
    out[len] = '\0';
    return out;
}

static bjson_val_t *json_parse_value(json_parser_t *p);

static bjson_val_t *json_parse_object(json_parser_t *p)
{
    bjson_val_t *v = json_new(BJSON_OBJECT);
    size_t cap = 0;

    if (v == NULL || *p->p != '{') {
        nproxy_free(v);
        return NULL;
    }
    ++p->p;
    json_skip(p);
    if (*p->p == '}') {
        ++p->p;
        return v;
    }
    for (;;) {
        char *key;
        bjson_val_t *value;
        json_skip(p);
        key = json_parse_string_raw(p);
        if (key == NULL) {
            goto fail;
        }
        json_skip(p);
        if (*p->p != ':') {
            nproxy_free(key);
            goto fail;
        }
        ++p->p;
        value = json_parse_value(p);
        if (value == NULL) {
            nproxy_free(key);
            goto fail;
        }
        if (v->u.object.count == cap) {
            size_t next = cap == 0 ? 4 : cap * 2;
            char **keys = realloc(v->u.object.keys, next * sizeof(*keys));
            bjson_val_t **vals =
                realloc(v->u.object.values, next * sizeof(*vals));
            if (keys == NULL || vals == NULL) {
                nproxy_free(key);
                goto fail;
            }
            v->u.object.keys = keys;
            v->u.object.values = vals;
            cap = next;
        }
        v->u.object.keys[v->u.object.count] = key;
        v->u.object.values[v->u.object.count] = value;
        ++v->u.object.count;
        json_skip(p);
        if (*p->p == ',') {
            ++p->p;
            continue;
        }
        if (*p->p == '}') {
            ++p->p;
            return v;
        }
        goto fail;
    }
fail:
    bjson_free(v);
    return NULL;
}

static bjson_val_t *json_parse_array(json_parser_t *p)
{
    bjson_val_t *v = json_new(BJSON_ARRAY);
    size_t cap = 0;

    if (v == NULL || *p->p != '[') {
        nproxy_free(v);
        return NULL;
    }
    ++p->p;
    json_skip(p);
    if (*p->p == ']') {
        ++p->p;
        return v;
    }
    for (;;) {
        bjson_val_t *item = json_parse_value(p);
        if (item == NULL) {
            goto fail;
        }
        if (v->u.array.count == cap) {
            size_t next = cap == 0 ? 4 : cap * 2;
            bjson_val_t **items =
                realloc(v->u.array.items, next * sizeof(*items));
            if (items == NULL) {
                bjson_free(item);
                goto fail;
            }
            v->u.array.items = items;
            cap = next;
        }
        v->u.array.items[v->u.array.count++] = item;
        json_skip(p);
        if (*p->p == ',') {
            ++p->p;
            continue;
        }
        if (*p->p == ']') {
            ++p->p;
            return v;
        }
        goto fail;
    }
fail:
    bjson_free(v);
    return NULL;
}

static bjson_val_t *json_parse_value(json_parser_t *p)
{
    json_skip(p);
    if (*p->p == '{') {
        return json_parse_object(p);
    }
    if (*p->p == '[') {
        return json_parse_array(p);
    }
    if (*p->p == '"') {
        bjson_val_t *v = json_new(BJSON_STRING);
        if (v == NULL) {
            return NULL;
        }
        v->u.string = json_parse_string_raw(p);
        if (v->u.string == NULL) {
            nproxy_free(v);
            return NULL;
        }
        return v;
    }
    if (strncmp(p->p, "true", 4) == 0) {
        bjson_val_t *v = json_new(BJSON_BOOL);
        if (v != NULL) {
            v->u.boolean = true;
        }
        p->p += 4;
        return v;
    }
    if (strncmp(p->p, "false", 5) == 0) {
        bjson_val_t *v = json_new(BJSON_BOOL);
        if (v != NULL) {
            v->u.boolean = false;
        }
        p->p += 5;
        return v;
    }
    if (strncmp(p->p, "null", 4) == 0) {
        p->p += 4;
        return json_new(BJSON_NULL);
    }
    {
        char *end = NULL;
        double number = strtod(p->p, &end);
        if (end != NULL && end != p->p) {
            bjson_val_t *v = json_new(BJSON_NUMBER);
            if (v != NULL) {
                v->u.number = number;
            }
            p->p = end;
            return v;
        }
    }
    return NULL;
}

bjson_val_t *bjson_decode_from_str(const char *str)
{
    json_parser_t p;

    if (str == NULL) {
        return NULL;
    }
    p.p = str;
    return json_parse_value(&p);
}

void bjson_free(bjson_val_t *val)
{
    size_t i;

    if (val == NULL) {
        return;
    }
    switch (val->kind) {
    case BJSON_STRING:
        nproxy_free(val->u.string);
        break;
    case BJSON_ARRAY:
        for (i = 0; i < val->u.array.count; ++i) {
            bjson_free(val->u.array.items[i]);
        }
        nproxy_free(val->u.array.items);
        break;
    case BJSON_OBJECT:
        for (i = 0; i < val->u.object.count; ++i) {
            nproxy_free(val->u.object.keys[i]);
            bjson_free(val->u.object.values[i]);
        }
        nproxy_free(val->u.object.keys);
        nproxy_free(val->u.object.values);
        break;
    default:
        break;
    }
    nproxy_free(val);
}

uint32_t bjson_array_len(bjson_val_t *val)
{
    return val != NULL && val->kind == BJSON_ARRAY
               ? (uint32_t)val->u.array.count
               : 0;
}

bool bjson_array_get_string(bjson_val_t *val, uint32_t index,
                            char **out, size_t *len)
{
    bjson_val_t *item = bjson_array_get(val, index);
    if (item == NULL || item->kind != BJSON_STRING) {
        return false;
    }
    if (out != NULL) {
        *out = item->u.string;
    }
    if (len != NULL) {
        *len = strlen(item->u.string);
    }
    return true;
}

bjson_val_t *bjson_array_get(bjson_val_t *val, uint32_t index)
{
    if (val == NULL || val->kind != BJSON_ARRAY || index >= val->u.array.count) {
        return NULL;
    }
    return val->u.array.items[index];
}

bjson_val_t *bjson_object_get(bjson_val_t *val, const char *key)
{
    size_t i;
    if (val == NULL || val->kind != BJSON_OBJECT || key == NULL) {
        return NULL;
    }
    for (i = 0; i < val->u.object.count; ++i) {
        if (strcmp(val->u.object.keys[i], key) == 0) {
            return val->u.object.values[i];
        }
    }
    return NULL;
}

int64_t bjson_get_int(bjson_val_t *val)
{
    return val != NULL && val->kind == BJSON_NUMBER
               ? (int64_t)val->u.number
               : (val != NULL && val->kind == BJSON_BOOL ? val->u.boolean : 0);
}

uint64_t bjson_get_uint(bjson_val_t *val)
{
    return (uint64_t)bjson_get_int(val);
}

bool bjson_get_bool(bjson_val_t *val)
{
    return val != NULL && ((val->kind == BJSON_BOOL && val->u.boolean) ||
                           (val->kind == BJSON_NUMBER && val->u.number != 0));
}

char *bjson_get_string(bjson_val_t *val)
{
    return val != NULL && val->kind == BJSON_STRING ? val->u.string : NULL;
}

size_t bjson_get_string_len(bjson_val_t *val)
{
    return val != NULL && val->kind == BJSON_STRING
               ? strlen(val->u.string)
               : 0;
}

uint32_t bjson_object_len(bjson_val_t *val)
{
    return val != NULL && val->kind == BJSON_OBJECT
               ? (uint32_t)val->u.object.count
               : 0;
}
