#include "n_proxy.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Minimal content-keyed dict used only by this unit test.  Integer keys are
 * represented as small non-null pointers, exactly like the reconstructed
 * match.c expects.
 */
typedef struct test_dict_node {
    uint64_t ikey;
    const nb_str_t *skey;
    void *value;
    struct test_dict_node *next;
} test_dict_node;

struct dict {
    int kind; /* 0 unknown, 1 integer, 2 string */
    size_t count;
    test_dict_node *head;
};

static bool key_is_integer(const void *key)
{
    return (uintptr_t)key < (1ULL << 40);
}

dict *dictCreate(void)
{
    return calloc(1, sizeof(dict));
}

static bool node_key_equals(const dict *d, const test_dict_node *node,
                            const void *key)
{
    if (d->kind == 1) {
        return node->ikey == (uint64_t)(uintptr_t)key;
    }
    return ngx_str_equals(node->skey, (const nb_str_t *)key);
}

int dictAdd(dict *d, void *key, void *value)
{
    test_dict_node *node;

    if (d->kind == 0) {
        d->kind = key_is_integer(key) ? 1 : 2;
    }
    for (node = d->head; node != NULL; node = node->next) {
        if (node_key_equals(d, node, key)) {
            return 1;
        }
    }
    node = calloc(1, sizeof(*node));
    if (node == NULL) {
        return 1;
    }
    if (d->kind == 1) {
        node->ikey = (uint64_t)(uintptr_t)key;
    } else {
        node->skey = (const nb_str_t *)key;
    }
    node->value = value;
    node->next = d->head;
    d->head = node;
    ++d->count;
    return 0;
}

void *dictFind(dict *d, const void *key)
{
    test_dict_node *node;

    for (node = d->head; node != NULL; node = node->next) {
        if (node_key_equals(d, node, key)) {
            return node;
        }
    }
    return NULL;
}

void *dictFetchValue(dict *d, const void *key)
{
    test_dict_node *node = dictFind(d, key);

    return node != NULL ? node->value : NULL;
}

int dictDelete(dict *d, const void *key)
{
    test_dict_node **link = &d->head;

    while (*link != NULL) {
        if (node_key_equals(d, *link, key)) {
            test_dict_node *node = *link;
            *link = node->next;
            free(node);
            --d->count;
            return 0;
        }
        link = &(*link)->next;
    }
    return 1;
}

int dictEmpty(dict *d, void *privdata)
{
    test_dict_node *node = d->head;

    (void)privdata;
    while (node != NULL) {
        test_dict_node *next = node->next;
        free(node);
        node = next;
    }
    d->head = NULL;
    d->count = 0;
    return 0;
}

size_t dictSize(dict *d)
{
    return d->count;
}

void dictRelease(dict *d)
{
    if (d == NULL) {
        return;
    }
    dictEmpty(d, NULL);
    free(d);
}

void *nproxy_calloc(size_t n, size_t size)
{
    return calloc(n, size);
}

void nproxy_free(void *ptr)
{
    free(ptr);
}

bool ngx_str_init(nb_str_t *dst, const void *data, size_t len)
{
    dst->data = malloc(len + 1);
    if (dst->data == NULL) {
        return false;
    }
    memcpy(dst->data, data, len);
    dst->data[len] = 0;
    dst->len = len;
    return true;
}

bool ngx_str_copy(nb_str_t *dst, const nb_str_t *src)
{
    return ngx_str_init(dst, src->data, src->len);
}

bool ngx_str_equals(const nb_str_t *lhs, const nb_str_t *rhs)
{
    return lhs->len == rhs->len &&
           memcmp(lhs->data, rhs->data, lhs->len) == 0;
}

uint64_t dictGenHashFunction(const void *key, size_t len)
{
    const uint8_t *p = key;
    uint64_t h = 1469598103934665603ULL;
    size_t i;

    for (i = 0; i < len; ++i) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t dictGenCaseHashFunction(const void *key, size_t len)
{
    return dictGenHashFunction(key, len);
}

bool ngx_str_equals_nocase(const nb_str_t *lhs, const nb_str_t *rhs)
{
    size_t i;

    if (lhs->len != rhs->len) {
        return false;
    }
    for (i = 0; i < lhs->len; ++i) {
        int a = lhs->data[i];
        int b = rhs->data[i];
        if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
        if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
        if (a != b) return false;
    }
    return true;
}

#if defined(_WIN32)
uint32_t htonl(uint32_t v)
{
    return ((v & 0x000000ffu) << 24) |
           ((v & 0x0000ff00u) << 8) |
           ((v & 0x00ff0000u) >> 8) |
           ((v & 0xff000000u) >> 24);
}

int inet_pton(int af, const char *src, void *dst)
{
    unsigned int a, b, c, d;

    if (af != 2 || sscanf(src, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
        return 0;
    }
    {
        uint8_t bytes[4] = {(uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d};
        memcpy(dst, bytes, sizeof(bytes));
    }
    return 1;
}
#endif

static bool match_host(nb_target_ruleset_t *cache, const char *host)
{
    nb_target_t target = {0};

    target.target_host.len = strlen(host);
    target.target_host.data = (uint8_t *)host;
    return nb_target_match_in_cache(cache, &target);
}

int main(void)
{
    const char *path = "tests/test_match_rules.txt";
    FILE *file = fopen(path, "w");
    nb_target_ruleset_t cache;
    nb_target_t target = {0};

    assert(file != NULL);
    fputs("#10.0.0.0/8\n", file);
    fputs("1.2.3.4/32\n", file);
    fputs(":8000 - 8002\n", file);
    fputs("example.com\n", file);
    fputs(".wild.test\n", file);
    fclose(file);

    memset(&cache, 0, sizeof(cache));
    assert(nb_target_match_fill_cache_by_file(&cache, path));

    assert(match_host(&cache, "example.com"));
    assert(!match_host(&cache, "sub.example.com"));
    assert(match_host(&cache, "anything.wild.test"));
    assert(match_host(&cache, "wild.test"));
    assert(!match_host(&cache, "other.test"));

    target.target_host.len = 7;
    target.target_host.data = (uint8_t *)"no-slug";
    target.target_port = 8001;
    assert(nb_target_match_in_cache(&cache, &target));
    target.target_port = 9000;
    assert(!nb_target_match_in_cache(&cache, &target));

    memset(&target, 0, sizeof(target));
    target.target_ip = 0x0302010au; /* 10.1.2.3, network order */
    assert(nb_target_match_in_cache(&cache, &target));
    target.target_ip = 0x04030201u; /* 1.2.3.4, network order */
    assert(nb_target_match_in_cache(&cache, &target));
    target.target_ip = 0x0101a8c0u; /* 192.168.1.1, network order */
    assert(!nb_target_match_in_cache(&cache, &target));

    nb_target_match_member_empty(&cache);
    remove(path);

    {
        const char *nat_path = "tests/test_match_nat.txt";
        nb_nat_ruleset_t nat;
        FILE *nat_file = fopen(nat_path, "w");

        assert(nat_file != NULL);
        fputs("10.9.8.7:192.168.5.6\n", nat_file);
        fclose(nat_file);

        memset(&nat, 0, sizeof(nat));
        nat.is_init = true;
        assert(nb_nat_match_fill_cache_by_file(&nat, nat_path));
        assert(nb_nat_match_in_cache(&nat, 0x0708090au) == 0x0605a8c0u);
        assert(nb_nat_match_in_cache(&nat, 0x0708090bu) == 0);
        dictRelease(nat.nat_cache);
        remove(nat_path);
    }
    return 0;
}

uint32_t bjson_array_len(bjson_val_t *val)
{
    (void)val;
    return 0;
}

bool bjson_array_get_string(bjson_val_t *val, uint32_t index,
                            char **out, size_t *len)
{
    (void)val;
    (void)index;
    (void)out;
    (void)len;
    return false;
}
