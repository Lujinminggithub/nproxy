#include "n_proxy.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/*
 * Source map:
 *   nb_target_match_in_cache             0x44edd0  src/x_target_match.c:844
 *   nb_target_match_member_empty         0x44ef80  src/x_target_match.c:1052
 *   nb_target_match_check                0x4517a0  src/x_target_match.c:969
 *   nb_nat_match_in_cache                0x440810  src/x_nat_match.c:93
 *   nb_nat_match_check                   0x440850  src/x_nat_match.c:101
 *
 * This file now also contains the rule-file parser (port ranges, IPv4 CIDR and
 * domain suffix nodes) reconstructed from x_target_match.c:113-825.
 */

static dict *target_trailing_nodes(nb_target_ruleset_t *cache)
{
    return cache->domain_node_pool;
}

bool nb_target_match_in_cache(nb_target_ruleset_t *cache, nb_target_t *match)
{
    nb_target_ip_rule_t *rule;
    dict *nodes;
    size_t i;

    if (cache == NULL || match == NULL) {
        return false;
    }

    if (match->target_port != 0 &&
        cache->port_pool != NULL &&
        dictFind(cache->port_pool,
                 (void *)(uintptr_t)match->target_port) != NULL) {
        return true;
    }

    if (match->target_ip != 0) {
        for (rule = cache->ip_rule_list; rule != NULL; rule = rule->next) {
            uint32_t network = match->target_ip & rule->mask;

            if (network == 0) {
                if (rule->any) {
                    return true;
                }
                continue;
            }
            if (rule->ip_pool != NULL &&
                dictFind(rule->ip_pool, (void *)(uintptr_t)network) != NULL) {
                return true;
            }
        }
    }

    if (match->target_host.len == 0 || match->target_host.data == NULL) {
        return false;
    }

    nodes = target_trailing_nodes(cache);
    if (nodes == NULL) {
        return false;
    }

    /*
     * Walk the host from right to left.  label_len counts characters since
     * the previous (more rightward) dot, so every lookup key is exactly one
     * label.  For a.b.example the traversal looks up "example", then "b",
     * and finally "a" inside the corresponding child dictionaries.
     */
    {
        uint32_t label_len = 0;

        for (i = match->target_host.len; i > 0; --i) {
            size_t dot = i - 1;
            nb_target_domain_node_t *node;
            nb_str_t label;

            if (match->target_host.data[dot] != '.') {
                ++label_len;
                continue;
            }

            label.len = label_len;
            label.data = match->target_host.data + dot + 1;
            node = dictFetchValue(nodes, &label);
            if (node == NULL) {
                return false;
            }
            if (node->any) {
                return true;
            }
            nodes = node->domain_node_pool;
            if (nodes == NULL) {
                return false;
            }
            label_len = 0;
        }

        if (label_len == 0) {
            return false;
        }

        {
            nb_str_t first_label = {label_len, match->target_host.data};
            nb_target_domain_node_t *node =
                dictFetchValue(nodes, &first_label);

            if (node == NULL) {
                return false;
            }
            if (node->any || node->leaf) {
                return true;
            }
            if (node->domain_node_pool != NULL &&
                dictSize(node->domain_node_pool) == 0) {
                return true;
            }
        }
    }

    return false;
}

void nb_target_match_member_empty(nb_target_ruleset_t *cache)
{
    nb_target_ip_rule_t *current;

    if (cache == NULL) {
        return;
    }

    if (cache->file_cache != NULL) {
        dictEmpty(cache->file_cache, NULL);
    }
    if (cache->domain_node_pool != NULL) {
        dictEmpty(cache->domain_node_pool, NULL);
    }
    if (cache->port_pool != NULL) {
        dictEmpty(cache->port_pool, NULL);
    }

    current = cache->ip_rule_list;
    while (current != NULL) {
        nb_target_ip_rule_t *next = current->next;

        if (current->ip_pool != NULL) {
            dictRelease(current->ip_pool);
        }
        nproxy_free(current);
        current = next;
    }
    cache->ip_rule_list = NULL;
}

static bool name_has_prefix(const nb_target_ruleset_t *cache, const char *name)
{
    if (cache->prefix_len > sizeof(cache->prefix)) {
        return false;
    }
    return cache->prefix_len == 0 ||
           strncmp(name, cache->prefix, cache->prefix_len) == 0;
}

static bool nb_join_path(char *dst, size_t dst_size,
                      const char *directory, const char *name)
{
    int written = snprintf(dst, dst_size, "%s/%s", directory, name);

    return written >= 0 && (size_t)written < dst_size;
}

static bool refresh_target_file(nb_target_ruleset_t *cache)
{
    if (cache->file_cache == NULL) {
        return false;
    }
    nb_target_match_member_empty(cache);
    return nb_target_match_fill_cache_by_file(cache, cache->filename);
}

static bool target_dir_has_changes(nb_target_ruleset_t *cache,
                                   size_t *matching_files)
{
    DIR *dir = opendir(cache->filename);
    struct dirent *entry;
    size_t count = 0;
    bool changed = false;

    *matching_files = 0;
    if (dir == NULL) {
        return true;
    }

    while ((entry = readdir(dir)) != NULL) {
        char path[512];
        struct stat st;
        struct {
            char filename[512];
            uint64_t modified_time;
        } *cached;

        if (!name_has_prefix(cache, entry->d_name)) {
            continue;
        }
        ++count;

        if (!nb_join_path(path, sizeof(path), cache->filename, entry->d_name)) {
            changed = true;
            continue;
        }
        cached = cache->file_cache != NULL
                     ? dictFetchValue(cache->file_cache, path)
                     : NULL;
        if (cached == NULL || stat(path, &st) != 0 ||
            cached->modified_time != (uint64_t)st.st_mtime) {
            changed = true;
        }
    }
    closedir(dir);

    *matching_files = count;
    if (cache->file_cache == NULL ||
        count != dictSize(cache->file_cache)) {
        changed = true;
    }
    return changed;
}

static bool refresh_target_dir(nb_target_ruleset_t *cache)
{
    DIR *dir;
    struct dirent *entry;
    bool ok = true;

    if (cache->file_cache == NULL) {
        return false;
    }
    nb_target_match_member_empty(cache);
    dir = opendir(cache->filename);
    if (dir == NULL) {
        return false;
    }

    while ((entry = readdir(dir)) != NULL) {
        char path[512];
        struct stat st;
        struct {
            char filename[512];
            uint64_t modified_time;
        } *cached;

        if (!name_has_prefix(cache, entry->d_name)) {
            continue;
        }
        if (!nb_join_path(path, sizeof(path), cache->filename, entry->d_name)) {
            ok = false;
            break;
        }

        if (!nb_target_match_fill_cache_by_file(cache, path) ||
            stat(path, &st) != 0) {
            ok = false;
            break;
        }

        cached = nproxy_calloc(1, sizeof(*cached));
        if (cached == NULL) {
            ok = false;
            break;
        }
        snprintf(cached->filename, sizeof(cached->filename), "%s", path);
        cached->modified_time = (uint64_t)st.st_mtime;
        if (dictAdd(cache->file_cache, cached->filename, cached) != 0) {
            nproxy_free(cached);
            ok = false;
            break;
        }
    }
    closedir(dir);

    if (!ok) {
        nb_target_match_member_empty(cache);
    }
    return ok;
}

void nb_target_match_check(nb_target_ruleset_t *cache, uint64_t now_ms)
{
    struct stat st;
    size_t matching_files;

    if (cache == NULL || !cache->need_check) {
        return;
    }
    if (cache->last_check_time + N_PROXY_RULESET_CHECK_INTERVAL_MS > now_ms) {
        return;
    }

    cache->last_check_time = now_ms;
    if (stat(cache->filename, &st) != 0) {
        return;
    }

    if (!cache->is_dir) {
        if (cache->last_modified_time == (uint64_t)st.st_mtime) {
            return;
        }
        cache->last_modified_time = (uint64_t)st.st_mtime;
        (void)refresh_target_file(cache);
        return;
    }

    if (cache->st_nlink != (int)st.st_nlink) {
        cache->st_nlink = (int)st.st_nlink;
        if (!target_dir_has_changes(cache, &matching_files)) {
            return;
        }
        (void)refresh_target_dir(cache);
        return;
    }

    if (!target_dir_has_changes(cache, &matching_files)) {
        return;
    }
    (void)refresh_target_dir(cache);
}

uint32_t nb_nat_match_in_cache(nb_nat_ruleset_t *cache, uint32_t src_ip)
{
    if (cache == NULL || !cache->is_init) {
        return 0;
    }
    return (uint32_t)(uintptr_t)dictFetchValue(
        cache->nat_cache, (void *)(uintptr_t)src_ip);
}

void nb_nat_match_check(nb_nat_ruleset_t *cache, uint64_t now_ms)
{
    struct stat st;

    if (cache == NULL || !cache->is_init) {
        return;
    }
    if (cache->last_check_time + N_PROXY_RULESET_CHECK_INTERVAL_MS > now_ms) {
        return;
    }

    cache->last_check_time = now_ms;
    if (stat(cache->filename, &st) != 0) {
        return;
    }
    if (cache->last_modified_time == (uint64_t)st.st_mtime) {
        return;
    }

    cache->last_modified_time = (uint64_t)st.st_mtime;
    if (cache->nat_cache != NULL) {
        dictEmpty(cache->nat_cache, NULL);
    }
    (void)nb_nat_match_fill_cache_by_file(cache, cache->filename);
}


static bool nb_target_rule_node_add_cache(dict **dict_cache,
                                       nb_str_t *node_key,
                                       bool any, bool leaf)
{
    nb_target_domain_node_t *node;
    dict *children;

    node = dictFetchValue(*dict_cache, node_key);
    if (node != NULL) {
        if (any) {
            node->any = true;
        }
        if (leaf) {
            node->leaf = true;
        }
        *dict_cache = node->domain_node_pool;
        return true;
    }

    node = nproxy_calloc(1, sizeof(*node));
    if (node == NULL) {
        return false;
    }
    node->domain_node_pool = dictCreate();
    if (node->domain_node_pool == NULL) {
        nproxy_free(node);
        return false;
    }
    if (!ngx_str_copy(&node->rule, node_key)) {
        dictRelease(node->domain_node_pool);
        nproxy_free(node);
        return false;
    }
    node->any = any;
    node->leaf = leaf;
    if (dictAdd(*dict_cache, &node->rule, node) != 0) {
        dictRelease(node->domain_node_pool);
        nproxy_free(node->rule.data);
        nproxy_free(node);
        return false;
    }

    children = node->domain_node_pool;
    *dict_cache = children;
    return true;
}

static bool nb_target_rule_add_node(dict *domain_node_pool,
                                 const char *str_domain,
                                 uint32_t domain_len)
{
    dict *dict_cache = domain_node_pool;
    int pos;
    int len = 0;

    pos = (int)domain_len - 1;
    if (pos < 0) {
        return true;
    }

    /*
     * Walk labels from right to left.  Each dot creates a suffix node; the
     * leading label is inserted with any=true, and the complete domain is
     * inserted with leaf=true after the loop.
     */
    while (pos >= 0) {
        if (str_domain[pos] == '.') {
            nb_str_t node_key;

            node_key.len = (size_t)len;
            node_key.data = (uint8_t *)(str_domain + pos + 1);
            if (!nb_target_rule_node_add_cache(&dict_cache, &node_key,
                                            pos == 0, false)) {
                return false;
            }
            len = 0;
        } else {
            ++len;
        }
        --pos;
    }

    if (len != 0) {
        nb_str_t node_key;

        node_key.len = (size_t)len;
        node_key.data = (uint8_t *)str_domain;
        if (!nb_target_rule_node_add_cache(&dict_cache, &node_key, false,
                                        true)) {
            return false;
        }
    }
    return true;
}

static bool nb_target_match_add_port_cache(dict *port_cache,
                                        const char *str_port)
{
    int port_start = 0;
    int port_end = 0;
    int port;

    if (sscanf(str_port, " %d - %d", &port_start, &port_end) <= 0) {
        return true;
    }
    if (port_start < 1 || port_start > 65535 ||
        port_end < 0 || port_end > 65535) {
        return true;
    }
    if (port_end == 0) {
        port_end = port_start;
    }
    if (port_start > port_end) {
        return true;
    }

    for (port = port_start; port <= port_end; ++port) {
        if (dictFind(port_cache, (void *)(uintptr_t)port) == NULL &&
            dictAdd(port_cache, (void *)(uintptr_t)port,
                    (void *)(uintptr_t)port) != 0) {
            return false;
        }
    }
    return true;
}

static uint32_t target_prefix_mask(unsigned int prefix)
{
    if (prefix == 0) {
        return 0;
    }
    return htonl(0xffffffffu << (32 - prefix));
}

static uint32_t ip_to_int(const char *ip)
{
    return nproxy_is_ip_addr(ip, strlen(ip));
}

static bool str_has_chr(const char *str, size_t len, char ch)
{
    return memchr(str, ch, len) != NULL;
}

static nb_target_ip_rule_t *nb_target_find_or_create_ip_rule_cache(
    nb_target_ruleset_t *cache, uint32_t mask)
{
    nb_target_ip_rule_t *rule;
    nb_target_ip_rule_t **link;

    rule = cache->ip_rule_list;
    while (rule != NULL && rule->mask != mask) {
        rule = rule->next;
    }
    if (rule != NULL) {
        return rule;
    }

    rule = nproxy_calloc(1, sizeof(*rule));
    if (rule == NULL) {
        return NULL;
    }
    rule->mask = mask;
    rule->ip_pool = dictCreate();
    if (rule->ip_pool == NULL) {
        nproxy_free(rule);
        return NULL;
    }

    link = &cache->ip_rule_list;
    while (*link != NULL && (*link)->mask >= mask) {
        link = &(*link)->next;
    }
    rule->next = *link;
    *link = rule;
    return rule;
}

static bool nb_target_get_dir_no_change(nb_target_ruleset_t *cache,
                                        size_t *matching_files)
{
    return !target_dir_has_changes(cache, matching_files);
}

static void nb_target_match_add_ip_rule_cache(nb_target_ruleset_t *cache,
                                           const char *str_ip)
{
    nb_target_ip_rule_t *rule;
    const char *slash;
    char ipstr[20];
    uint32_t mask;
    uint32_t ip_val = 0;
    uint32_t network;
    size_t str_len;

    str_len = strlen(str_ip);
    if (str_len > 19) {
        return;
    }

    slash = strchr(str_ip, '/');
    if (slash != NULL && slash[1] != '\0') {
        long prefix;
        size_t copy_len;

        prefix = strtol(slash + 1, NULL, 10);
        if (prefix < 0 || prefix > 32) {
            return;
        }
        copy_len = (size_t)(slash - str_ip);
        if (copy_len >= sizeof(ipstr)) {
            return;
        }
        memcpy(ipstr, str_ip, copy_len);
        ipstr[copy_len] = '\0';
        mask = target_prefix_mask((unsigned int)prefix);
    } else {
        if (str_len >= sizeof(ipstr)) {
            return;
        }
        memcpy(ipstr, str_ip, str_len);
        ipstr[str_len] = '\0';
        mask = 0xffffffffu;
    }
    rule = nb_target_find_or_create_ip_rule_cache(cache, mask);
    if (rule == NULL) {
        return;
    }

    if (inet_pton(AF_INET, ipstr, &ip_val) != 1) {
        return;
    }

    network = ip_val & mask;
    if (network == 0) {
        rule->any = true;
        return;
    }
    (void)dictAdd(rule->ip_pool, (void *)(uintptr_t)network,
                  (void *)(uintptr_t)network);
}

bool nb_target_match_fill_cache_by_file(nb_target_ruleset_t *cache,
                                       const char *filename)
{
    FILE *file;
    char line[262];

    file = fopen(filename, "r");
    if (file == NULL) {
        return false;
    }

    if (cache->domain_node_pool == NULL) {
        cache->domain_node_pool = dictCreate();
        if (cache->domain_node_pool == NULL) {
            fclose(file);
            return false;
        }
    }
    if (cache->port_pool == NULL) {
        cache->port_pool = dictCreate();
        if (cache->port_pool == NULL) {
            fclose(file);
            return false;
        }
    }

    while (fscanf(file, "%261[^\r\n]\r\n", line) == 1) {
        size_t len = strlen(line);

        if (line[0] == ':') {
            if (len > 0x20U ||
                !nb_target_match_add_port_cache(cache->port_pool, line + 1)) {
                nb_target_match_member_empty(cache);
                fclose(file);
                return false;
            }
        } else if (line[0] == '#') {
            if (len > 0x20U) {
                nb_target_match_member_empty(cache);
                fclose(file);
                return false;
            }
            nb_target_match_add_ip_rule_cache(cache, line + 1);
        } else if (memchr(line, '/', len) != NULL) {
            if (len > 0x1fU) {
                nb_target_match_member_empty(cache);
                fclose(file);
                return false;
            }
            nb_target_match_add_ip_rule_cache(cache, line);
        } else if (cache->domain_node_pool != NULL && len != 0) {
            if (!nb_target_rule_add_node(cache->domain_node_pool, line,
                                      (uint32_t)len)) {
                nb_target_match_member_empty(cache);
                fclose(file);
                return false;
            }
        }
    }

    fclose(file);
    return true;
}

in_addr_t nproxy_is_ip_addr(const char *host, size_t host_len)
{
    uint32_t addr = 0;
    uint32_t num = 0;
    int level = 1;
    size_t i;

    /*
     * Mirrors src/socket_util.c:83.  It accepts four dot-separated numeric
     * fields without an octet range check and returns network byte order.
     */
    if (host_len == 0) {
        return 0;
    }

    for (i = 0; i < host_len; ++i) {
        unsigned char ch = (unsigned char)host[i];

        if (ch >= '0' && ch <= '9') {
            num = num * 10 + (uint32_t)(ch - '0');
            if (i + 1 == host_len) {
                addr = (addr << 8) + num;
            }
        } else if (ch == '.') {
            addr = (addr << 8) + num;
            num = 0;
            ++level;
            if (level > 4) {
                return 0;
            }
        } else {
            return 0;
        }
    }

    if (level != 4) {
        return 0;
    }
    return htonl(addr);
}

bool nb_nat_match_fill_cache_by_file(nb_nat_ruleset_t *cache,
                                    const char *filename)
{
    FILE *file;
    char str_srcip[16];
    char str_natip[16];

    file = fopen(filename, "r");
    if (file == NULL) {
        return false;
    }

    if (cache->nat_cache == NULL) {
        cache->nat_cache = dictCreate();
        if (cache->nat_cache == NULL) {
            fclose(file);
            return false;
        }
    }

    for (;;) {
        in_addr_t src_ip;
        in_addr_t nat_ip;

        if (fscanf(file, "%15[^:]:%15[^\r\n]\r\n", str_srcip, str_natip) !=
            2) {
            break;
        }

        src_ip = nproxy_is_ip_addr(str_srcip, strlen(str_srcip));
        nat_ip = nproxy_is_ip_addr(str_natip, strlen(str_natip));
        if (src_ip == 0 || nat_ip == 0) {
            fclose(file);
            return false;
        }

        if (dictAdd(cache->nat_cache, (void *)(uintptr_t)src_ip,
                    (void *)(uintptr_t)nat_ip) != 0) {
            fclose(file);
            return false;
        }
    }

    fclose(file);
    return true;
}

typedef struct {
    char filename[512];
    uint64_t modified_time;
} nproxy_file_stat_t;

void nb_target_match_member_free(nb_target_ruleset_t *cache)
{
    nb_target_ip_rule_t *rule;

    if (cache == NULL) {
        return;
    }
    if (cache->file_cache != NULL) {
        dictRelease(cache->file_cache);
        cache->file_cache = NULL;
    }
    if (cache->domain_node_pool != NULL) {
        dictRelease(cache->domain_node_pool);
        cache->domain_node_pool = NULL;
    }
    if (cache->port_pool != NULL) {
        dictRelease(cache->port_pool);
        cache->port_pool = NULL;
    }
    rule = cache->ip_rule_list;
    while (rule != NULL) {
        nb_target_ip_rule_t *next = rule->next;
        if (rule->ip_pool != NULL) {
            dictRelease(rule->ip_pool);
        }
        nproxy_free(rule);
        rule = next;
    }
    cache->ip_rule_list = NULL;
}

bool nb_target_match_init_cache_by_file(nb_target_ruleset_t *cache,
                                        const char *filename,
                                        const char *prefix)
{
    struct stat st;
    size_t filename_len;
    size_t prefix_len;

    if (cache == NULL || filename == NULL) {
        return false;
    }
    filename_len = strlen(filename);
    prefix_len = prefix != NULL ? strlen(prefix) : 0;
    if (filename_len > sizeof(cache->filename) - 1 ||
        prefix_len > sizeof(cache->prefix) - 1) {
        return false;
    }
    if (stat(filename, &st) != 0) {
        return false;
    }

    cache->is_dir = (st.st_mode & 0xF000) == 0x4000;
    cache->st_nlink = (int)st.st_nlink;
    cache->last_modified_time = (uint64_t)st.st_mtime;
    memcpy(cache->filename, filename, filename_len + 1);
    if (prefix_len != 0) {
        memcpy(cache->prefix, prefix, prefix_len);
    }
    cache->prefix[prefix_len] = '\0';
    cache->prefix_len = (uint32_t)prefix_len;

    if (!cache->is_dir) {
        return nb_target_match_fill_cache_by_file(cache, cache->filename);
    }

    cache->file_cache = dictCreate();
    if (cache->file_cache == NULL) {
        return false;
    }

    {
        DIR *dir = opendir(cache->filename);
        struct dirent *entry;

        if (dir == NULL) {
            return false;
        }
        while ((entry = readdir(dir)) != NULL) {
            char path[512];
            struct stat file_stat;
            nproxy_file_stat_t *cached;

            if (prefix_len != 0 &&
                strncmp(entry->d_name, cache->prefix, prefix_len) != 0) {
                continue;
            }
            if (!nb_join_path(path, sizeof(path), cache->filename,
                              entry->d_name)) {
                closedir(dir);
                return false;
            }
            if (!nb_target_match_fill_cache_by_file(cache, path) ||
                stat(path, &file_stat) != 0) {
                closedir(dir);
                return false;
            }
            cached = nproxy_calloc(1, sizeof(*cached));
            if (cached == NULL) {
                closedir(dir);
                return false;
            }
            snprintf(cached->filename, sizeof(cached->filename), "%s", path);
            cached->modified_time = (uint64_t)file_stat.st_mtime;
            if (dictAdd(cache->file_cache, cached->filename, cached) != 0) {
                nproxy_free(cached);
                closedir(dir);
                return false;
            }
        }
        closedir(dir);
    }
    return true;
}

bool nb_nat_match_init_cache_by_file(nb_nat_ruleset_t *cache,
                                     const char *filename)
{
    struct stat st;
    size_t filename_len;

    if (cache == NULL || filename == NULL) {
        return true;
    }
    filename_len = strlen(filename);
    if (filename_len > sizeof(cache->filename) - 1) {
        return false;
    }
    if (stat(filename, &st) != 0) {
        return false;
    }
    cache->last_modified_time = (uint64_t)st.st_mtime;
    memcpy(cache->filename, filename, filename_len + 1);
    if (!nb_nat_match_fill_cache_by_file(cache, cache->filename)) {
        return false;
    }
    cache->is_init = true;
    return true;
}

void nb_nat_match_member_empty(nb_nat_ruleset_t *cache)
{
    if (cache != NULL && cache->nat_cache != NULL) {
        dictEmpty(cache->nat_cache, NULL);
    }
}

void nb_nat_match_member_free(nb_nat_ruleset_t *cache)
{
    if (cache != NULL && cache->nat_cache != NULL) {
        dictRelease(cache->nat_cache);
        cache->nat_cache = NULL;
    }
}

static int compare_cb(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return *(const uint32_t *)lhs != *(const uint32_t *)rhs;
}

static uint64_t uint32_hash_cb(const void *key)
{
    return dictGenHashFunction(key, sizeof(uint32_t));
}

static int ip_rule_compare_cb(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return *(const uint32_t *)lhs != *(const uint32_t *)rhs;
}

static uint64_t ip_rule_hash_cb(const void *key)
{
    return dictGenHashFunction(key, sizeof(uint32_t));
}

static int target_port_compare_cb(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return *(const uint16_t *)lhs != *(const uint16_t *)rhs;
}

static uint64_t target_port_hash_cb(const void *key)
{
    return dictGenHashFunction(key, sizeof(uint16_t));
}

static void target_domain_node_free_cb(dict *d, void *value)
{
    nb_target_domain_node_t *node = value;

    (void)d;
    if (node == NULL) {
        return;
    }
    if (node->domain_node_pool != NULL) {
        dictRelease(node->domain_node_pool);
    }
    nproxy_free(node->rule.data);
    nproxy_free(node);
}

static int target_domain_compare_cb(dict *d, const void *lhs,
                                    const void *rhs)
{
    (void)d;
    return ngx_str_equals_nocase(lhs, rhs);
}

static uint64_t target_domain_hash_cb(const void *key)
{
    const nb_str_t *str = key;

    return dictGenCaseHashFunction(str->data, str->len);
}

static void file_stat_free_cb(dict *d, void *value)
{
    (void)d;
    nproxy_free(value);
}

static int file_stat_compare_cb(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return memcmp(lhs, rhs, 0x200) == 0;
}

static uint64_t file_stat_hash_cb(const void *key)
{
    return dictGenCaseHashFunction(key, 0x200);
}

static bool nb_target_match_ensure_pools(nb_target_ruleset_t *cache)
{
    if (cache->domain_node_pool == NULL) {
        cache->domain_node_pool = dictCreate();
        if (cache->domain_node_pool == NULL) {
            return false;
        }
    }
    if (cache->port_pool == NULL) {
        cache->port_pool = dictCreate();
        if (cache->port_pool == NULL) {
            return false;
        }
    }
    return true;
}

static bool nb_target_match_apply_token(nb_target_ruleset_t *cache,
                                        const char *data, uint32_t len)
{
    char buf[32];

    if (data == NULL || len == 0) {
        return false;
    }
    if (data[0] == ':') {
        if (len > 0x20) {
            return false;
        }
        memcpy(buf, data + 1, len - 1);
        buf[len - 1] = '\0';
        return nb_target_match_add_port_cache(cache->port_pool, buf);
    }
    if (data[0] == '#') {
        if (len > 0x20) {
            return false;
        }
        memcpy(buf, data + 1, len - 1);
        buf[len - 1] = '\0';
        nb_target_match_add_ip_rule_cache(cache, buf);
        return true;
    }
    if (memchr(data, '/', len) != NULL) {
        if (len > 0x1f) {
            return false;
        }
        memcpy(buf, data, len);
        buf[len] = '\0';
        nb_target_match_add_ip_rule_cache(cache, buf);
        return true;
    }
    if (cache->domain_node_pool != NULL) {
        return nb_target_rule_add_node(cache->domain_node_pool, data, len);
    }
    return true;
}

bool nb_target_match_init_cache_by_str(nb_target_ruleset_t *cache,
                                       const char *str, uint32_t str_len)
{
    uint32_t start = 0;
    uint32_t i;

    if (cache == NULL) {
        return false;
    }
    nb_target_match_member_empty(cache);
    if (str == NULL || str_len == 0) {
        return true;
    }
    if (!nb_target_match_ensure_pools(cache)) {
        nb_target_match_member_empty(cache);
        return false;
    }

    for (i = 0; i <= str_len; ++i) {
        if (i == str_len || str[i] == ',') {
            uint32_t len = i - start;
            if (len != 0 && !nb_target_match_apply_token(
                                   cache, str + start, len)) {
                nb_target_match_member_empty(cache);
                return false;
            }
            start = i + 1;
        }
    }
    return true;
}

bool nb_target_match_init_cache_by_array(nb_target_ruleset_t *cache,
                                         uint32_t count, bjson_str_t *param)
{
    uint32_t i;

    if (cache == NULL) {
        return false;
    }
    nb_target_match_member_empty(cache);
    if (count == 0 || param == NULL) {
        return true;
    }
    if (!nb_target_match_ensure_pools(cache)) {
        nb_target_match_member_empty(cache);
        return false;
    }

    for (i = 0; i < count; ++i) {
        if (param[i].len == 0 || param[i].data == NULL) {
            nb_target_match_member_empty(cache);
            return false;
        }
        if (!nb_target_match_apply_token(cache, param[i].data,
                                         (uint32_t)param[i].len)) {
            nb_target_match_member_empty(cache);
            return false;
        }
    }
    return true;
}

bool nb_target_match_init_cache_by_json(nb_target_ruleset_t *cache,
                                        bjson_val_t *param)
{
    uint32_t count;
    uint32_t i;

    if (cache == NULL) {
        return false;
    }
    nb_target_match_member_empty(cache);
    if (param == NULL) {
        return true;
    }
    count = bjson_array_len(param);
    if (count == 0) {
        return true;
    }
    if (!nb_target_match_ensure_pools(cache)) {
        nb_target_match_member_empty(cache);
        return false;
    }

    for (i = 0; i < count; ++i) {
        char *data = NULL;
        size_t len = 0;

        if (!bjson_array_get_string(param, i, &data, &len) ||
            data == NULL || len == 0) {
            nb_target_match_member_empty(cache);
            return false;
        }
        if (!nb_target_match_apply_token(cache, data, (uint32_t)len)) {
            nb_target_match_member_empty(cache);
            return false;
        }
    }
    return true;
}

bool nb_target_match_insert_cache(nb_target_ruleset_t *cache, nb_str_t *str)
{
    if (cache == NULL || str == NULL || str->len == 0 || str->data == NULL) {
        nb_target_match_member_free(cache);
        return false;
    }
    if (!nb_target_match_ensure_pools(cache)) {
        nb_target_match_member_free(cache);
        return false;
    }
    if (!nb_target_match_apply_token(cache, (const char *)str->data,
                                     (uint32_t)str->len)) {
        nb_target_match_member_free(cache);
        return false;
    }
    return true;
}
