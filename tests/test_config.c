#include "n_proxy.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct kv {
    const char *section;
    const char *key;
    const char *value;
};

static const struct kv values[] = {
    {"n-proxy", "ros_id", "42"},
    {"n-proxy", "src_timeout", "9000"},
    {"auth0", "type", "local"},
    {"auth0", "rate_limit", "100"},
    {"auth0", "merge_rate_limit", "1"},
    {"auth0", "user1", "alice:secret"},
    {"auth0", "rate_limit1", "50"},
    {"auth0", "egress_if_name_1", "eth0"},
    {"auth0", "egress_ipv4_1", "1.2.3.4"},
    {"auth0", "egress_ipv6_1", "::1"},
    {"auth1", "type", "remote"},
    {"auth1", "server_ip", "10.0.0.1,10.0.0.2"},
    {"auth1", "server_port", "8080,8081"},
    {"auth1", "trans_type", "7"},
    {"auth1", "pool_size", "9"},
    {"auth1", "bind_addr", "1.2.3.4"},
    {"auth1", "use_virtual_ip", "1"},
    {"auth1", "no_merge", "1"},
    {"auth1", "no_whitelist", "1"},
    {"auth1", "error_timeout", "20000"},
    {"auth1", "merge_rate_limit", "1"},
    {"auth1", "is_priority", "1"},
    {"auth1", "cache_timeout", "30"},
    {"auth1", "take_target_port", "1"},
    {"auth1", "take_target_domain", "1"},
    {"auth1", "retry_count", "5"},
    {"auth1", "retry_interval", "2000"},
    {"auth1", "tag", "edge"},
    {"auth1", "egress_if_name", "eth1"},
    {"auth1", "egress_ip_interval_start", "1000"},
    {"auth1", "egress_ip_interval_end", "2000"},
    {"auth1", "egress_ip_mode", "3"},
    {"auth1", "egress_reload_interval", "4000"},
    {"auth2", "type", "forward"},
    {"auth2", "resource", "0"},
    {"auth2", "user1", "bob:pw"},
    {"auth2", "rate_limit1", "10"},
    {"auth2", "conn_limit1", "20"},
    {"auth2", "forward1", "socks5://u:p@127.0.0.1:1080"},
    {"auth3", "type", "jaguar"},
};

static const char *lookup(const char *section, const char *key)
{
    size_t i;

    for (i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        if (strcmp(values[i].section, section) == 0 &&
            strcmp(values[i].key, key) == 0) {
            return values[i].value;
        }
    }
    return NULL;
}

void *nproxy_calloc(size_t n, size_t size)
{
    return calloc(n, size);
}

void nproxy_free(void *ptr)
{
    free(ptr);
}

bool ini_has_section(void *ini, const char *section)
{
    (void)ini;
    return strcmp(section, "n-proxy") == 0 ||
           strcmp(section, "auth0") == 0 ||
           strcmp(section, "auth1") == 0 ||
           strcmp(section, "auth2") == 0 ||
           strcmp(section, "auth3") == 0;
}

uint32_t ini_get_section_count(void *ini, const char *prefix)
{
    (void)ini;
    return strcmp(prefix, "auth") == 0 ? 4 : 0;
}

int64_t ini_get_int64(void *ini, const char *section, const char *key)
{
    const char *value;

    (void)ini;
    value = lookup(section, key);
    return value != NULL ? strtoll(value, NULL, 10) : 0;
}

int64_t ini_opt_int64(void *ini, const char *section, const char *key,
                      int64_t fallback)
{
    const char *value;

    (void)ini;
    value = lookup(section, key);
    return value != NULL ? strtoll(value, NULL, 10) : fallback;
}

const char *ini_get_string(void *ini, const char *section, const char *key)
{
    (void)ini;
    return lookup(section, key);
}

const char *ini_opt_string(void *ini, const char *section, const char *key,
                           const char *fallback)
{
    const char *value;

    (void)ini;
    value = lookup(section, key);
    return value != NULL ? value : fallback;
}

in_addr_t ini_opt_ip(void *ini, const char *section, const char *key,
                     in_addr_t fallback)
{
    const char *value = ini_opt_string(ini, section, key, NULL);
    in_addr_t addr;

    if (value == NULL || inet_pton(AF_INET, value, &addr) != 1) {
        return fallback;
    }
    return addr;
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

#if defined(_WIN32)
int regcomp(regex_t *preg, const char *regex, int cflags)
{
    (void)regex;
    (void)cflags;
    memset(preg, 0, sizeof(*preg));
    return 0;
}

void regfree(regex_t *preg)
{
    (void)preg;
}

int inet_pton(int af, const char *src, void *dst)
{
    unsigned int a, b, c, d;

    if (af == 10) {
        /* Enough for the "::" and "::1" values used by the config test. */
        memset(dst, 0, 16);
        if (strcmp(src, "::1") == 0) {
            ((uint8_t *)dst)[15] = 1;
            return 1;
        }
        return strcmp(src, "::") == 0;
    }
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

bool s5_create_s5_auth(const nb_str_t *user, const nb_str_t *pwd,
                       nb_str_t *s5_auth)
{
    (void)user;
    (void)pwd;
    (void)s5_auth;
    return true;
}

bool http_create_base64_auth(const nb_str_t *user, const nb_str_t *pwd,
                             nb_str_t *base64_auth)
{
    (void)user;
    (void)pwd;
    (void)base64_auth;
    return true;
}

int main(void)
{
    nb_config_global_t global;
    nb_config_server_t server;
    nb_config_auth_local_t *local;
    nb_config_auth_remote_t *remote;
    nb_config_auth_forward_t *forward;

    memset(&global, 0, sizeof(global));
    memset(&server, 0, sizeof(server));

    nb_server_load_ini_global_config(&global, NULL);
    assert(global.ros_id == 42);
    assert(global.src_timeout == 9000);
    assert(global.dst_timeout == 5000);

    assert(nb_server_load_ini_auth_config(&server, NULL));
    assert(server.auth_num == 4);
    assert(server.auths != NULL);

    local = &server.auths[0].config.local;
    assert(server.auths[0].type == 1);
    assert(server.auths[0].index == 0);
    assert(local->merge_rate_limit);
    assert(local->user_num == 1);
    assert(local->users[0].rate_limit == 50);
    assert(local->users[0].username.len == 5);
    assert(memcmp(local->users[0].username.data, "alice", 5) == 0);
    assert(local->users[0].password.len == 6);
    assert(memcmp(local->users[0].password.data, "secret", 6) == 0);

    remote = &server.auths[1].config.remote;
    assert(server.auths[1].type == 2);
    assert(remote->server_num == 2);
    assert(remote->servers[0].server_host.len == 8);
    assert(memcmp(remote->servers[0].server_host.data, "10.0.0.1", 8) == 0);
    assert(remote->servers[0].server_port == 8080);
    assert(remote->servers[1].server_port == 8081);
    assert(remote->trans_type == 7);
    assert(remote->pool_size == 9);
    assert(remote->use_virtual_ip);
    assert(remote->no_merge);
    assert(remote->no_whitelist);
    assert(remote->error_timeout == 20000);
    assert(remote->merge_rate_limit);
    assert(remote->is_priority);
    assert(remote->cache_timeout == 30);
    assert(remote->take_target_port);
    assert(remote->take_target_domain);
    assert(remote->retry_count == 5);
    assert(remote->retry_interval == 2000);
    assert(remote->tag.len == 4);
    assert(memcmp(remote->tag.data, "edge", 4) == 0);
    assert(remote->egress_if_name.len == 4);
    assert(remote->egress_ip_interval_start == 1000);
    assert(remote->egress_ip_interval_end == 2000);
    assert(remote->egress_ip_mode == 3);
    assert(remote->egress_reload_interval == 4000);

    forward = &server.auths[2].config.forward;
    assert(server.auths[2].type == 4);
    assert(forward->resource == 0);
    assert(forward->user_num == 2);
    assert(forward->users[0].username.len == 3);
    assert(memcmp(forward->users[0].username.data, "bob", 3) == 0);
    assert(forward->users[0].rate_limit == 10);
    assert(forward->users[0].conn_limit == 20);
    assert(forward->users[0].forward.proto == 2);
    assert(forward->users[0].forward.has_username == 1);
    assert(forward->users[0].forward.host.len == 9);
    assert(forward->users[0].forward.port == 1080);

    assert(server.auths[3].type == 3);
    assert(server.auths[3].index == 3);
    return 0;
}

bjson_val_t *bjson_object_get(bjson_val_t *val, const char *key)
{
    (void)val; (void)key; return NULL;
}
int64_t bjson_get_int(bjson_val_t *val) { (void)val; return 0; }
uint64_t bjson_get_uint(bjson_val_t *val) { (void)val; return 0; }
bool bjson_get_bool(bjson_val_t *val) { (void)val; return false; }
char *bjson_get_string(bjson_val_t *val) { (void)val; return NULL; }
size_t bjson_get_string_len(bjson_val_t *val) { (void)val; return 0; }
uint32_t bjson_array_len(bjson_val_t *val) { (void)val; return 0; }
bjson_val_t *bjson_array_get(bjson_val_t *val, uint32_t index)
{
    (void)val; (void)index; return NULL;
}
uint64_t dictGenHashFunction(const void *key, size_t len)
{
    (void)key; (void)len; return 0;
}
uint64_t dictGenCaseHashFunction(const void *key, size_t len)
{
    (void)key; (void)len; return 0;
}
void *ini_load(const char *path) { (void)path; return NULL; }
void ini_free(void *ini) { (void)ini; }
bjson_val_t *bjson_decode_from_str(const char *str) { (void)str; return NULL; }
void bjson_free(bjson_val_t *val) { (void)val; }
