#include "n_proxy.h"

#include <arpa/inet.h>
#include <string.h>

bool nb_dns_create(nb_dns_t *dns, work_thread_t *thread, uint32_t index)
{
    if (dns == NULL) {
        return false;
    }
    memset(dns, 0, sizeof(*dns));
    dns->thread = thread;
    dns->index = index;
    dns->request_cache = dictCreate();
    dns->request_cache_v6 = dictCreate();
    dns->pending = dictCreate();
    dns->cache = dictCreate();
    dns->cache_v6 = dictCreate();
    dns->request_udp_timer.timeout = 1000;
    dns->request_tcp_timer.timeout = 3000;
    dns->cache_timer.timeout = 60000;
    return dns->request_cache != NULL && dns->request_cache_v6 != NULL &&
           dns->pending != NULL && dns->cache != NULL && dns->cache_v6 != NULL;
}

void nb_dns_close(nb_dns_t *dns)
{
    if (dns == NULL) {
        return;
    }
    dictRelease(dns->request_cache);
    dictRelease(dns->request_cache_v6);
    dictRelease(dns->pending);
    dictRelease(dns->cache);
    dictRelease(dns->cache_v6);
    dns->request_cache = NULL;
    dns->request_cache_v6 = NULL;
    dns->pending = NULL;
    dns->cache = NULL;
    dns->cache_v6 = NULL;
}

void nb_dns_check(nb_dns_t *dns, uint64_t now_time)
{
    (void)dns;
    (void)now_time;
}

bool nb_dns_has_request(nb_dns_t *dns, nb_str_t *domain, bool is_ipv6)
{
    dict *cache;

    if (dns == NULL || domain == NULL) {
        return false;
    }
    cache = is_ipv6 ? dns->request_cache_v6 : dns->request_cache;
    return dictFetchValue(cache, domain) != NULL;
}

bool nb_dns_has_record(nb_dns_t *dns, nb_str_t *domain, bool is_ipv6)
{
    dict *cache;

    if (dns == NULL || domain == NULL) {
        return false;
    }
    cache = is_ipv6 ? dns->cache_v6 : dns->cache;
    return dictFetchValue(cache, domain) != NULL;
}

void nb_dns_on_cache_timeout(void *ctx, nb_timer_event_t *event,
                             uint64_t now_time)
{
    nb_dns_t *dns = ctx;

    (void)event;
    (void)now_time;
    if (dns != NULL && dns->cache != NULL) {
        dictEmpty(dns->cache, NULL);
    }
}

void nb_dns_on_cache_timeout_v6(void *ctx, nb_timer_event_t *event,
                                uint64_t now_time)
{
    nb_dns_t *dns = ctx;

    (void)event;
    (void)now_time;
    if (dns != NULL && dns->cache_v6 != NULL) {
        dictEmpty(dns->cache_v6, NULL);
    }
}

void nb_dns_on_resolve_resp(nb_dns_t *dns, void *msg)
{
    (void)dns;
    (void)msg;
}

void nb_dns_on_resolve_resp_v4(nb_dns_t *dns, void *msg)
{
    nb_dns_on_resolve_resp(dns, msg);
}

void nb_dns_on_resolve_resp_v6(nb_dns_t *dns, void *msg)
{
    nb_dns_on_resolve_resp(dns, msg);
}

bool nb_dns_tcp_connect_server(nb_dns_t *dns, int server_index)
{
    (void)dns;
    (void)server_index;
    return true;
}

bool nb_dns_do_request_all_query(nb_dns_t *dns)
{
    (void)dns;
    return true;
}

void nb_dns_on_request_udp_timeout(void *ctx, nb_timer_event_t *event,
                                   uint64_t now_time)
{
    (void)ctx;
    (void)event;
    (void)now_time;
}

void nb_dns_on_request_tcp_timeout(void *ctx, nb_timer_event_t *event,
                                   uint64_t now_time)
{
    (void)ctx;
    (void)event;
    (void)now_time;
}

bool nb_dns_on_connect_server(work_thread_t *thread, event_data_t *ev_data,
                              uint32_t events)
{
    (void)thread;
    (void)ev_data;
    (void)events;
    return true;
}

bool nb_dns_on_tcp_relay(work_thread_t *thread, event_data_t *ev_data,
                         uint32_t events)
{
    (void)thread;
    (void)ev_data;
    (void)events;
    return true;
}

bool nb_dns_on_udp_data(work_thread_t *thread, event_data_t *ev_data,
                        uint32_t events)
{
    (void)thread;
    (void)ev_data;
    (void)events;
    return true;
}

bool nb_dns_add_query_in_request(dict *cache, nb_str_t *domain,
                                 nb_dns_query_t *query)
{
    if (cache == NULL || domain == NULL || query == NULL) {
        return false;
    }
    return dictAdd(cache, domain, query) == 0;
}

bool load_dns_server(nb_dns_t *dns, const char *servers)
{
    char *copy;
    char *token;
    char *save;
    uint32_t count = 0;

    if (dns == NULL || servers == NULL) {
        return false;
    }
    copy = nproxy_calloc(strlen(servers) + 1, 1);
    if (copy == NULL) {
        return false;
    }
    memcpy(copy, servers, strlen(servers));
    token = strtok_r(copy, ", ", &save);
    while (token != NULL && count < 3) {
        in_addr_t addr;
        if (inet_pton(AF_INET, token, &addr) == 1) {
            dns->config_dns_server[count] = addr;
            dns->server_addr[count].sin_family = AF_INET;
            dns->server_addr[count].sin_addr.s_addr = addr;
            dns->server_addr[count].sin_port = htons(53);
            ++count;
        }
        token = strtok_r(NULL, ", ", &save);
    }
    nproxy_free(copy);
    dns->ns_count = count;
    return count != 0;
}

bool skip_dns_name(const uint8_t *data, size_t len, size_t *offset)
{
    size_t pos;

    if (data == NULL || offset == NULL) {
        return false;
    }
    pos = *offset;
    while (pos < len) {
        uint8_t c = data[pos];
        if (c == 0) {
            *offset = pos + 1;
            return true;
        }
        if ((c & 0xc0) == 0xc0) {
            if (pos + 1 >= len) {
                return false;
            }
            *offset = pos + 2;
            return true;
        }
        pos += (size_t)c + 1;
    }
    return false;
}

bool is_dns_udp_reply_addr(nb_dns_t *dns, struct sockaddr_storage *addr)
{
    uint32_t i;

    if (dns == NULL || addr == NULL) {
        return false;
    }
    if (addr->ss_family != AF_INET) {
        return false;
    }
    for (i = 0; i < dns->ns_count; ++i) {
        if (((struct sockaddr_in *)addr)->sin_addr.s_addr ==
            dns->config_dns_server[i]) {
            return true;
        }
    }
    return false;
}

void query_free_cb(dict *d, void *value)
{
    nb_dns_query_t *query = value;
    (void)d;
    if (query != NULL) {
        nproxy_free(query->domain.data);
        nproxy_free(query);
    }
}

void request_free_cb(dict *d, void *value)
{
    (void)d;
    nproxy_free(value);
}

int pending_compare_cb(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return *(const uint64_t *)lhs != *(const uint64_t *)rhs;
}

uint64_t pending_hash_cb(const void *key)
{
    return dictGenHashFunction(key, sizeof(uint64_t));
}

void cache_free_cb(dict *d, void *value)
{
    (void)d;
    nproxy_free(value);
}

void cache_free_cb_v6(dict *d, void *value)
{
    cache_free_cb(d, value);
}

int cache_compare_cb(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return !ngx_str_equals(lhs, rhs);
}

uint64_t cache_hash_cb(const void *key)
{
    const nb_str_t *str = key;
    return dictGenHashFunction(str->data, str->len);
}
