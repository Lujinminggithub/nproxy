#include "n_proxy.h"

#include <string.h>

nb_conn_pool_t *nb_conn_pool_create(work_thread_t *thread,
                                   const char *if_name,
                                   uint32_t bind_addr, int pool_size)
{
    nb_conn_pool_t *pool;

    if (pool_size <= 0 || pool_size > 100) {
        return NULL;
    }
    pool = nproxy_calloc(1, 0x378);
    if (pool == NULL) {
        return NULL;
    }
    pool->thread = thread;
    if (if_name != NULL && if_name[0] != '\0') {
        size_t len = strlen(if_name);
        if (len > sizeof(pool->if_name) - 1) {
            nproxy_free(pool);
            return NULL;
        }
        memcpy(pool->if_name, if_name, len + 1);
    }
    pool->bind_addr = bind_addr;
    pool->pool_size = (uint32_t)pool_size;
    pool->index = 0;
    return pool;
}

bool nb_conn_pool_add(nb_conn_pool_t *pool, int trans_type,
                      nb_config_remote_server_t *servers,
                      uint32_t server_num, const char *server_path,
                      uint32_t reconn_inval, uint32_t heartbeat_timeout,
                      void *original, void *data_func, void *init_func,
                      void *close_func)
{
    uint32_t i;

    (void)trans_type;
    (void)server_path;
    (void)reconn_inval;
    (void)heartbeat_timeout;
    (void)original;
    if (pool == NULL || servers == NULL) {
        return false;
    }
    for (i = 0; i < server_num && i < pool->pool_size; ++i) {
        nb_client_t *member = nproxy_calloc(1, sizeof(*member));
        if (member == NULL) {
            return false;
        }
        member->server = NULL;
        member->thread = pool->thread;
        *(void **)((uint8_t *)member + 0x2b0) = data_func;
        *(void **)((uint8_t *)member + 0x2a0) = init_func;
        *(void **)((uint8_t *)member + 0x2a8) = close_func;
        pool->members[i] = member;
    }
    return true;
}

void nb_conn_pool_conn_check(nb_conn_pool_t *pool)
{
    uint32_t i;

    if (pool == NULL) {
        return;
    }
    for (i = 0; i < pool->pool_size; ++i) {
        nb_client_t *member = pool->members[i];
        void *fn = member != NULL
                       ? *(void **)((uint8_t *)member + 0x2a0)
                       : NULL;
        if (fn != NULL) {
            ((void (*)(void *))fn)(member);
        }
    }
}

void nb_conn_pool_free(nb_conn_pool_t *pool)
{
    uint32_t i;

    if (pool == NULL) {
        return;
    }
    for (i = 0; i < pool->pool_size; ++i) {
        nb_client_t *member = pool->members[i];
        void *fn = member != NULL
                       ? *(void **)((uint8_t *)member + 0x2a8)
                       : NULL;
        if (fn != NULL) {
            ((void (*)(void *))fn)(member);
        }
        nproxy_free(member);
        pool->members[i] = NULL;
    }
    nproxy_free(pool);
}

bool nb_conn_pool_send(nb_conn_pool_t *pool, uint8_t *buf, uint32_t buf_len)
{
    uint32_t i;

    if (pool == NULL || pool->pool_size == 0) {
        return false;
    }
    for (i = 0; i < pool->pool_size; ++i) {
        uint32_t index = (pool->index + i) % pool->pool_size;
        nb_client_t *member = pool->members[index];
        void *fn;

        if (member == NULL) {
            continue;
        }
        if (*(uint16_t *)((uint8_t *)member + 0x4e) != 4) {
            continue;
        }
        fn = *(void **)((uint8_t *)member + 0x2b0);
        if (fn == NULL) {
            continue;
        }
        pool->index = index;
        return ((bool (*)(void *, uint8_t *, uint32_t))fn)(member, buf,
                                                           buf_len);
    }
    return false;
}
