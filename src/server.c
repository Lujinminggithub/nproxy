#include "n_proxy.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

/*
 * Reconstruction of x_server_start at 0x440c60.  The runtime thread layout is
 * vendor-private: each work_thread_t slot is 0x23910 bytes and the copied
 * global configuration starts at +0x3628.  Those boundaries are kept explicit
 * so the control flow can be audited without pretending to reimplement the
 * event loop.
 */

#define N_PROXY_SERVER_RUNNING_OFFSET 0x0
#define N_PROXY_SERVER_CONFIG_OFFSET 0x8
#define N_PROXY_SERVER_QPS_OFFSET 0x220
#define N_PROXY_SERVER_MAIN_THREAD_OFFSET 0x100240
#define N_PROXY_SERVER_INTERNAL_UP_OFFSET 0x100260
#define N_PROXY_SERVER_INTERNAL_DOWN_OFFSET 0x100278
#define N_PROXY_SERVER_BUCKET_UP_OFFSET 0x100290
#define N_PROXY_SERVER_BUCKET_DOWN_OFFSET 0x100298
#define N_PROXY_THREAD_GLOBAL_CONFIG_OFFSET 0x3628U

bool nb_server_start(nb_server_t *server)
{
    uint8_t *base = (uint8_t *)server;
    nb_config_server_t *config;
    token_bucket_t *internal_up;
    token_bucket_t *internal_down;
    work_thread_t *threads;
    nb_auth_base_t **auths;
    uint64_t rate_limit;
    uint32_t i;

    if (server == NULL) {
        return false;
    }

    config = (nb_config_server_t *)(base + N_PROXY_SERVER_CONFIG_OFFSET);
    if (config->thread_num == 0) {
        return false;
    }
    if (!ip_restrict_init(server)) {
        return false;
    }

    internal_up = (token_bucket_t *)(base + N_PROXY_SERVER_INTERNAL_UP_OFFSET);
    internal_down =
        (token_bucket_t *)(base + N_PROXY_SERVER_INTERNAL_DOWN_OFFSET);
    rate_limit = config->config_global.rate_limit;
    if (rate_limit != 0) {
        token_bucket_init(internal_up, rate_limit << 10,
                             rate_limit << 11);
        token_bucket_init(internal_down, rate_limit << 10,
                             rate_limit << 11);
    }

    *(token_bucket_t **)(base + N_PROXY_SERVER_BUCKET_UP_OFFSET) = internal_up;
    *(token_bucket_t **)(base + N_PROXY_SERVER_BUCKET_DOWN_OFFSET) =
        config->config_global.merge_rate_limit ? internal_up : internal_down;

    if (!qps_limit_config(base + N_PROXY_SERVER_QPS_OFFSET,
                          config->config_global.global_limit,
                          config->config_global.port_limit)) {
        return false;
    }

    config->work_thread_num = config->thread_num - 1;
    threads = nproxy_calloc(config->thread_num, N_PROXY_THREAD_SIZE);
    if (threads == NULL) {
        return false;
    }
    *(work_thread_t **)(base + N_PROXY_SERVER_THREADS_OFFSET) = threads;
    *(work_thread_t **)(base + N_PROXY_SERVER_MAIN_THREAD_OFFSET) = threads;

    memcpy((uint8_t *)threads + N_PROXY_THREAD_GLOBAL_CONFIG_OFFSET,
           &config->config_global, sizeof(config->config_global));
    if (!work_thread_start(server, threads)) {
        return false;
    }

    if (config->auth_num != 0) {
        auths = nproxy_calloc(config->auth_num, sizeof(*auths));
        if (auths == NULL) {
            return false;
        }
        *(nb_auth_base_t ***)(base + N_PROXY_SERVER_AUTHS_OFFSET) = auths;
        *(int8_t *)(base + 0x204) = (int8_t)config->auth_num;

        for (i = 0; i < config->auth_num; ++i) {
            nb_config_auth_t *auth_config = &config->auths[i];
            nb_auth_base_t *auth;

            switch (auth_config->type) {
            case 1:
                auth = (nb_auth_base_t *)nb_auth_local_create(server, threads, i);
                break;
            case 2:
                auth = nb_auth_remote_create(server, threads, i);
                break;
            case 3:
                auth = nb_auth_jaguar_create(server, threads, i);
                break;
            case 4:
                auth = nb_auth_forward_create(server, threads, i);
                break;
            default:
                return false;
            }
            if (auth == NULL) {
                return false;
            }
            auths[i] = auth;

            if (!nb_auth_acl_init(auth)) {
                return false;
            }
            if (auth->do_load_config != NULL &&
                !auth->do_load_config(auth, auth_config)) {
                return false;
            }
            auth->need_start = auth_config->need_start;
        }

        for (i = 0; i < config->auth_num; ++i) {
            nb_auth_base_t *auth = auths[i];

            if (auth->need_start && auth->do_init != NULL &&
                !auth->do_init(auth)) {
                return false;
            }
        }
    }

    *(volatile int *)(base + N_PROXY_SERVER_RUNNING_OFFSET) = 1;
    for (i = 1; i < config->thread_num; ++i) {
        work_thread_t *thread =
            (work_thread_t *)((uint8_t *)threads + (size_t)i *
                                                   N_PROXY_THREAD_SIZE);

        memcpy((uint8_t *)thread + N_PROXY_THREAD_GLOBAL_CONFIG_OFFSET,
               &config->config_global, sizeof(config->config_global));
        if (!work_thread_start(server, thread)) {
            *(volatile int *)(base + N_PROXY_SERVER_RUNNING_OFFSET) = 0;
            return false;
        }
    }

    return true;
}

nb_server_t *nb_server_create(void)
{
    srand((unsigned int)time(NULL));
    return nproxy_calloc(1, 1049248);
}

int on_ev_loop(work_thread_t *thread)
{
    nb_server_t *server = *(nb_server_t **)thread;

    if (*(volatile int *)server == 0) {
        return -1;
    }
    return work_thread_do(thread);
}

void nb_server_run(nb_server_t *server)
{
    pf_run(on_ev_loop, *(void **)((uint8_t *)server +
                                  N_PROXY_SERVER_MAIN_THREAD_OFFSET));
}

void nb_server_close(nb_server_t *server)
{
    uint8_t *base = (uint8_t *)server;
    nb_config_server_t *config;
    work_thread_t *threads;
    nb_auth_base_t **auths;
    uint32_t i;

    if (server == NULL) {
        return;
    }
    *(volatile int *)(base + N_PROXY_SERVER_RUNNING_OFFSET) = 0;
    config = (nb_config_server_t *)(base + N_PROXY_SERVER_CONFIG_OFFSET);
    threads = *(work_thread_t **)(base + N_PROXY_SERVER_THREADS_OFFSET);
    if (threads != NULL) {
        for (i = 0; i < config->thread_num; ++i) {
            work_thread_t *thread =
                (work_thread_t *)((uint8_t *)threads +
                                  (size_t)i * N_PROXY_THREAD_SIZE);
            void *pthread = *(void **)((uint8_t *)thread + 8);

            if (pthread != NULL) {
                nproxy_thread_join(pthread);
            }
            work_thread_free(thread);
        }
        nproxy_free(threads);
    }

    auths = *(nb_auth_base_t ***)(base + N_PROXY_SERVER_AUTHS_OFFSET);
    if (auths != NULL) {
        for (i = 0; i < config->auth_num; ++i) {
            nb_auth_base_t *auth = auths[i];

            if (auth == NULL) {
                continue;
            }
            nb_auth_acl_free(auth);
            if (auth->do_free != NULL) {
                auth->do_free(auth);
            }
        }
        nproxy_free(auths);
    }

    nb_server_free_config(config);
    nproxy_free(server);
}
