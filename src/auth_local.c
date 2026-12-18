#include "n_proxy.h"

/*
 * Source map: src/x_auth_local.c, binary addresses:
 *   nb_auth_local_create                 0x4274e0
 *   nb_auth_local_do_load_config         0x426f30
 *   nb_auth_local_do_check               0x4268e0
 *   nb_auth_local_do_acl                 0x4269f0
 *   nb_auth_local_do_auth                0x4273e0
 *   x_auth_local_do_auth_callback       0x426b70 (.part.0)
 *
 * Logging calls are represented by nproxy_log_event(), which is a semantic
 * placeholder for the vendor's printf/syslog pair.  Control flow and state
 * mutation match the disassembly.
 */

static void nproxy_log_event(const char *event, uint32_t index,
                             const void *detail)
{
    (void)event;
    (void)index;
    (void)detail;
}

static void nproxy_str_release(nb_str_t *str)
{
    if (str->data != NULL) {
        nproxy_free(str->data);
    }
    str->data = NULL;
    str->len = 0;
}

static void local_user_free(nb_auth_user_info_t *user)
{
    if (user == NULL) {
        return;
    }
    nproxy_str_release(&user->uname);
    nproxy_str_release(&user->passwd);
    nproxy_str_release(&user->egress_if_name);
    nproxy_free(user);
}

void local_user_free_cb(dict *d, nb_auth_user_info_t *user)
{
    (void)d;
    local_user_free(user);
}

int ngx_str_compare_cb(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return !ngx_str_equals(lhs, rhs);
}

uint64_t ngx_str_hash_cb(const void *key)
{
    const nb_str_t *str = key;

    return dictGenHashFunction(str->data, str->len);
}

int uint64_compare_cb(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return *(const uint64_t *)lhs != *(const uint64_t *)rhs;
}

uint64_t uint64_hash_cb(const void *key)
{
    return dictGenHashFunction(key, sizeof(uint64_t));
}

static bool ipv6_is_nonzero(const struct in6_addr *addr)
{
    size_t i;

    for (i = 0; i < sizeof(addr->s6_addr); ++i) {
        if (addr->s6_addr[i] != 0) {
            return true;
        }
    }
    return false;
}

nb_auth_local_t *nb_auth_local_create(nb_server_t *server,
                                    work_thread_t *thread,
                                    uint32_t index)
{
    nb_auth_local_t *auth = nproxy_calloc(1, sizeof(*auth));

    if (auth == NULL) {
        return NULL;
    }

    auth->base.index = index;
    auth->base.type = 1;
    auth->base.do_load_config =
        (nb_auth_do_load_config)nb_auth_local_do_load_config;
    auth->base.do_init = (nb_auth_do_init)nb_auth_local_do_init;
    auth->base.do_check = (nb_auth_do_check)nb_auth_local_do_check;
    auth->base.do_free = (nb_auth_do_free)nb_auth_local_do_free;
    auth->base.do_auth = (nb_auth_do_auth)nb_auth_local_do_auth;
    auth->base.do_client_close =
        (nb_auth_do_client_close)nb_auth_local_do_client_close;
    auth->base.do_acl = (nb_auth_do_acl)nb_auth_local_do_acl;
    auth->base.do_flow_log =
        (nb_auth_do_flow_log)nb_auth_local_do_flow_log;
    auth->base.do_count_log =
        (nb_auth_do_count_log)nb_auth_local_do_count_log;
    auth->base.server = server;
    auth->base.thread = thread;

    auth->user_db = dictCreate();
    if (auth->user_db == NULL) {
        nb_auth_log_free(auth);
        nproxy_free(auth);
        return NULL;
    }

    auth->session_cache = dictCreateInt();
    if (auth->session_cache == NULL) {
        dictRelease(auth->user_db);
        nb_auth_log_free(auth);
        nproxy_free(auth);
        return NULL;
    }

    return auth;
}

bool nb_auth_local_do_load_config(nb_auth_local_t *auth,
                                 nb_config_auth_t *conf)
{
    nb_auth_user_info_t **loaded = NULL;
    uint32_t inserted = 0;
    uint32_t i;

    if (auth == NULL || conf == NULL || auth->user_db == NULL ||
        (conf->config.local.user_num != 0 && conf->config.local.users == NULL)) {
        return false;
    }

    auth->conf = conf;
    if (!nb_auth_log_load_config(auth, conf)) {
        nproxy_log_event("local auth log config failed", auth->base.index, NULL);
        auth->conf = NULL;
        return false;
    }

    if (conf->config.local.user_num == 0) {
        return true;
    }

    loaded = nproxy_calloc(conf->config.local.user_num, sizeof(*loaded));
    if (loaded == NULL) {
        auth->conf = NULL;
        return false;
    }

    for (i = 0; i < conf->config.local.user_num; ++i) {
        const nb_config_auth_local_user_t *src = &conf->config.local.users[i];
        nb_auth_user_info_t *user = nproxy_calloc(1, sizeof(*user));

        if (user == NULL) {
            nproxy_log_event("local auth user allocation failed",
                             auth->base.index, src);
            goto fail;
        }
        loaded[i] = user;

        if (!ngx_str_copy(&user->uname, &src->username) ||
            !ngx_str_copy(&user->passwd, &src->password)) {
            nproxy_log_event("local auth username/password copy failed",
                             auth->base.index, src);
            goto fail;
        }

        /*
         * rate_limit is documented and consumed as KiB/s.  Each direction gets
         * that rate (<<10 bytes/s) and a two-second burst (<<11 bytes).
         */
        token_bucket_init(&user->bucket_up,
                          (uint64_t)src->rate_limit << 10,
                          (uint64_t)src->rate_limit << 11);
        token_bucket_init(&user->bucket_down,
                          (uint64_t)src->rate_limit << 10,
                          (uint64_t)src->rate_limit << 11);

        if (src->egress_if_name.len != 0 &&
            !ngx_str_copy(&user->egress_if_name, &src->egress_if_name)) {
            nproxy_log_event("local auth egress interface copy failed",
                             auth->base.index, src);
            goto fail;
        }

        user->egress_ipv4_addr = src->egress_ipv4_addr;
        user->egress_ipv6_addr = src->egress_ipv6_addr;

        if (dictAdd(auth->user_db, &user->uname, user) != 0) {
            nproxy_log_event("local auth duplicate username",
                             auth->base.index, src);
            goto fail;
        }
        ++inserted;

        nproxy_log_event("local auth user loaded", auth->base.index, src);
    }

    nproxy_free(loaded);
    return true;

fail:
    for (i = 0; i < inserted; ++i) {
        dictDelete(auth->user_db, &loaded[i]->uname);
        loaded[i] = NULL; /* The dict value destructor owns inserted users. */
    }
    for (i = 0; i < conf->config.local.user_num; ++i) {
        if (loaded[i] != NULL) {
            local_user_free(loaded[i]);
        }
    }
    nproxy_free(loaded);
    auth->conf = NULL;
    return false;
}

void nb_auth_local_do_check(nb_auth_local_t *auth, uint64_t now_ms)
{
    if (auth == NULL ||
        auth->last_show_cache_time + N_PROXY_LOCAL_CHECK_INTERVAL_MS > now_ms) {
        return;
    }

    /*
     * The object at 0x4268e0 only reports session-cache size.  It does not
     * evict sessions here.  Cache cleanup happens on the auth/client-close
     * paths.
     */
    nproxy_log_event("local auth session cache", auth->base.index,
                     auth->session_cache);
    auth->last_show_cache_time = now_ms;
}

void nb_auth_local_do_acl(nb_auth_local_t *auth, nb_acl_request_msg_t *msg)
{
    nb_acl_result_msg_t *result;

    if (auth == NULL || msg == NULL) {
        return;
    }

    result = nproxy_calloc(1, sizeof(*result));
    if (result == NULL) {
        nproxy_log_event("local ACL result allocation failed",
                         auth->base.index, NULL);
        return;
    }

    result->session = msg->session;
    result->code = 0;
    result->auth_callback = msg->auth_callback;

    if (nb_target_match_in_cache(&auth->base.white_cache, &msg->acl_match)) {
        result->code = 0;
    } else if (nb_target_match_in_cache(&auth->base.black_cache,
                                       &msg->acl_match)) {
        result->code = N_PROXY_ACL_BLOCKED;
    }

    nb_auth_finish_acl(auth->base.server, msg->from_ipc_id, result);
}

static void nb_auth_local_do_auth_callback(
    nb_auth_local_t *auth, uint64_t session, uint32_t code,
    uint32_t from_ipc_id, nb_auth_callback auth_callback,
    nb_auth_user_info_t *info)
{
    nb_auth_result_msg_t *result = nproxy_calloc(1, sizeof(*result));

    if (result == NULL) {
        nproxy_log_event("local auth result allocation failed",
                         auth->base.index, NULL);
        return;
    }

    result->session = session;
    result->auth_index = (int8_t)auth->base.index;
    result->code = code;
    result->auth_callback = auth_callback;

    if (code == 0) {
        if (info == NULL || !ngx_str_copy(&result->log_token, &info->uname)) {
            nproxy_log_event("local auth result username copy failed",
                             auth->base.index, info);
            result->code = N_PROXY_INTERNAL_ERROR;
            goto finish;
        }

        if (info->egress_ipv4_addr != 0) {
            result->egress_ipv4_addr = info->egress_ipv4_addr;
        }
        if (ipv6_is_nonzero(&info->egress_ipv6_addr)) {
            result->egress_ipv6_addr = info->egress_ipv6_addr;
        }

        if (info->egress_if_name.len != 0 &&
            !ngx_str_update(&result->egress_if_name,
                            &info->egress_if_name)) {
            nproxy_log_event("local auth egress interface update failed",
                             auth->base.index, info);
            result->code = N_PROXY_INTERNAL_ERROR;
            goto finish;
        }

        if (dictAdd(auth->session_cache, (void *)(uintptr_t)session,
                    info) != 0) {
            nproxy_log_event("local auth session cache add failed",
                             auth->base.index, info);
            result->code = N_PROXY_INTERNAL_ERROR;
            goto finish;
        }

        result->code = 0;
        result->bucket_up = &info->bucket_up;
        if (auth->conf != NULL &&
            auth->conf->config.local.merge_rate_limit) {
            /* Matching merge mode charges both directions to the up bucket. */
            result->bucket_down = &info->bucket_up;
        } else {
            result->bucket_down = &info->bucket_down;
        }
    }

finish:
    nb_auth_finish_auth(auth->base.server, from_ipc_id, result);
}

void nb_auth_local_do_auth(nb_auth_local_t *auth, nb_auth_request_msg_t *msg)
{
    nb_auth_user_info_t *info;
    uint32_t code;

    if (auth == NULL || msg == NULL || msg->auth_callback == NULL) {
        return;
    }

    if (msg->username.len == 0 || msg->password.len == 0) {
        code = N_PROXY_HTTP_AUTH_REQUIRED;
        info = NULL;
        goto out;
    }

    if (auth->user_db == NULL) {
        code = N_PROXY_INTERNAL_ERROR;
        info = NULL;
        goto out;
    }

    info = dictFetchValue(auth->user_db, &msg->username);
    if (info == NULL || !nb_password_verify(&info->passwd, &msg->password)) {
        code = N_PROXY_HTTP_AUTH_REQUIRED;
        info = NULL;
        goto out;
    }

    code = 0;
    if (msg->acl_match.target_host.len != 0 &&
        !nb_target_match_in_cache(&auth->base.white_cache,
                                 &msg->acl_match) &&
        nb_target_match_in_cache(&auth->base.black_cache,
                                &msg->acl_match)) {
        code = N_PROXY_ACL_BLOCKED;
    }

out:
    nb_auth_local_do_auth_callback(
        auth, msg->session, code, msg->from_ipc_id, msg->auth_callback, info);
}

void nb_auth_local_do_client_close(nb_auth_local_t *auth, uint64_t session)
{
    if (auth == NULL || auth->session_cache == NULL) {
        return;
    }
    dictDelete(auth->session_cache, (void *)(uintptr_t)session);
}

bool nb_auth_local_do_init(nb_auth_local_t *auth)
{
    return auth != NULL && nb_auth_log_init(auth);
}

void nb_auth_local_do_free(nb_auth_local_t *auth)
{
    if (auth == NULL) {
        return;
    }
    if (auth->user_db != NULL) {
        dictRelease(auth->user_db);
    }
    if (auth->session_cache != NULL) {
        dictRelease(auth->session_cache);
    }
    nb_auth_log_free(auth);
    nproxy_free(auth);
}

void nb_auth_local_do_count_log(nb_auth_local_t *auth, void *msg)
{
    uint64_t session;
    nb_auth_user_info_t *user;

    if (auth == NULL || msg == NULL) {
        return;
    }

    session = *(uint64_t *)msg;
    if (auth->session_cache == NULL) {
        return;
    }
    user = dictFetchValue(auth->session_cache, (void *)(uintptr_t)session);
    if (user == NULL || auth->base.count_log == NULL) {
        return;
    }
    nb_count_log_do_msg(auth->base.count_log, msg, user);
}

void nb_auth_local_do_flow_log(nb_auth_local_t *auth, void *msg)
{
    uint64_t session;
    nb_auth_user_info_t *user;

    if (auth == NULL || msg == NULL) {
        return;
    }

    session = *(uint64_t *)msg;
    if (auth->session_cache == NULL) {
        return;
    }
    user = dictFetchValue(auth->session_cache, (void *)(uintptr_t)session);
    if (user == NULL) {
        return;
    }

    if (auth->base.charge_flow_log != NULL) {
        nb_flow_log_do_msg(auth->base.charge_flow_log, msg, user);
    }
    if (auth->base.stats_flow_log != NULL) {
        nb_flow_log_do_msg(auth->base.stats_flow_log, msg, user);
    }
    if (auth->base.detail_flow_log != NULL) {
        nb_flow_log_do_msg(auth->base.detail_flow_log, msg, user);
    }
    if (auth->base.charge_flow_report != NULL) {
        nb_flow_report_do_msg(auth->base.charge_flow_report, msg, user);
    }
    if (auth->base.stats_flow_report != NULL) {
        nb_flow_report_do_msg(auth->base.stats_flow_report, msg, user);
    }
}
