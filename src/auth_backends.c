#include "n_proxy.h"

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NB_AUTH_JAGUAR_SUFFIX "jaguar.xiaoxi.tech.com"
#define NB_AUTH_OK 0U
#define NB_AUTH_REQUIRED 407U
#define NB_AUTH_ACL_BLOCKED 645U
#define NB_AUTH_INTERNAL 615U

#ifndef INADDR_ANY
#define INADDR_ANY ((in_addr_t)0x00000000U)
#endif

static uint64_t auth_now_ms(work_thread_t *thread)
{
    return thread != NULL
               ? *(const uint64_t *)((const uint8_t *)thread + 0x3778)
               : 0;
}

static void auth_free_string(nb_str_t *str)
{
    if (str != NULL) {
        nproxy_free(str->data);
        str->data = NULL;
        str->len = 0;
    }
}

static bool auth_copy_string(nb_str_t *dst, const nb_str_t *src)
{
    return dst != NULL && ngx_str_copy(dst, src);
}

static bool auth_copy_chars(nb_str_t *dst, const char *data, size_t len)
{
    nb_str_t tmp;

    tmp.data = (uint8_t *)data;
    tmp.len = len;
    return dst != NULL && ngx_str_copy(dst, &tmp);
}

static nb_user_key_node_t *auth_remote_user_key(nb_auth_remote_t *auth,
                                               const nb_str_t *key)
{
    return auth != NULL && auth->user_key_cache != NULL
               ? dictFetchValue(auth->user_key_cache, (void *)key)
               : NULL;
}

static nb_user_token_node_t *auth_remote_user_token(nb_auth_remote_t *auth,
                                                   const nb_str_t *token)
{
    return auth != NULL && auth->user_token_cache != NULL
               ? dictFetchValue(auth->user_token_cache, (void *)token)
               : NULL;
}

static nb_session_node_t *auth_remote_session(nb_auth_remote_t *auth,
                                             uint64_t session)
{
    return auth != NULL && auth->session_cache != NULL
               ? dictFetchValue(auth->session_cache,
                                (void *)(uintptr_t)session)
               : NULL;
}

void auth_session_cache_free_cb(dict *d, void *v)
{
    (void)d;
    nproxy_free(v);
}

void is_region_prohibited(void)
{
}

void resource_baochao_free_cb(dict *d, void *v)
{
    (void)d;
    nproxy_free(v);
}

void forward_user_free_cb(dict *d, void *v)
{
    nb_auth_forward_user_t *user = v;

    (void)d;
    if (user == NULL) {
        return;
    }
    auth_free_string(&user->username);
    auth_free_string(&user->password);
    if (user->session_cache != NULL) {
        dictRelease(user->session_cache);
    }
    nproxy_free(user);
}

void resource_moxin_free_cb(dict *d, void *v)
{
    (void)d;
    nproxy_free(v);
}

void nb_auth_request_node_free_cb(dict *d, void *v)
{
    nb_auth_request_node_t *node = v;

    (void)d;
    if (node == NULL) {
        return;
    }
    nb_timer_del(&node->timeout);
    auth_free_string(&node->user_key);
    nproxy_free(node->request_buf.start);
    nproxy_free(node);
}

void nb_user_key_failed_node_free_cb(dict *d, void *v)
{
    nb_user_key_failed_node_t *node = v;

    (void)d;
    if (node == NULL) {
        return;
    }
    nb_timer_del(&node->timeout);
    auth_free_string(&node->user_key);
    nproxy_free(node);
}

void nb_user_key_node_free_cb(dict *d, void *v)
{
    nb_user_key_node_t *node = v;

    (void)d;
    if (node == NULL) {
        return;
    }
    nb_timer_del(&node->timeout);
    auth_free_string(&node->user_key);
    auth_free_string(&node->user_token);
    auth_free_string(&node->log_token);
    auth_free_string(&node->flow_token);
    auth_free_string(&node->stats_token);
    auth_free_string(&node->detail_token);
    auth_free_string(&node->real_ip);
    auth_free_string(&node->replace_mode);
    nb_forward_member_free(&node->forward);
    if (node->pending_auth_session_cache != NULL) {
        dictRelease(node->pending_auth_session_cache);
    }
    if (node->pending_verify_session_cache != NULL) {
        dictRelease(node->pending_verify_session_cache);
    }
    if (node->authenticated_session_cache != NULL) {
        dictRelease(node->authenticated_session_cache);
    }
    nproxy_free(node);
}

void nb_user_token_node_free_cb(dict *d, void *v)
{
    nb_user_token_node_t *node = v;

    (void)d;
    if (node == NULL) {
        return;
    }
    nb_timer_del(&node->timeout);
    auth_free_string(&node->user_token);
    if (node->authenticated_session_cache != NULL) {
        dictRelease(node->authenticated_session_cache);
    }
    nproxy_free(node);
}

void nb_session_node_free_cb(dict *d, void *v)
{
    nb_session_node_t *node = v;

    (void)d;
    if (node == NULL) {
        return;
    }
    auth_free_string(&node->user_key);
    auth_free_string(&node->user_token);
    auth_free_string(&node->detail_token);
    nproxy_free(node);
}

void conn_pool_extra_free_cb(dict *d, void *v)
{
    (void)d;
    nproxy_free(v);
}

void nb_auth_show_log(void)
{
}

/* ---------------------------------------------------------------- forward */

void nb_auth_forward_get_section(void)
{
}

void nb_auth_forward_load_resource(void)
{
}

void nb_auth_forward_load_resource_moxin_parse_region(void)
{
}

void nb_auth_forward_load_resource_moxin_add_region_cache(void)
{
}

void nb_auth_forward_load_resource_moxin(void)
{
}

void nb_auth_forward_load_resource_baochao(void)
{
}

void nb_auth_forward_add_user(void)
{
}

bool nb_auth_forward_do_load_config(void *auth_ptr, nb_config_auth_t *conf)
{
    nb_auth_forward_t *auth = auth_ptr;
    nb_config_auth_forward_t *fconf;
    uint32_t i;

    if (auth == NULL || conf == NULL) {
        return false;
    }
    auth->conf = conf;
    if (!nb_auth_log_load_config((nb_auth_local_t *)auth, conf)) {
        return false;
    }
    if (auth->user_db != NULL) {
        dictRelease(auth->user_db);
    }
    auth->user_db = dictCreate();
    if (auth->user_db == NULL) {
        return false;
    }
    fconf = &conf->config.forward;
    for (i = 0; i < fconf->user_num; ++i) {
        nb_config_auth_forward_user_t *src = &fconf->users[i];
        nb_auth_forward_user_t *user = nproxy_calloc(1, sizeof(*user));

        if (user == NULL) {
            return false;
        }
        if (!auth_copy_string(&user->username, &src->username) ||
            !auth_copy_string(&user->password, &src->password)) {
            forward_user_free_cb(NULL, user);
            return false;
        }
        user->forward = &src->forward;
        user->rate_limit = src->rate_limit;
        user->conn_limit = src->conn_limit;
        user->session_cache = dictCreateInt();
        if (user->session_cache == NULL) {
            forward_user_free_cb(NULL, user);
            return false;
        }
        token_bucket_init(&user->bucket_up, src->rate_limit << 10,
                          src->rate_limit << 11);
        token_bucket_init(&user->bucket_down, src->rate_limit << 10,
                          src->rate_limit << 11);
        if (dictAdd(auth->user_db, (void *)&user->username, user) != 0) {
            forward_user_free_cb(NULL, user);
            return false;
        }
    }
    return true;
}

bool nb_auth_forward_do_init(void *auth_ptr)
{
    nb_auth_forward_t *auth = auth_ptr;

    return auth != NULL && nb_auth_log_init((nb_auth_local_t *)auth);
}

void nb_auth_forward_do_check(void *auth_ptr, uint64_t now_time)
{
    nb_auth_forward_t *auth = auth_ptr;

    if (auth != NULL &&
        auth->last_resource_file_check_time + 60000U < now_time) {
        auth->last_resource_file_check_time = now_time;
    }
}

void nb_auth_forward_do_free(void *auth_ptr)
{
    nb_auth_forward_t *auth = auth_ptr;

    if (auth == NULL) {
        return;
    }
    if (auth->user_db != NULL) {
        dictRelease(auth->user_db);
    }
    if (auth->resource_cache != NULL) {
        dictRelease(auth->resource_cache);
    }
    if (auth->session_cache != NULL) {
        dictRelease(auth->session_cache);
    }
    nb_auth_log_free((nb_auth_local_t *)auth);
    nproxy_free(auth);
}

static void nb_auth_forward_finish(nb_auth_forward_t *auth,
                                   nb_auth_request_msg_t *msg,
                                   nb_auth_forward_user_t *user,
                                   uint32_t code)
{
    nb_auth_result_msg_t *result = nproxy_calloc(1, sizeof(*result));

    if (result == NULL) {
        return;
    }
    result->session = msg->session;
    result->auth_index = (int8_t)auth->base.index;
    result->code = code;
    result->auth_callback = msg->auth_callback;
    if (code == NB_AUTH_OK && user != NULL) {
        if (user->forward != NULL &&
            !nb_auth_result_msg_fill_forward(
                result, &user->forward->host, user->forward->port,
                user->forward->proto, &user->forward->username,
                &user->forward->password, user->forward->udp_port)) {
            result->code = NB_AUTH_INTERNAL;
        } else {
            result->bucket_up = &user->bucket_up;
            result->bucket_down = &user->bucket_down;
            if (!auth_copy_string(&result->log_token, &user->username)) {
                result->code = NB_AUTH_INTERNAL;
            }
        }
    }
    nb_auth_finish_auth(auth->base.server, msg->from_ipc_id, result);
}

void nb_auth_forward_do_auth_moxin(void)
{
}

void nb_auth_forward_do_auth_baochao(void)
{
}

void nb_auth_forward_do_auth_xiaodong(void)
{
}

void nb_auth_forward_do_auth(void *auth_ptr, nb_auth_request_msg_t *msg)
{
    nb_auth_forward_t *auth = auth_ptr;
    nb_auth_forward_user_t *user;

    if (auth == NULL || msg == NULL || msg->auth_callback == NULL) {
        return;
    }
    if (msg->username.len == 0 || msg->password.len == 0 ||
        auth->user_db == NULL) {
        nb_auth_forward_finish(auth, msg, NULL, NB_AUTH_REQUIRED);
        return;
    }
    if (msg->acl_match.target_host.len != 0 &&
        !nb_target_match_in_cache(&auth->base.white_cache,
                                  &msg->acl_match) &&
        nb_target_match_in_cache(&auth->base.black_cache,
                                 &msg->acl_match)) {
        nb_auth_forward_finish(auth, msg, NULL, NB_AUTH_ACL_BLOCKED);
        return;
    }
    user = dictFetchValue(auth->user_db, &msg->username);
    if (user == NULL || !ngx_str_equals(&user->password, &msg->password)) {
        nb_auth_forward_finish(auth, msg, NULL, NB_AUTH_REQUIRED);
        return;
    }
    nb_auth_forward_finish(auth, msg, user, NB_AUTH_OK);
}

void nb_auth_forward_do_acl(void *auth_ptr, nb_acl_request_msg_t *msg)
{
    nb_auth_forward_t *auth = auth_ptr;
    nb_acl_result_msg_t *result;

    if (auth == NULL || msg == NULL) {
        return;
    }
    result = nproxy_calloc(1, sizeof(*result));
    if (result == NULL) {
        return;
    }
    result->session = msg->session;
    result->auth_callback = msg->auth_callback;
    if (!nb_target_match_in_cache(&auth->base.white_cache, &msg->acl_match) &&
        nb_target_match_in_cache(&auth->base.black_cache, &msg->acl_match)) {
        result->code = NB_AUTH_ACL_BLOCKED;
    }
    nb_auth_finish_acl(auth->base.server, msg->from_ipc_id, result);
}

void nb_auth_forward_do_client_close(void *auth_ptr, uint64_t session)
{
    nb_auth_forward_t *auth = auth_ptr;

    if (auth != NULL && auth->session_cache != NULL) {
        dictDelete(auth->session_cache, (void *)(uintptr_t)session);
    }
}

void nb_auth_forward_do_flow_log(void *auth_ptr, void *msg)
{
    nb_auth_forward_t *auth = auth_ptr;

    if (auth != NULL && auth->base.charge_flow_log != NULL) {
        nb_flow_log_do_msg(auth->base.charge_flow_log, msg, NULL);
    }
}

void nb_auth_forward_do_count_log(void *auth_ptr, void *msg)
{
    nb_auth_forward_t *auth = auth_ptr;

    if (auth != NULL && auth->base.count_log != NULL) {
        nb_count_log_do_msg(auth->base.count_log, msg, NULL);
    }
}

nb_auth_base_t *nb_auth_forward_create(nb_server_t *server,
                                      work_thread_t *thread, uint32_t index)
{
    nb_auth_forward_t *auth = nproxy_calloc(1, sizeof(*auth));

    if (auth == NULL) {
        return NULL;
    }
    auth->base.server = server;
    auth->base.thread = thread;
    auth->base.index = index;
    auth->base.type = 4;
    auth->base.do_load_config = nb_auth_forward_do_load_config;
    auth->base.do_init = nb_auth_forward_do_init;
    auth->base.do_check = nb_auth_forward_do_check;
    auth->base.do_free = nb_auth_forward_do_free;
    auth->base.do_auth = nb_auth_forward_do_auth;
    auth->base.do_acl = nb_auth_forward_do_acl;
    auth->base.do_client_close = nb_auth_forward_do_client_close;
    auth->base.do_flow_log = nb_auth_forward_do_flow_log;
    auth->base.do_count_log = nb_auth_forward_do_count_log;
    auth->session_cache = dictCreateInt();
    if (auth->session_cache == NULL) {
        nproxy_free(auth);
        return NULL;
    }
    return &auth->base;
}

/* ----------------------------------------------------------------- jaguar */

void nb_auth_jaguar_do_check(void *auth_ptr, uint64_t now_time)
{
    (void)auth_ptr;
    (void)now_time;
}

void nb_auth_jaguar_do_client_close(void *auth_ptr, uint64_t session)
{
    nb_auth_jaguar_t *auth = auth_ptr;

    if (auth != NULL && auth->session_cache != NULL) {
        dictDelete(auth->session_cache, (void *)(uintptr_t)session);
    }
}

void nb_auth_jaguar_do_free(void *auth_ptr)
{
    nb_auth_jaguar_t *auth = auth_ptr;

    if (auth == NULL) {
        return;
    }
    if (auth->session_cache != NULL) {
        dictRelease(auth->session_cache);
    }
    nb_auth_log_free((nb_auth_local_t *)auth);
    nproxy_free(auth);
}

static bool jaguar_password_ok(const nb_auth_request_msg_t *msg)
{
    uint8_t input[1024];
    uint8_t digest[16];
    char hex[33];
    size_t total;
    size_t i;
    static const char digits[] = "0123456789ABCDEF";

    if (msg->username.len == 0 || msg->password.len != 32) {
        return false;
    }
    total = msg->username.len + sizeof(NB_AUTH_JAGUAR_SUFFIX) - 1U;
    if (total > sizeof(input)) {
        return false;
    }
    memcpy(input, msg->username.data, msg->username.len);
    memcpy(input + msg->username.len, NB_AUTH_JAGUAR_SUFFIX,
           sizeof(NB_AUTH_JAGUAR_SUFFIX) - 1U);
    nb_md5(input, total, digest);
    for (i = 0; i < 16; ++i) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 0x0fU];
    }
    return memcmp(hex, msg->password.data, 32) == 0;
}

static bool jaguar_take_token(const nb_str_t *username, size_t *end,
                              nb_str_t *out)
{
    size_t pos;

    if (username == NULL || out == NULL || username->len == 0) {
        return false;
    }
    pos = *end;
    while (pos > 0 && username->data[pos] != '-') {
        --pos;
    }
    if (username->data[pos] == '-') {
        out->data = username->data + pos + 1;
        out->len = *end - pos;
        *end = pos == 0 ? 0 : pos - 1;
        return true;
    }
    if (pos == 0) {
        out->data = username->data;
        out->len = *end + 1;
        *end = 0;
        return true;
    }
    return false;
}

void nb_auth_jaguar_do_acl(void *auth_ptr, nb_acl_request_msg_t *msg)
{
    nb_auth_jaguar_t *auth = auth_ptr;
    nb_acl_result_msg_t *result;

    if (auth == NULL || msg == NULL) {
        return;
    }
    result = nproxy_calloc(1, sizeof(*result));
    if (result == NULL) {
        return;
    }
    result->session = msg->session;
    result->auth_callback = msg->auth_callback;
    if (!nb_target_match_in_cache(&auth->base.white_cache, &msg->acl_match) &&
        nb_target_match_in_cache(&auth->base.black_cache, &msg->acl_match)) {
        result->code = NB_AUTH_ACL_BLOCKED;
    }
    nb_auth_finish_acl(auth->base.server, msg->from_ipc_id, result);
}

void nb_auth_jaguar_do_auth(void *auth_ptr, nb_auth_request_msg_t *msg)
{
    nb_auth_jaguar_t *auth = auth_ptr;
    nb_auth_result_msg_t *result;
    nb_session_node_t *session_node;
    nb_str_t token[4];
    size_t end;
    uint16_t port = 0;
    uint32_t code = NB_AUTH_REQUIRED;

    if (auth == NULL || msg == NULL || msg->auth_callback == NULL) {
        return;
    }
    result = nproxy_calloc(1, sizeof(*result));
    if (result == NULL) {
        return;
    }
    result->session = msg->session;
    result->auth_index = (int8_t)auth->base.index;
    result->auth_callback = msg->auth_callback;
    if (msg->acl_match.target_host.len != 0 &&
        !nb_target_match_in_cache(&auth->base.white_cache,
                                  &msg->acl_match) &&
        nb_target_match_in_cache(&auth->base.black_cache,
                                 &msg->acl_match)) {
        code = NB_AUTH_ACL_BLOCKED;
        goto finish;
    }
    if (!jaguar_password_ok(msg)) {
        goto finish;
    }
    end = msg->username.len == 0 ? 0 : msg->username.len - 1;
    if (!jaguar_take_token(&msg->username, &end, &token[0]) ||
        !jaguar_take_token(&msg->username, &end, &token[1]) ||
        !jaguar_take_token(&msg->username, &end, &token[2]) ||
        !jaguar_take_token(&msg->username, &end, &token[3])) {
        goto finish;
    }
    {
        char port_buf[16];
        size_t take = token[0].len < sizeof(port_buf) - 1U
                          ? token[0].len
                          : sizeof(port_buf) - 1U;
        memcpy(port_buf, token[0].data, take);
        port_buf[take] = '\0';
        if (sscanf(port_buf, "%hu", &port) != 1) {
            goto finish;
        }
    }
    if (!nb_auth_result_msg_fill_forward(result, &token[1], port, 3,
                                         &token[3], &token[2], -1)) {
        code = NB_AUTH_INTERNAL;
        goto finish;
    }
    session_node = nproxy_calloc(1, sizeof(*session_node));
    if (session_node == NULL) {
        code = NB_AUTH_INTERNAL;
        goto finish;
    }
    session_node->session = msg->session;
    if (!auth_copy_string(&session_node->user_key, &msg->username)) {
        nb_session_node_free_cb(NULL, session_node);
        code = NB_AUTH_INTERNAL;
        goto finish;
    }
    if (dictAdd(auth->session_cache, (void *)(uintptr_t)msg->session,
                session_node) != 0) {
        nb_session_node_free_cb(NULL, session_node);
        code = NB_AUTH_INTERNAL;
        goto finish;
    }
    code = NB_AUTH_OK;
finish:
    result->code = code;
    nb_auth_finish_auth(auth->base.server, msg->from_ipc_id, result);
}

void nb_auth_jaguar_do_flow_log(void *auth_ptr, void *msg)
{
    nb_auth_jaguar_t *auth = auth_ptr;

    if (auth != NULL && auth->base.charge_flow_log != NULL) {
        nb_flow_log_do_msg(auth->base.charge_flow_log, msg, NULL);
    }
}

void nb_auth_jaguar_do_count_log(void *auth_ptr, void *msg)
{
    nb_auth_jaguar_t *auth = auth_ptr;

    if (auth != NULL && auth->base.count_log != NULL) {
        nb_count_log_do_msg(auth->base.count_log, msg, NULL);
    }
}

nb_auth_base_t *nb_auth_jaguar_create(nb_server_t *server,
                                     work_thread_t *thread, uint32_t index)
{
    nb_auth_jaguar_t *auth = nproxy_calloc(1, sizeof(*auth));

    if (auth == NULL) {
        return NULL;
    }
    auth->base.server = server;
    auth->base.thread = thread;
    auth->base.index = index;
    auth->base.type = 3;
    auth->base.do_check = nb_auth_jaguar_do_check;
    auth->base.do_free = nb_auth_jaguar_do_free;
    auth->base.do_auth = nb_auth_jaguar_do_auth;
    auth->base.do_acl = nb_auth_jaguar_do_acl;
    auth->base.do_client_close = nb_auth_jaguar_do_client_close;
    auth->base.do_flow_log = nb_auth_jaguar_do_flow_log;
    auth->base.do_count_log = nb_auth_jaguar_do_count_log;
    auth->session_cache = dictCreateInt();
    if (auth->session_cache == NULL) {
        nproxy_free(auth);
        return NULL;
    }
    return &auth->base;
}

/* ----------------------------------------------------------------- remote */

void nb_auth_remote_create_key_by_req(void)
{
}

void nb_auth_remote_create_key_by_req_no_merge(void)
{
}

static bool auth_remote_make_key(const nb_auth_request_msg_t *msg,
                                 nb_str_t *key)
{
    char buf[512];
    int len;

    len = snprintf(buf, sizeof(buf), "%08x|%08x|%04x|%.*s|%.*s",
                   (unsigned)msg->localaddr, (unsigned)msg->peeraddr,
                   (unsigned)msg->listen_proto, (int)msg->username.len,
                   (const char *)msg->username.data,
                   (int)msg->password.len,
                   (const char *)msg->password.data);
    if (len <= 0 || (size_t)len >= sizeof(buf)) {
        return false;
    }
    return auth_copy_chars(key, buf, (size_t)len);
}

void nb_auth_remote_add_user_key_failed_cache(nb_auth_remote_t *auth,
                                              nb_str_t *user_key,
                                              uint32_t code)
{
    nb_user_key_failed_node_t *node;

    if (auth == NULL || user_key == NULL || auth->user_key_failed_cache == NULL) {
        return;
    }
    node = nproxy_calloc(1, sizeof(*node));
    if (node == NULL) {
        return;
    }
    node->auth = auth;
    node->code = code;
    if (!auth_copy_string(&node->user_key, user_key) ||
        dictAdd(auth->user_key_failed_cache, &node->user_key, node) != 0) {
        nb_user_key_failed_node_free_cb(NULL, node);
    }
}

static bool auth_remote_new_buf(buf_t *buf)
{
    return buf != NULL && buf_alloc(buf, 512);
}

static uint32_t auth_remote_next_request(nb_auth_remote_t *auth)
{
    if (auth->request_id == 0xffffffffU) {
        auth->request_id = 1;
    } else {
        ++auth->request_id;
    }
    return auth->request_id;
}

static bool auth_remote_write_common(buf_t *buf, const char *action_key,
                                     int64_t action, uint32_t request_id,
                                     const nb_auth_request_msg_t *msg,
                                     bool domain)
{
    if (!bjson_raw_write_object_key(buf, action_key, 1) ||
        !bjson_raw_write_int(buf, action) ||
        !bjson_raw_write_object_key(buf, "i", 1) ||
        !bjson_raw_write_int(buf, request_id) ||
        !bjson_raw_write_object_key(buf, "u", 1) ||
        !bjson_raw_write_string(buf, (const char *)msg->username.data,
                                msg->username.len) ||
        !bjson_raw_write_object_key(buf, "p", 1) ||
        !bjson_raw_write_string(buf, (const char *)msg->password.data,
                                msg->password.len)) {
        return false;
    }
    if (domain && msg->acl_match.target_host.len != 0) {
        if (!bjson_raw_write_object_key(buf, "th", 2) ||
            !bjson_raw_write_string(buf,
                                    (const char *)msg->acl_match.target_host.data,
                                    msg->acl_match.target_host.len)) {
            return false;
        }
    }
    return true;
}

nb_auth_request_node_t *nb_auth_remote_create_auth_request(
    nb_auth_remote_t *auth, nb_auth_request_msg_t *msg, nb_user_key_node_t *node,
    uint32_t type)
{
    nb_auth_request_node_t *request;
    static const size_t key_lens_no_domain[] = {1, 1, 1, 1};
    static const size_t key_lens_domain[] = {1, 1, 1, 1, 2};
    bool domain = msg->acl_match.target_host.len != 0;
    size_t count;

    if (auth == NULL || msg == NULL || node == NULL) {
        return NULL;
    }
    request = nproxy_calloc(1, sizeof(*request));
    if (request == NULL || !auth_remote_new_buf(&request->request_buf)) {
        nproxy_free(request);
        return NULL;
    }
    request->auth = auth;
    request->request_id = auth_remote_next_request(auth);
    request->type = type;
    request->session = msg->session;
    request->port_id = msg->port_id;
    request->bind_addr = msg->bind_addr;
    request->start_time = auth_now_ms(auth->base.thread);
    if (!auth_copy_string(&request->user_key, &node->user_key)) {
        nb_auth_request_node_free_cb(NULL, request);
        return NULL;
    }
    count = domain ? 5U : 4U;
    if (!bjson_raw_write_object_by_array(
            &request->request_buf, count,
            (size_t *)(domain ? key_lens_domain : key_lens_no_domain))) {
        nb_auth_request_node_free_cb(NULL, request);
        return NULL;
    }
    if (!auth_remote_write_common(&request->request_buf, "a",
                                  type == 2 ? 2 : 1, request->request_id,
                                  msg, domain)) {
        nb_auth_request_node_free_cb(NULL, request);
        return NULL;
    }
    return request;
}

void nb_auth_remote_create_user_token_node(void)
{
}

static nb_user_token_node_t *auth_remote_ensure_user_token(
    nb_auth_remote_t *auth, const nb_str_t *token)
{
    nb_user_token_node_t *node;

    if (auth == NULL || token == NULL || token->len == 0) {
        return NULL;
    }
    node = auth_remote_user_token(auth, token);
    if (node != NULL) {
        return node;
    }
    node = nproxy_calloc(1, sizeof(*node));
    if (node == NULL) {
        return NULL;
    }
    node->auth = auth;
    if (!auth_copy_string(&node->user_token, token) ||
        dictAdd(auth->user_token_cache, &node->user_token, node) != 0) {
        nb_user_token_node_free_cb(NULL, node);
        return NULL;
    }
    node->bucket_up = &node->inline_bucket_up;
    node->bucket_down = &node->inline_bucket_down;
    node->authenticated_session_cache = dictCreateInt();
    return node;
}

static nb_user_key_node_t *auth_remote_ensure_user_key(
    nb_auth_remote_t *auth, const nb_str_t *key)
{
    nb_user_key_node_t *node;

    node = auth_remote_user_key(auth, key);
    if (node != NULL) {
        return node;
    }
    node = nproxy_calloc(1, sizeof(*node));
    if (node == NULL) {
        return NULL;
    }
    node->auth = auth;
    if (!auth_copy_string(&node->user_key, key) ||
        dictAdd(auth->user_key_cache, &node->user_key, node) != 0) {
        nb_user_key_node_free_cb(NULL, node);
        return NULL;
    }
    node->pending_auth_session_cache = dictCreateInt();
    node->pending_verify_session_cache = dictCreateInt();
    node->authenticated_session_cache = dictCreateInt();
    if (node->pending_auth_session_cache == NULL ||
        node->pending_verify_session_cache == NULL ||
        node->authenticated_session_cache == NULL) {
        dictDelete(auth->user_key_cache, &node->user_key);
        return NULL;
    }
    node->cache_time = auth->conf != NULL
                           ? auth->conf->config.remote.cache_timeout
                           : 0;
    node->cache_expire_time = auth_now_ms(auth->base.thread) +
                              (uint64_t)node->cache_time * 1000U;
    return node;
}

static bool auth_remote_send(nb_auth_remote_t *auth, buf_t *buf,
                             uint32_t request_id)
{
    nb_config_auth_remote_t *conf;
    struct sockaddr_in addr;
    uint32_t index;

    if (auth == NULL || auth->conf == NULL || buf == NULL ||
        auth->auth_fd_count == 0) {
        return false;
    }
    conf = &auth->conf->config.remote;
    if (conf->server_num == 0 || conf->servers == NULL) {
        return false;
    }
    index = request_id % conf->server_num;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(conf->servers[index].server_port);
    addr.sin_addr.s_addr =
        inet_ntoaddr((const char *)conf->servers[index].server_host.data,
                     conf->servers[index].server_host.len);
    index = auth->auth_fd_index++ % auth->auth_fd_count;
    return sendto(auth->auth_fds[index], buf->start,
                  (size_t)(buf->last - buf->start), 0,
                  (struct sockaddr *)&addr, sizeof(addr)) >= 0;
}

bool nb_auth_remote_send_auth_request(nb_auth_remote_t *auth,
                                      nb_auth_request_msg_t *msg,
                                      nb_session_node_t *session_node)
{
    nb_user_key_node_t *node;
    nb_auth_request_node_t *request;

    if (auth == NULL || msg == NULL || session_node == NULL) {
        return false;
    }
    node = auth_remote_ensure_user_key(auth, &session_node->user_key);
    if (node == NULL) {
        return false;
    }
    request = nb_auth_remote_create_auth_request(auth, msg, node, 1);
    if (request == NULL) {
        return false;
    }
    if (dictAdd(auth->auth_request_cache,
                (void *)(uintptr_t)request->request_id, request) != 0) {
        nb_auth_request_node_free_cb(NULL, request);
        return false;
    }
    return auth_remote_send(auth, &request->request_buf,
                            request->request_id);
}

bool nb_auth_remote_send_verify_request(nb_auth_remote_t *auth,
                                        nb_session_node_t *session_node,
                                        nb_user_key_node_t *user_key_node)
{
    nb_auth_request_msg_t msg;
    nb_auth_request_node_t *request;

    if (auth == NULL || session_node == NULL || user_key_node == NULL) {
        return false;
    }
    memset(&msg, 0, sizeof(msg));
    msg.session = session_node->session;
    msg.auth_index = (int8_t)auth->base.index;
    msg.port_id = session_node->port_id;
    msg.bind_addr = session_node->bind_addr;
    msg.listen_proto = session_node->listen_proto;
    msg.username = session_node->user_key;
    msg.password = user_key_node->user_token;
    msg.acl_match = session_node->acl_match;
    request = nb_auth_remote_create_auth_request(auth, &msg, user_key_node, 2);
    if (request == NULL) {
        return false;
    }
    if (dictAdd(auth->auth_request_cache,
                (void *)(uintptr_t)request->request_id, request) != 0) {
        nb_auth_request_node_free_cb(NULL, request);
        return false;
    }
    return auth_remote_send(auth, &request->request_buf,
                            request->request_id);
}

nb_auth_request_node_t *nb_auth_remote_create_verify_request(
    nb_auth_remote_t *auth, nb_session_node_t *session_node,
    nb_user_key_node_t *user_key_node)
{
    nb_auth_request_msg_t msg;

    if (auth == NULL || session_node == NULL || user_key_node == NULL) {
        return NULL;
    }
    memset(&msg, 0, sizeof(msg));
    msg.session = session_node->session;
    msg.auth_index = (int8_t)auth->base.index;
    msg.port_id = session_node->port_id;
    msg.bind_addr = session_node->bind_addr;
    msg.listen_proto = session_node->listen_proto;
    msg.username = session_node->user_key;
    msg.password = user_key_node->user_token;
    msg.acl_match = session_node->acl_match;
    return nb_auth_remote_create_auth_request(auth, &msg, user_key_node, 2);
}

void nb_auth_remote_deal_acl(void)
{
}

void nb_auth_remote_deal_all_pending_auth_session(void)
{
}

void nb_auth_remote_deal_all_pending_verify_session(void)
{
}

void nb_auth_remote_fill_egress_addr_resp(void)
{
}

void nb_auth_remote_fill_forward_resp(void)
{
}

void nb_auth_remote_flush_egress_addr(void)
{
}

static nb_conn_pool_t *auth_remote_pick_pool(nb_auth_remote_t *auth,
                                            uint32_t request_id)
{
    return request_id & 1U ? auth->verify_conn_pool : auth->auth_conn_pool;
}

nb_conn_pool_t *nb_auth_remote_get_conn_pool(nb_auth_remote_t *auth,
                                            uint32_t request_id)
{
    return auth != NULL ? auth_remote_pick_pool(auth, request_id) : NULL;
}

nb_session_node_t *nb_auth_remote_get_session_node(nb_auth_remote_t *auth,
                                                  nb_auth_request_msg_t *msg)
{
    nb_session_node_t *node;

    if (auth == NULL || msg == NULL) {
        return NULL;
    }
    node = auth_remote_session(auth, msg->session);
    if (node != NULL) {
        return node;
    }
    node = nproxy_calloc(1, sizeof(*node));
    if (node == NULL) {
        return NULL;
    }
    node->session = msg->session;
    node->port_id = msg->port_id;
    node->bind_addr = msg->bind_addr;
    node->listen_proto = msg->listen_proto;
    node->from_ipc_id = msg->from_ipc_id;
    node->callback = msg->auth_callback;
    node->acl_match = msg->acl_match;
    if (!auth_copy_string(&node->user_key, &msg->username) ||
        dictAdd(auth->session_cache, (void *)(uintptr_t)msg->session,
                node) != 0) {
        nb_session_node_free_cb(NULL, node);
        return NULL;
    }
    return node;
}

nb_user_key_node_t *nb_auth_remote_get_user_key_node(nb_auth_remote_t *auth,
                                                    nb_session_node_t *session)
{
    if (auth == NULL || session == NULL) {
        return NULL;
    }
    return auth_remote_ensure_user_key(auth, &session->user_key);
}

bool nb_auth_remote_user_key_node_update(
    nb_auth_remote_t *auth, nb_user_key_node_t *node, nb_str_t *user_token,
    nb_str_t *logtoken, nb_str_t *flowtoken, nb_str_t *stats_token,
    nb_str_t *detail_token, nb_str_t *real_ip, nb_str_t *replace_mode,
    uint64_t cache_time)
{
    if (auth == NULL || node == NULL) {
        return false;
    }
    if (user_token != NULL && !auth_copy_string(&node->user_token, user_token)) {
        return false;
    }
    if (logtoken != NULL && !auth_copy_string(&node->log_token, logtoken)) {
        return false;
    }
    if (flowtoken != NULL && !auth_copy_string(&node->flow_token, flowtoken)) {
        return false;
    }
    if (stats_token != NULL &&
        !auth_copy_string(&node->stats_token, stats_token)) {
        return false;
    }
    if (detail_token != NULL &&
        !auth_copy_string(&node->detail_token, detail_token)) {
        return false;
    }
    if (real_ip != NULL && !auth_copy_string(&node->real_ip, real_ip)) {
        return false;
    }
    if (replace_mode != NULL &&
        !auth_copy_string(&node->replace_mode, replace_mode)) {
        return false;
    }
    node->cache_time = cache_time;
    node->cache_expire_time = auth_now_ms(auth->base.thread) + cache_time;
    return true;
}

bool nb_auth_remote_is_authenticated(nb_auth_remote_t *auth,
                                     nb_user_key_node_t *node, uint64_t session)
{
    (void)auth;
    return node != NULL && node->authenticated_session_cache != NULL &&
           dictFetchValue(node->authenticated_session_cache,
                          (void *)(uintptr_t)session) != NULL;
}

bool nb_auth_remote_is_authenticating(nb_auth_remote_t *auth,
                                      nb_user_key_node_t *node)
{
    (void)auth;
    return node != NULL && node->pending_auth_session_cache != NULL &&
           dictSize(node->pending_auth_session_cache) != 0;
}

static void auth_remote_copy_result_tokens(nb_auth_result_msg_t *result,
                                           nb_user_key_node_t *node)
{
    if (result == NULL || node == NULL) {
        return;
    }
    if (node->log_token.len != 0) {
        (void)auth_copy_string(&result->log_token, &node->log_token);
    }
    if (node->real_ip.len != 0) {
        (void)auth_copy_string(&result->real_ip, &node->real_ip);
    }
    if (node->replace_mode.len != 0) {
        (void)auth_copy_string(&result->replace_mode, &node->replace_mode);
    }
    if (node->egress_ipv4_addr != 0) {
        result->egress_ipv4_addr = node->egress_ipv4_addr;
    }
    result->egress_ipv6_addr = node->egress_ipv6_addr;
    if (node->user_token.len != 0) {
        nb_user_token_node_t *token =
            auth_remote_user_token(node->auth, &node->user_token);
        if (token != NULL) {
            result->bucket_up = token->bucket_up;
            result->bucket_down = token->bucket_down;
        }
    }
}

void nb_auth_remote_fill_result_msg(nb_auth_remote_t *auth,
                                    nb_auth_request_msg_t *msg,
                                    nb_user_key_node_t *node,
                                    uint32_t code)
{
    nb_auth_result_msg_t *result = nproxy_calloc(1, sizeof(*result));

    if (auth == NULL || msg == NULL || result == NULL) {
        return;
    }
    result->session = msg->session;
    result->auth_index = (int8_t)auth->base.index;
    result->code = code;
    result->auth_callback = msg->auth_callback;
    if (code == NB_AUTH_OK && node != NULL) {
        auth_remote_copy_result_tokens(result, node);
    }
    nb_auth_finish_auth(auth->base.server, msg->from_ipc_id, result);
}

void nb_auth_remote_on_user_token_timeout(nb_user_token_node_t *node,
                                          nb_timer_event_t *event,
                                          uint64_t now_time)
{
    (void)event;
    (void)now_time;
    if (node != NULL && node->auth != NULL &&
        node->auth->user_token_cache != NULL) {
        dictDelete(node->auth->user_token_cache, &node->user_token);
    }
}

void nb_auth_remote_on_user_key_failed_timeout(nb_user_key_failed_node_t *node,
                                               nb_timer_event_t *event,
                                               uint64_t now_time)
{
    (void)event;
    (void)now_time;
    if (node != NULL && node->auth != NULL &&
        node->auth->user_key_failed_cache != NULL) {
        dictDelete(node->auth->user_key_failed_cache, &node->user_key);
    }
}

void nb_auth_remote_on_user_key_timeout(nb_user_key_node_t *node,
                                        nb_timer_event_t *event,
                                        uint64_t now_time)
{
    (void)event;
    (void)now_time;
    if (node != NULL && node->auth != NULL && node->auth->user_key_cache != NULL) {
        dictDelete(node->auth->user_key_cache, &node->user_key);
    }
}

void nb_auth_remote_on_verify_request_timeout(void)
{
}

void nb_auth_remote_on_verify_resp(void)
{
}

void nb_auth_remote_on_auth_resp(work_thread_t *thread, event_data_t *ev_data,
                                 uint32_t events)
{
    nb_auth_remote_t *auth;
    uint8_t buf[4096];
    int len;
    buf_t raw;
    bjson_raw_object_ctx_t ctx;
    int64_t code = NB_AUTH_INTERNAL;
    int64_t request_id = 0;
    bjson_str_t user_token = {0, NULL};
    bjson_str_t log_token = {0, NULL};
    bjson_str_t flow_token = {0, NULL};
    bjson_str_t stats_token = {0, NULL};
    bjson_str_t detail_token = {0, NULL};
    bjson_str_t real_ip = {0, NULL};
    bjson_str_t replace_mode = {0, NULL};
    nb_auth_request_node_t *request;
    nb_user_key_node_t *node;
    nb_session_node_t *session;

    (void)thread;
    (void)events;
    if (ev_data == NULL) {
        return;
    }
    auth = ev_data->other_ctx;
    if (auth == NULL) {
        return;
    }
    len = (int)recv(ev_data->fd, buf, sizeof(buf), 0);
    if (len <= 0) {
        return;
    }
    raw.start = buf;
    raw.end = buf + len;
    raw.pos = buf;
    raw.last = buf + len;
    if (!bjson_raw_read_object(&raw, &ctx)) {
        return;
    }
    while (ctx.count < ctx.len) {
        bjson_str_t key;
        if (!bjson_raw_read_object_key(&raw, &ctx, &key, false)) {
            return;
        }
        if (key.len == 1 && key.data[0] == 'c') {
            if (!bjson_raw_read_int(&raw, &code)) {
                return;
            }
        } else if (key.len == 1 && key.data[0] == 's') {
            if (!bjson_raw_read_int(&raw, &request_id)) {
                return;
            }
        } else if (key.len == 2 && key.data[0] == 'l' && key.data[1] == 't') {
            if (!bjson_raw_read_string(&raw, &log_token, false)) {
                return;
            }
        } else if (key.len == 2 && key.data[0] == 'f' && key.data[1] == 't') {
            if (!bjson_raw_read_string(&raw, &flow_token, false)) {
                return;
            }
        } else if (key.len == 2 && key.data[0] == 's' && key.data[1] == 't') {
            if (!bjson_raw_read_string(&raw, &stats_token, false)) {
                return;
            }
        } else if (key.len == 2 && key.data[0] == 'd' && key.data[1] == 't') {
            if (!bjson_raw_read_string(&raw, &detail_token, false)) {
                return;
            }
        } else if (key.len == 2 && key.data[0] == 'r' && key.data[1] == 'a') {
            if (!bjson_raw_read_string(&raw, &real_ip, false)) {
                return;
            }
        } else if (key.len == 2 && key.data[0] == 'r' && key.data[1] == 'm') {
            if (!bjson_raw_read_string(&raw, &replace_mode, false)) {
                return;
            }
        } else if (!bjson_raw_read_skip(&raw)) {
            return;
        }
    }
    request = dictFetchValue(auth->auth_request_cache,
                             (void *)(uintptr_t)request_id);
    if (request == NULL) {
        return;
    }
    node = auth_remote_ensure_user_key(auth, &request->user_key);
    if (node != NULL) {
        (void)nb_auth_remote_user_key_node_update(
            auth, node,
            user_token.len != 0 ? (nb_str_t *)&user_token : NULL,
            log_token.len != 0 ? (nb_str_t *)&log_token : NULL,
            flow_token.len != 0 ? (nb_str_t *)&flow_token : NULL,
            stats_token.len != 0 ? (nb_str_t *)&stats_token : NULL,
            detail_token.len != 0 ? (nb_str_t *)&detail_token : NULL,
            real_ip.len != 0 ? (nb_str_t *)&real_ip : NULL,
            replace_mode.len != 0 ? (nb_str_t *)&replace_mode : NULL,
            auth->conf != NULL ? auth->conf->config.remote.cache_timeout : 0);
    }
    session = auth_remote_session(auth, request->session);
    if (session != NULL && session->callback != NULL) {
        nb_auth_result_msg_t *result = nproxy_calloc(1, sizeof(*result));
        if (result != NULL) {
            result->session = session->session;
            result->auth_index = (int8_t)auth->base.index;
            result->code = (uint32_t)code;
            result->auth_callback = session->callback;
            if (code == NB_AUTH_OK && node != NULL) {
                auth_remote_copy_result_tokens(result, node);
                if (node->authenticated_session_cache != NULL) {
                    (void)dictAdd(node->authenticated_session_cache,
                                  (void *)(uintptr_t)session->session, session);
                }
            }
            nb_auth_finish_auth(auth->base.server, session->from_ipc_id,
                                result);
        }
    }
    dictDelete(auth->auth_request_cache, (void *)(uintptr_t)request_id);
}

void nb_auth_remote_on_recv_verify_msg(void)
{
}

void nb_auth_remote_do_recv_auth_msg(void)
{
}

void nb_auth_remote_on_auth_request_timeout(void)
{
}

void nb_auth_remote_do_session_auth_callback(void)
{
}

void nb_auth_remote_do_verify(void)
{
}

bool nb_auth_remote_do_load_config(void *auth_ptr, nb_config_auth_t *conf)
{
    nb_auth_remote_t *auth = auth_ptr;

    if (auth == NULL || conf == NULL) {
        return false;
    }
    auth->conf = conf;
    return nb_auth_log_load_config((nb_auth_local_t *)auth, conf);
}

void nb_auth_remote_do_free(void *auth_ptr)
{
    nb_auth_remote_t *auth = auth_ptr;

    if (auth == NULL) {
        return;
    }
    {
        uint32_t i;
        for (i = 0; i < auth->auth_fd_count; ++i) {
            if (auth->auth_fds[i] >= 0) {
                close(auth->auth_fds[i]);
                auth->auth_fds[i] = -1;
            }
        }
        auth->auth_fd_count = 0;
    }
    if (auth->session_cache != NULL) {
        dictRelease(auth->session_cache);
    }
    if (auth->auth_request_cache != NULL) {
        dictRelease(auth->auth_request_cache);
    }
    if (auth->user_key_cache != NULL) {
        dictRelease(auth->user_key_cache);
    }
    if (auth->user_token_cache != NULL) {
        dictRelease(auth->user_token_cache);
    }
    if (auth->user_key_failed_cache != NULL) {
        dictRelease(auth->user_key_failed_cache);
    }
    nb_auth_log_free((nb_auth_local_t *)auth);
    nproxy_free(auth);
}

void nb_auth_remote_load_if_egress_addr(void)
{
}

void nb_auth_remote_do_check(void *auth_ptr, uint64_t now_time)
{
    nb_auth_remote_t *auth = auth_ptr;

    if (auth == NULL) {
        return;
    }
    if (auth->last_show_cache_time + 10000U < now_time) {
        auth->last_show_cache_time = now_time;
    }
}

void nb_auth_remote_do_init_conn(void)
{
}

bool nb_auth_remote_do_init(void *auth_ptr)
{
    nb_auth_remote_t *auth = auth_ptr;
    struct sockaddr_in addr;
    uint32_t i;

    if (auth == NULL || !nb_auth_log_init((nb_auth_local_t *)auth)) {
        return false;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    for (i = 0; i < 4; ++i) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) {
            break;
        }
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            close(fd);
            break;
        }
        auth->auth_fds[i] = fd;
        auth->auth_ev[i].fd = fd;
        auth->auth_ev[i].other_ctx = auth;
        if (!ev_add_event(*(const int *)((const uint8_t *)auth->base.thread +
                                         0x18),
                          &auth->auth_ev[i], 1U,
                          nb_auth_remote_on_auth_resp)) {
            close(fd);
            break;
        }
        ++auth->auth_fd_count;
    }
    if (auth->auth_fd_count != 0) {
        auth->ev_data = auth->auth_ev[0];
    }
    return auth->auth_fd_count != 0;
}

void nb_auth_remote_do_acl(void *auth_ptr, nb_acl_request_msg_t *msg)
{
    nb_auth_remote_t *auth = auth_ptr;
    nb_acl_result_msg_t *result;

    if (auth == NULL || msg == NULL) {
        return;
    }
    result = nproxy_calloc(1, sizeof(*result));
    if (result == NULL) {
        return;
    }
    result->session = msg->session;
    result->auth_callback = msg->auth_callback;
    if (!nb_target_match_in_cache(&auth->base.white_cache, &msg->acl_match) &&
        nb_target_match_in_cache(&auth->base.black_cache, &msg->acl_match)) {
        result->code = NB_AUTH_ACL_BLOCKED;
    }
    nb_auth_finish_acl(auth->base.server, msg->from_ipc_id, result);
}

void nb_auth_remote_do_auth(void *auth_ptr, nb_auth_request_msg_t *msg)
{
    nb_auth_remote_t *auth = auth_ptr;
    nb_session_node_t *session;
    nb_user_key_node_t *node;
    nb_str_t key = {0, NULL};

    if (auth == NULL || msg == NULL || msg->auth_callback == NULL) {
        return;
    }
    if (msg->username.len == 0 || msg->password.len == 0) {
        return;
    }
    session = nb_auth_remote_get_session_node(auth, msg);
    if (session == NULL || !auth_remote_make_key(msg, &key)) {
        return;
    }
    auth_free_string(&session->user_key);
    session->user_key = key;
    node = auth_remote_ensure_user_key(auth, &session->user_key);
    if (node == NULL) {
        return;
    }
    if (nb_auth_remote_is_authenticated(auth, node, msg->session)) {
        nb_auth_remote_fill_result_msg(auth, msg, node, NB_AUTH_OK);
        return;
    }
    if (node->pending_auth_session_cache != NULL) {
        (void)dictAdd(node->pending_auth_session_cache,
                      (void *)(uintptr_t)msg->session, session);
    }
    (void)nb_auth_remote_send_auth_request(auth, msg, session);
}

void nb_auth_remote_do_client_close(void *auth_ptr, uint64_t session)
{
    nb_auth_remote_t *auth = auth_ptr;

    if (auth != NULL && auth->session_cache != NULL) {
        dictDelete(auth->session_cache, (void *)(uintptr_t)session);
    }
}

void nb_auth_remote_do_count_log(void *auth_ptr, void *msg)
{
    nb_auth_remote_t *auth = auth_ptr;

    if (auth != NULL && auth->base.count_log != NULL) {
        nb_count_log_do_msg(auth->base.count_log, msg, NULL);
    }
}

void nb_auth_remote_do_flow_log(void *auth_ptr, void *msg)
{
    nb_auth_remote_t *auth = auth_ptr;

    if (auth != NULL && auth->base.charge_flow_log != NULL) {
        nb_flow_log_do_msg(auth->base.charge_flow_log, msg, NULL);
    }
}

nb_auth_base_t *nb_auth_remote_create(nb_server_t *server,
                                     work_thread_t *thread, uint32_t index)
{
    nb_auth_remote_t *auth = nproxy_calloc(1, sizeof(*auth));

    if (auth == NULL) {
        return NULL;
    }
    auth->base.server = server;
    auth->base.thread = thread;
    auth->base.index = index;
    auth->base.type = 2;
    auth->base.do_load_config = nb_auth_remote_do_load_config;
    auth->base.do_init = nb_auth_remote_do_init;
    auth->base.do_check = nb_auth_remote_do_check;
    auth->base.do_free = nb_auth_remote_do_free;
    auth->base.do_auth = nb_auth_remote_do_auth;
    auth->base.do_acl = nb_auth_remote_do_acl;
    auth->base.do_client_close = nb_auth_remote_do_client_close;
    auth->base.do_flow_log = nb_auth_remote_do_flow_log;
    auth->base.do_count_log = nb_auth_remote_do_count_log;
    auth->ev_data.fd = -1;
    auth->session_cache = dictCreateInt();
    auth->auth_request_cache = dictCreateInt();
    auth->user_key_cache = dictCreate();
    auth->user_token_cache = dictCreate();
    auth->user_key_failed_cache = dictCreate();
    if (auth->session_cache == NULL || auth->auth_request_cache == NULL ||
        auth->user_key_cache == NULL || auth->user_token_cache == NULL ||
        auth->user_key_failed_cache == NULL) {
        nb_auth_remote_do_free(auth);
        return NULL;
    }
    return &auth->base;
}
