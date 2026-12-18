#include "n_proxy.h"

#include <string.h>

void nb_auth_request_msg_free(nb_auth_request_msg_t *msg)
{
    if (msg == NULL) {
        return;
    }
    nproxy_free(msg->username.data);
    nproxy_free(msg->password.data);
    nproxy_free(msg->acl_match.target_host.data);
    nproxy_free(msg);
}

void nb_auth_result_msg_free(nb_auth_result_msg_t *msg)
{
    if (msg == NULL) {
        return;
    }
    nproxy_free(msg->log_token.data);
    nproxy_free(msg->real_ip.data);
    nproxy_free(msg->replace_mode.data);
    if (msg->forward != NULL) {
        nb_forward_member_free(msg->forward);
        nproxy_free(msg->forward);
    }
    nproxy_free(msg->egress_if_name.data);
    nproxy_free(msg);
}

bool nb_auth_acl_init(nb_auth_base_t *auth)
{
    nb_config_server_t *config;

    if (auth == NULL || auth->server == NULL) {
        return false;
    }
    config = (nb_config_server_t *)((uint8_t *)auth->server + 0x8);

    if (config->white_list_file.data != NULL &&
        config->white_list_file.len != 0 &&
        !nb_target_match_init_cache_by_file(
            &auth->white_cache, (const char *)config->white_list_file.data,
            "whitelist")) {
        return false;
    }
    if (config->black_list_file.data != NULL &&
        config->black_list_file.len != 0 &&
        !nb_target_match_init_cache_by_file(
            &auth->black_cache, (const char *)config->black_list_file.data,
            "blacklist")) {
        return false;
    }
    return true;
}

void nb_auth_acl_check(nb_auth_base_t *auth, uint64_t now_time)
{
    if (auth == NULL) {
        return;
    }
    nb_target_match_check(&auth->white_cache, now_time);
    nb_target_match_check(&auth->black_cache, now_time);
}

void nb_auth_acl_free(nb_auth_base_t *auth)
{
    if (auth == NULL) {
        return;
    }
    nb_target_match_member_free(&auth->white_cache);
    nb_target_match_member_free(&auth->black_cache);
}

typedef void (*nb_auth_client_cb)(nb_client_t *client, uint32_t code);

static uint32_t nb_thread_from_ipc_id(work_thread_t *thread)
{
    return *(const uint32_t *)((const uint8_t *)thread + 0x10);
}

static nb_auth_callback nb_client_cb_as_ipc(nb_auth_client_cb cb)
{
    union {
        nb_auth_client_cb client_cb;
        nb_auth_callback ipc_cb;
    } u;

    u.client_cb = cb;
    return u.ipc_cb;
}

static void nb_auth_fail_after_send(nb_client_t *client, uint32_t code,
                                    const char *message)
{
    nb_client_log_error(client, code, message);
    nb_client_close(client);
}

void nb_auth_start_auth(work_thread_t *thread, nb_client_t *client,
                        void *callback)
{
    nb_auth_client_cb cb = (nb_auth_client_cb)callback;
    nb_auth_request_msg_t *msg;
    uint32_t port_id = 0;

    if (client == NULL || cb == NULL) {
        return;
    }
    if (client->auth_index == -1) {
        cb(client, N_PROXY_ACL_BLOCKED);
        return;
    }
    if (client->acl_match.target_ip != 0 &&
        is_internal_ip(client->acl_match.target_ip)) {
        if (*(const uint8_t *)((const uint8_t *)thread + 0x3761) == 0) {
            cb(client, N_PROXY_ACL_BLOCKED);
            return;
        }
    }

    if (client->connect_ev_data.xport != NULL) {
        port_id = *(const uint32_t *)client->connect_ev_data.xport;
    }

    msg = nproxy_calloc(1, sizeof(*msg));
    if (msg == NULL) {
        nb_auth_fail_after_send(client, 600,
                                "malloc auth request msg failed");
        return;
    }

    msg->session = client->session;
    if (!ngx_str_copy(&msg->username, &client->username)) {
        nb_auth_request_msg_free(msg);
        nb_auth_fail_after_send(client, 600,
                                "auth request msg copy username failed");
        return;
    }
    if (!ngx_str_copy(&msg->password, &client->password)) {
        nb_auth_request_msg_free(msg);
        nb_auth_fail_after_send(client, 600,
                                "auth request msg copy password failed");
        return;
    }

    msg->auth_index = client->auth_index;
    msg->port_id = port_id;
    msg->listen_proto = client->listen_proto;
    msg->localaddr = client->localaddr.sin_addr.s_addr;
    msg->localport = client->localaddr.sin_port;
    msg->peeraddr = client->addr.sin_addr.s_addr;
    msg->bind_addr = client->listen_addr.sin_addr.s_addr;
    if (client->acl_match.target_host.len != 0) {
        if (!ngx_str_copy(&msg->acl_match.target_host,
                          &client->acl_match.target_host)) {
            nb_auth_request_msg_free(msg);
            nb_auth_fail_after_send(
                client, 600,
                "auth request msg copy acl match target host failed");
            return;
        }
        msg->acl_match.target_ip = client->acl_match.target_ip;
        msg->acl_match.target_port = client->acl_match.target_port;
    }
    msg->from_ipc_id = nb_thread_from_ipc_id(thread);
    msg->auth_callback = nb_client_cb_as_ipc(cb);
    client->do_auth = true;

    if (!nb_ipc_send_to_other((uint8_t *)thread + 0x3040, 1, msg)) {
        nb_auth_request_msg_free(msg);
        nb_auth_fail_after_send(
            client, 602, "ipc send auth request to main failed");
    }
}

void nb_auth_finish_auth(nb_server_t *server, uint32_t auth_index,
                         nb_auth_result_msg_t *result)
{
    work_thread_t *threads;
    work_thread_t *thread;
    threads = *(work_thread_t **)((uint8_t *)server +
                                  N_PROXY_SERVER_THREADS_OFFSET);
    thread = (work_thread_t *)((uint8_t *)threads +
                               (size_t)auth_index * N_PROXY_THREAD_SIZE);
    if (!nb_ipc_send_to_self((uint8_t *)thread + 0x3040, 2, result)) {
        nb_auth_result_msg_free(result);
    }
}

void nb_auth_start_acl(work_thread_t *thread, nb_client_t *client,
                       void *callback)
{
    nb_auth_client_cb cb = (nb_auth_client_cb)callback;
    nb_acl_request_msg_t *msg;

    if (client == NULL || cb == NULL) {
        return;
    }
    if (client->auth_index == -1) {
        cb(client, N_PROXY_ACL_BLOCKED);
        return;
    }
    if (client->acl_match.target_ip != 0 &&
        is_internal_ip(client->acl_match.target_ip)) {
        if (*(const uint8_t *)((const uint8_t *)thread + 0x3761) == 0) {
            cb(client, N_PROXY_ACL_BLOCKED);
            return;
        }
    }

    msg = nproxy_calloc(1, sizeof(*msg));
    if (msg == NULL) {
        nb_auth_fail_after_send(client, 600,
                                "malloc acl request msg failed");
        return;
    }

    msg->session = client->session;
    msg->listen_proto = client->listen_proto;
    msg->auth_index = client->auth_index;
    msg->from_ipc_id = nb_thread_from_ipc_id(thread);
    msg->auth_callback = nb_client_cb_as_ipc(cb);
    if (!ngx_str_copy(&msg->acl_match.target_host,
                      &client->acl_match.target_host)) {
        nproxy_free(msg->acl_match.target_host.data);
        nproxy_free(msg);
        nb_auth_fail_after_send(
            client, 600,
            "acl request msg copy acl match target host failed");
        return;
    }
    msg->acl_match.target_ip = client->acl_match.target_ip;
    msg->acl_match.target_port = client->acl_match.target_port;

    if (!nb_ipc_send_to_other((uint8_t *)thread + 0x3040, 7, msg)) {
        nproxy_free(msg->acl_match.target_host.data);
        nproxy_free(msg);
        nb_auth_fail_after_send(
            client, 602, "ipc send auth acl request to main failed");
    }
}

void nb_auth_finish_acl(nb_server_t *server, uint32_t auth_index,
                        nb_acl_result_msg_t *result)
{
    work_thread_t *threads;
    work_thread_t *thread;

    threads = *(work_thread_t **)((uint8_t *)server +
                                  N_PROXY_SERVER_THREADS_OFFSET);
    thread = (work_thread_t *)((uint8_t *)threads +
                               (size_t)auth_index * N_PROXY_THREAD_SIZE);
    if (!nb_ipc_send_to_self((uint8_t *)thread + 0x3040, 8, result)) {
        nproxy_free(result);
    }
}

static bool nb_ipv6_nonzero(const struct in6_addr *addr)
{
    size_t i;

    for (i = 0; i < sizeof(addr->s6_addr); ++i) {
        if (addr->s6_addr[i] != 0) {
            return true;
        }
    }
    return false;
}

static nb_auth_base_t *nb_auth_lookup(nb_server_t *server, int8_t index)
{
    nb_auth_base_t **auths;
    int8_t count;

    if (server == NULL || index < 0) {
        return NULL;
    }
    auths = *(nb_auth_base_t ***)((uint8_t *)server +
                                 N_PROXY_SERVER_AUTHS_OFFSET);
    if (auths == NULL) {
        return NULL;
    }
    count = *(const int8_t *)((const uint8_t *)server + 0x204);
    if (index >= count) {
        return NULL;
    }
    return auths[index];
}

void nb_auth_on_ipc_auth_req(work_thread_t *thread, nb_auth_request_msg_t *msg)
{
    nb_server_t *server;
    nb_auth_base_t *auth;

    if (thread == NULL || msg == NULL) {
        return;
    }
    server = *(nb_server_t **)thread;
    auth = nb_auth_lookup(server, msg->auth_index);
    if (auth != NULL && auth->need_start && auth->do_auth != NULL) {
        auth->do_auth(auth, msg);
    }
    nb_auth_request_msg_free(msg);
}

void nb_auth_on_ipc_acl_req(work_thread_t *thread, nb_acl_request_msg_t *msg)
{
    nb_server_t *server;
    nb_auth_base_t *auth;

    if (thread == NULL || msg == NULL) {
        return;
    }
    server = *(nb_server_t **)thread;
    auth = nb_auth_lookup(server, msg->auth_index);
    if (auth != NULL && auth->do_acl != NULL) {
        auth->do_acl(auth, msg);
    }
    nproxy_free(msg->acl_match.target_host.data);
    nproxy_free(msg);
}

void nb_acl_request_msg_free(nb_acl_request_msg_t *msg)
{
    if (msg == NULL) {
        return;
    }
    nproxy_free(msg->acl_match.target_host.data);
    nproxy_free(msg);
}

void nb_auth_on_ipc_acl_resp(work_thread_t *thread, nb_acl_result_msg_t *msg)
{
    dict *clients;
    nb_client_t *client;

    if (thread == NULL || msg == NULL) {
        return;
    }
    clients = *(dict **)((uint8_t *)thread + 0x13868);
    client = dictFetchValue(clients, (void *)(uintptr_t)msg->session);
    if (client != NULL && msg->auth_callback != NULL) {
        union {
            nb_auth_callback ipc_cb;
            void (*client_cb)(nb_client_t *, uint32_t);
        } cb;

        cb.ipc_cb = msg->auth_callback;
        cb.client_cb(client, msg->code);
    }
    nproxy_free(msg);
}

void nb_auth_on_ipc_auth_resp(work_thread_t *thread,
                              nb_auth_result_msg_t *msg)
{
    dict *clients;
    nb_client_t *client;

    if (thread == NULL || msg == NULL) {
        return;
    }
    clients = *(dict **)((uint8_t *)thread + 0x13868);
    client = dictFetchValue(clients, (void *)(uintptr_t)msg->session);
    if (client == NULL) {
        struct {
            uint64_t session;
            int8_t auth_index;
            uint32_t from_ipc_id;
        } *close_msg;

        close_msg = nproxy_calloc(1, sizeof(*close_msg));
        if (close_msg != NULL) {
            close_msg->session = msg->session;
            close_msg->auth_index = msg->auth_index;
            close_msg->from_ipc_id =
                *(const uint32_t *)((const uint8_t *)thread + 0x10);
            if (!nb_ipc_send_to_other((uint8_t *)thread + 0x3040, 3,
                                      close_msg)) {
                nproxy_free(close_msg);
            }
        }
        nb_auth_result_msg_free(msg);
        return;
    }

    client->bucket_up = msg->bucket_up;
    client->bucket_down = msg->bucket_down;
    client->virtual_ip = msg->virtual_ip;
    client->next_verify = msg->next_verify;

    if (!ngx_str_copy(&client->log_token, &msg->log_token)) {
        nb_client_log_error(client, 600, "auth resp copy log token failed");
        nb_auth_result_msg_free(msg);
        nb_client_close(client);
        return;
    }
    if (!ngx_str_copy(&client->real_ip, &msg->real_ip)) {
        nb_client_log_error(client, 600, "auth resp copy real ip failed");
        nb_auth_result_msg_free(msg);
        nb_client_close(client);
        return;
    }
    if (!ngx_str_copy(&client->replace_mode, &msg->replace_mode)) {
        nb_client_log_error(client, 600,
                            "auth resp copy replace mode failed");
        nb_auth_result_msg_free(msg);
        nb_client_close(client);
        return;
    }

    if (msg->forward != NULL) {
        uint8_t proto = client->forward != NULL
                            ? client->forward->proto
                            : 0;

        client->forward = msg->forward;
        if (client->forward->proto == 0) {
            client->forward->proto = proto;
        }
        client->is_auth_forward = true;
        msg->forward = NULL;
    }

    if (msg->egress_ipv4_addr != 0) {
        client->egress_ipv4_addr = msg->egress_ipv4_addr;
    }
    if (nb_ipv6_nonzero(&msg->egress_ipv6_addr)) {
        client->egress_ipv6_addr = msg->egress_ipv6_addr;
    }
    if (msg->egress_if_name.len != 0) {
        (void)ngx_str_update(&client->egress_if_name,
                             &msg->egress_if_name);
    }

    if (msg->auth_callback != NULL) {
        union {
            nb_auth_callback ipc_cb;
            void (*client_cb)(nb_client_t *, uint32_t);
        } cb;

        cb.ipc_cb = msg->auth_callback;
        cb.client_cb(client, msg->code);
    }

    nb_auth_result_msg_free(msg);
}

void nb_auth_on_ipc_client_close(work_thread_t *thread, void *msg)
{
    nb_server_t *server;
    nb_auth_base_t *auth;
    int8_t auth_index;
    uint64_t session;

    if (thread == NULL || msg == NULL) {
        return;
    }
    session = *(uint64_t *)msg;
    auth_index = *(int8_t *)((uint8_t *)msg + 8);
    server = *(nb_server_t **)thread;
    auth = nb_auth_lookup(server, auth_index);
    if (auth != NULL && auth->do_client_close != NULL) {
        auth->do_client_close(auth, session);
    }
    nproxy_free(msg);
}

void nb_auth_on_ipc_access_log(work_thread_t *thread, void *msg)
{
    nb_server_t *server;
    nb_auth_base_t *auth;
    int8_t auth_index;

    if (thread == NULL || msg == NULL) {
        return;
    }
    auth_index = *(int8_t *)msg;
    server = *(nb_server_t **)thread;
    auth = nb_auth_lookup(server, auth_index);
    if (auth != NULL && auth->access_log != NULL) {
        nb_access_log_do_msg(auth->access_log, msg);
    }
    nproxy_free(msg);
}

void nb_auth_on_ipc_flow_log(work_thread_t *thread, void *msg)
{
    nb_server_t *server;
    nb_auth_base_t *auth;
    int8_t auth_index;

    if (thread == NULL || msg == NULL) {
        return;
    }
    auth_index = *(int8_t *)((uint8_t *)msg + 8);
    server = *(nb_server_t **)thread;
    auth = nb_auth_lookup(server, auth_index);
    if (auth != NULL && auth->do_flow_log != NULL) {
        auth->do_flow_log(auth, msg);
    }
    nproxy_free(msg);
}

void nb_auth_on_ipc_count_log(work_thread_t *thread, void *msg)
{
    nb_server_t *server;
    nb_auth_base_t *auth;
    int8_t auth_index;

    if (thread == NULL || msg == NULL) {
        return;
    }
    auth_index = *(int8_t *)((uint8_t *)msg + 8);
    server = *(nb_server_t **)thread;
    auth = nb_auth_lookup(server, auth_index);
    if (auth != NULL && auth->do_count_log != NULL) {
        auth->do_count_log(auth, msg);
    }
    nproxy_free(msg);
}

bool nb_auth_log_load_config(nb_auth_local_t *auth, nb_config_auth_t *conf)
{
    if (auth == NULL || conf == NULL) {
        return false;
    }

    if (conf->access_log.log_path.data != NULL) {
        auth->base.access_log = nb_access_log_create(
            conf->index, (const char *)conf->access_log.log_path.data,
            conf->access_log.log_size, conf->access_log.log_num);
        if (auth->base.access_log == NULL) {
            return false;
        }
    }
    if (conf->flow_log.log_path.data != NULL) {
        auth->base.charge_flow_log = nb_flow_log_create(
            auth->base.server, conf->index,
            (const char *)conf->flow_log.log_path.data,
            conf->flow_log.log_size, conf->flow_log.log_num, 0);
        if (auth->base.charge_flow_log == NULL) {
            return false;
        }
    }
    if (conf->stats_log.log_path.data != NULL) {
        auth->base.stats_flow_log = nb_flow_log_create(
            auth->base.server, conf->index,
            (const char *)conf->stats_log.log_path.data,
            conf->stats_log.log_size, conf->stats_log.log_num, 1);
        if (auth->base.stats_flow_log == NULL) {
            return false;
        }
    }
    if (conf->detail_log.log_path.data != NULL) {
        auth->base.detail_flow_log = nb_flow_log_create(
            auth->base.server, conf->index,
            (const char *)conf->detail_log.log_path.data,
            conf->detail_log.log_size, conf->detail_log.log_num, 2);
        if (auth->base.detail_flow_log == NULL) {
            return false;
        }
    }
    if (conf->count_log.log_path.data != NULL) {
        auth->base.count_log = nb_count_log_create(
            auth->base.server, conf->index,
            (const char *)conf->count_log.log_path.data,
            conf->count_log.log_size, conf->count_log.log_num);
        if (auth->base.count_log == NULL) {
            return false;
        }
    }
    if (conf->flow_report.server_num != 0) {
        auth->base.charge_flow_report = nb_flow_report_create(
            auth->base.server, 0, &conf->flow_report, "flowreport");
        if (auth->base.charge_flow_report == NULL) {
            return false;
        }
    }
    if (conf->stats_report.server_num != 0) {
        auth->base.stats_flow_report = nb_flow_report_create(
            auth->base.server, 1, &conf->stats_report, "statsreport");
        if (auth->base.stats_flow_report == NULL) {
            return false;
        }
    }
    return true;
}

bool nb_auth_log_init(nb_auth_local_t *auth)
{
    if (auth == NULL) {
        return false;
    }
    if (auth->base.charge_flow_report != NULL &&
        !nb_flow_report_do_init(auth->base.charge_flow_report,
                                auth->base.server)) {
        return false;
    }
    if (auth->base.stats_flow_report != NULL &&
        !nb_flow_report_do_init(auth->base.stats_flow_report,
                                auth->base.server)) {
        return false;
    }
    return true;
}

void nb_auth_log_check(nb_auth_local_t *auth, uint64_t now_time)
{
    if (auth == NULL) {
        return;
    }
    if (auth->base.charge_flow_log != NULL) {
        nb_flow_log_check(auth->base.charge_flow_log, now_time);
    }
    if (auth->base.stats_flow_log != NULL) {
        nb_flow_log_check(auth->base.stats_flow_log, now_time);
    }
    if (auth->base.detail_flow_log != NULL) {
        nb_flow_log_check(auth->base.detail_flow_log, now_time);
    }
    if (auth->base.charge_flow_report != NULL) {
        nb_flow_report_check(auth->base.charge_flow_report, now_time);
    }
    if (auth->base.stats_flow_report != NULL) {
        nb_flow_report_check(auth->base.stats_flow_report, now_time);
    }
    if (auth->base.count_log != NULL) {
        nb_count_log_check(auth->base.count_log, now_time);
    }
}

void nb_auth_log_free(nb_auth_local_t *auth)
{
    if (auth == NULL) {
        return;
    }
    if (auth->base.access_log != NULL) {
        nb_access_log_free(auth->base.access_log);
    }
    if (auth->base.charge_flow_log != NULL) {
        nb_flow_log_free(auth->base.charge_flow_log);
    }
    if (auth->base.stats_flow_log != NULL) {
        nb_flow_log_free(auth->base.stats_flow_log);
    }
    if (auth->base.detail_flow_log != NULL) {
        nb_flow_log_free(auth->base.detail_flow_log);
    }
    if (auth->base.charge_flow_report != NULL) {
        nb_flow_report_free(auth->base.charge_flow_report);
    }
    if (auth->base.stats_flow_report != NULL) {
        nb_flow_report_free(auth->base.stats_flow_report);
    }
    if (auth->base.count_log != NULL) {
        nb_count_log_free(auth->base.count_log);
    }
}

bool nb_auth_start_verify(work_thread_t *thread, nb_client_t *client)
{
    nb_verify_request_msg_t *msg;

    if (client == NULL || client->auth_index == -1) {
        return true;
    }
    msg = nproxy_calloc(1, sizeof(*msg));
    if (msg == NULL) {
        nb_client_log_error(client, 600, "malloc verify request msg failed");
        return false;
    }
    msg->session = client->session;
    msg->auth_index = client->auth_index;
    msg->from_ipc_id = nb_thread_from_ipc_id(thread);
    if (!nb_ipc_send_to_other((uint8_t *)thread + 0x3040, 9, msg)) {
        nproxy_free(msg);
        nb_client_log_error(client, 600,
                            "ipc send auth verify request to main failed");
        nb_client_close(client);
        return false;
    }
    return true;
}

void nb_auth_finish_verify(nb_server_t *server, uint32_t auth_index,
                           nb_verify_result_msg_t *msg)
{
    work_thread_t *threads;
    work_thread_t *thread;

    threads = *(work_thread_t **)((uint8_t *)server +
                                  N_PROXY_SERVER_THREADS_OFFSET);
    thread = (work_thread_t *)((uint8_t *)threads +
                               (size_t)auth_index * N_PROXY_THREAD_SIZE);
    if (!nb_ipc_send_to_self((uint8_t *)thread + 0x3040, 10, msg)) {
        nproxy_free(msg);
    }
}

void nb_auth_on_ipc_verify_req(work_thread_t *thread,
                               nb_verify_request_msg_t *msg)
{
    nb_server_t *server;
    nb_auth_base_t *auth;

    if (thread == NULL || msg == NULL) {
        return;
    }
    server = *(nb_server_t **)thread;
    auth = nb_auth_lookup(server, msg->auth_index);
    if (auth != NULL && auth->do_verify != NULL) {
        ((void (*)(nb_auth_base_t *, void *))auth->do_verify)(auth, msg);
    }
    nproxy_free(msg);
}

void nb_auth_on_ipc_verify_resp(work_thread_t *thread,
                                nb_verify_result_msg_t *msg)
{
    dict *clients;
    nb_client_t *client;

    if (thread == NULL || msg == NULL) {
        return;
    }
    clients = *(dict **)((uint8_t *)thread + 0x13868);
    client = dictFetchValue(clients, (void *)(uintptr_t)msg->session);
    if (client == NULL) {
        nproxy_free(msg);
        return;
    }
    if (msg->code == 0) {
        client->next_verify = msg->next_verify;
    } else {
        nb_client_log_error(client, msg->code, "verify failed");
        nb_client_close(client);
    }
    nproxy_free(msg);
}

void thread_on_auth_ipc(work_thread_t *thread, uint32_t self, uint32_t from,
                        uint32_t type, void *data)
{
    (void)self;
    (void)from;
    if (thread == NULL) {
        return;
    }
    switch (type) {
    case 1:
        nb_auth_on_ipc_auth_req(thread, data);
        break;
    case 2:
        nb_auth_on_ipc_auth_resp(thread, data);
        break;
    case 3:
        nb_auth_on_ipc_client_close(thread, data);
        break;
    case 4:
        nb_auth_on_ipc_access_log(thread, data);
        break;
    case 5:
        nb_auth_on_ipc_flow_log(thread, data);
        break;
    case 6:
        nb_auth_on_ipc_count_log(thread, data);
        break;
    case 7:
        nb_auth_on_ipc_acl_req(thread, data);
        break;
    case 8:
        nb_auth_on_ipc_acl_resp(thread, data);
        break;
    case 9:
        nb_auth_on_ipc_verify_req(thread, data);
        break;
    case 10:
        nb_auth_on_ipc_verify_resp(thread, data);
        break;
    default:
        break;
    }
}

bool nb_auth_result_msg_fill_forward(nb_auth_result_msg_t *msg,
                                     nb_str_t *host, uint16_t port,
                                     uint8_t proto, nb_str_t *username,
                                     nb_str_t *password, int udp_port)
{
    nb_forward_t *forward;

    forward = nproxy_calloc(1, sizeof(*forward));
    if (forward == NULL) {
        return false;
    }

    if (host != NULL && host->len != 0) {
        if (!ngx_str_copy(&forward->host, host)) {
            nb_forward_member_free(forward);
            nproxy_free(forward);
            return false;
        }
        forward->port = port;
        forward->proto = proto;
    }

    if (username != NULL && username->len != 0 &&
        password != NULL && password->len != 0) {
        if (username->len > 256 || password->len > 256) {
            nb_forward_member_free(forward);
            nproxy_free(forward);
            return false;
        }
        if (!ngx_str_copy(&forward->username, username) ||
            !ngx_str_copy(&forward->password, password)) {
            nb_forward_member_free(forward);
            nproxy_free(forward);
            return false;
        }
        if (!s5_create_s5_auth(&forward->username, &forward->password,
                               &forward->s5_auth)) {
            nb_forward_member_free(forward);
            nproxy_free(forward);
            return false;
        }
        if (!http_create_base64_auth(&forward->username,
                                     &forward->password,
                                     &forward->base64_auth)) {
            nb_forward_member_free(forward);
            nproxy_free(forward);
            return false;
        }
        forward->has_username = 1;
    }

    msg->forward = forward;
    forward->udp_port = udp_port;
    return true;
}

void nb_auth_to_client_close(work_thread_t *thread, nb_client_t *client)
{
    struct {
        uint64_t session;
        int8_t auth_index;
        uint32_t from_ipc_id;
    } *msg;

    if (client == NULL) {
        return;
    }
    msg = nproxy_calloc(1, sizeof(*msg));
    if (msg == NULL) {
        return;
    }
    msg->session = client->session;
    msg->auth_index = client->auth_index;
    msg->from_ipc_id = nb_thread_from_ipc_id(thread);
    if (!nb_ipc_send_to_other((uint8_t *)thread + 0x3040, 3, msg)) {
        nproxy_free(msg);
    }
}
