#include "n_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef INADDR_LOOPBACK
#define INADDR_LOOPBACK ((in_addr_t)0x7f000001U)
#endif

struct dict {
    uintptr_t id;
    char *str;
    size_t len;
    void *value;
    struct dict *next;
};

static nb_auth_result_msg_t *finished_result;

void *nproxy_calloc(size_t n, size_t size)
{
    return calloc(n, size);
}

void nproxy_free(void *ptr)
{
    free(ptr);
}

bool buf_alloc(buf_t *buf, size_t size)
{
    uint8_t *data = calloc(1, size);
    if (data == NULL) {
        return false;
    }
    buf->start = data;
    buf->end = data + size;
    buf->pos = data;
    buf->last = data;
    return true;
}

bool ngx_str_copy(nb_str_t *dst, const nb_str_t *src)
{
    if (dst == NULL || src == NULL) {
        return false;
    }
    dst->len = src->len;
    dst->data = nproxy_calloc(1, src->len + 1U);
    if (dst->data == NULL) {
        return false;
    }
    if (src->len != 0) {
        memcpy(dst->data, src->data, src->len);
    }
    return true;
}

bool ngx_str_equals(const nb_str_t *lhs, const nb_str_t *rhs)
{
    return lhs != NULL && rhs != NULL && lhs->len == rhs->len &&
           (lhs->len == 0 || memcmp(lhs->data, rhs->data, lhs->len) == 0);
}

void token_bucket_init(token_bucket_t *tb, uint64_t rate, uint64_t size)
{
    (void)tb;
    (void)rate;
    (void)size;
}

dict *dictCreate(void)
{
    return nproxy_calloc(1, sizeof(dict));
}

dict *dictCreateInt(void)
{
    return dictCreate();
}

int dictAdd(dict *d, void *key, void *value)
{
    dict *node = nproxy_calloc(1, sizeof(*node));
    if (d == NULL || node == NULL) {
        return 1;
    }
    if ((uintptr_t)key < 0x100000U) {
        node->id = (uintptr_t)key;
    } else {
        nb_str_t *str = key;
        node->len = str->len;
        node->str = nproxy_calloc(1, str->len + 1U);
        if (node->str == NULL) {
            nproxy_free(node);
            return 1;
        }
        memcpy(node->str, str->data, str->len);
    }
    node->value = value;
    node->next = d->next;
    d->next = node;
    return 0;
}

void *dictFetchValue(dict *d, const void *key)
{
    dict *node;
    for (node = d != NULL ? d->next : NULL; node != NULL; node = node->next) {
        if ((uintptr_t)key < 0x100000U) {
            if (node->str == NULL && node->id == (uintptr_t)key) {
                return node->value;
            }
        } else {
            nb_str_t *str = (nb_str_t *)key;
            if (node->str != NULL && node->len == str->len &&
                memcmp(node->str, str->data, str->len) == 0) {
                return node->value;
            }
        }
    }
    return NULL;
}

int dictDelete(dict *d, const void *key)
{
    dict **link = d != NULL ? &d->next : NULL;
    while (link != NULL && *link != NULL) {
        bool match = false;
        if ((uintptr_t)key < 0x100000U) {
            match = (*link)->str == NULL &&
                    (*link)->id == (uintptr_t)key;
        } else {
            nb_str_t *str = (nb_str_t *)key;
            match = (*link)->str != NULL && (*link)->len == str->len &&
                    memcmp((*link)->str, str->data, str->len) == 0;
        }
        if (match) {
            dict *node = *link;
            *link = node->next;
            nproxy_free(node->str);
            nproxy_free(node);
            return 0;
        }
        link = &(*link)->next;
    }
    return 1;
}

size_t dictSize(dict *d)
{
    size_t count = 0;
    dict *node;
    for (node = d != NULL ? d->next : NULL; node != NULL; node = node->next) {
        ++count;
    }
    return count;
}

void dictRelease(dict *d)
{
    if (d != NULL) {
        dict *node = d->next;
        while (node != NULL) {
            dict *next = node->next;
            nproxy_free(node->str);
            nproxy_free(node);
            node = next;
        }
        nproxy_free(d);
    }
}

bool ev_add_event(int ep_fd, event_data_t *ev_data, uint32_t events,
                  event_handler handler)
{
    (void)ep_fd;
    if (ev_data == NULL || handler == NULL) {
        return false;
    }
    ev_data->handler = handler;
    ev_data->reg_events = events;
    return true;
}

bool ev_del_event(int ep_fd, event_data_t *ev_data)
{
    (void)ep_fd;
    if (ev_data != NULL) {
        ev_data->reg_events = 0;
    }
    return true;
}

void nb_timer_reg(nb_timer_t *timer, nb_timer_event_t *event,
                  uint64_t now_time)
{
    (void)timer;
    (void)event;
    (void)now_time;
}

void nb_timer_del(nb_timer_event_t *event)
{
    (void)event;
}

bool nb_auth_log_load_config(nb_auth_local_t *auth, nb_config_auth_t *conf)
{
    (void)auth;
    (void)conf;
    return true;
}

bool nb_auth_log_init(nb_auth_local_t *auth)
{
    (void)auth;
    return true;
}

void nb_auth_log_free(nb_auth_local_t *auth)
{
    (void)auth;
}

bool nb_target_match_in_cache(nb_target_ruleset_t *cache, nb_target_t *match)
{
    (void)cache;
    (void)match;
    return false;
}

void nb_auth_finish_auth(nb_server_t *server, uint32_t auth_index,
                         nb_auth_result_msg_t *result)
{
    (void)server;
    (void)auth_index;
    finished_result = result;
}

void nb_auth_finish_acl(nb_server_t *server, uint32_t auth_index,
                        nb_acl_result_msg_t *result)
{
    (void)server;
    (void)auth_index;
    (void)result;
}

bool nb_auth_result_msg_fill_forward(nb_auth_result_msg_t *msg,
                                     nb_str_t *host, uint16_t port,
                                     uint8_t proto, nb_str_t *username,
                                     nb_str_t *password, int udp_port)
{
    nb_forward_t *forward;
    if (msg == NULL || host == NULL) {
        return false;
    }
    forward = nproxy_calloc(1, sizeof(*forward));
    if (forward == NULL) {
        return false;
    }
    if (!ngx_str_copy(&forward->host, host)) {
        return false;
    }
    forward->port = port;
    forward->proto = proto;
    forward->udp_port = udp_port;
    if (username != NULL && password != NULL) {
        if (!ngx_str_copy(&forward->username, username) ||
            !ngx_str_copy(&forward->password, password)) {
            return false;
        }
        forward->has_username = 1;
    }
    msg->forward = forward;
    return true;
}

void nb_forward_member_free(nb_forward_t *forward)
{
    (void)forward;
}

void nb_flow_log_do_msg(void *log, void *msg, void *user)
{
    (void)log;
    (void)msg;
    (void)user;
}

void nb_count_log_do_msg(void *log, void *msg, void *user)
{
    (void)log;
    (void)msg;
    (void)user;
}

in_addr_t inet_ntoaddr(const char *host, size_t len)
{
    char tmp[64];
    struct in_addr addr;
    if (len >= sizeof(tmp)) {
        return 0;
    }
    memcpy(tmp, host, len);
    tmp[len] = '\0';
    return inet_pton(AF_INET, tmp, &addr) == 1 ? addr.s_addr : 0;
}

static uint32_t read_request_id(const uint8_t *data, size_t len)
{
    buf_t raw = {(uint8_t *)data, (uint8_t *)data + len, (uint8_t *)data,
                 (uint8_t *)data + len};
    bjson_raw_object_ctx_t ctx;
    int64_t request_id = -1;

    if (!bjson_raw_read_object(&raw, &ctx)) {
        return 0;
    }
    while (ctx.count < ctx.len) {
        bjson_str_t key;
        if (!bjson_raw_read_object_key(&raw, &ctx, &key, false)) {
            return 0;
        }
        if (key.len == 1 && key.data[0] == 'i') {
            if (!bjson_raw_read_int(&raw, &request_id)) {
                return 0;
            }
        } else if (!bjson_raw_read_skip(&raw)) {
            return 0;
        }
    }
    return (uint32_t)request_id;
}

int main(void)
{
    uint8_t thread_mem[N_PROXY_THREAD_SIZE];
    work_thread_t *thread = (work_thread_t *)thread_mem;
    nb_auth_base_t *base;
    nb_auth_remote_t *auth;
    nb_config_auth_t conf;
    nb_config_remote_server_t server;
    nb_auth_request_msg_t msg;
    struct sockaddr_in mock_addr;
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    uint8_t req[1024];
    uint8_t resp[128];
    buf_t resp_buf = {resp, resp + sizeof(resp), resp, resp};
    size_t key_lens[] = {1, 1, 2, 2};
    int mock_fd;
    int n;
    uint32_t request_id;

    memset(&thread_mem, 0, sizeof(thread_mem));
    memset(&conf, 0, sizeof(conf));
    memset(&server, 0, sizeof(server));
    memset(&msg, 0, sizeof(msg));
    *(uint64_t *)((uint8_t *)thread + 0x3778) = 5000;
    *(int *)((uint8_t *)thread + 0x18) = 0;

    mock_fd = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&mock_addr, 0, sizeof(mock_addr));
    mock_addr.sin_family = AF_INET;
    mock_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (mock_fd < 0 ||
        bind(mock_fd, (struct sockaddr *)&mock_addr, sizeof(mock_addr)) != 0) {
        return 1;
    }
    {
        socklen_t alen = sizeof(mock_addr);
        if (getsockname(mock_fd, (struct sockaddr *)&mock_addr, &alen) != 0) {
            return 2;
        }
    }
    server.server_host.data = (uint8_t *)"127.0.0.1";
    server.server_host.len = 9;
    server.server_port = ntohs(mock_addr.sin_port);
    conf.config.remote.server_num = 1;
    conf.config.remote.servers = &server;
    conf.config.remote.cache_timeout = 60;

    base = nb_auth_remote_create((nb_server_t *)thread_mem, thread, 0);
    if (base == NULL) {
        return 3;
    }
    auth = (nb_auth_remote_t *)base;
    auth->conf = &conf;
    if (!nb_auth_remote_do_init(auth)) {
        return 4;
    }
    {
        int flags = fcntl(auth->ev_data.fd, F_GETFL, 0);
        (void)fcntl(auth->ev_data.fd, F_SETFL, flags | O_NONBLOCK);
    }

    msg.session = 1001;
    msg.auth_index = 0;
    msg.from_ipc_id = 2;
    msg.username.data = (uint8_t *)"user";
    msg.username.len = 4;
    msg.password.data = (uint8_t *)"pass";
    msg.password.len = 4;
    msg.localaddr = htonl(INADDR_LOOPBACK);
    msg.peeraddr = htonl(INADDR_LOOPBACK);
    msg.listen_proto = 1;
    msg.auth_callback = (nb_auth_callback)(uintptr_t)1;

    nb_auth_remote_do_auth(auth, &msg);
    n = (int)recvfrom(mock_fd, req, sizeof(req), 0,
                      (struct sockaddr *)&peer, &peer_len);
    if (n <= 0) {
        fprintf(stderr, "mock remote recv failed\n");
        return 5;
    }
    request_id = read_request_id(req, (size_t)n);
    if (request_id == 0) {
        fprintf(stderr, "remote request id parse failed\n");
        return 6;
    }

    if (!bjson_raw_write_object_by_array(&resp_buf, 4, key_lens) ||
        !bjson_raw_write_object_key(&resp_buf, "c", 1) ||
        !bjson_raw_write_int(&resp_buf, 0) ||
        !bjson_raw_write_object_key(&resp_buf, "s", 1) ||
        !bjson_raw_write_int(&resp_buf, request_id) ||
        !bjson_raw_write_object_key(&resp_buf, "lt", 2) ||
        !bjson_raw_write_string(&resp_buf, "log-token", 9) ||
        !bjson_raw_write_object_key(&resp_buf, "ra", 2) ||
        !bjson_raw_write_string(&resp_buf, "1.2.3.4", 7)) {
        return 7;
    }
    if (sendto(mock_fd, resp_buf.start,
               (size_t)(resp_buf.last - resp_buf.start), 0,
               (struct sockaddr *)&peer, peer_len) < 0) {
        return 8;
    }
    nb_auth_remote_on_auth_resp(thread, &auth->ev_data, 1);
    if (finished_result == NULL || finished_result->code != 0 ||
        finished_result->log_token.len != 9 ||
        memcmp(finished_result->log_token.data, "log-token", 9) != 0) {
        fprintf(stderr, "remote auth result mismatch\n");
        return 9;
    }

    finished_result = NULL;
    nb_auth_remote_do_auth(auth, &msg);
    if (finished_result == NULL || finished_result->code != 0) {
        fprintf(stderr, "remote auth cache hit failed\n");
        return 10;
    }
    n = (int)recvfrom(mock_fd, req, sizeof(req), MSG_DONTWAIT,
                      (struct sockaddr *)&peer, &peer_len);
    if (n > 0) {
        fprintf(stderr, "cache hit unexpectedly sent request\n");
        return 11;
    }

    {
        static const char suffix[] = "jaguar.xiaoxi.tech.com";
        static const char digits[] = "0123456789ABCDEF";
        const char *username = "alice-secret-edge.example.com-8080";
        char input[256];
        char password[33];
        uint8_t digest[16];
        size_t user_len = strlen(username);
        size_t i;
        nb_auth_base_t *jbase;
        nb_auth_request_msg_t jmsg;

        memcpy(input, username, user_len);
        memcpy(input + user_len, suffix, sizeof(suffix) - 1U);
        nb_md5((const uint8_t *)input, user_len + sizeof(suffix) - 1U,
               digest);
        for (i = 0; i < 16; ++i) {
            password[i * 2] = digits[digest[i] >> 4];
            password[i * 2 + 1] = digits[digest[i] & 0x0fU];
        }
        password[32] = '\0';

        memset(&jmsg, 0, sizeof(jmsg));
        jmsg.session = 2002;
        jmsg.auth_index = 0;
        jmsg.from_ipc_id = 3;
        jmsg.username.data = (uint8_t *)username;
        jmsg.username.len = user_len;
        jmsg.password.data = (uint8_t *)password;
        jmsg.password.len = 32;
        jmsg.auth_callback = (nb_auth_callback)(uintptr_t)2;
        jbase = nb_auth_jaguar_create((nb_server_t *)thread_mem, thread, 0);
        if (jbase == NULL) {
            return 12;
        }
        finished_result = NULL;
        nb_auth_jaguar_do_auth(jbase, &jmsg);
        if (finished_result == NULL || finished_result->code != 0 ||
            finished_result->forward == NULL ||
            finished_result->forward->port != 8080 ||
            finished_result->forward->proto != 3 ||
            finished_result->forward->host.len != 16 ||
            memcmp(finished_result->forward->host.data,
                   "edge.example.com", 16) != 0 ||
            finished_result->forward->username.len != 5 ||
            memcmp(finished_result->forward->username.data, "alice", 5) != 0 ||
            finished_result->forward->password.len != 6 ||
            memcmp(finished_result->forward->password.data, "secret", 6) != 0) {
            fprintf(stderr, "jaguar auth result mismatch code=%u fwd=%p\n",
                    finished_result != NULL ? finished_result->code : 999U,
                    finished_result != NULL
                        ? (void *)finished_result->forward
                        : NULL);
            if (finished_result != NULL && finished_result->forward != NULL) {
                fprintf(stderr,
                        "host=%.*s port=%u proto=%u user=%.*s pass=%.*s\n",
                        (int)finished_result->forward->host.len,
                        finished_result->forward->host.data,
                        finished_result->forward->port,
                        finished_result->forward->proto,
                        (int)finished_result->forward->username.len,
                        finished_result->forward->username.data,
                        (int)finished_result->forward->password.len,
                        finished_result->forward->password.data);
            }
            return 13;
        }
        nb_auth_jaguar_do_free(jbase);
    }

    close(mock_fd);
    nb_auth_remote_do_free(auth);
    puts("auth remote/jaguar integration ok");
    return 0;
}
