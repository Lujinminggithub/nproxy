#include "n_proxy.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef INADDR_LOOPBACK
#define INADDR_LOOPBACK ((in_addr_t)0x7f000001U)
#endif

struct dict {
    uintptr_t key;
    void *value;
    struct dict *next;
};

static event_data_t *last_added_event;
static int callback_count;
static int callback_code;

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
    node->key = (uintptr_t)key;
    node->value = value;
    node->next = d->next;
    d->next = node;
    return 0;
}

void *dictFetchValue(dict *d, const void *key)
{
    dict *node;
    for (node = d != NULL ? d->next : NULL; node != NULL; node = node->next) {
        if (node->key == (uintptr_t)key) {
            return node->value;
        }
    }
    return NULL;
}

int dictDelete(dict *d, const void *key)
{
    dict **link = d != NULL ? &d->next : NULL;
    while (link != NULL && *link != NULL) {
        if ((*link)->key == (uintptr_t)key) {
            dict *node = *link;
            *link = node->next;
            nproxy_free(node);
            return 0;
        }
        link = &(*link)->next;
    }
    return 1;
}

void dictRelease(dict *d)
{
    if (d != NULL) {
        dict *node = d->next;
        while (node != NULL) {
            dict *next = node->next;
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
    last_added_event = ev_data;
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

const char *addr2str(in_addr_t addr, char *buf, size_t len)
{
    struct in_addr in;
    in.s_addr = addr;
    return inet_ntop(AF_INET, &in, buf, (socklen_t)len);
}

static void agent_cb(void *original, int status)
{
    (void)original;
    ++callback_count;
    callback_code = status;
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
        if (key.len == 1 && key.data[0] == 's') {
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
    nb_jaguar_forward_t *jf;
    nb_client_t client;
    struct sockaddr_in agent_addr;
    struct sockaddr_in ctrl_peer;
    socklen_t ctrl_peer_len = sizeof(ctrl_peer);
    uint8_t req[1024];
    int agent_fd;
    int n;
    uint32_t request_id;
    uint8_t resp[64];
    buf_t resp_buf = {resp, resp + sizeof(resp), resp, resp};
    size_t key_lens[] = {1, 1};
    struct sockaddr_in local;
    socklen_t local_len = sizeof(local);
    int tcp_fd;
    uint8_t frame[11];

    memset(&thread_mem, 0, sizeof(thread_mem));
    memset(&client, 0, sizeof(client));
    *(nb_server_t **)thread = (nb_server_t *)thread;
    *(uint32_t *)((uint8_t *)thread + 0x10) = 1;
    *(uint64_t *)((uint8_t *)thread + 0x3778) = 1000;
    *(uint32_t *)((uint8_t *)thread + 0x3734) = 3000;
    *(uint64_t *)((uint8_t *)thread + 0x3740) = 100;
    *(dict **)((uint8_t *)thread + 0x13868) = dictCreate();

    jf = (nb_jaguar_forward_t *)((uint8_t *)thread + 0x37e8);
    if (!nb_jaguar_forward_init(jf, thread, 0)) {
        fprintf(stderr, "jaguar init failed\n");
        return 1;
    }
    if (getsockname(jf->link_listen.fd, (struct sockaddr *)&local,
                    &local_len) != 0) {
        return 2;
    }
    jf->link_port = ntohs(local.sin_port);

    agent_fd = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&agent_addr, 0, sizeof(agent_addr));
    agent_addr.sin_family = AF_INET;
    agent_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(agent_fd, (struct sockaddr *)&agent_addr, sizeof(agent_addr)) != 0) {
        return 3;
    }
    {
        socklen_t alen = sizeof(agent_addr);
        if (getsockname(agent_fd, (struct sockaddr *)&agent_addr, &alen) != 0) {
            return 4;
        }
    }

    client.thread = thread;
    client.session = 42;
    client.forward = nproxy_calloc(1, sizeof(*client.forward));
    client.forward->host.data = (uint8_t *)"agent";
    client.forward->host.len = 5;
    client.forward->password.data = (uint8_t *)"token";
    client.forward->password.len = 5;
    client.dst_addr = agent_addr;
    client.localaddr.sin_family = AF_INET;
    client.localaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    client.acl_match.target_port = 80;
    client.model = 0;
    client.idle_timeout = 30;
    if (dictAdd(*(dict **)((uint8_t *)thread + 0x13868),
                (void *)(uintptr_t)client.session, &client) != 0) {
        return 5;
    }

    if (!nb_jaguar_forward_do_conn_req(&client, (void *)agent_cb)) {
        fprintf(stderr, "do_conn_req failed\n");
        return 6;
    }
    n = (int)recvfrom(agent_fd, req, sizeof(req), 0,
                      (struct sockaddr *)&ctrl_peer, &ctrl_peer_len);
    if (n <= 0) {
        fprintf(stderr, "agent recv control failed\n");
        return 7;
    }
    request_id = read_request_id(req, (size_t)n);
    if (request_id == 0) {
        fprintf(stderr, "request id parse failed\n");
        return 8;
    }

    if (!bjson_raw_write_object_by_array(&resp_buf, 2, key_lens) ||
        !bjson_raw_write_object_key(&resp_buf, "c", 1) ||
        !bjson_raw_write_int(&resp_buf, 0) ||
        !bjson_raw_write_object_key(&resp_buf, "s", 1) ||
        !bjson_raw_write_int(&resp_buf, request_id)) {
        return 9;
    }
    if (sendto(agent_fd, resp_buf.start,
               (size_t)(resp_buf.last - resp_buf.start), 0,
               (struct sockaddr *)&ctrl_peer, ctrl_peer_len) < 0) {
        return 10;
    }
    nb_jaguar_forward_recv_ctr_message(thread, &jf->ctrl_data, 1);
    if (callback_count != 1 || callback_code != 0) {
        fprintf(stderr, "control callback failed count=%d code=%d\n",
                callback_count, callback_code);
        return 11;
    }

    if (!nb_jaguar_forward_do_conn_req(&client, (void *)agent_cb)) {
        return 12;
    }
    n = (int)recvfrom(agent_fd, req, sizeof(req), 0,
                      (struct sockaddr *)&ctrl_peer, &ctrl_peer_len);
    if (n <= 0) {
        return 13;
    }
    request_id = read_request_id(req, (size_t)n);
    if (request_id == 0) {
        return 14;
    }

    tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = htons(jf->link_port);
    if (connect(tcp_fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
        fprintf(stderr, "agent tcp connect failed\n");
        return 15;
    }
    on_agent_data_connect(thread, &jf->link_listen, 1);

    memset(frame, 0, sizeof(frame));
    frame[0] = 0x7b;
    frame[1] = 0xac;
    frame[2] = 0;
    frame[3] = (uint8_t)(request_id >> 24);
    frame[4] = (uint8_t)(request_id >> 16);
    frame[5] = (uint8_t)(request_id >> 8);
    frame[6] = (uint8_t)request_id;
    if (send(tcp_fd, frame, sizeof(frame), 0) != (ssize_t)sizeof(frame)) {
        return 16;
    }
    if (last_added_event == NULL) {
        return 17;
    }
    on_agent_data_recv_data(thread, last_added_event, 1);
    if (callback_count != 2 || callback_code != 0) {
        fprintf(stderr, "data callback failed count=%d code=%d\n",
                callback_count, callback_code);
        return 18;
    }

    close(tcp_fd);
    close(agent_fd);
    nb_jaguar_forward_close(jf);
    puts("jaguar integration ok");
    return 0;
}
