#include "n_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef SHUT_WR
#define SHUT_WR 1
#endif
int shutdown(int fd, int how);

#ifdef __linux__
static ssize_t client_splice_once(int in_fd, int out_fd)
{
    static __thread int pipe_fd[2] = {-1, -1};
    ssize_t moved;
    ssize_t sent;

    if (pipe_fd[0] < 0 && pipe(pipe_fd) != 0) {
        return -1;
    }
    moved = splice(in_fd, NULL, pipe_fd[1], NULL, 65536,
                   SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
    if (moved <= 0) {
        return moved;
    }
    sent = splice(pipe_fd[0], NULL, out_fd, NULL, (size_t)moved,
                  SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
    if (sent < 0) {
        return -1;
    }
    return sent;
}
#endif

static uint64_t client_session_counter;

typedef struct {
    nb_client_t *client;
    uint8_t mask;
} client_relay_eof_t;

static __thread client_relay_eof_t client_relay_eofs[256];

static void client_relay_mark_eof(nb_client_t *client, unsigned direction)
{
    size_t i;
    size_t slot = 0;
    bool found = false;

    for (i = 0; i < sizeof(client_relay_eofs) / sizeof(client_relay_eofs[0]);
         ++i) {
        if (client_relay_eofs[i].client == client) {
            found = true;
            slot = i;
            break;
        }
        if (!found && client_relay_eofs[i].client == NULL &&
            client_relay_eofs[slot].client != NULL) {
            slot = i;
        }
    }
    if (!found) {
        if (client_relay_eofs[slot].client != NULL) {
            return;
        }
        client_relay_eofs[slot].client = client;
        client_relay_eofs[slot].mask = 0;
    }
    client_relay_eofs[slot].mask |= (uint8_t)(1U << direction);
    if (client_relay_eofs[slot].mask == 3U &&
        client->up.buf.pos >= client->up.buf.last &&
        client->down.buf.pos >= client->down.buf.last) {
        client_relay_eofs[slot].client = NULL;
        client_relay_eofs[slot].mask = 0;
        nb_client_close(client);
    }
}

static void client_relay_maybe_close(nb_client_t *client)
{
    size_t i;

    for (i = 0; i < sizeof(client_relay_eofs) / sizeof(client_relay_eofs[0]);
         ++i) {
        if (client_relay_eofs[i].client == client &&
            client_relay_eofs[i].mask == 3U &&
            client->up.buf.pos >= client->up.buf.last &&
            client->down.buf.pos >= client->down.buf.last) {
            client_relay_eofs[i].client = NULL;
            client_relay_eofs[i].mask = 0;
            nb_client_close(client);
            return;
        }
    }
}

static bool client_relay_eof_marked(nb_client_t *client, unsigned direction)
{
    size_t i;

    for (i = 0; i < sizeof(client_relay_eofs) / sizeof(client_relay_eofs[0]);
         ++i) {
        if (client_relay_eofs[i].client == client) {
            return (client_relay_eofs[i].mask & (1U << direction)) != 0;
        }
    }
    return false;
}

static void client_relay_shutdown_out(nb_client_t *client,
                                      nb_client_relay_t *relay)
{
    int epfd;

    if (relay == NULL || relay->ev_data_in == NULL ||
        relay->ev_data_out == NULL) {
        return;
    }
    epfd = *(int *)((uint8_t *)client->thread + 0x18);
    (void)ev_del_event(epfd, relay->ev_data_in);
    if (relay->buf.pos >= relay->buf.last) {
        (void)shutdown(relay->ev_data_out->fd, SHUT_WR);
    }
}

static void client_relay_on_eof(nb_client_t *client, nb_client_relay_t *relay)
{
    unsigned direction;

    if (client == NULL || relay == NULL) {
        return;
    }
    direction = (relay == &client->up) ? 0U : 1U;
    client_relay_shutdown_out(client, relay);
    client_relay_mark_eof(client, direction);
}

typedef struct client_relay_pace_s {
    nb_client_t *client;
    nb_client_relay_t *relay;
    nb_timer_t timer;
    nb_timer_event_t event;
    struct client_relay_pace_s *next;
} client_relay_pace_t;

static __thread client_relay_pace_t *client_relay_paces;

static client_relay_pace_t *client_relay_pace_get(nb_client_t *client,
                                                  nb_client_relay_t *relay,
                                                  bool create)
{
    client_relay_pace_t *p;

    for (p = client_relay_paces; p != NULL; p = p->next) {
        if (p->client == client && p->relay == relay) {
            return p;
        }
    }
    if (!create) {
        return NULL;
    }
    p = nproxy_calloc(1, sizeof(*p));
    if (p == NULL) {
        return NULL;
    }
    p->client = client;
    p->relay = relay;
    p->next = client_relay_paces;
    client_relay_paces = p;
    return p;
}

static void client_relay_pace_clear(nb_client_t *client)
{
    client_relay_pace_t **link = &client_relay_paces;

    while (*link != NULL) {
        client_relay_pace_t *p = *link;

        if (p->client == client) {
            nb_timer_del(&p->event);
            *link = p->next;
            nproxy_free(p);
        } else {
            link = &p->next;
        }
    }
}

static void client_relay_pace_cb(void *ctx, nb_timer_event_t *event,
                                 uint64_t now_time)
{
    client_relay_pace_t *p = ctx;
    nb_client_t *client;
    int epfd;
    int ret;

    (void)event;
    (void)now_time;
    if (p == NULL || p->client == NULL || p->relay == NULL) {
        return;
    }
    client = p->client;
    if (client->session == 0 || client->thread == NULL) {
        return;
    }
    epfd = *(int *)((uint8_t *)client->thread + 0x18);
    client->last_reply_time =
        *(const uint64_t *)((const uint8_t *)client->thread + 0x3778);
    ret = tcp_relay_out(client, p->relay);
    if (ret == 3) {
        nb_client_close(client);
        return;
    }
    if (ret == 2) {
        (void)ev_add_event(epfd, p->relay->ev_data_out,
                           EPOLLIN | EPOLLOUT,
                           p->relay->ev_data_out->handler);
        return;
    }
    if (ret == 1) {
        (void)ev_add_event(epfd, p->relay->ev_data_in, EPOLLIN,
                           p->relay->ev_data_in->handler);
    }
}

static void client_relay_schedule_pace(nb_client_t *client,
                                       nb_client_relay_t *relay,
                                       uint64_t delay_us)
{
    client_relay_pace_t *p;
    uint64_t now;
    uint64_t delay_ms;

    p = client_relay_pace_get(client, relay, true);
    if (p == NULL || client->thread == NULL) {
        return;
    }
    now = *(const uint64_t *)((const uint8_t *)client->thread + 0x3778);
    delay_ms = (delay_us + 999U) / 1000U;
    if (delay_ms == 0) {
        delay_ms = 1;
    }
    nb_timer_del(&p->event);
    nb_timer_init(&p->timer, delay_ms);
    p->event.ctx = p;
    p->event.callback = client_relay_pace_cb;
    nb_timer_reg(&p->timer, &p->event, now);
}

void client_relay_pace_check(work_thread_t *thread, uint64_t now)
{
    client_relay_pace_t *p;

    (void)thread;
    for (p = client_relay_paces; p != NULL; p = p->next) {
        nb_timer_check(&p->timer, now);
    }
}

static void client_relay_clear_eof(nb_client_t *client)
{
    size_t i;
    for (i = 0; i < sizeof(client_relay_eofs) / sizeof(client_relay_eofs[0]);
         ++i) {
        if (client_relay_eofs[i].client == client) {
            client_relay_eofs[i].client = NULL;
            client_relay_eofs[i].mask = 0;
        }
    }
}

static uint64_t client_new_session(void)
{
    uint64_t now = (uint64_t)time(NULL);

    return (now << 20) ^ ++client_session_counter;
}

static uint64_t client_now_ms(work_thread_t *thread)
{
    return *(const uint64_t *)((const uint8_t *)thread + 0x3778);
}

void nb_client_log_error(nb_client_t *client, uint32_t code,
                         const char *text)
{
    static const char *proto_names[] = {
        "direct", "http", "socks5", "jaguar", "https"
    };
    char when[20];
    char peer[16];
    char target[256];
    char token[256];
    const char *proto = "direct";
    struct tm tm_buf;
    time_t now;

    if (client == NULL) {
        return;
    }
    now = time(NULL);
    if (localtime_r(&now, &tm_buf) != NULL) {
        (void)strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", &tm_buf);
    } else {
        when[0] = '\0';
    }
    {
        struct in_addr addr;
        addr.s_addr = client->addr.sin_addr.s_addr;
        (void)inet_ntop(AF_INET, &addr, peer, sizeof(peer));
    }
    if (client->acl_match.target_host.data != NULL) {
        size_t len = client->acl_match.target_host.len;
        if (len >= sizeof(target)) {
            len = sizeof(target) - 1;
        }
        memcpy(target, client->acl_match.target_host.data, len);
        target[len] = '\0';
    } else {
        target[0] = '\0';
    }
    if (client->log_token.data != NULL) {
        size_t len = client->log_token.len;
        if (len >= sizeof(token)) {
            len = sizeof(token) - 1;
        }
        memcpy(token, client->log_token.data, len);
        token[len] = '\0';
    } else {
        token[0] = '\0';
    }
    if (client->forward != NULL &&
        (uint32_t)client->forward->proto <
            (uint32_t)(sizeof(proto_names) / sizeof(proto_names[0]))) {
        proto = proto_names[client->forward->proto];
    }
    if (client->forward != NULL && client->forward->host.data != NULL) {
        fprintf(stderr,
                "%s ERROR : client[%lu][%s] user[%s://%.*s:***@%s] "
                "token[%s] target_info[%s:%u] forward[%s://%.*s:***@%.*s:%u] "
                "request_id[%u] code[%u] msg[%s]\n",
                when, (unsigned long)client->session, peer, proto,
                (int)client->username.len,
                (const char *)client->username.data,
                peer, token, target,
                (unsigned)client->acl_match.target_port, proto,
                (int)client->forward->username.len,
                (const char *)client->forward->username.data,
                (int)client->forward->host.len,
                (const char *)client->forward->host.data,
                (unsigned)client->forward->port, client->request_id,
                code, text != NULL ? text : "");
    } else {
        fprintf(stderr,
                "%s ERROR : client[%lu] [%s] user[%s://%.*s:***@%s] "
                "token[%s] target_info[%s:%u] forward[] request_id[] "
                "code[%u] msg[%s]\n",
                when, (unsigned long)client->session, peer, proto,
                (int)client->username.len,
                (const char *)client->username.data,
                peer, token, target,
                (unsigned)client->acl_match.target_port, code,
                text != NULL ? text : "");
    }
}

void nb_client_log_debug(nb_client_t *client, uint32_t code,
                         const char *text)
{
    (void)client;
    (void)code;
    (void)text;
}

void nb_client_reset_auth(nb_client_t *client)
{
    if (client == NULL) {
        return;
    }
    if (client->dns_query != NULL) {
        nb_dns_cancel(*(nb_dns_t **)((uint8_t *)client->thread + 0x13870),
                      client->dns_query);
        client->dns_query = NULL;
    }
    nproxy_free(client->username.data);
    nproxy_free(client->password.data);
    nproxy_free(client->log_token.data);
    nproxy_free(client->real_ip.data);
    nproxy_free(client->replace_mode.data);
    client->username.data = NULL;
    client->username.len = 0;
    client->password.data = NULL;
    client->password.len = 0;
    client->log_token.data = NULL;
    client->log_token.len = 0;
    client->real_ip.data = NULL;
    client->real_ip.len = 0;
    client->replace_mode.data = NULL;
    client->replace_mode.len = 0;
    if (client->is_auth_forward && client->forward != NULL) {
        nb_forward_member_free(client->forward);
        nproxy_free(client->forward);
    }
    client->forward = NULL;
    client->is_auth_forward = false;
    client->do_auth = false;
    client->auth_index = -1;
    client->bucket_up = NULL;
    client->bucket_down = NULL;
}

nb_client_t *nb_client_new(work_thread_t *thread)
{
    nb_client_t *client;

    if (thread == NULL) {
        return NULL;
    }
    client = nproxy_calloc(1, sizeof(*client));
    if (client == NULL) {
        return NULL;
    }
    client->server = *(nb_server_t **)thread;
    client->thread = thread;
    client->session = client_new_session();
    client->auth_index = -1;
    {
        nb_config_server_t *conf =
            (nb_config_server_t *)((uint8_t *)client->server + 8);

        client->idle_timeout = conf->config_global.reply_timeout;
    }
    client->connect_ev_data.client = client;
    client->tcp_dst_ev_data.client = client;
    client->udp_src_ev_data.client = client;
    client->udp_dst_ev_data.client = client;
    if (dictAdd(*(dict **)((uint8_t *)thread + 0x13868),
                (void *)(uintptr_t)client->session, client) != 0) {
        nb_client_log_error(client, 604,
                            "add session to work thread client cache failed");
        nproxy_free(client);
        return NULL;
    }
    return client;
}

void nb_client_free(nb_client_t *client)
{
    if (client == NULL) {
        return;
    }
    nb_client_reset_auth(client);
    nproxy_free(client->egress_if_name.data);
    buf_free(&client->up.buf);
    buf_free(&client->down.buf);
    nproxy_free(client);
}

void nb_client_close(nb_client_t *client)
{
    work_thread_t *thread;
    nb_client_t *head;
    nb_client_t *tail;

    if (client == NULL) {
        return;
    }
    client_relay_clear_eof(client);
    client_relay_pace_clear(client);
    nb_tls_close(client);
    (void)nb_http_upstream_pool_release(client);
    nb_splice_clear(client);
    if (client->session == 0 && client->connect_ev_data.fd == 0 &&
        client->tcp_dst_ev_data.fd == 0 && client->udp_src_ev_data.fd == 0 &&
        client->udp_dst_ev_data.fd == 0) {
        return;
    }
    thread = client->thread;
    nb_timer_del((nb_timer_event_t *)&client->tcp_conn_timeout);
    nb_timer_del((nb_timer_event_t *)&client->tcp_dst_timeout);
    nb_timer_del((nb_timer_event_t *)&client->flow_timeout);
    nb_timer_del((nb_timer_event_t *)&client->reply_timeout);
    nb_timer_del((nb_timer_event_t *)&client->verify_timeout);

    if (client->dns_query != NULL) {
        nb_dns_cancel(*(nb_dns_t **)((uint8_t *)thread + 0x13870),
                      client->dns_query);
        client->dns_query = NULL;
    }
    if (client->do_auth) {
        nb_auth_to_client_close(thread, client);
    }

    if (client->connect_ev_data.fd > 0) {
        (void)ev_del_event(*(int *)((uint8_t *)thread + 0x18),
                           &client->connect_ev_data);
        close(client->connect_ev_data.fd);
        client->connect_ev_data.fd = 0;
    }
    if (client->tcp_dst_ev_data.fd > 0) {
        (void)ev_del_event(*(int *)((uint8_t *)thread + 0x18),
                           &client->tcp_dst_ev_data);
        close(client->tcp_dst_ev_data.fd);
        client->tcp_dst_ev_data.fd = 0;
    }
    if (client->udp_src_ev_data.fd > 0) {
        (void)ev_del_event(*(int *)((uint8_t *)thread + 0x18),
                           &client->udp_src_ev_data);
        close(client->udp_src_ev_data.fd);
        client->udp_src_ev_data.fd = 0;
    }
    if (client->udp_dst_ev_data.fd > 0) {
        (void)ev_del_event(*(int *)((uint8_t *)thread + 0x18),
                           &client->udp_dst_ev_data);
        close(client->udp_dst_ev_data.fd);
        client->udp_dst_ev_data.fd = 0;
    }

    if (client->session != 0) {
        dictDelete(*(dict **)((uint8_t *)thread + 0x13868),
                   (void *)(uintptr_t)client->session);
        client->session = 0;
    }

    head = *(nb_client_t **)((uint8_t *)thread + 0x30f0);
    tail = *(nb_client_t **)((uint8_t *)thread + 0x30f8);
    client->next = NULL;
    if (head == NULL) {
        *(nb_client_t **)((uint8_t *)thread + 0x30f0) = client;
        *(nb_client_t **)((uint8_t *)thread + 0x30f8) = client;
    } else {
        tail->next = client;
        *(nb_client_t **)((uint8_t *)thread + 0x30f8) = client;
    }
}

void nb_client_check_to_free(work_thread_t *thread)
{
    nb_client_t *client;

    if (thread == NULL) {
        return;
    }
    client = *(nb_client_t **)((uint8_t *)thread + 0x30f0);
    *(nb_client_t **)((uint8_t *)thread + 0x30f0) = NULL;
    *(nb_client_t **)((uint8_t *)thread + 0x30f8) = NULL;
    while (client != NULL) {
        nb_client_t *next = client->next;
        nb_client_free(client);
        client = next;
    }
}

void nb_client_flow_timeout(void *ctx, nb_timer_event_t *event,
                            uint64_t now_time)
{
    nb_client_t *client = ctx;
    nb_timer_event_t *timeout;

    (void)event;
    timeout = (nb_timer_event_t *)&client->flow_timeout;
    timeout->ctx = client;
    timeout->callback = nb_client_flow_timeout;
    nb_timer_reg((nb_timer_t *)((uint8_t *)client->thread + 0x138c0),
                 timeout, now_time);
}

void nb_client_reply_timeout(void *ctx, nb_timer_event_t *event,
                             uint64_t now_time)
{
    nb_client_t *client = ctx;
    nb_timer_event_t *timeout;

    (void)event;
    if (now_time > client->last_reply_time + client->idle_timeout) {
        if (client->next == NULL) {
            nb_client_close(client);
        }
        return;
    }
    timeout = (nb_timer_event_t *)&client->reply_timeout;
    timeout->ctx = client;
    timeout->callback = nb_client_reply_timeout;
    nb_timer_reg((nb_timer_t *)((uint8_t *)client->thread + 0x138d8),
                 timeout, now_time);
}

void nb_client_verify_timeout(void *ctx, nb_timer_event_t *event,
                              uint64_t now_time)
{
    nb_client_t *client = ctx;
    nb_timer_event_t *timeout;

    (void)event;
    if (client_now_ms(client->thread) > client->last_verify +
                                           client->next_verify) {
        if (!nb_auth_start_verify(client->thread, client)) {
            return;
        }
        client->last_verify = client_now_ms(client->thread);
    }
    timeout = (nb_timer_event_t *)&client->verify_timeout;
    timeout->ctx = client;
    timeout->callback = nb_client_verify_timeout;
    nb_timer_reg((nb_timer_t *)((uint8_t *)client->thread + 0x138f0),
                 timeout, now_time);
}

void on_client_connect_timeout(void *ctx, nb_timer_event_t *event,
                               uint64_t now_time)
{
    nb_client_t *client = ctx;

    (void)event;
    (void)now_time;
    nb_client_log_error(client, 605, "wait client data timeout");
    if (client != NULL && client->next == NULL) {
        nb_client_close(client);
    }
}

void relay_timewheel_cb(work_thread_t *thread, void *ctx)
{
    nb_client_relay_t *relay = ctx;
    nb_client_t *client;
    int ret;

    if (relay == NULL || relay->ev_data_in == NULL) {
        return;
    }
    client = relay->ev_data_in->client;
    if (client == NULL || client->next != NULL) {
        return;
    }
    client->last_reply_time =
        *(const uint64_t *)((const uint8_t *)thread + 0x3778);
    ret = tcp_relay_out(client, relay);
    if (ret == 3) {
        nb_client_close(client);
        return;
    }
    if (ret == 4 || ret == 2) {
        return;
    }
    if (ret == 1 && !tcp_relay(client, relay)) {
        client_relay_on_eof(client, relay);
    }
}

int tcp_relay_out(nb_client_t *client, nb_client_relay_t *relay)
{
    buf_t *buf = &relay->buf;
    ssize_t n;

    if (buf->pos >= buf->last) {
        return 1;
    }
    n = send(relay->ev_data_out->fd, buf->pos,
             (size_t)(buf->last - buf->pos), 0);
    if (n > 0) {
        uint64_t delay = 0;
        uint64_t d;

        buf->pos += n;
        relay->sum += (uint64_t)n;
        if (relay->bucket != NULL) {
            d = token_bucket_take(relay->bucket, (uint64_t)n);
            if (d > delay) {
                delay = d;
            }
        }
        if (relay->global_bucket != NULL) {
            d = token_bucket_take(relay->global_bucket, (uint64_t)n);
            if (d > delay) {
                delay = d;
            }
        }
        if (delay > 0) {
            if (buf->pos == buf->last) {
                buf_drain(buf);
            }
            client_relay_schedule_pace(client, relay, delay);
            return 4;
        }
        if (buf->pos == buf->last) {
            unsigned direction = (relay == &client->up) ? 0U : 1U;

            buf_drain(buf);
            if (client_relay_eof_marked(client, direction)) {
                (void)shutdown(relay->ev_data_out->fd, SHUT_WR);
            }
            client_relay_maybe_close(client);
            return 1;
        }
        return 2;
    }
    if (n == 0) {
        return 3;
    }
    if (errno == EAGAIN) {
        return 2;
    }
    nb_client_log_error(client, 610, "tcp relay send failed");
    return 3;
}

bool tcp_relay(nb_client_t *client, nb_client_relay_t *relay)
{
    buf_t *buf = &relay->buf;
    ssize_t n;

    (void)client;
    if (buf->last >= buf->end) {
        buf_drain(buf);
        if (buf->last >= buf->end) {
            return true;
        }
    }
    n = recv(relay->ev_data_in->fd, buf->last,
             (size_t)(buf->end - buf->last), 0);
    if (n > 0) {
        buf->last += n;
        return true;
    }
    if (n == 0 || errno != EAGAIN) {
        return false;
    }
    return true;
}

void on_tcp_relay(work_thread_t *thread, event_data_t *ev_data,
                  uint32_t events)
{
    nb_client_t *client = ev_data->client;
    nb_client_relay_t *relay;
    int epfd = *(int *)((uint8_t *)thread + 0x18);

    client->last_reply_time =
        *(const uint64_t *)((const uint8_t *)thread + 0x3778);
    if (ev_data->fd == client->tcp_dst_ev_data.fd) {
        relay = &client->down;
    } else if (ev_data->fd == client->connect_ev_data.fd) {
        relay = &client->up;
    } else {
        nb_client_close(client);
        return;
    }
    if ((events & EPOLLOUT) != 0) {
        nb_client_relay_t *send_relay = ev_data->other_ctx;
        int ret;
        if (send_relay != NULL && nb_splice_pending(client, send_relay)) {
            ssize_t sr = nb_splice_relay(client, send_relay);
            if (sr == -2) {
                return;
            }
            (void)ev_add_event(epfd, ev_data, EPOLLIN, ev_data->handler);
            return;
        }
        ret = send_relay != NULL ? tcp_relay_out(client, send_relay) : 1;
        if (ret == 3) {
            nb_client_close(client);
            return;
        }
        if (ret == 4) {
            (void)ev_del_event(epfd, send_relay->ev_data_in);
            return;
        }
        if (ret == 1) {
            (void)ev_add_event(epfd, ev_data, EPOLLIN, ev_data->handler);
        }
    }
    if ((events & EPOLLIN) != 0) {
#ifdef __linux__
        if (client->http_ctx.method != 0x10000U &&
            relay->bucket == NULL && relay->global_bucket == NULL &&
            !nb_splice_pending(client, relay)) {
            ssize_t sr = nb_splice_relay(client, relay);
            if (sr > 0) {
                return;
            }
            if (sr == -2) {
                (void)ev_add_event(epfd, relay->ev_data_out,
                                   EPOLLIN | EPOLLOUT,
                                   relay->ev_data_out->handler);
                return;
            }
            if (sr == 0) {
                client_relay_on_eof(client, relay);
                return;
            }
        }
#endif
        bool alive = tcp_relay(client, relay);
        int ret = tcp_relay_out(client, relay);
        if (ret == 3) {
            nb_client_close(client);
            return;
        }
        if (ret == 4) {
            (void)ev_del_event(epfd, relay->ev_data_in);
            if (!alive) {
                client_relay_on_eof(client, relay);
            }
            return;
        }
        if (ret == 2) {
            (void)ev_add_event(epfd, relay->ev_data_out,
                               EPOLLIN | EPOLLOUT,
                               relay->ev_data_out->handler);
        }
        if (!alive) {
            client_relay_on_eof(client, relay);
        }
    }
}

void on_client_first_data(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events)
{
    nb_client_t *client = ev_data->client;
    uint8_t first_byte;
    ssize_t n;

    n = recv(ev_data->fd, &first_byte, 1, 0);
    if (n <= 0) {
        if (n == 0 || errno != EAGAIN) {
            nb_client_close(client);
        }
        return;
    }
    if (first_byte == N_PROXY_S5_VERSION) {
        s5_on_first_byte(thread, ev_data, events, first_byte);
    } else {
        http_on_first_byte(thread, ev_data, events, first_byte);
    }
}

static bool client_set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return false;
    }
    flags = fcntl(fd, F_GETFD, 0);
    return flags >= 0 && fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

void on_client_connect(work_thread_t *thread, event_data_t *ev_data,
                       uint32_t events)
{
    (void)events;
    for (;;) {
        struct sockaddr_storage addr;
        socklen_t addr_len = sizeof(addr);
        int fd = accept(ev_data->fd, (struct sockaddr *)&addr, &addr_len);
        nb_client_t *client;

        if (fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
            return;
        }
        if (addr.ss_family == AF_INET &&
            !ip_restrict_check(((struct sockaddr_in *)&addr)->sin_addr.s_addr)) {
            close(fd);
            continue;
        }
        if (addr.ss_family == AF_INET6 &&
            !ip_restrict_check_v6(
                &((struct sockaddr_in6 *)&addr)->sin6_addr)) {
            close(fd);
            continue;
        }
        if (*(nb_server_t **)thread != NULL &&
            !qps_limit_take((uint8_t *)(*(nb_server_t **)thread) + 0x220,
                            ev_data->other_index)) {
            close(fd);
            continue;
        }
        if (!client_set_nonblocking(fd)) {
            close(fd);
            continue;
        }
        client = nb_client_new(thread);
        if (client == NULL) {
            close(fd);
            continue;
        }
        monitor_connection_inc();
        {
            bool haproxy_port = false;

            {
                nb_server_t *server = client->server;
                nb_config_server_t *conf =
                    (nb_config_server_t *)((uint8_t *)server + 8);
                uint32_t port_id = ev_data->other_index;

                if (conf->ports != NULL && port_id < conf->port_num) {
                    haproxy_port = conf->ports[port_id].listentbl == 3;
                }
            }
            client->tcp_dst_ev_data.client = client;
            if (haproxy_port) {
                client->connect_ev_data.handler = on_client_haproxy_first;
            }
        }
        if (addr.ss_family == AF_INET) {
            client->addr = ((struct sockaddr_in *)&addr)[0];
        }
        {
            nb_server_t *server = client->server;
            nb_config_server_t *conf =
                (nb_config_server_t *)((uint8_t *)server + 8);
            uint32_t port_id = ev_data->other_index;
            client->port_id = port_id;
            if (conf->ports != NULL && port_id < conf->port_num) {
                nb_config_port_t *port = &conf->ports[port_id];
                client->auth_index = port->auth_index;
                client->listen_proto = port->listentbl == 2 ? 2 : 0;
                client->forward = port->forward.host.len != 0
                                      ? &port->forward
                                      : NULL;
                client->connect_ev_data.xport = port;
            }
        }
        (void)get_local_addr(fd, &client->localaddr.sin_addr.s_addr,
                             &client->localaddr.sin_port);
        client->connect_ev_data.fd = fd;
        client->connect_ev_data.reg_events = 0;
        if (client->connect_ev_data.handler == NULL) {
            client->connect_ev_data.handler = on_client_first_data;
        }
        if (!ev_add_event(*(int *)((uint8_t *)thread + 0x18),
                          &client->connect_ev_data, EPOLLIN,
                          client->connect_ev_data.handler)) {
            nb_client_close(client);
            continue;
        }
        {
            nb_timer_event_t *timeout =
                (nb_timer_event_t *)&client->tcp_conn_timeout;

            timeout->ctx = client;
            timeout->callback = on_client_connect_timeout;
            nb_timer_reg((nb_timer_t *)((uint8_t *)thread + 0x13890),
                         timeout,
                         *(const uint64_t *)((const uint8_t *)thread +
                                             0x3778));
        }
    }
}

void stop_relay_cb(work_thread_t *thread, event_data_t *ev_data,
                   uint32_t events)
{
    nb_client_t *client = ev_data->client;

    (void)thread;
    (void)events;
    nb_client_log_error(client, 615, "client active closed");
    if (client != NULL && client->next == NULL) {
        nb_client_close(client);
    }
}
