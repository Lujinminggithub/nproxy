#include "n_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

#ifndef MSG_PEEK
#define MSG_PEEK 0x02
#endif

void haproxy_on_rcv_timeout(void *ctx, nb_timer_event_t *event,
                            uint64_t now_time)
{
    nb_client_t *client = ctx;

    (void)event;
    (void)now_time;
    nb_client_log_error(client, 608, "haproxy recv timeout");
    nb_client_close(client);
}

bool get_realy_addr_by_haproxy_v1(const char *line, in_addr_t *addr,
                                  uint16_t *port)
{
    char proto[8];
    char src[64];
    char dst[64];
    unsigned int sport = 0;
    unsigned int dport = 0;

    if (line == NULL) {
        return false;
    }
    if (sscanf(line, "PROXY %7s %63s %63s %u %u", proto, src, dst,
               &sport, &dport) != 5) {
        return false;
    }
    if (addr != NULL && inet_pton(AF_INET, src, addr) != 1) {
        return false;
    }
    if (port != NULL) {
        *port = (uint16_t)sport;
    }
    return true;
}

bool haproxy_v1_to_http(char *line, size_t len)
{
    (void)line;
    (void)len;
    return true;
}

void on_client_haproxy_first(work_thread_t *thread, event_data_t *ev_data,
                             uint32_t events)
{
    nb_client_t *client = ev_data->client;
    uint8_t first;
    ssize_t n;

    n = recv(ev_data->fd, &first, 1, MSG_PEEK);
    if (n <= 0) {
        if (n == 0 || errno != EAGAIN) {
            nb_client_close(client);
        }
        return;
    }
    if (first == 0x0d) {
        on_client_haproxy_v2_first(thread, ev_data, events);
        return;
    }
    if (first == 'P') {
        on_client_haproxy_v1_first(thread, ev_data, events);
        return;
    }
    nb_client_log_error(client, 617, "haproxy header invalid");
    nb_client_close(client);
}

void on_client_haproxy_v1_first(work_thread_t *thread, event_data_t *ev_data,
                               uint32_t events)
{
    nb_client_t *client = ev_data->client;
    char line[128];
    ssize_t n;
    char *eol;

    (void)thread;
    (void)events;
    n = recv(ev_data->fd, line, sizeof(line) - 1, MSG_PEEK);
    if (n <= 0) {
        if (n == 0 || errno != EAGAIN) {
            nb_client_close(client);
        }
        return;
    }
    eol = memchr(line, '\n', (size_t)n);
    if (eol == NULL) {
        if (n >= (ssize_t)(sizeof(line) - 1)) {
            nb_client_log_error(client, 617, "haproxy v1 header too long");
            nb_client_close(client);
        }
        return;
    }
    {
        size_t line_len = (size_t)(eol - line) + 1;

        if (line_len >= sizeof(line)) {
            line_len = sizeof(line) - 1;
        }
        (void)recv(ev_data->fd, line, line_len, 0);
        line[line_len] = '\0';
    }
    if (strncmp(line, "PROXY ", 6) != 0) {
        nb_client_log_error(client, 617, "haproxy v1 header invalid");
        nb_client_close(client);
        return;
    }
    {
        in_addr_t addr;
        uint16_t port;

        if (get_realy_addr_by_haproxy_v1(line, &addr, &port)) {
            client->addr.sin_family = AF_INET;
            client->addr.sin_addr.s_addr = addr;
            client->addr.sin_port = htons(port);
        }
    }
    ev_data->handler = on_client_first_data;
    on_client_first_data(thread, ev_data, events);
}

void on_client_haproxy_v2_first(work_thread_t *thread, event_data_t *ev_data,
                               uint32_t events)
{
    nb_client_t *client = ev_data->client;
    uint8_t header[16 + 256];
    ssize_t n;
    uint16_t len;
    uint8_t ver_cmd;
    uint8_t fam;
    static const uint8_t sig[12] = {
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d,
        0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a
    };

    (void)thread;
    (void)events;
    n = recv(ev_data->fd, header, 16, MSG_PEEK);
    if (n <= 0) {
        if (n == 0 || errno != EAGAIN) {
            nb_client_close(client);
        }
        return;
    }
    if (n < 16) {
        return;
    }
    len = ((uint16_t)header[14] << 8) | (uint16_t)header[15];
    if (len > 256) {
        nb_client_log_error(client, 617, "haproxy v2 header too long");
        nb_client_close(client);
        return;
    }
    n = recv(ev_data->fd, header, (size_t)(16U + len), MSG_PEEK);
    if (n <= 0) {
        if (n == 0 || errno != EAGAIN) {
            nb_client_close(client);
        }
        return;
    }
    if (n < (ssize_t)(16U + len)) {
        return;
    }
    (void)recv(ev_data->fd, header, (size_t)(16U + len), 0);
    if (memcmp(header, sig, sizeof(sig)) != 0) {
        nb_client_log_error(client, 617, "haproxy v2 signature invalid");
        nb_client_close(client);
        return;
    }
    ver_cmd = header[12];
    fam = header[13];
    if ((ver_cmd >> 4) != 2) {
        nb_client_log_error(client, 617, "haproxy v2 version invalid");
        nb_client_close(client);
        return;
    }
    if ((ver_cmd & 0x0f) == 0x01) { /* PROXY */
        if ((fam >> 4) == 0x1 && (fam & 0x0f) == 0x1) {
            client->addr.sin_family = AF_INET;
            memcpy(&client->addr.sin_addr.s_addr, header + 16, 4);
            memcpy(&client->addr.sin_port, header + 24, 2);
        }
    }
    ev_data->handler = on_client_first_data;
    on_client_first_data(thread, ev_data, events);
}

void on_client_haproxy_v2(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events)
{
    on_client_haproxy_v2_first(thread, ev_data, events);
}

void haproxy_add_handler(work_thread_t *thread, event_data_t *ev_data,
                         uint32_t events, uint8_t first_byte,
                         event_handler handler)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->up.buf;
    nb_timer_event_t *timeout;

    (void)events;
    if (!buf_alloc(buf, 1024)) {
        nb_client_log_error(client, 600, "haproxy buf alloc failed");
        nb_client_close(client);
        return;
    }
    *buf->last++ = first_byte;
    ev_data->handler = handler;
    (void)ev_add_event(*(int *)((uint8_t *)thread + 0x18), ev_data,
                       EPOLLIN, handler);
    timeout = (nb_timer_event_t *)&client->tcp_conn_timeout;
    timeout->ctx = client;
    timeout->callback = haproxy_on_rcv_timeout;
    nb_timer_reg((nb_timer_t *)((uint8_t *)thread + 0x13890), timeout,
                 *(const uint64_t *)((const uint8_t *)thread + 0x3778));
}
