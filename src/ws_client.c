#include "n_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

static uint64_t ws_now(work_thread_t *thread)
{
    return *(const uint64_t *)((const uint8_t *)thread + 0x3778);
}

nb_ws_client_t *nb_ws_client_create(work_thread_t *thread,
                                    const char *if_name,
                                    uint32_t bind_addr)
{
    nb_ws_client_t *client = nproxy_calloc(1, sizeof(*client));

    if (client == NULL) {
        return NULL;
    }
    client->thread = thread;
    if (if_name != NULL) {
        snprintf(client->if_name, sizeof(client->if_name), "%s", if_name);
    }
    client->bind_addr = bind_addr;
    client->state = 2;
    client->fd = -1;
    return client;
}

bool nb_ws_client_init(nb_ws_client_t *client, const char *host,
                       uint16_t port, const char *path,
                       uint32_t reconn_inval, uint32_t reconn_cnt,
                       uint32_t heartbeat_timeout, void *original,
                       void *data_func, void *init_func, void *close_func)
{
    if (client == NULL || host == NULL) {
        return false;
    }
    snprintf(client->host, sizeof(client->host), "%s", host);
    client->port = port;
    if (path != NULL) {
        snprintf(client->path, sizeof(client->path), "%s", path);
    } else {
        client->path[0] = '/';
        client->path[1] = '\0';
    }
    client->reconn_inval = reconn_inval;
    client->reconn_cnt = reconn_cnt;
    client->heartbeat_timeout = heartbeat_timeout;
    client->original = original;
    client->data_func = data_func;
    client->init_func = init_func;
    client->close_func = close_func;
    if (!buf_alloc(&client->send_buf, 0x10000) ||
        !buf_alloc(&client->recv_buf, 0x10000)) {
        return false;
    }
    return nb_ws_client_conn_server(client);
}

bool nb_ws_client_conn_server(nb_ws_client_t *client)
{
    struct in_addr addr;

    if (client == NULL) {
        return false;
    }
    if (inet_pton(AF_INET, client->host, &addr) == 1) {
        client->addr.sin_family = AF_INET;
        client->addr.sin_addr = addr;
        client->addr.sin_port = htons(client->port);
        nb_ws_client_server_on_addr(client);
        return true;
    }
    client->dns_query = nb_dns_query(
        *(nb_dns_t **)((uint8_t *)client->thread + 0x13870), client->host,
        strlen(client->host), client, (nb_dns_callback)nb_ws_client_on_dns_resp,
        false);
    return client->dns_query != NULL;
}

void nb_ws_client_server_on_addr(nb_ws_client_t *client)
{
    int fd;
    int flags;

    if (client == NULL) {
        return;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return;
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    client->fd = fd;
    client->state = 1;
    if (connect(fd, (struct sockaddr *)&client->addr,
                sizeof(client->addr)) < 0 &&
        errno != EINPROGRESS) {
        close(fd);
        client->fd = -1;
        return;
    }
    client->last_connect = ws_now(client->thread);
    client->ws_ev.client = NULL;
    client->ws_ev.fd = fd;
    client->ws_ev.handler = nb_ws_client_on_connect_dst;
    client->ws_ev.reg_events = 0;
    (void)ev_add_event(*(int *)((uint8_t *)client->thread + 0x18),
                       &client->ws_ev, EPOLLOUT,
                       nb_ws_client_on_connect_dst);
}

void nb_ws_client_on_dns_resp(work_thread_t *thread, void *original,
                              int status, struct sockaddr_storage *addr)
{
    nb_ws_client_t *client = original;

    (void)thread;
    if (client == NULL) {
        return;
    }
    client->dns_query = NULL;
    if (status != 0) {
        return;
    }
    if (addr->ss_family == AF_INET) {
        client->addr = *(struct sockaddr_in *)addr;
        client->addr.sin_port = htons(client->port);
        nb_ws_client_server_on_addr(client);
    }
}

size_t nb_ws_client_fill_header(uint8_t *dst, uint8_t opcode,
                                uint64_t len, bool mask)
{
    size_t pos = 0;

    dst[pos++] = (uint8_t)(0x80 | (opcode & 0x0f));
    if (len < 126) {
        dst[pos++] = (uint8_t)((mask ? 0x80 : 0) | len);
    } else if (len <= 0xffff) {
        dst[pos++] = (uint8_t)((mask ? 0x80 : 0) | 126);
        dst[pos++] = (uint8_t)(len >> 8);
        dst[pos++] = (uint8_t)len;
    } else {
        int i;
        dst[pos++] = (uint8_t)((mask ? 0x80 : 0) | 127);
        for (i = 7; i >= 0; --i) {
            dst[pos++] = (uint8_t)(len >> (i * 8));
        }
    }
    return pos;
}

void nb_ws_client_fill_mask(uint8_t *mask)
{
    uint64_t value = (uint64_t)time(NULL) ^ (uintptr_t)mask;
    memcpy(mask, &value, 4);
}

bool nb_ws_client_tcp_send(nb_ws_client_t *client, uint8_t *buf,
                           uint32_t buf_len)
{
    ssize_t n;

    if (client == NULL || client->fd < 0) {
        return false;
    }
    n = send(client->fd, buf, buf_len, 0);
    return n > 0 || (n < 0 && errno == EAGAIN);
}

bool nb_ws_client_send_ws_handshake(nb_ws_client_t *client)
{
    char request[512];
    int len;

    len = snprintf(
        request, sizeof(request),
        "GET %s HTTP/1.1\r\n"
        "Host: %s:%u\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        client->path, client->host, (unsigned)client->port);
    if (len <= 0) {
        return false;
    }
    return nb_ws_client_tcp_send(client, (uint8_t *)request, (uint32_t)len);
}

bool nb_ws_client_send_ws_pong(nb_ws_client_t *client)
{
    uint8_t frame[2];

    frame[0] = 0x8a;
    frame[1] = 0;
    return nb_ws_client_tcp_send(client, frame, sizeof(frame));
}

bool nb_ws_client_send(nb_ws_client_t *client, uint8_t *buf,
                       uint32_t buf_len)
{
    uint8_t header[14];
    uint8_t mask[4];
    uint8_t *frame;
    size_t header_len;
    uint32_t i;
    bool ok;

    if (client == NULL) {
        return false;
    }
    header_len = nb_ws_client_fill_header(header, 0x2, buf_len, true);
    nb_ws_client_fill_mask(mask);
    memcpy(header + header_len, mask, 4);
    header_len += 4;
    frame = nproxy_calloc(header_len + buf_len, 1);
    if (frame == NULL) {
        return false;
    }
    memcpy(frame, header, header_len);
    for (i = 0; i < buf_len; ++i) {
        frame[header_len + i] = buf[i] ^ mask[i % 4];
    }
    ok = nb_ws_client_tcp_send(client, frame, (uint32_t)(header_len + buf_len));
    nproxy_free(frame);
    return ok;
}

int nb_ws_client_buf_read_ws_head(buf_t *buf, uint8_t *opcode,
                                  uint64_t *len, bool *masked)
{
    uint8_t *p = buf->pos;
    size_t available = (size_t)(buf->last - p);
    size_t pos = 2;
    uint64_t payload = 0;

    if (available < 2) {
        return 0;
    }
    if (opcode != NULL) {
        *opcode = p[0] & 0x0f;
    }
    if (masked != NULL) {
        *masked = (p[1] & 0x80) != 0;
    }
    payload = p[1] & 0x7f;
    if (payload == 126) {
        if (available < 4) {
            return 0;
        }
        payload = ((uint64_t)p[2] << 8) | p[3];
        pos = 4;
    } else if (payload == 127) {
        int i;
        if (available < 10) {
            return 0;
        }
        payload = 0;
        for (i = 0; i < 8; ++i) {
            payload = (payload << 8) | p[2 + i];
        }
        pos = 10;
    }
    if (masked != NULL && *masked) {
        pos += 4;
    }
    if (available < pos) {
        return 0;
    }
    if (len != NULL) {
        *len = payload;
    }
    return (int)pos;
}

bool nb_ws_client_do_recv_data_ws(nb_ws_client_t *client)
{
    buf_t *buf = &client->recv_buf;
    uint8_t opcode;
    uint64_t len;
    bool masked;
    int head_len;

    head_len = nb_ws_client_buf_read_ws_head(buf, &opcode, &len, &masked);
    if (head_len <= 0) {
        return true;
    }
    if ((size_t)(buf->last - buf->pos) < (size_t)head_len + len) {
        return true;
    }
    if (opcode == 0x8) {
        return false;
    }
    if (opcode == 0x9) {
        (void)nb_ws_client_send_ws_pong(client);
    }
    buf->pos += head_len + len;
    if (buf->pos >= buf->last) {
        buf->pos = buf->start;
        buf->last = buf->start;
    }
    return true;
}

void nb_ws_client_on_recv_data(work_thread_t *thread,
                               event_data_t *ev_data, uint32_t events)
{
    nb_ws_client_t *client = (nb_ws_client_t *)ev_data;
    ssize_t n;

    (void)thread;
    (void)events;
    n = recv(ev_data->fd, client->recv_buf.last,
             (size_t)(client->recv_buf.end - client->recv_buf.last), 0);
    if (n > 0) {
        client->recv_buf.last += n;
        (void)nb_ws_client_do_recv_data_ws(client);
    }
}

void nb_ws_client_on_connect_dst(work_thread_t *thread,
                                 event_data_t *ev_data, uint32_t events)
{
    nb_ws_client_t *client = (nb_ws_client_t *)ev_data;

    (void)thread;
    (void)events;
    client->handshake_done = true;
    (void)nb_ws_client_send_ws_handshake(client);
    client->ws_ev.handler = nb_ws_client_on_tcp_relay;
    (void)ev_add_event(*(int *)((uint8_t *)client->thread + 0x18),
                       &client->ws_ev, EPOLLIN,
                       nb_ws_client_on_tcp_relay);
}

void nb_ws_client_on_tcp_relay(work_thread_t *thread,
                               event_data_t *ev_data, uint32_t events)
{
    (void)thread;
    if ((events & EPOLLIN) != 0) {
        nb_ws_client_on_recv_data(thread, ev_data, events);
    }
}

void nb_ws_client_check(nb_ws_client_t *client)
{
    if (client == NULL) {
        return;
    }
    if (client->state != 1) {
        nb_ws_client_conn_server(client);
    }
}

void nb_ws_client_close(nb_ws_client_t *client)
{
    if (client == NULL) {
        return;
    }
    if (client->dns_query != NULL) {
        nb_dns_cancel(*(nb_dns_t **)((uint8_t *)client->thread + 0x13870),
                      client->dns_query);
        client->dns_query = NULL;
    }
    if (client->fd > 0) {
        close(client->fd);
        client->fd = -1;
    }
    client->state = 2;
    client->handshake_done = false;
}

void nb_ws_client_free(nb_ws_client_t *client)
{
    if (client == NULL) {
        return;
    }
    nb_ws_client_close(client);
    buf_free(&client->send_buf);
    buf_free(&client->recv_buf);
    nproxy_free(client);
}
