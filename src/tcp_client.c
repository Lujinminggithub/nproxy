#include "n_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

static uint64_t tcp_client_now(work_thread_t *thread)
{
    return *(const uint64_t *)((const uint8_t *)thread + 0x3778);
}

nb_tcp_client_t *nb_tcp_client_create(work_thread_t *thread,
                                      const char *if_name,
                                      uint32_t bind_addr)
{
    nb_tcp_client_t *client = nproxy_calloc(1, sizeof(*client));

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

bool nb_tcp_client_init(nb_tcp_client_t *client, const char *host,
                        uint16_t port, const char *server_path,
                        uint32_t reconn_inval, uint32_t reconn_cnt,
                        uint32_t heartbeat_timeout, void *original,
                        void *data_func, void *init_func, void *close_func)
{
    if (client == NULL || host == NULL) {
        return false;
    }
    snprintf(client->host, sizeof(client->host), "%s", host);
    client->port = port;
    if (server_path != NULL) {
        snprintf(client->server_path, sizeof(client->server_path), "%s",
                 server_path);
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
    return nb_tcp_client_conn_server(client);
}

bool nb_tcp_client_conn_server(nb_tcp_client_t *client)
{
    struct in_addr addr;

    if (client == NULL) {
        return false;
    }
    if (inet_pton(AF_INET, client->host, &addr) == 1) {
        client->addr.sin_family = AF_INET;
        client->addr.sin_addr = addr;
        client->addr.sin_port = htons(client->port);
        nb_tcp_client_conn_server_on_addr(client);
        return true;
    }
    client->dns_query = nb_dns_query(
        *(nb_dns_t **)((uint8_t *)client->thread + 0x13870), client->host,
        strlen(client->host), client, (nb_dns_callback)nb_tcp_client_on_dns_resp,
        false);
    return client->dns_query != NULL;
}

void nb_tcp_client_conn_server_on_addr(nb_tcp_client_t *client)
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
    if (client->bind_addr != 0) {
        struct sockaddr_in local = {0};

        local.sin_family = AF_INET;
        local.sin_addr.s_addr = client->bind_addr;
        (void)bind(fd, (struct sockaddr *)&local, sizeof(local));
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
    client->last_connect = tcp_client_now(client->thread);
    client->connect_ev.client = NULL;
    client->connect_ev.fd = fd;
    client->connect_ev.handler = nb_tcp_client_on_connect_dst;
    client->connect_ev.reg_events = 0;
    (void)ev_add_event(*(int *)((uint8_t *)client->thread + 0x18),
                       &client->connect_ev, EPOLLOUT,
                       nb_tcp_client_on_connect_dst);
}

void nb_tcp_client_on_dns_resp(work_thread_t *thread, void *original,
                               int status, struct sockaddr_storage *addr)
{
    nb_tcp_client_t *client = original;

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
        nb_tcp_client_conn_server_on_addr(client);
    }
}

void nb_tcp_client_on_connect_dst(work_thread_t *thread,
                                  event_data_t *ev_data, uint32_t events)
{
    (void)thread;
    (void)ev_data;
    (void)events;
}

bool nb_tcp_client_do_send(nb_tcp_client_t *client)
{
    ssize_t n;

    if (client == NULL || client->fd < 0) {
        return false;
    }
    while (client->send_buf.pos < client->send_buf.last) {
        n = send(client->fd, client->send_buf.pos,
                 (size_t)(client->send_buf.last - client->send_buf.pos), 0);
        if (n > 0) {
            client->send_buf.pos += n;
            continue;
        }
        if (n < 0 && errno == EAGAIN) {
            return true;
        }
        return false;
    }
    client->send_buf.pos = client->send_buf.start;
    client->send_buf.last = client->send_buf.start;
    return true;
}

bool nb_tcp_client_send(nb_tcp_client_t *client, uint8_t *buf,
                        uint32_t buf_len)
{
    if (client == NULL || client->fd < 0) {
        return false;
    }
    if ((size_t)(client->send_buf.end - client->send_buf.last) < buf_len) {
        return false;
    }
    memcpy(client->send_buf.last, buf, buf_len);
    client->send_buf.last += buf_len;
    return nb_tcp_client_do_send(client);
}

bool nb_tcp_client_do_recv_data(nb_tcp_client_t *client)
{
    ssize_t n;

    if (client == NULL || client->fd < 0) {
        return false;
    }
    n = recv(client->fd, client->recv_buf.last,
             (size_t)(client->recv_buf.end - client->recv_buf.last), 0);
    if (n > 0) {
        client->recv_buf.last += n;
        client->last_recv = tcp_client_now(client->thread);
        return true;
    }
    if (n == 0 || errno != EAGAIN) {
        return false;
    }
    return true;
}

void nb_tcp_client_on_recv_data(work_thread_t *thread,
                                event_data_t *ev_data, uint32_t events)
{
    (void)thread;
    (void)ev_data;
    (void)events;
}

void nb_tcp_client_on_tcp_relay(work_thread_t *thread,
                                event_data_t *ev_data, uint32_t events)
{
    (void)thread;
    (void)ev_data;
    (void)events;
}

void nb_tcp_client_check(nb_tcp_client_t *client)
{
    if (client == NULL) {
        return;
    }
    if (client->state != 1) {
        nb_tcp_client_conn_server(client);
    }
}

void nb_tcp_client_close(nb_tcp_client_t *client)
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
}

void nb_tcp_client_free(nb_tcp_client_t *client)
{
    if (client == NULL) {
        return;
    }
    nb_tcp_client_close(client);
    buf_free(&client->send_buf);
    buf_free(&client->recv_buf);
    nproxy_free(client);
}
