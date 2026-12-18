#include "n_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

static uint64_t udp_client_now(work_thread_t *thread)
{
    return *(const uint64_t *)((const uint8_t *)thread + 0x3778);
}

nb_udp_client_t *nb_udp_client_create(work_thread_t *thread,
                                      const char *if_name,
                                      uint32_t bind_addr)
{
    nb_udp_client_t *client = nproxy_calloc(1, sizeof(*client));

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

bool nb_udp_client_init(nb_udp_client_t *client, const char *host,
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
    return nb_udp_client_conn_server(client);
}

bool nb_udp_client_conn_server(nb_udp_client_t *client)
{
    struct in_addr addr;

    if (client == NULL) {
        return false;
    }
    if (inet_pton(AF_INET, client->host, &addr) == 1) {
        client->addr.sin_family = AF_INET;
        client->addr.sin_addr = addr;
        client->addr.sin_port = htons(client->port);
        nb_udp_client_server_on_addr(client);
        return true;
    }
    client->dns_query = nb_dns_query(
        *(nb_dns_t **)((uint8_t *)client->thread + 0x13870), client->host,
        strlen(client->host), client, (nb_dns_callback)nb_udp_client_on_dns_resp,
        false);
    return client->dns_query != NULL;
}

void nb_udp_client_server_on_addr(nb_udp_client_t *client)
{
    int fd;
    int flags;

    if (client == NULL) {
        return;
    }
    fd = socket(AF_INET, SOCK_DGRAM, 0);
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
    client->last_connect = udp_client_now(client->thread);
    client->udp_ev.client = NULL;
    client->udp_ev.fd = fd;
    client->udp_ev.handler = nb_udp_client_on_udp_data;
    client->udp_ev.reg_events = 0;
    (void)ev_add_event(*(int *)((uint8_t *)client->thread + 0x18),
                       &client->udp_ev, EPOLLIN,
                       nb_udp_client_on_udp_data);
}

void nb_udp_client_on_dns_resp(work_thread_t *thread, void *original,
                               int status, struct sockaddr_storage *addr)
{
    nb_udp_client_t *client = original;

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
        nb_udp_client_server_on_addr(client);
    }
}

void nb_udp_client_reload_on_dns_resp(work_thread_t *thread, void *original,
                                      int status,
                                      struct sockaddr_storage *addr)
{
    nb_udp_client_on_dns_resp(thread, original, status, addr);
}

void nb_udp_client_reload_server(nb_udp_client_t *client)
{
    nb_udp_client_conn_server(client);
}

bool nb_udp_client_send(nb_udp_client_t *client, uint8_t *buf,
                        uint32_t buf_len)
{
    ssize_t n;

    if (client == NULL || client->fd < 0) {
        return false;
    }
    n = sendto(client->fd, buf, buf_len, 0,
               (struct sockaddr *)&client->addr, sizeof(client->addr));
    return n >= 0;
}

void nb_udp_client_on_udp_data(work_thread_t *thread,
                               event_data_t *ev_data, uint32_t events)
{
    nb_udp_client_t *client = (nb_udp_client_t *)ev_data;
    uint8_t buf[0x10000];
    ssize_t n;

    (void)thread;
    (void)events;
    n = recv(ev_data->fd, buf, sizeof(buf), 0);
    if (n > 0) {
        client->last_recv = udp_client_now(client->thread);
        if (client->data_func != NULL) {
            ((void (*)(void *, uint8_t *, uint32_t))client->data_func)(
                client->original, buf, (uint32_t)n);
        }
    }
}

void nb_udp_client_check(nb_udp_client_t *client)
{
    if (client == NULL) {
        return;
    }
    if (client->state != 1) {
        nb_udp_client_conn_server(client);
    }
}

void nb_udp_client_close(nb_udp_client_t *client)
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

void nb_udp_client_free(nb_udp_client_t *client)
{
    if (client == NULL) {
        return;
    }
    nb_udp_client_close(client);
    nproxy_free(client);
}
