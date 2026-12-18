#include "n_proxy.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef SO_ERROR
#define SO_ERROR 0x1007
#endif
#ifndef MSG_PEEK
#define MSG_PEEK 0x02
#endif
#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0x40
#endif

#define HTTP_POOL_CAPACITY 128
#define HTTP_POOL_IDLE_MS 60000ULL

typedef struct {
    uint32_t ip;
    uint16_t port;
    int fd;
    uint64_t last_used;
} http_pool_entry_t;

typedef struct {
    nb_client_t *client;
    uint32_t ip;
    uint16_t port;
    bool active;
} http_pool_owner_t;

static __thread http_pool_entry_t http_pool[HTTP_POOL_CAPACITY];
static __thread http_pool_owner_t http_owners[HTTP_POOL_CAPACITY];
static __thread int http_pool_mode = -1;

static uint64_t http_pool_now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL +
           (uint64_t)ts.tv_nsec / 1000000ULL;
}

bool nb_http_upstream_pool_enabled(void)
{
    if (http_pool_mode < 0) {
        const char *v = getenv("NPROXY_HTTP_POOL");

        http_pool_mode = (v != NULL && v[0] != '\0' && v[0] != '0') ? 1 : 0;
    }
    return http_pool_mode == 1;
}

static bool http_fd_usable(int fd)
{
    uint8_t byte;
    int err = 0;
    socklen_t len = sizeof(err);
    ssize_t n;

    if (fd <= 0) {
        return false;
    }
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err != 0) {
        return false;
    }
    n = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    if (n < 0) {
        return errno == EAGAIN || errno == EWOULDBLOCK;
    }
    /* EOF or unexpected pending bytes make the connection unsafe to reuse. */
    return false;
}

void nb_http_upstream_pool_attach(nb_client_t *client, uint32_t ip,
                                  uint16_t port)
{
    size_t i;

    if (client == NULL || !nb_http_upstream_pool_enabled()) {
        return;
    }
    for (i = 0; i < HTTP_POOL_CAPACITY; ++i) {
        if (http_owners[i].client == client ||
            http_owners[i].client == NULL) {
            http_owners[i].client = client;
            http_owners[i].ip = ip;
            http_owners[i].port = port;
            http_owners[i].active = true;
            return;
        }
    }
}

bool nb_http_upstream_pool_release(nb_client_t *client)
{
    size_t i;
    int fd;

    if (client == NULL || !nb_http_upstream_pool_enabled()) {
        return false;
    }
    for (i = 0; i < HTTP_POOL_CAPACITY; ++i) {
        if (http_owners[i].client == client && http_owners[i].active) {
            break;
        }
    }
    if (i == HTTP_POOL_CAPACITY) {
        return false;
    }
    http_owners[i].active = false;
    fd = client->tcp_dst_ev_data.fd;
    if (fd <= 0 ||
        client->up.buf.pos < client->up.buf.last ||
        client->down.buf.pos < client->down.buf.last || !http_fd_usable(fd)) {
        return false;
    }
    (void)ev_del_event(*(int *)((uint8_t *)client->thread + 0x18),
                       &client->tcp_dst_ev_data);

    {
        size_t j;
        for (j = 0; j < HTTP_POOL_CAPACITY; ++j) {
            if (http_pool[j].fd <= 0) {
                http_pool[j].fd = fd;
                http_pool[j].ip = http_owners[i].ip;
                http_pool[j].port = http_owners[i].port;
                http_pool[j].last_used = http_pool_now_ms();
                client->tcp_dst_ev_data.fd = 0;
                return true;
            }
        }
    }
    return false;
}

int nb_http_upstream_pool_take(uint32_t ip, uint16_t port)
{
    size_t i;
    uint64_t now = http_pool_now_ms();

    if (!nb_http_upstream_pool_enabled()) {
        return -1;
    }
    for (i = 0; i < HTTP_POOL_CAPACITY; ++i) {
        if (http_pool[i].fd > 0 && http_pool[i].ip == ip &&
            http_pool[i].port == port) {
            int fd = http_pool[i].fd;

            if (http_pool[i].last_used != 0 &&
                now > http_pool[i].last_used + HTTP_POOL_IDLE_MS) {
                close(fd);
                http_pool[i].fd = 0;
                continue;
            }
            if (!http_fd_usable(fd)) {
                close(fd);
                http_pool[i].fd = 0;
                continue;
            }
            http_pool[i].fd = 0;
            return fd;
        }
    }
    return -1;
}

void nb_http_upstream_pool_check(uint64_t now_ms)
{
    size_t i;

    if (!nb_http_upstream_pool_enabled()) {
        return;
    }
    for (i = 0; i < HTTP_POOL_CAPACITY; ++i) {
        if (http_pool[i].fd > 0 && http_pool[i].last_used != 0 &&
            now_ms > http_pool[i].last_used + HTTP_POOL_IDLE_MS) {
            close(http_pool[i].fd);
            http_pool[i].fd = 0;
        }
    }
}

void nb_http_upstream_pool_close_all(void)
{
    size_t i;

    for (i = 0; i < HTTP_POOL_CAPACITY; ++i) {
        if (http_pool[i].fd > 0) {
            close(http_pool[i].fd);
            http_pool[i].fd = 0;
        }
    }
}
