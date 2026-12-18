#include "n_proxy.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef SO_REUSEADDR
#define SO_REUSEADDR 2
#endif
#ifndef INADDR_ANY
#define INADDR_ANY ((in_addr_t)0x00000000U)
#endif
int listen(int fd, int backlog);

static event_data_t monitor_event;
static unsigned long monitor_accepted;
static const char *monitor_token;

static bool monitor_authorized(int fd)
{
    char request[2048];
    char needle[512];
    ssize_t n;

    if (monitor_token == NULL || monitor_token[0] == '\0') {
        return true;
    }
    n = recv(fd, request, sizeof(request) - 1, 0);
    if (n <= 0) {
        return false;
    }
    request[n] = '\0';
    snprintf(needle, sizeof(needle), "Authorization: Bearer %s",
             monitor_token);
    return strstr(request, needle) != NULL;
}

static uint32_t monitor_bind_address(void)
{
    const char *value = getenv("NPROXY_HEALTH_BIND");
    struct in_addr addr;

    if (value != NULL && inet_pton(AF_INET, value, &addr) == 1) {
        return addr.s_addr;
    }
    return htonl(0x7f000001U);
}

void monitor_connection_inc(void)
{
    __atomic_add_fetch(&monitor_accepted, 1, __ATOMIC_RELAXED);
}

void monitor_connection_dec(void)
{
}

static void monitor_on_connect(work_thread_t *thread, event_data_t *ev_data,
                               uint32_t events)
{
    char response[256];
    char body[128];
    int len;
    int fd;

    (void)thread;
    (void)events;
    for (;;) {
        fd = accept(ev_data->fd, NULL, NULL);
        if (fd < 0) {
            return;
        }
        if (!monitor_authorized(fd)) {
            static const char unauthorized[] =
                "HTTP/1.1 401 Unauthorized\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n";

            (void)send(fd, unauthorized, sizeof(unauthorized) - 1, 0);
            close(fd);
            continue;
        }
        len = snprintf(body, sizeof(body),
                       "{\"status\":\"ok\",\"accepted\":%lu}\n",
                       __atomic_load_n(&monitor_accepted, __ATOMIC_RELAXED));
        if (len > 0) {
            len = snprintf(response, sizeof(response),
                           "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                           "Content-Length: %d\r\nConnection: close\r\n\r\n%s",
                           len, body);
        }
        if (len > 0) {
            (void)send(fd, response, (size_t)len, 0);
        }
        close(fd);
        ++monitor_accepted;
    }
}

bool monitor_init(nb_server_t *server)
{
    nb_config_server_t *conf;
    struct sockaddr_in addr;
    int fd;
    int one = 1;

    if (server == NULL) {
        return false;
    }
    conf = (nb_config_server_t *)((uint8_t *)server + 8);
    if (conf->port_health == 0) {
        return true;
    }
    monitor_token = getenv("NPROXY_HEALTH_TOKEN");
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = monitor_bind_address();
    addr.sin_port = htons(conf->port_health);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 128) != 0) {
        close(fd);
        return false;
    }
    monitor_event.fd = fd;
    monitor_event.handler = monitor_on_connect;
    {
        work_thread_t *main_thread =
            *(work_thread_t **)((uint8_t *)server + 0x100240);
        return ev_add_event(*(int *)((uint8_t *)main_thread + 0x18),
                            &monitor_event, 1U, monitor_on_connect);
    }
}
