#include "n_proxy.h"

#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif
#ifndef TCP_MAXSEG
#define TCP_MAXSEG 2
#endif
#ifndef SO_RCVBUF
#define SO_RCVBUF 8
#endif
#ifndef SO_SNDBUF
#define SO_SNDBUF 7
#endif

in_addr_t inet_ntoaddr(const char *host, size_t len)
{
    return nproxy_is_ip_addr(host, len);
}

const char *addr2str(in_addr_t addr, char *buf, size_t len)
{
    struct in_addr in;

    in.s_addr = addr;
    return inet_ntop(AF_INET, &in, buf, (socklen_t)len);
}

in_addr_t inet_ntoaddr_s(const char *host)
{
    return host != NULL ? nproxy_is_ip_addr(host, strlen(host)) : 0;
}

bool get_local_addr(int fd, in_addr_t *addr, in_port_t *port)
{
    struct sockaddr_in local;
    socklen_t len = sizeof(local);

    if (getsockname(fd, (struct sockaddr *)&local, &len) < 0) {
        return false;
    }
    if (addr != NULL) {
        *addr = local.sin_addr.s_addr;
    }
    if (port != NULL) {
        *port = ntohs(local.sin_port);
    }
    return true;
}

void nproxy_udp_set_buffers(int fd)
{
    int size = 8 * 1024 * 1024;

    if (fd < 0) {
        return;
    }
#ifdef SO_RCVBUFFORCE
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)) != 0)
#endif
    {
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    }
#ifdef SO_SNDBUFFORCE
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &size, sizeof(size)) != 0)
#endif
    {
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    }
}

bool get_peer_addr(int fd, in_addr_t *addr, in_port_t *port)
{
    struct sockaddr_in peer;
    socklen_t len = sizeof(peer);

    if (getpeername(fd, (struct sockaddr *)&peer, &len) < 0) {
        return false;
    }
    if (addr != NULL) {
        *addr = peer.sin_addr.s_addr;
    }
    if (port != NULL) {
        *port = ntohs(peer.sin_port);
    }
    return true;
}

uint32_t get_tcp_mss(int fd)
{
    int mss = 0;
    socklen_t len = sizeof(mss);

    if (getsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &mss, &len) < 0) {
        return 0;
    }
    return mss > 0 ? (uint32_t)mss : 0;
}

in_addr_t is_ip_addr(const char *host, size_t len)
{
    return nproxy_is_ip_addr(host, len);
}

bool set_socket_bindtodevice(int fd, const nb_str_t *name)
{
    char ifname[64];

    if (name == NULL || name->len == 0 || name->len >= sizeof(ifname)) {
        return false;
    }
    memcpy(ifname, name->data, name->len);
    ifname[name->len] = '\0';
    return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                      (socklen_t)(name->len + 1)) == 0;
}

bool egress_addr_is_global(in_addr_t addr)
{
    uint32_t host = ntohl(addr);

    if ((host & 0xff000000U) == 0x0a000000U ||
        (host & 0xfff00000U) == 0xac100000U ||
        (host & 0xffff0000U) == 0xc0a80000U) {
        return false;
    }
    return host != 0;
}

bool clean_netcard_virtual_ip(void *ctx)
{
    (void)ctx;
    return true;
}

bool set_netcard_virtual_ip(void *ctx)
{
    (void)ctx;
    return true;
}

uint64_t work_thread_get_session(work_thread_t *thread)
{
    static uint64_t counter;

    (void)thread;
    return ((uint64_t)time(NULL) << 20) ^ __atomic_add_fetch(&counter, 1,
                                                              __ATOMIC_RELAXED);
}

void nb_access_log_send_msg(nb_client_t *client, int type, int code)
{
    (void)client;
    (void)type;
    (void)code;
}

void nb_count_log_send_msg(nb_client_t *client)
{
    (void)client;
}

void nb_flow_log_send_msg(nb_client_t *client)
{
    (void)client;
}

void nb_count_log_timeout(void *ctx, nb_timer_event_t *event,
                          uint64_t now_time)
{
    (void)ctx;
    (void)event;
    (void)now_time;
}

void nb_flow_log_timeout(void *ctx, nb_timer_event_t *event,
                         uint64_t now_time)
{
    (void)ctx;
    (void)event;
    (void)now_time;
}
