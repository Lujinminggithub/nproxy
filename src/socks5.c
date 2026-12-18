#include "n_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/*
 * Source map:
 *   s5_on_handshake 0x4162e0 upstream SOCKS5 core:56
 *   s5_on_auth      0x416550 upstream SOCKS5 core:173
 *   s5_on_request   0x4166f0 upstream SOCKS5 core:254
 *   s5_do_conn_dst  0x417b70 src/socks5_tcp.c:475
 *   s5_on_connect_dst 0x416d20 src/socks5_tcp.c:44
 */

#define S5_AUTH_NONE 0x00U
#define S5_AUTH_USERPASS 0x02U
#define S5_AUTH_REJECT 0xFFU
#define S5_CMD_CONNECT 0x01U
#define S5_CMD_UDP_ASSOCIATE 0x03U
#define S5_CMD_UDP_TUN 0xF3U
#define S5_ATYP_IPV4 0x01U
#define S5_ATYP_DOMAIN 0x03U
#define S5_ATYP_IPV6 0x04U
#define S5_REP_SUCCEEDED 0x00U
#define S5_REP_GENERAL_FAILURE 0x01U
#define S5_REP_COMMAND_UNSUPPORTED 0x07U
#define S5_REP_ATYP_UNSUPPORTED 0x08U
#define N_PROXY_IO_BUFFER 1500U
#ifndef INADDR_ANY
#define INADDR_ANY ((in_addr_t)0x00000000U)
#endif
#ifndef SO_RCVBUF
#define SO_RCVBUF 8
#endif
#ifndef SO_SNDBUF
#define SO_SNDBUF 7
#endif

static int thread_epoll_fd_s5(work_thread_t *thread)
{
    return *(const int *)((const uint8_t *)thread + 0x18);
}

static bool set_nonblocking_cloexec_s5(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return false;
    }
    flags = fcntl(fd, F_GETFD, 0);
    return flags >= 0 && fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

static bool ipv6_is_set_s5(const struct in6_addr *addr)
{
    size_t i;

    for (i = 0; i < sizeof(addr->s6_addr); ++i) {
        if (addr->s6_addr[i] != 0) {
            return true;
        }
    }
    return false;
}

static bool contains_method(const uint8_t *methods, size_t count,
                            uint8_t method)
{
    size_t i;

    for (i = 0; i < count; ++i) {
        if (methods[i] == method) {
            return true;
        }
    }
    return false;
}

static int s5_ensure(buf_t *buf, event_data_t *ev_data, size_t need);

void s5_on_handshake(work_thread_t *thread, event_data_t *ev_data,
                     uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->up.buf;
    uint8_t reply[2] = {N_PROXY_S5_VERSION, S5_AUTH_REJECT};
    size_t method_count;

    (void)events;
    if (client->listen_proto == 0) {
        client->listen_proto = 2; /* SOCKS5 */
    }

    {
        int ready = s5_ensure(buf, ev_data, 2);
        if (ready == 0) {
            return;
        }
        if (ready < 0) {
            nb_client_log_error(client, 615, "s5 recv handshake failed");
            nb_client_close(client);
            return;
        }
        method_count = buf->start[1];
        ready = s5_ensure(buf, ev_data, 2 + method_count);
        if (ready == 0) {
            return;
        }
        if (ready < 0) {
            nb_client_log_error(client, 615, "s5 recv handshake failed");
            nb_client_close(client);
            return;
        }
    }

    /*
     * Preference is explicit in the binary.  Even if NO-AUTH is offered first,
     * USER/PASS wins when both are present.
     */
    if (contains_method(buf->start + 2, method_count, S5_AUTH_USERPASS)) {
        reply[0] = N_PROXY_S5_VERSION;
        reply[1] = S5_AUTH_USERPASS;
        client->needrecv = 3;
        ev_data->handler = s5_on_auth;
        client->s5_auth_state = 2;
        if (send(ev_data->fd, reply, sizeof(reply), 0) <= 0) {
            nb_client_log_error(client, 613, "s5 send auth method failed");
            nb_client_close(client);
        }
        buf->last = buf->start;
        return;
    }

    if (contains_method(buf->start + 2, method_count, S5_AUTH_NONE)) {
        reply[0] = N_PROXY_S5_VERSION;
        reply[1] = S5_AUTH_NONE;
        client->s5_auth_state = 1;
        ev_data->handler = s5_on_request;
        if (send(ev_data->fd, reply, sizeof(reply), 0) <= 0) {
            nb_client_log_error(client, 613, "s5 send auth method failed");
            nb_client_close(client);
            return;
        }

        buf->last = buf->start;
        if (client->auth_index == -1) {
            client->virtual_ip = 0;
            s5_on_auth_resp(client, 0);
        } else {
            nb_auth_start_auth(thread, client, (void *)s5_on_auth_resp);
        }
        return;
    }

    (void)send(ev_data->fd, reply, sizeof(reply), 0);
    nb_client_log_error(client, 618, "s5 unsupported auth methods");
    nb_client_close(client);
}

void s5_on_auth(work_thread_t *thread, event_data_t *ev_data,
                uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->up.buf;
    uint8_t *base;

    (void)events;
    if (s5_ensure(buf, ev_data, 2) <= 0) {
        return;
    }
    base = buf->start;
    if (base[0] != N_PROXY_S5_AUTH_VERSION) {
        nb_client_log_error(client, 620, "s5 auth version invalid");
        nb_client_close(client);
        return;
    }

    {
        uint8_t ulen = base[1];
        uint8_t *uname = base + 2;
        uint8_t *plen_ptr = uname + ulen;

        if (s5_ensure(buf, ev_data, (size_t)(plen_ptr + 1 - base)) <= 0) {
            return;
        }
        if (s5_ensure(buf, ev_data,
                      (size_t)(plen_ptr + 1 - base) + *plen_ptr) <= 0) {
            return;
        }

        buf->last = base;
        if (!ngx_str_init(&client->username, uname, ulen) ||
            !ngx_str_init(&client->password, plen_ptr + 1, *plen_ptr)) {
            nb_client_log_error(client, 600,
                               "socks5 proxy fill auth request username failed");
            nb_client_close(client);
            return;
        }
    }

    ev_data->handler = s5_on_request;
    if (client->auth_index == -1) {
        client->virtual_ip = 0;
        s5_on_auth_resp(client, 0);
    } else {
        nb_auth_start_auth(thread, client, (void *)s5_on_auth_resp);
    }
}

void s5_on_request(work_thread_t *thread, event_data_t *ev_data,
                   uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->up.buf;
    uint8_t *req_base;
    size_t available;
    uint8_t atyp;
    uint8_t cmd;

    (void)events;
    /* Need the request header plus the domain length byte before reading it. */
    if (s5_ensure(buf, ev_data, 5) <= 0) {
        return;
    }
    req_base = buf->start;
    available = (size_t)(buf->last - buf->start);
    if (req_base[0] != N_PROXY_S5_VERSION) {
        nb_client_log_error(client, 620, "s5 request version invalid");
        nb_client_close(client);
        return;
    }

    cmd = req_base[1];
    atyp = req_base[3];
    if (atyp == S5_ATYP_IPV4) {
        if (s5_ensure(buf, ev_data, 10) <= 0) {
            return;
        }
    } else if (atyp == S5_ATYP_DOMAIN) {
        size_t need = 7 + req_base[4];

        if (s5_ensure(buf, ev_data, need) <= 0) {
            return;
        }
    } else if (atyp == S5_ATYP_IPV6) {
        if (s5_ensure(buf, ev_data, 22) <= 0) {
            return;
        }
        /*
         * The build contains an IPv6 admission check, but the current TCP
         * CONNECT implementation still falls through to address-type
         * unsupported unless the server's IPv6 path is enabled.
         */
        if (!nproxy_s5_ipv6_tcp_supported(client)) {
            (void)s5_cmd_resp(client,
                              S5_REP_ATYP_UNSUPPORTED, S5_ATYP_IPV4,
                              0, 0);
            nb_client_close(client);
            return;
        }
    } else {
        (void)s5_cmd_resp(client,
                          S5_REP_ATYP_UNSUPPORTED, S5_ATYP_IPV4, 0, 0);
        nb_client_log_error(client, 622, "s5 address type unsupported");
        nb_client_close(client);
        return;
    }

    if (cmd == S5_CMD_CONNECT) {
        if (available > 0x106) {
            (void)s5_cmd_resp(client,
                              S5_REP_GENERAL_FAILURE, S5_ATYP_IPV4, 0, 0);
            nb_client_log_error(client, 620, "s5 request too long");
            nb_client_close(client);
            return;
        }
        s5_on_cmd_connect(thread, ev_data, (s5_cmd_request_t *)req_base);
    } else if (cmd == S5_CMD_UDP_ASSOCIATE) {
        client->is_udp = 1;
        if (available > 0x106) {
            (void)s5_cmd_resp(client,
                              S5_REP_GENERAL_FAILURE, S5_ATYP_IPV4, 0, 0);
            nb_client_close(client);
            return;
        }
        s5_on_cmd_udp(thread, ev_data, (s5_cmd_request_t *)req_base);
    } else if (cmd == S5_CMD_UDP_TUN) {
        client->is_udp = 1;
        if (available > 0x106) {
            (void)s5_cmd_resp(client,
                              S5_REP_GENERAL_FAILURE, S5_ATYP_IPV4, 0, 0);
            nb_client_close(client);
            return;
        }
        s5_on_cmd_udp_tun(thread, ev_data, (s5_cmd_request_t *)req_base);
    } else {
        (void)s5_cmd_resp(client,
                          S5_REP_COMMAND_UNSUPPORTED, S5_ATYP_IPV4, 0, 0);
        nb_client_log_error(client, 621, "s5 command unsupported");
        nb_client_close(client);
    }

    buf->last = buf->start;
}

static uint64_t thread_now_ms_s5(work_thread_t *thread)
{
    return *(const uint64_t *)((const uint8_t *)thread + 0x3778);
}

void s5_on_auth_acl_resp(nb_client_t *client, uint32_t code)
{
    nb_target_ruleset_t *direct;
    nb_target_ruleset_t *ads;
    nb_dns_t *dns;

    if (code != 0) {
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        if (code == N_PROXY_ACL_BLOCKED) {
            nb_client_log_error(client, code, "s5 tcp dst acl block");
        } else {
            nb_client_log_error(client, code, "s5 tcp dst auth failed");
        }
        nb_client_close(client);
        return;
    }

    client->conn_start_time = thread_now_ms_s5(client->thread);
    dns = *(nb_dns_t **)((uint8_t *)client->thread + 0x13870);
    if (client->dns_query != NULL) {
        nb_dns_cancel(dns, client->dns_query);
        client->dns_query = NULL;
    }

    direct = (nb_target_ruleset_t *)((uint8_t *)client->thread + 0x3380);
    ads = (nb_target_ruleset_t *)((uint8_t *)client->thread + 0x3230);

    if (nb_target_match_in_cache(direct, &client->acl_match)) {
        nb_client_log_debug(client, 0, "is in direct do not forward");
        if (client->is_auth_forward && client->forward != NULL) {
            nb_forward_member_free(client->forward);
            nproxy_free(client->forward);
        }
        client->forward = NULL;
    } else if (client->forward != NULL && client->forward->host.len != 0) {
        client->dst_addr.sin_port = htons(client->forward->port);
        if (nb_target_match_in_cache(ads, &client->acl_match)) {
            client->dns_query = nb_dns_query(
                dns, (const char *)client->acl_match.target_host.data,
                client->acl_match.target_host.len,
                (void *)(uintptr_t)client->session,
                (void *)s5_domain_in_ads, false);
        } else {
            client->dns_query = nb_dns_query(
                dns, (const char *)client->forward->host.data,
                client->forward->host.len,
                (void *)(uintptr_t)client->session,
                (void *)s5_on_dns_resp, false);
        }
        return;
    }

    if (client->is_ipv6 &&
        (client->forward == NULL || client->forward->host.len == 0)) {
        struct sockaddr_storage literal;
        struct sockaddr_in6 *literal6 = (struct sockaddr_in6 *)&literal;
        struct sockaddr_in6 *dst6 =
            (struct sockaddr_in6 *)&client->dst_addr_ipv6;

        memset(&literal, 0, sizeof(literal));
        literal6->sin6_family = AF_INET6;
        literal6->sin6_addr = dst6->sin6_addr;
        literal6->sin6_port = dst6->sin6_port;
        s5_on_dns_resp(client->thread,
                       (void *)(uintptr_t)client->session, 0, &literal);
        return;
    }

    client->dns_query = nb_dns_query(
        dns, (const char *)client->acl_match.target_host.data,
        client->acl_match.target_host.len,
        (void *)(uintptr_t)client->session,
        (void *)s5_on_dns_resp,
        *(const uint8_t *)((const uint8_t *)client->server + 0x1e0) != 0);
}

void s5_on_dns_resp(work_thread_t *thread, void *original, int status,
                    struct sockaddr_storage *addr)
{
    nb_client_t *client;
    dict *session_to_clients;

    session_to_clients = *(dict **)((uint8_t *)thread + 0x13868);
    client = dictFetchValue(session_to_clients, original);
    if (client == NULL) {
        return;
    }
    client->dns_query = NULL;

    if (status != 0) {
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_log_error(client, (uint32_t)status,
                            "s5 tcp domain query failed");
        nb_client_close(client);
        return;
    }

    if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
        struct sockaddr_in6 *dst6 =
            (struct sockaddr_in6 *)&client->dst_addr_ipv6;

        client->is_ipv6 = true;
        dst6->sin6_family = AF_INET6;
        dst6->sin6_addr = addr6->sin6_addr;
    } else {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;

        client->dst_addr.sin_family = AF_INET;
        client->dst_addr.sin_addr = addr4->sin_addr;
    }

    nproxy_cancel_connect_timeout(client);
    nb_client_log_debug(client, 0, "s5 tcp connecting to tcp dst");

    if (client->forward != NULL && client->forward->proto == 3) {
        if (!nb_jaguar_forward_do_conn_req(
                client, (void *)s5_tcp_conn_agent_resp)) {
            return;
        }
        nproxy_s5_register_conn_timer(client);
        return;
    }

    s5_do_conn_dst(client);
}

void s5_domain_in_ads(work_thread_t *thread, void *original, int status,
                      struct sockaddr_storage *addr)
{
    nb_client_t *client;
    dict *session_to_clients;
    nb_dns_t *dns;

    session_to_clients = *(dict **)((uint8_t *)thread + 0x13868);
    client = dictFetchValue(session_to_clients, original);
    if (client == NULL) {
        return;
    }
    client->dns_query = NULL;

    if (status != 0) {
        (void)s5_cmd_resp(client, 2, 0, 0, 0);
        nb_client_log_error(client, (uint32_t)status,
                            "s5 tcp ads domain query failed");
        nb_client_close(client);
        return;
    }

    {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;
        const uint8_t *octets = (const uint8_t *)&addr4->sin_addr.s_addr;
        char target_host[16];
        int target_host_len;
        nb_str_t ads;

        target_host_len = snprintf(target_host, sizeof(target_host),
                                   "%u.%u.%u.%u", octets[0], octets[1],
                                   octets[2], octets[3]);
        if (target_host_len <= 0) {
            (void)s5_cmd_resp(client, 2, 0, 0, 0);
            nb_client_log_error(client, 600,
                                "s5 tcp ads target save is error");
            nb_client_close(client);
            return;
        }
        ads.len = (size_t)target_host_len;
        ads.data = (uint8_t *)target_host;
        if (!ngx_str_update(&client->acl_match.target_host, &ads)) {
            (void)s5_cmd_resp(client, 2, 0, 0, 0);
            nb_client_log_error(client, 600,
                                "s5 tcp ads target save is error");
            nb_client_close(client);
            return;
        }
    }

    if (client->forward == NULL) {
        return;
    }
    client->dst_addr.sin_port = htons(client->forward->port);
    dns = *(nb_dns_t **)((uint8_t *)client->thread + 0x13870);
    client->dns_query = nb_dns_query(
        dns, (const char *)client->forward->host.data,
        client->forward->host.len, (void *)(uintptr_t)client->session,
        (nb_dns_callback)s5_on_dns_resp, false);
}

static bool s5_server_auth_by_target(nb_server_t *server)
{
    /* nb_server_t.config is at +0x8; auth_by_target is config offset 0x1d9. */
    return *(const uint8_t *)((const uint8_t *)server + 0x1e1) != 0;
}

void s5_on_cmd_connect(work_thread_t *thread, event_data_t *ev_data,
                       s5_cmd_request_t *req)
{
    nb_client_t *client = ev_data->client;
    uint8_t atyp = req->atyp;

    if (atyp == S5_ATYP_IPV4) {
        in_addr_t ip = req->dst.ipv4.addr;
        in_port_t port = req->dst.ipv4.port;
        const uint8_t *octets = (const uint8_t *)&ip;
        char host[16];
        int host_len;

        client->dst_addr.sin_family = AF_INET;
        client->dst_addr.sin_port = port;
        client->dst_addr.sin_addr.s_addr = ip;

        host_len = snprintf(host, sizeof(host), "%u.%u.%u.%u", octets[0],
                            octets[1], octets[2], octets[3]);
        if (host_len <= 0 ||
            !ngx_str_init(&client->acl_match.target_host, host,
                          (size_t)host_len)) {
            (void)s5_cmd_resp(client, S5_REP_ATYP_UNSUPPORTED, 0, 0, 0);
            nb_client_log_error(client, 600,
                               "s5 tcp save target ip address is error");
            nb_client_close(client);
            return;
        }
        client->acl_match.target_ip = ip;
        client->acl_match.target_port = ntohs(port);
    } else if (atyp == S5_ATYP_DOMAIN) {
        uint8_t domain_len = req->dst.domain.len;
        const char *host = (const char *)req->dst.domain.domain;
        in_port_t port;
        size_t host_len;

        if (domain_len == 0) {
            (void)s5_cmd_resp(client, S5_REP_ATYP_UNSUPPORTED, 0, 0, 0);
            nb_client_log_error(client, 617, "s5 tcp domain is error");
            nb_client_close(client);
            return;
        }

        {
            struct sockaddr_in6 *dst6 =
                (struct sockaddr_in6 *)&client->dst_addr_ipv6;

            memcpy(&port, host + domain_len, sizeof(port));
            client->dst_addr.sin_family = AF_INET;
            client->dst_addr.sin_port = port;
            dst6->sin6_family = AF_INET6;
            dst6->sin6_port = port;
        }

        host_len = domain_len;
        if (host[host_len - 1] == '.') {
            --host_len;
        }
        if (!ngx_str_init(&client->acl_match.target_host, host, host_len)) {
            (void)s5_cmd_resp(client, S5_REP_ATYP_UNSUPPORTED, 0, 0, 0);
            nb_client_log_error(client, 600,
                               "s5 tcp save target domain is error");
            nb_client_close(client);
            return;
        }
        client->acl_match.target_port = ntohs(port);
    } else if (atyp == S5_ATYP_IPV6) {
        struct sockaddr_in6 *dst6 =
            (struct sockaddr_in6 *)&client->dst_addr_ipv6;
        char host[64];
        in_port_t port = req->dst.ipv6.port;

        if (inet_ntop(AF_INET6, &req->dst.ipv6.addr, host,
                      sizeof(host)) == NULL) {
            (void)s5_cmd_resp(client, S5_REP_ATYP_UNSUPPORTED, 0, 0, 0);
            nb_client_log_error(client, 622,
                               "s5 tcp format ipv6 address failed");
            nb_client_close(client);
            return;
        }
        client->is_ipv6 = true;
        client->dst_addr.sin_family = AF_INET;
        client->dst_addr.sin_port = port;
        dst6->sin6_family = AF_INET6;
        dst6->sin6_port = port;
        dst6->sin6_addr = req->dst.ipv6.addr;
        if (!ngx_str_init(&client->acl_match.target_host, host,
                          strlen(host))) {
            (void)s5_cmd_resp(client, S5_REP_ATYP_UNSUPPORTED, 0, 0, 0);
            nb_client_log_error(client, 600,
                               "s5 tcp save ipv6 target is error");
            nb_client_close(client);
            return;
        }
        client->acl_match.target_port = ntohs(port);
    } else {
        (void)s5_cmd_resp(client, S5_REP_ATYP_UNSUPPORTED, 0, 0, 0);
        nb_client_log_error(client, 622,
                           "s5 tcp ip address type not supported");
        nb_client_close(client);
        return;
    }

    ev_data->handler = stop_relay_cb;
    if (s5_server_auth_by_target(client->server)) {
        nb_auth_start_auth(thread, client, (void *)s5_on_auth_acl_resp);
    } else {
        nb_auth_start_acl(thread, client, (void *)s5_on_auth_acl_resp);
    }
}

void s5_s5_on_connect_forward(work_thread_t *thread, event_data_t *ev_data,
                              uint32_t events)
{
    nb_client_t *client = ev_data->client;
    nb_forward_t *forward = client->forward;
    ssize_t sent;

    (void)events;
    if (!buf_alloc(&client->down.buf, N_PROXY_IO_BUFFER)) {
        nb_client_log_error(client, 600, "s5 tcp to s5 alloc failed");
        nb_client_close(client);
        return;
    }

    if (forward->has_username) {
        static const uint8_t request[4] = {5, 2, 0, 2};
        sent = send(client->tcp_dst_ev_data.fd, request, sizeof(request), 0);
    } else {
        static const uint8_t request[3] = {5, 1, 0};
        sent = send(client->tcp_dst_ev_data.fd, request, sizeof(request), 0);
    }
    if (sent <= 0) {
        nb_client_log_error(client, 614,
                            "s5 tcp to s5 send method request failed");
        nb_client_close(client);
        return;
    }

    nb_client_log_debug(client, 0,
                        "s5 tcp to s5 send method request succeed");
    client->needrecv = 2;
    if (!ev_add_event(thread_epoll_fd_s5(thread), &client->tcp_dst_ev_data, 1,
                      s5_s5_on_method_resp)) {
        nb_client_log_error(client, 602, "s5 to s5 add event failed");
        nb_client_close(client);
    }
}

void s5_s5_on_method_resp(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    size_t available;
    uint8_t method;
    ssize_t sent;

    (void)events;
    if (!s5_recv(buf, ev_data, client->needrecv)) {
        nb_client_log_error(client, 616,
                            "s5 tcp to s5 recv method resp failed");
        nb_client_close(client);
        return;
    }

    available = (size_t)(buf->last - buf->start);
    if (available <= 1) {
        client->needrecv = (uint16_t)(2 - available);
        return;
    }
    buf->last = buf->start;
    method = buf->start[1];

    if (method == 0) {
        s5_s5_send_connect(ev_data);
        return;
    }

    if (method == 2 && client->forward->has_username) {
        client->needrecv = 2;
        if (!ev_add_event(thread_epoll_fd_s5(thread),
                          &client->tcp_dst_ev_data, 1,
                          s5_s5_on_auth_resp)) {
            nb_client_log_error(client, 602, "s5 tcp to s5 add event failed");
            (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
            nb_client_close(client);
            return;
        }
        sent = send(ev_data->fd, client->forward->s5_auth.data,
                    client->forward->s5_auth.len, 0);
        if (sent > 0) {
            nb_client_log_debug(client, 0,
                                "s5 tcp to s5 send auth request succeed");
            return;
        }
        if (errno == EAGAIN) {
            return;
        }
        nb_client_log_error(client, 614,
                            "s5 tcp to s5 send auth request failed");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }

    nb_client_log_error(client, 625,
                        "s5 tcp to s5 no acceptable methods");
    (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
    nb_client_close(client);
}

void s5_s5_on_auth_resp(work_thread_t *thread, event_data_t *ev_data,
                        uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    size_t available;

    (void)thread;
    (void)events;
    if (!s5_recv(buf, ev_data, client->needrecv)) {
        nb_client_log_error(client, 616,
                            "s5 tcp to s5 recv auth resp failed");
        nb_client_close(client);
        return;
    }

    available = (size_t)(buf->last - buf->start);
    if (available <= 1) {
        client->needrecv = (uint16_t)(2 - available);
        return;
    }
    buf->last = buf->start;
    if (buf->start[1] != 0) {
        nb_client_log_error(client, 626, "s5 tcp to s5 auth failed");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    s5_s5_send_connect(ev_data);
}

void s5_s5_send_connect(event_data_t *ev_data)
{
    nb_client_t *client = ev_data->client;
    uint8_t tx[262] = {0};
    in_addr_t addr;
    in_port_t port;
    size_t total;
    ssize_t sent;

    tx[0] = N_PROXY_S5_VERSION;
    tx[1] = S5_CMD_CONNECT;
    tx[2] = 0;
    nb_client_log_debug(client, 0, "s5 s5 send connect");

    addr = nproxy_is_ip_addr((const char *)client->acl_match.target_host.data,
                             client->acl_match.target_host.len);
    if (addr != 0) {
        tx[3] = S5_ATYP_IPV4;
        memcpy(tx + 4, &addr, sizeof(addr));
        port = htons(client->acl_match.target_port);
        memcpy(tx + 8, &port, sizeof(port));
        total = 10;
    } else {
        size_t host_len = client->acl_match.target_host.len;

        if (host_len > 253) {
            nb_client_log_error(client, 614,
                                "s5 to s5 request host is too long");
            nb_client_close(client);
            return;
        }
        tx[3] = S5_ATYP_DOMAIN;
        tx[4] = (uint8_t)host_len;
        memcpy(tx + 5, client->acl_match.target_host.data, host_len);
        port = htons(client->acl_match.target_port);
        memcpy(tx + 5 + host_len, &port, sizeof(port));
        total = 7 + host_len;
    }

    client->needrecv = 4;
    ev_data->handler = s5_s5_on_connect_resp;
    sent = send(ev_data->fd, tx, total, 0);
    if (sent > 0) {
        nb_client_log_debug(client, 0,
                            "s5 tcp to s5 send connect request succeed");
        return;
    }
    if (errno == EAGAIN) {
        return;
    }
    nb_client_log_error(client, 614,
                        "s5 tcp to s5 send connect request failed");
    nb_client_close(client);
}

void s5_s5_on_connect_resp(work_thread_t *thread, event_data_t *ev_data,
                           uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    s5_cmd_reply_t *resp;
    size_t available;
    size_t total;
    uint8_t rep;
    uint8_t atyp;

    if (!s5_recv(buf, ev_data, client->needrecv)) {
        nb_client_log_error(client, 616,
                            "s5 tcp to s5 recv connect resp failed");
        nb_client_close(client);
        return;
    }

    available = (size_t)(buf->last - buf->start);
    if (available <= 3) {
        client->needrecv = (uint16_t)(4 - available);
        return;
    }

    resp = (s5_cmd_reply_t *)buf->start;
    atyp = resp->atyp;
    if (atyp == S5_ATYP_IPV4) {
        total = 10;
    } else if (atyp == S5_ATYP_IPV6) {
        total = 22;
    } else if (atyp == S5_ATYP_DOMAIN) {
        total = 7 + buf->start[4];
    } else {
        nb_client_log_error(client, 616,
                            "s5 tcp to s5 connect resp unknown atyp");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }

    if (available < total) {
        client->needrecv = (uint16_t)(total - available);
        return;
    }
    buf->last = buf->start;

    rep = resp->rep;
    if (rep != 0) {
        if (*(const uint8_t *)((const uint8_t *)thread + 0x372d) == 1 &&
            client->retry == 0) {
            nproxy_s5_cancel_conn_timer(client);
            if (client->tcp_dst_ev_data.fd != 0) {
                if (!ev_del_event(thread_epoll_fd_s5(thread),
                                  &client->tcp_dst_ev_data)) {
                    (void)s5_cmd_resp(client, 3, 0, 0, 0);
                    nb_client_log_error(
                        client, 602,
                        "s5 to s5 connect resp retry del event failed");
                    return;
                }
                close(client->tcp_dst_ev_data.fd);
                client->tcp_dst_ev_data.fd = 0;
            }
            client->down.buf.pos = client->down.buf.start;
            client->down.buf.last = client->down.buf.start;
            s5_do_conn_dst(client);
            client->retry = 1;
            return;
        }

        {
            char message[1024];

            snprintf(message, sizeof(message),
                     "http to s5 connect resp failed code [%u]", rep);
            (void)s5_cmd_resp(client, rep, 0, 0, 0);
            nb_client_log_error(client, 627, message);
            nb_client_close(client);
        }
        return;
    }

    nb_client_log_debug(client, 0,
                        "s5 tcp to s5 connect resp succeed");
    s5_on_connect_dst(thread, ev_data, events);
}

void s5_http_on_connect_forward(work_thread_t *thread, event_data_t *ev_data,
                                uint32_t events)
{
    nb_client_t *client = ev_data->client;
    nb_forward_t *forward = client->forward;
    uint8_t tx[N_PROXY_IO_BUFFER] = {0};
    int maxlen = (int)N_PROXY_IO_BUFFER - 2;
    int txlen;
    ssize_t sent;

    (void)events;
    if (!buf_alloc(&client->down.buf, N_PROXY_IO_BUFFER)) {
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_log_error(client, 600, "s5 tcp to http alloc failed");
        nb_client_close(client);
        return;
    }

    if (forward->has_username) {
        maxlen -= (int)forward->base64_auth.len;
    }
    txlen = snprintf(
        (char *)tx, (size_t)maxlen,
        "CONNECT %.*s:%d HTTP/1.1\r\n"
        "Host: %.*s:%d\r\n"
        "Proxy-Connection: keep-alive\r\n",
        (int)client->acl_match.target_host.len,
        (const char *)client->acl_match.target_host.data,
        (int)client->acl_match.target_port,
        (int)client->acl_match.target_host.len,
        (const char *)client->acl_match.target_host.data,
        (int)client->acl_match.target_port);
    if (txlen < 0 || txlen >= maxlen) {
        nb_client_log_error(client, 601,
                            "s5 tcp to http fill connect request too long");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    if (forward->has_username) {
        memcpy(tx + txlen, forward->base64_auth.data,
               forward->base64_auth.len);
        txlen += (int)forward->base64_auth.len;
    }
    tx[txlen++] = '\r';
    tx[txlen++] = '\n';

    sent = send(client->tcp_dst_ev_data.fd, tx, (size_t)txlen, 0);
    if (sent <= 0) {
        nb_client_log_error(client, 614,
                            "s5 tcp to http send connect request failed");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    nb_client_log_debug(client, 0,
                        "s5 tcp to http send connect reply succeed");
    if (!ev_add_event(thread_epoll_fd_s5(thread), &client->tcp_dst_ev_data, 1,
                      s5_http_on_resp)) {
        nb_client_log_error(client, 602, "s5 tcp add dst event fail");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
    }
}

void s5_http_on_resp(work_thread_t *thread, event_data_t *ev_data,
                     uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    int64_t rc;

    for (;;) {
        if (buf->last >= buf->end) {
            nb_client_log_error(client, 628,
                                "s5 tcp to http recv data too long");
            (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
            nb_client_close(client);
            return;
        }
        {
            ssize_t n = recv(ev_data->fd, buf->last,
                             (size_t)(buf->end - buf->last), 0);

            if (n > 0) {
                buf->last += n;
                continue;
            }
            if (n == 0 || errno != EAGAIN) {
                nb_client_log_error(client, 616,
                                    "s5 tcp to http recv failed");
                (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
                nb_client_close(client);
                return;
            }
        }
        break;
    }

    rc = ngx_http_parse_status_line_buf(&client->http_resp_ctx, buf);
    if (rc == -2) {
        return;
    }
    if (rc != 0) {
        nb_client_log_error(client, 616,
                            "s5 tcp to http http parse failed");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }

    if ((uint32_t)client->http_resp_ctx.status.code == 200) {
        nb_client_log_debug(client, 0,
                            "s5 tcp to http connect reply succeed");
        s5_on_connect_dst(thread, ev_data, events);
        return;
    }

    if (*(const uint8_t *)((const uint8_t *)thread + 0x372d) == 1 &&
        client->retry == 0) {
        nproxy_s5_cancel_conn_timer(client);
        if (client->tcp_dst_ev_data.fd != 0) {
            if (!ev_del_event(thread_epoll_fd_s5(thread),
                              &client->tcp_dst_ev_data)) {
                nb_client_log_error(
                    client, 602,
                    "s5 to http connect resp retry del event failed");
                (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
                nb_client_close(client);
                return;
            }
            close(client->tcp_dst_ev_data.fd);
            client->tcp_dst_ev_data.fd = 0;
        }
        client->down.buf.pos = client->down.buf.start;
        client->down.buf.last = client->down.buf.start;
        http_ctx_reset(&client->http_resp_ctx);
        s5_do_conn_dst(client);
        client->retry = 1;
        return;
    }

    {
        char message[1024];

        snprintf(message, sizeof(message),
                 "s5 to http connect resp failed code [%u]",
                 (uint32_t)client->http_resp_ctx.status.code);
        nb_client_log_error(client, 629, message);
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
    }
}

void s5_tcp_conn_agent_resp(void *original, int status)
{
    nb_client_t *client = original;

    if (status == 0) {
        s5_on_connect_dst(client->thread, &client->tcp_dst_ev_data, 0);
        return;
    }
    (void)s5_cmd_resp(client, 3, 0, 0, 0);
    nb_client_log_error(client, (uint32_t)status, "conn agent server error");
    nb_client_close(client);
}

void s5_on_connect_dst_timeout(void *ctx, nb_timer_event_t *event,
                               uint64_t now_time)
{
    nb_client_t *client = ctx;
    nb_forward_t *forward = client->forward;

    (void)event;
    (void)now_time;
    if (forward != NULL && forward->host.len != 0) {
        if (forward->proto == 3) {
            if (!client->is_ctrl_ready) {
                nb_client_log_error(
                    client, 647,
                    "s5 tcp forward jaguar ctrl timeout");
            } else {
                nb_client_log_error(
                    client, 631,
                    "s5 tcp forward jaguar agent timeout");
            }
        } else {
            nb_client_log_error(client, 630, "s5 tcp forward timeout");
        }
    } else {
        nb_client_log_error(client, 635, "s5 tcp connect dst timeout");
    }
    (void)s5_cmd_resp(client, 4, 0, 0, 0);
    nb_client_close(client);
}

void s5_forward_tls_ready(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events)
{
    nb_client_t *client = ev_data->client;

    if (client->forward == NULL) {
        (void)s5_cmd_resp(client, 2, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    if (!nb_tls_is_wrapped(client) &&
        !nb_tls_wrap(client, ev_data,
                     (const char *)client->forward->host.data)) {
        nb_client_log_error(client, 614, "s5 tls upstream wrap failed");
        (void)s5_cmd_resp(client, 2, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    if (nproxy_forward_uses_http(client->forward)) {
        s5_http_on_connect_forward(thread, ev_data, events);
    } else {
        s5_s5_on_connect_forward(thread, ev_data, events);
    }
}

void s5_do_conn_dst(nb_client_t *client)
{
    int fd;
    int family = client->is_ipv6 ? AF_INET6 : AF_INET;
    int ret;
    event_handler handler = s5_on_connect_dst;

    fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0) {
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE,
                          S5_ATYP_IPV4, 0, 0);
        nb_client_log_error(client, 608, "s5 create tcp socket failed");
        nb_client_close(client);
        return;
    }
    if (!set_nonblocking_cloexec_s5(fd)) {
        nb_client_log_error(client, 609, "s5 set socket flags failed");
        close(fd);
        (void)s5_cmd_resp(client,
                          S5_REP_GENERAL_FAILURE, S5_ATYP_IPV4, 0, 0);
        nb_client_close(client);
        return;
    }

    if (!client->is_ipv6) {
        in_addr_t bind_ip = client->egress_ipv4_addr;
        struct sockaddr_in source = {0};

        if (bind_ip == 0) {
            bind_ip = client->localaddr.sin_addr.s_addr;
        }
        if (client->virtual_ip != 0) {
            bind_ip = client->virtual_ip;
        }
        if (bind_ip != 0) {
            source.sin_family = AF_INET;
            source.sin_addr.s_addr = bind_ip;
            if (bind(fd, (struct sockaddr *)&source, sizeof(source)) < 0) {
                nb_client_log_error(client, 610, "s5 bind virtual ip failed");
                close(fd);
                s5_cmd_resp(client,
                            S5_REP_GENERAL_FAILURE, S5_ATYP_IPV4, 0, 0);
                nb_client_close(client);
                return;
            }
        }
    } else if (ipv6_is_set_s5(&client->egress_ipv6_addr)) {
        struct sockaddr_in6 source = {0};

        source.sin6_family = AF_INET6;
        source.sin6_addr = client->egress_ipv6_addr;
        if (bind(fd, (struct sockaddr *)&source, sizeof(source)) < 0) {
            nb_client_log_error(client, 610, "s5 bind ipv6 failed");
            close(fd);
            (void)s5_cmd_resp(client,
                              S5_REP_GENERAL_FAILURE, S5_ATYP_IPV4, 0, 0);
            nb_client_close(client);
            return;
        }
    }

    if (client->egress_if_name.len != 0 &&
        !nproxy_bind_to_device(fd, &client->egress_if_name)) {
        nb_client_log_error(client, 611, "s5 bind to device failed");
        close(fd);
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE,
                          S5_ATYP_IPV4, 0, 0);
        nb_client_close(client);
        return;
    }

    if (client->is_ipv6) {
        ret = connect(fd, (struct sockaddr *)&client->dst_addr_ipv6,
                      sizeof(struct sockaddr_in6));
    } else {
        ret = connect(fd, (struct sockaddr *)&client->dst_addr,
                      sizeof(struct sockaddr_in));
    }
    if (ret < 0 && errno != EINPROGRESS) {
        close(fd);
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE,
                          S5_ATYP_IPV4, 0, 0);
        nb_client_log_error(client, 612, "s5 connect tcp dst failed");
        nb_client_close(client);
        return;
    }

    client->tcp_dst_ev_data.fd = fd;
    client->tcp_dst_ev_data.reg_events = 0;

    if (client->forward != NULL &&
        nproxy_forward_forward_exists(client->forward)) {
        handler = nproxy_forward_uses_http(client->forward)
                      ? (event_handler)s5_http_on_connect_forward
                      : (event_handler)s5_s5_on_connect_forward;
    }
    if (client->forward != NULL &&
        client->forward->proto == NPROXY_FORWARD_PROTO_TLS) {
        handler = (event_handler)s5_forward_tls_ready;
    }

    if (!ev_add_event(thread_epoll_fd_s5(client->thread),
                      &client->tcp_dst_ev_data, 4, handler)) {
        nb_client_log_error(client, 602, "s5 add tcp dst connect event failed");
        close(fd);
        client->tcp_dst_ev_data.fd = 0;
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE,
                          S5_ATYP_IPV4, 0, 0);
        nb_client_close(client);
        return;
    }
    nproxy_s5_register_conn_timer(client);
}

void s5_on_connect_dst(work_thread_t *thread, event_data_t *ev_data,
                       uint32_t events)
{
    nb_client_t *client = ev_data->client;
    in_addr_t addr = 0;
    in_port_t port = 0;


    (void)events;
    nproxy_s5_cancel_conn_timer(client);

    client->up.ev_data_in = &client->connect_ev_data;
    client->up.ev_data_out = &client->tcp_dst_ev_data;
    client->connect_ev_data.other_ctx = &client->down;
    client->tcp_dst_ev_data.other_ctx = &client->up;
    client->up.mss = 65536;
    client->up.bucket = client->bucket_up;
    client->up.global_bucket =
        *(token_bucket_t **)((uint8_t *)client->server + 0x100290);

    client->down.ev_data_in = &client->tcp_dst_ev_data;
    client->down.ev_data_out = &client->connect_ev_data;
    client->down.mss = nproxy_get_tcp_mss(client->connect_ev_data.fd);
    client->down.mss = 65536;
    client->down.bucket = client->bucket_down;
    client->down.global_bucket =
        *(token_bucket_t **)((uint8_t *)client->server + 0x100298);

    if (!buf_alloc(&client->up.buf, client->up.mss) ||
        !buf_alloc(&client->down.buf, client->down.mss)) {
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE,
                          S5_ATYP_IPV4, 0, 0);
        nb_client_log_error(client, 600, "s5 buf alloc failed");
        nb_client_close(client);
        return;
    }
    client->up.buf.last = client->up.buf.start + client->up.mss;
    client->down.buf.last = client->down.buf.start + client->down.mss;

    nproxy_get_local_addr(ev_data->fd, &addr, &port);
    if (!s5_cmd_resp(client, S5_REP_SUCCEEDED,
                     S5_ATYP_IPV4, addr, port)) {
        nb_client_log_error(client, 613, "s5 send command response failed");
        nb_client_close(client);
        return;
    }

    nproxy_access_log_connected(client);
    nproxy_count_log_connected(client);
    nproxy_nat_cache_entry_inc();
    if (client->is_udp) {
        nproxy_nat_cache_entry_inc_udp();
    }
    client->tun_ready = true;
    nproxy_register_relay_timers(client);
    nproxy_s5_register_relay_timers(client);

    if (!ev_add_event(thread_epoll_fd_s5(thread), &client->connect_ev_data, 1,
                      nproxy_s5_on_recv_client) ||
        !ev_add_event(thread_epoll_fd_s5(thread), &client->tcp_dst_ev_data, 1,
                      nproxy_s5_on_recv_dst)) {
        nb_client_log_error(client, 602, "s5 add relay event failed");
        nb_client_close(client);
        return;
    }

    client->up.buf.pos = client->up.buf.start;
    client->up.buf.last = client->up.buf.start;
    client->down.buf.pos = client->down.buf.start;
    client->down.buf.last = client->down.buf.start;
}

bool s5_cmd_resp(nb_client_t *client, uint8_t rep, uint8_t atyp,
                 in_addr_t addr, in_port_t port)
{
    uint8_t tx[10];
    in_port_t net_port = htons(port);

    tx[0] = N_PROXY_S5_VERSION;
    tx[1] = rep;
    tx[2] = 0;
    tx[3] = atyp;
    memcpy(tx + 4, &addr, sizeof(addr));
    memcpy(tx + 8, &net_port, sizeof(net_port));
    return nproxy_send_all(client->connect_ev_data.fd, tx, sizeof(tx));
}

bool s5_auth_resp(nb_client_t *client, uint8_t status)
{
    uint8_t tx[2];

    tx[0] = N_PROXY_S5_AUTH_VERSION;
    tx[1] = status;
    return nproxy_send_all(client->connect_ev_data.fd, tx, sizeof(tx));
}

bool s5_recv(buf_t *buf, event_data_t *ev_data, uint16_t need)
{
    ssize_t n;
    uint8_t *last = buf->last;

    if (buf->end < last + need) {
        return false;
    }
    n = recv(ev_data->fd, last, need, 0);
    if (n > 0) {
        buf->last += n;
        return true;
    }
    if (n == -1 && errno == EAGAIN) {
        return true;
    }
    return false;
}

/*
 * Read until the buffer contains at least need bytes.  Returns 1 when ready,
 * 0 when the socket would block and -1 when the peer closed or errored.
 */
static int s5_ensure(buf_t *buf, event_data_t *ev_data, size_t need)
{
    for (;;) {
        size_t avail = (size_t)(buf->last - buf->start);
        ssize_t n;
        size_t want;

        if (avail >= need) {
            return 1;
        }
        if (buf->last >= buf->end) {
            return -1;
        }
        want = need - avail;
        if (want > (size_t)(buf->end - buf->last)) {
            want = (size_t)(buf->end - buf->last);
        }
        n = recv(ev_data->fd, buf->last, want, 0);
        if (n > 0) {
            buf->last += n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 0;
        }
        return -1;
    }
}

void s5_on_client_conn_timeout(void *ctx, nb_timer_event_t *event,
                               uint64_t now_time)
{
    nb_client_t *client = ctx;

    (void)event;
    (void)now_time;
    static const uint8_t tx[10] = {5, 6, 0, 0, 0, 0, 0, 0, 0, 0};

    (void)send(client->connect_ev_data.fd, tx, sizeof(tx), 0);
    nb_client_log_error(client, 619, "s5 on client conn timeout");
    nb_client_close(client);
}

void s5_on_auth_resp(nb_client_t *client, uint32_t code)
{
    if (code != 0) {
        if (client->s5_auth_state == 1) {
            static const uint8_t tx[2] = {5, 0xff};
            (void)send(client->connect_ev_data.fd, tx, sizeof(tx), 0);
        } else {
            (void)s5_auth_resp(client, 1);
        }
        nb_client_log_error(client, code, "s5 auth failed");
        nb_client_close(client);
        return;
    }

    nb_client_log_debug(client, 0, "s5 auth success");
    if (client->s5_auth_state == 1) {
        static const uint8_t tx[2] = {5, 0};
        if (send(client->connect_ev_data.fd, tx, sizeof(tx), 0) <= 0) {
            nb_client_log_error(client, 613,
                                "s5 send method replay failed");
            nb_client_close(client);
            return;
        }
    } else {
        if (!s5_auth_resp(client, 0)) {
            nb_client_log_error(client, 613,
                                "s5 send auth replay failed");
            nb_client_close(client);
            return;
        }
    }

    client->needrecv = 10;
    client->connect_ev_data.handler = s5_on_request;
}

void s5_on_first_byte(work_thread_t *thread, event_data_t *ev_data,
                      uint32_t events, uint8_t first_byte)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->up.buf;
    size_t used;
    size_t capacity;

    if (!buf_alloc(buf, N_PROXY_IO_BUFFER)) {
        nb_client_log_error(client, 600, "s5 buf alloc failed");
        nb_client_close(client);
        return;
    }
    used = (size_t)(buf->last - buf->start);
    capacity = (size_t)(buf->end - buf->start);
    if (used + 1 > capacity) {
        size_t size = capacity == 0 ? 1 : capacity;
        while (size < used + 1) {
            size *= 2;
        }
        if (!buf_alloc(buf, size)) {
            nb_client_log_error(client, 600, "s5 buf alloc failed");
            nb_client_close(client);
            return;
        }
    }
    *buf->last++ = first_byte;

    nproxy_s5_register_header_timeout(client);
    ev_data->handler = s5_on_handshake;
    client->needrecv = (uint16_t)(3 - (buf->last - buf->start));
    s5_on_handshake(thread, ev_data, events);
}

void s5_on_cmd_udp(work_thread_t *thread, event_data_t *ev_data,
                   s5_cmd_request_t *req)
{
    nb_client_t *client = ev_data->client;
    nb_config_port_t *port_config = client->connect_ev_data.xport;
    nb_forward_t *forward;

    (void)req;
    if (port_config == NULL ||
        (!port_config->allow_udp && port_config->listentbl != 2)) {
        (void)s5_cmd_resp(client, 2, 0, 0, 0);
        nb_client_log_error(client, 603,
                            "s5 udp server proto not support");
        nb_client_close(client);
        return;
    }

    client->model = 2;
    ev_data->handler = stop_relay_cb;
    if (*(const uint8_t *)((const uint8_t *)client->server + 0x1e1) != 0) {
        nb_auth_start_auth(thread, client, (void *)s5_udp_on_auth_resp);
        return;
    }

    nproxy_cancel_connect_timeout(client);
    forward = client->forward;
    if (forward == NULL || forward->host.len == 0) {
        s5_udp_connect_dst(thread, ev_data);
        return;
    }
    if (forward->udp_port == 0) {
        (void)s5_cmd_resp(client, 2, 0, 0, 0);
        nb_client_log_error(client, 603,
                            "s5 udp server proto not support");
        nb_client_close(client);
        return;
    }
    if (forward->udp_port != -1) {
        forward->port = (uint16_t)forward->udp_port;
    }
    if (client->dns_query != NULL) {
        nb_dns_cancel(*(nb_dns_t **)((uint8_t *)client->thread + 0x13870),
                      client->dns_query);
        client->dns_query = NULL;
    }
    client->dns_query = nb_dns_query(
        *(nb_dns_t **)((uint8_t *)client->thread + 0x13870),
        (const char *)forward->host.data, forward->host.len,
        (void *)(uintptr_t)client->session,
        (nb_dns_callback)s5_udp_on_forward_dns_resp, false);
}

void s5_udp_tun_on_tcp_client(work_thread_t *thread, event_data_t *ev_data,
                              uint32_t events)
{
    nb_client_t *client = ev_data->client;
    ssize_t n;

    (void)thread;
    (void)events;
    if (client->up.buf.pos > client->up.buf.start) {
        size_t left = (size_t)(client->up.buf.last - client->up.buf.pos);
        if (left != 0) {
            memmove(client->up.buf.start, client->up.buf.pos, left);
        }
        client->up.buf.pos = client->up.buf.start;
        client->up.buf.last = client->up.buf.start + left;
    }
    n = recv(ev_data->fd, client->up.buf.last,
             (size_t)(client->up.buf.end - client->up.buf.last), 0);
    if (n <= 0) {
        nb_client_close(client);
        return;
    }
    client->up.buf.last += n;
    for (;;) {
        uint8_t *p = client->up.buf.pos;
        size_t avail = (size_t)(client->up.buf.last - p);
        uint16_t plen;
        size_t hdr;
        uint8_t atyp;
        struct sockaddr_in dst;

        if (avail < 4) {
            return;
        }
        plen = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
        atyp = p[3];
        if (atyp == S5_ATYP_IPV4) {
            hdr = 10;
        } else if (atyp == S5_ATYP_DOMAIN) {
            if (avail < 5) {
                return;
            }
            hdr = 7U + p[4];
        } else {
            nb_client_close(client);
            return;
        }
        if (avail < hdr + plen) {
            return;
        }
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        if (atyp == S5_ATYP_IPV4) {
            memcpy(&dst.sin_addr.s_addr, p + 4, 4);
            memcpy(&dst.sin_port, p + 8, 2);
        } else {
            struct in_addr a;
            if (inet_pton(AF_INET, (const char *)(p + 5), &a) != 1) {
                nb_client_close(client);
                return;
            }
            dst.sin_addr = a;
            memcpy(&dst.sin_port, p + 5 + p[4], 2);
        }
        if (sendto(client->udp_dst_ev_data.fd, p + hdr, plen, 0,
                   (struct sockaddr *)&dst, sizeof(dst)) <= 0) {
            nb_client_close(client);
            return;
        }
        client->up.buf.pos += hdr + plen;
        if (client->up.buf.pos >= client->up.buf.last) {
            client->up.buf.pos = client->up.buf.start;
            client->up.buf.last = client->up.buf.start;
            return;
        }
    }
}

void s5_udp_tun_on_udp_dst(work_thread_t *thread, event_data_t *ev_data,
                           uint32_t events)
{
    nb_client_t *client = ev_data->client;
    struct sockaddr_in src;
    socklen_t src_len = sizeof(src);
    uint8_t *p = client->down.buf.start;
    ssize_t n;

    (void)thread;
    (void)events;
    n = recvfrom(ev_data->fd, p + 10, 0x10000 - 10, 0,
                 (struct sockaddr *)&src, &src_len);
    if (n <= 0) {
        nb_client_close(client);
        return;
    }
    p[0] = (uint8_t)((uint16_t)n >> 8);
    p[1] = (uint8_t)n;
    p[2] = 0;
    p[3] = S5_ATYP_IPV4;
    memcpy(p + 4, &src.sin_addr.s_addr, 4);
    memcpy(p + 8, &src.sin_port, 2);
    if (send(client->connect_ev_data.fd, p, 10U + (size_t)n, 0) < 0) {
        nb_client_close(client);
    }
}

void s5_on_cmd_udp_tun(work_thread_t *thread, event_data_t *ev_data,
                       s5_cmd_request_t *req)
{
    nb_client_t *client = ev_data->client;
    struct sockaddr_in source = {0};
    in_port_t port = 0;
    int fd;

    (void)req;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        nb_client_close(client);
        return;
    }
    nproxy_udp_set_buffers(fd);
    source.sin_family = AF_INET;
    source.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&source, sizeof(source)) != 0) {
        close(fd);
        nb_client_close(client);
        return;
    }
    client->udp_dst_ev_data.fd = fd;
    nproxy_udp_set_buffers(fd);
    client->udp_dst_ev_data.client = client;
    nproxy_cancel_connect_timeout(client);
    if (!buf_alloc(&client->up.buf, 0x100000) ||
        !buf_alloc(&client->down.buf, 0x100000)) {
        close(fd);
        nb_client_close(client);
        return;
    }
    client->up.buf.pos = client->up.buf.start;
    client->up.buf.last = client->up.buf.start;
    client->down.buf.pos = client->down.buf.start;
    client->down.buf.last = client->down.buf.start;
    nproxy_get_local_addr(fd, NULL, &port);
    if (!s5_cmd_resp(client, S5_REP_SUCCEEDED, S5_ATYP_IPV4, 0, port)) {
        nb_client_close(client);
        return;
    }
    if (!ev_add_event(thread_epoll_fd_s5(thread), &client->udp_dst_ev_data,
                      1, s5_udp_tun_on_udp_dst) ||
        !ev_add_event(thread_epoll_fd_s5(thread), &client->connect_ev_data,
                      1, s5_udp_tun_on_tcp_client)) {
        nb_client_close(client);
    }
}

void s5_udp_on_auth_acl_resp(nb_client_t *client, uint32_t code)
{
    nb_forward_t *forward;
    nb_dns_t *dns;

    if (code != 0) {
        nb_client_log_error(client, code, "s5 udp dst is acl block");
        nb_client_close(client);
        return;
    }
    dns = *(nb_dns_t **)((uint8_t *)client->thread + 0x13870);
    if (client->dns_query != NULL) {
        nb_dns_cancel(dns, client->dns_query);
        client->dns_query = NULL;
    }

    forward = client->forward;
    if (forward != NULL && forward->host.len != 0) {
        struct sockaddr_in addr;

        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = client->udp_dst_addr.sin_addr.s_addr;
        s5_udp_on_dns_resp(client->thread,
                           (void *)(uintptr_t)client->session, 0,
                           (struct sockaddr_storage *)&addr);
        return;
    }

    client->udp_dst_addr.sin_family = AF_INET;
    client->udp_dst_addr.sin_port = htons(client->acl_match.target_port);
    client->dns_query = nb_dns_query(
        dns, (const char *)client->acl_match.target_host.data,
        client->acl_match.target_host.len,
        (void *)(uintptr_t)client->session,
        (nb_dns_callback)s5_udp_on_dns_resp,
        *(const uint8_t *)((const uint8_t *)client->server + 0x1e0) != 0);
}

void s5_udp_tun_on_auth_acl_resp(nb_client_t *client, uint32_t code)
{
    nb_dns_t *dns;

    if (code != 0) {
        nb_client_log_error(client, code, "s5 udp tun dst is acl block");
        nb_client_close(client);
        return;
    }
    dns = *(nb_dns_t **)((uint8_t *)client->thread + 0x13870);
    if (client->dns_query != NULL) {
        nb_dns_cancel(dns, client->dns_query);
        client->dns_query = NULL;
    }
    client->dns_query = nb_dns_query(
        dns, (const char *)client->acl_match.target_host.data,
        client->acl_match.target_host.len,
        (void *)(uintptr_t)client->session,
        (nb_dns_callback)s5_udp_tun_udp_on_dns_resp, false);
}

void s5_udp_on_dns_resp(work_thread_t *thread, void *original, int status,
                        struct sockaddr_storage *addr)
{
    dict *clients = *(dict **)((uint8_t *)thread + 0x13868);
    nb_client_t *client = dictFetchValue(clients, original);
    int fd;
    int family;

    if (client == NULL) {
        return;
    }
    client->dns_query = NULL;
    if (status != 0) {
        nb_client_log_error(client, (uint32_t)status,
                            "s5 udp domain query failed");
        nb_client_close(client);
        return;
    }

    if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
        struct sockaddr_in6 *dst6 =
            (struct sockaddr_in6 *)&client->udp_dst_addr_ipv6;

        dst6->sin6_family = AF_INET6;
        dst6->sin6_addr = addr6->sin6_addr;
        client->is_ipv6 = true;
    } else {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;
        client->udp_dst_addr.sin_addr = addr4->sin_addr;
    }

    if (client->up.ev_data_in != NULL) {
        client->up.ev_data_in->handler = s5_on_udp_relay;
    }
    (void)ev_add_event(thread_epoll_fd_s5(client->thread),
                       &client->udp_src_ev_data,
                       client->udp_src_ev_data.reg_events | 1U,
                       client->udp_src_ev_data.handler);

    family = client->is_ipv6 ? AF_INET6 : AF_INET;
    fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) {
        nb_client_log_error(client, 608,
                            "s5 udp create dst socket failed");
        nb_client_close(client);
        return;
    }
    client->udp_dst_ev_data.fd = fd;
    nproxy_udp_set_buffers(fd);
    client->udp_dst_ev_data.xport = client->connect_ev_data.xport;

    if (client->is_ipv6) {
        struct sockaddr_in6 source = {0};

        source.sin6_family = AF_INET6;
        source.sin6_addr = client->egress_ipv6_addr;
        if (bind(fd, (struct sockaddr *)&source, sizeof(source)) < 0) {
            nb_client_log_error(client, 610,
                                "s5 udp dst socket bind ipv6 failed");
            close(fd);
            nb_client_close(client);
            return;
        }
    } else {
        in_addr_t bind_ip = client->egress_ipv4_addr;
        struct sockaddr_in source = {0};

        if (bind_ip == 0) {
            bind_ip = client->listen_addr.sin_addr.s_addr;
        }
        if (client->virtual_ip != 0) {
            bind_ip = client->virtual_ip;
        }
        source.sin_family = AF_INET;
        source.sin_addr.s_addr = bind_ip;
        if (bind(fd, (struct sockaddr *)&source, sizeof(source)) < 0) {
            nb_client_log_error(client, 610,
                                "s5 udp dst socket bind failed");
            close(fd);
            nb_client_close(client);
            return;
        }
    }

    if (client->egress_if_name.len != 0 &&
        !nproxy_bind_to_device(fd, &client->egress_if_name)) {
        nb_client_log_error(client, 611,
                            "s5 udp dst bind to device failed");
        close(fd);
        nb_client_close(client);
        return;
    }

    if (!ev_add_event(thread_epoll_fd_s5(client->thread),
                      &client->udp_dst_ev_data, 1, s5_on_udp_relay)) {
        nb_client_log_error(client, 602,
                            "s5 udp add dst event failed");
        nb_client_close(client);
        return;
    }

    nproxy_access_log_connected(client);
    nproxy_count_log_connected(client);
    nproxy_nat_cache_entry_inc();
    nproxy_nat_cache_entry_inc_udp();
    client->tun_ready = true;
    (void)udp_relay_out(client, &client->up);
}

void s5_udp_connect_dst(work_thread_t *thread, event_data_t *ev_data)
{
    nb_client_t *client = ev_data->client;
    struct sockaddr_in source = {0};
    in_port_t port = 0;
    int fd;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        nb_client_log_error(client, 608,
                            "s5 udp create udp src socket failed");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    client->udp_src_ev_data.fd = fd;
    nproxy_udp_set_buffers(fd);

    source.sin_family = AF_INET;
    source.sin_addr.s_addr = client->listen_addr.sin_addr.s_addr;
    if (bind(fd, (struct sockaddr *)&source, sizeof(source)) < 0) {
        nb_client_log_error(client, 610, "s5 udp src socket bind failed");
        close(fd);
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }

    client->up.ev_data_in = &client->udp_src_ev_data;
    client->up.ev_data_out = &client->udp_dst_ev_data;
    client->up.bucket = client->bucket_up;
    client->up.global_bucket =
        *(token_bucket_t **)((uint8_t *)client->server + 0x100290);
    if (!buf_alloc(&client->up.buf, 0x10000) ||
        !buf_alloc(&client->down.buf, 0x10000)) {
        nb_client_log_error(client, 600, "s5 udp buf alloc fail");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    client->down.ev_data_in = &client->udp_dst_ev_data;
    client->down.ev_data_out = &client->udp_src_ev_data;
    client->down.bucket = client->bucket_down;
    client->down.global_bucket =
        *(token_bucket_t **)((uint8_t *)client->server + 0x100298);

    if (!ev_add_event(thread_epoll_fd_s5(thread),
                      &client->udp_src_ev_data, 1, s5_on_udp_relay)) {
        nb_client_log_error(client, 602, "s5 udp add src event failed");
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }

    nproxy_get_local_addr(fd, NULL, &port);
    if (!s5_cmd_resp(client, S5_REP_SUCCEEDED, S5_ATYP_IPV4,
                     client->localaddr.sin_addr.s_addr, port)) {
        nb_client_log_error(client, 613, "s5 udp send response failed");
        nb_client_close(client);
        return;
    }
    if (!ev_del_event(thread_epoll_fd_s5(thread), ev_data)) {
        nb_client_log_error(client, 602, "s5 udp ev del cmd event failed");
        nb_client_close(client);
        return;
    }
    nb_client_log_debug(client, 0, "s5 udp send resp succeed");
}

bool udp_relay_out(nb_client_t *client, nb_client_relay_t *relay)
{
    size_t len;
    uint8_t *data;
    int src_fd;
    ssize_t sent;

    if (client == NULL || relay == NULL || relay->ev_data_in == NULL) {
        return false;
    }
    len = (size_t)(relay->buf.last - relay->buf.pos);
    data = relay->buf.pos;
    src_fd = relay->ev_data_in->fd;

    if ((relay->bucket != NULL &&
         !token_bucket_take_udp(relay->bucket, len)) ||
        (relay->global_bucket != NULL &&
         !token_bucket_take_udp(relay->global_bucket, len))) {
        relay->buf.last = relay->buf.start;
        return true;
    }

    if (src_fd == client->udp_src_ev_data.fd) {
        struct sockaddr *addr;
        socklen_t addr_len;

        if (len <= client->s5_udp_header_len) {
            relay->buf.last = relay->buf.start;
            return true;
        }
        data += client->s5_udp_header_len;
        len -= client->s5_udp_header_len;
        if (client->is_ipv6) {
            addr = (struct sockaddr *)&client->udp_dst_addr_ipv6;
            addr_len = sizeof(client->udp_dst_addr_ipv6);
        } else {
            addr = (struct sockaddr *)&client->udp_dst_addr;
            addr_len = sizeof(client->udp_dst_addr);
        }
        sent = sendto(client->udp_dst_ev_data.fd, data, len, 0, addr,
                      addr_len);
        if (sent > 0) {
            relay->sum += len;
            relay->buf.last = relay->buf.start;
            return true;
        }
        nb_client_log_error(client, 614,
                            "s5 to s5 udp sendto dst failed");
        return false;
    }

    if (src_fd == client->udp_dst_ev_data.fd) {
        if (len <= 10) {
            relay->buf.last = relay->buf.start;
            return true;
        }
        relay->sum += len;
        sent = sendto(client->udp_src_ev_data.fd, data, len, 0,
                      (struct sockaddr *)&client->udp_src_addr,
                      sizeof(client->udp_src_addr));
        relay->buf.last = relay->buf.start;
        if (sent < 0) {
            nb_client_log_error(client, 614,
                                "s5 to s5 udp sendto src failed");
            return false;
        }
        return true;
    }

    return false;
}

void s5_s5_udp_on_connect_forward(work_thread_t *thread, event_data_t *ev_data,
                                   uint32_t events)
{
    nb_client_t *client = ev_data->client;
    nb_forward_t *forward = client->forward;
    ssize_t sent;

    (void)events;
    if (!buf_alloc(&client->down.buf, N_PROXY_IO_BUFFER)) {
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    client->needrecv = 2;
    if (!ev_add_event(thread_epoll_fd_s5(thread), &client->tcp_dst_ev_data, 1,
                      s5_s5_udp_on_method_resp)) {
        nb_client_close(client);
        return;
    }
    if (forward->has_username) {
        static const uint8_t req[4] = {5, 2, 0, 2};
        sent = send(client->tcp_dst_ev_data.fd, req, sizeof(req), 0);
    } else {
        static const uint8_t req[3] = {5, 1, 0};
        sent = send(client->tcp_dst_ev_data.fd, req, sizeof(req), 0);
    }
    if (sent <= 0) {
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
    }
}

void s5_s5_udp_on_method_resp(work_thread_t *thread, event_data_t *ev_data,
                              uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    size_t available;
    uint8_t method;

    (void)thread;
    (void)events;
    if (!s5_recv(buf, ev_data, client->needrecv)) {
        nb_client_close(client);
        return;
    }
    available = (size_t)(buf->last - buf->start);
    if (available <= 1) {
        client->needrecv = (uint16_t)(2 - available);
        return;
    }
    buf->last = buf->start;
    method = buf->start[1];
    if (method == 0) {
        s5_s5_udp_send_connect(ev_data);
        return;
    }
    if (method == 2 && client->forward->has_username) {
        client->needrecv = 2;
        ev_data->handler = s5_s5_udp_on_auth_resp;
        if (send(ev_data->fd, client->forward->s5_auth.data,
                 client->forward->s5_auth.len, 0) <= 0 &&
            errno != EAGAIN) {
            (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
            nb_client_close(client);
        }
        return;
    }
    (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
    nb_client_close(client);
}

void s5_s5_udp_on_auth_resp(work_thread_t *thread, event_data_t *ev_data,
                            uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    size_t available;

    (void)thread;
    (void)events;
    if (!s5_recv(buf, ev_data, client->needrecv)) {
        nb_client_close(client);
        return;
    }
    available = (size_t)(buf->last - buf->start);
    if (available <= 1) {
        client->needrecv = (uint16_t)(2 - available);
        return;
    }
    buf->last = buf->start;
    if (buf->start[1] != 0) {
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    s5_s5_udp_send_connect(ev_data);
}

void s5_s5_udp_send_connect(event_data_t *ev_data)
{
    nb_client_t *client = ev_data->client;
    static const uint8_t tx[10] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
    ssize_t sent;

    client->needrecv = 10;
    ev_data->handler = s5_s5_udp_on_connect_resp;
    sent = send(ev_data->fd, tx, sizeof(tx), 0);
    if (sent <= 0 && errno != EAGAIN) {
        (void)s5_cmd_resp(client, S5_REP_GENERAL_FAILURE, 0, 0, 0);
        nb_client_close(client);
    }
}

void s5_s5_udp_on_connect_resp(work_thread_t *thread, event_data_t *ev_data,
                               uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    size_t available;
    uint8_t *resp;
    uint8_t atyp;

    (void)events;
    nproxy_s5_cancel_conn_timer(client);
    if (!s5_recv(buf, ev_data, client->needrecv)) {
        nb_client_close(client);
        return;
    }
    available = (size_t)(buf->last - buf->start);
    if (available <= 9) {
        client->needrecv = (uint16_t)(10 - available);
        return;
    }
    resp = buf->start;
    buf->last = buf->start;
    if (ev_del_event(thread_epoll_fd_s5(thread), ev_data) != true) {
        (void)s5_cmd_resp(client, 3, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    buf = &client->down.buf;
    resp = buf->start;
    if (resp[1] != 0) {
        (void)s5_cmd_resp(client, resp[1], 0, 0, 0);
        nb_client_close(client);
        return;
    }
    atyp = resp[3];
    if (atyp == 1) {
        struct sockaddr_in addr;
        in_port_t port;

        memcpy(&port, resp + 8, sizeof(port));
        client->udp_dst_addr.sin_family = AF_INET;
        client->udp_dst_addr.sin_port = port;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        memcpy(&addr.sin_addr.s_addr, resp + 4, sizeof(in_addr_t));
        if (addr.sin_addr.s_addr == 0) {
            addr.sin_addr.s_addr = client->dst_addr.sin_addr.s_addr;
        }
        s5_s5_udp_on_forward_udp_dns_resp(
            thread, (void *)(uintptr_t)client->session, 0,
            (struct sockaddr_storage *)&addr);
    } else if (atyp == 3) {
        uint8_t len = resp[4];
        in_port_t port;

        memcpy(&port, resp + 5 + len, sizeof(port));
        client->udp_dst_addr.sin_family = AF_INET;
        client->udp_dst_addr.sin_port = port;
        if (client->dns_query != NULL) {
            nb_dns_cancel(*(nb_dns_t **)((uint8_t *)client->thread + 0x13870),
                          client->dns_query);
            client->dns_query = NULL;
        }
        client->dns_query = nb_dns_query(
            *(nb_dns_t **)((uint8_t *)client->thread + 0x13870),
            (const char *)(resp + 5), len,
            (void *)(uintptr_t)client->session,
            (nb_dns_callback)s5_s5_udp_on_forward_udp_dns_resp, false);
    } else {
        (void)s5_cmd_resp(client, 8, 0, 0, 0);
        nb_client_close(client);
    }
}

void s5_on_connect_forward_timeout(void *ctx, nb_timer_event_t *event,
                                   uint64_t now_time)
{
    nb_client_t *client = ctx;

    (void)event;
    (void)now_time;
    (void)s5_cmd_resp(client, 4, 0, 0, 0);
    nb_client_close(client);
}

void s5_on_udp_relay(work_thread_t *thread, event_data_t *ev_data,
                     uint32_t events)
{
    nb_client_t *client = ev_data->client;
    int fd = ev_data->fd;
    socklen_t addr_len;

    (void)events;
    if (fd == client->udp_src_ev_data.fd) {
        uint16_t header_len = client->s5_udp_header_len;
        size_t space = 0x10000 - header_len;
        ssize_t n;
        uint8_t *p;
        uint8_t atyp;

        addr_len = sizeof(client->udp_src_addr);
        n = recvfrom(fd, client->up.buf.last, space, 0,
                     (struct sockaddr *)&client->udp_src_addr, &addr_len);
        if (n <= 0) {
            nb_client_log_error(client, 616, "s5 udp recvfrom failed");
            nb_client_close(client);
            return;
        }
        client->up.buf.last += n;
        if (n <= 4) {
            client->up.buf.last = client->up.buf.start;
            return;
        }
        p = client->up.buf.start;
        if (p[2] != 0 || p[3] == 4) {
            client->up.buf.last = client->up.buf.start;
            return;
        }
        atyp = p[3];
        if (atyp == 1) {
            char host[16];
            int host_len;

            host_len = snprintf(host, sizeof(host), "%u.%u.%u.%u",
                                p[4], p[5], p[6], p[7]);
            if (host_len <= 0 ||
                !ngx_str_init(&client->acl_match.target_host, host,
                              (size_t)host_len)) {
                nb_client_close(client);
                return;
            }
            client->acl_match.target_host.len = (size_t)host_len;
            memcpy(&client->acl_match.target_port, p + 8, 2);
            client->acl_match.target_port = ntohs(client->acl_match.target_port);
            header_len = 10;
        } else if (atyp == 3) {
            uint8_t len = p[4];
            size_t host_len = len;

            if (len == 0 || n < (ssize_t)(7 + len)) {
                client->up.buf.last = client->up.buf.start;
                return;
            }
            if (host_len != 0 && p[5 + host_len - 1] == '.') {
                --host_len;
            }
            if (!ngx_str_init(&client->acl_match.target_host, p + 5,
                              host_len)) {
                nb_client_close(client);
                return;
            }
            memcpy(&client->acl_match.target_port, p + 5 + len, 2);
            client->acl_match.target_port = ntohs(client->acl_match.target_port);
            header_len = (uint16_t)(7 + len);
        } else {
            client->up.buf.last = client->up.buf.start;
            return;
        }

        client->s5_udp_header_len = header_len;
        memcpy(client->down.buf.start, p, header_len);
        client->down.buf.pos = client->down.buf.start;
        client->down.buf.last = client->down.buf.start + header_len;
        client->udp_dst_addr.sin_family = AF_INET;
        client->udp_dst_addr.sin_port = htons(client->acl_match.target_port);

        (void)ev_add_event(thread_epoll_fd_s5(thread),
                           &client->udp_src_ev_data,
                           client->udp_src_ev_data.reg_events & ~1U,
                           client->udp_src_ev_data.handler);
        if (client->up.ev_data_in != NULL) {
            client->up.ev_data_in->handler = NULL;
        }
        s5_udp_on_auth_acl_resp(client, 0);
        return;
    }

    if (fd == client->udp_dst_ev_data.fd) {
        ssize_t n;

        addr_len = sizeof(client->udp_dst_addr);
        n = recvfrom(fd, client->down.buf.last, 0x10000, 0,
                     (struct sockaddr *)&client->udp_dst_addr, &addr_len);
        if (n <= 0) {
            nb_client_log_error(client, 616, "s5 udp recvfrom failed");
            nb_client_close(client);
            return;
        }
        client->down.buf.last += n;
        if (client->udp_src_addr.sin_port == 0) {
            nb_client_log_debug(
                client, 0,
                "s5 udp dropped udp packet because no client src addr");
            return;
        }
        if (!udp_relay_out(client, &client->down)) {
            nb_client_close(client);
        }
        return;
    }

    nb_client_close(client);
}

void s5_udp_on_auth_resp(nb_client_t *client, uint32_t code)
{
    if (code != 0) {
        s5_udp_on_auth_acl_resp(client, code);
        return;
    }
    nb_auth_start_acl(client->thread, client,
                      (void *)s5_udp_on_auth_acl_resp);
}

void s5_udp_conn_agent_resp(void *original, int status)
{
    nb_client_t *client = original;

    if (status == 0) {
        s5_udp_connect_dst(client->thread, &client->tcp_dst_ev_data);
        return;
    }
    (void)s5_cmd_resp(client, 3, 0, 0, 0);
    nb_client_log_error(client, (uint32_t)status, "conn agent server error");
    nb_client_close(client);
}

void s5_s5_udp_on_forward_udp_dns_resp(work_thread_t *thread, void *original,
                                       int status,
                                       struct sockaddr_storage *addr)
{
    nb_client_t *client =
        dictFetchValue(*(dict **)((uint8_t *)thread + 0x13868), original);

    if (client == NULL) {
        return;
    }
    client->dns_query = NULL;
    if (status != 0) {
        nb_client_log_error(client, (uint32_t)status,
                            "s5 udp forward domain query failed");
        (void)s5_cmd_resp(client, 4, 0, 0, 0);
        nb_client_close(client);
        return;
    }
    if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
        struct sockaddr_in6 *dst6 =
            (struct sockaddr_in6 *)&client->udp_dst_addr_ipv6;

        dst6->sin6_family = AF_INET6;
        dst6->sin6_addr = addr6->sin6_addr;
        client->is_ipv6 = true;
    } else {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;
        client->udp_dst_addr.sin_addr = addr4->sin_addr;
    }
    s5_udp_connect_dst(client->thread, &client->connect_ev_data);
}

void s5_udp_on_forward_dns_resp(work_thread_t *thread, void *original,
                                int status, struct sockaddr_storage *addr)
{
    nb_client_t *client =
        dictFetchValue(*(dict **)((uint8_t *)thread + 0x13868), original);
    nb_forward_t *forward;
    nb_timer_event_t *timeout;
    int fd;
    int ret;

    if (client == NULL) {
        return;
    }
    client->dns_query = NULL;
    if (status != 0) {
        nb_client_log_error(client, (uint32_t)status,
                            "s5 udp domain query failed");
        (void)s5_cmd_resp(client, 4, 0, 0, 0);
        nb_client_close(client);
        return;
    }

    forward = client->forward;
    if (forward == NULL) {
        return;
    }
    client->dst_addr.sin_family = AF_INET;
    client->dst_addr.sin_port = htons(forward->port);
    if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
        memcpy(&client->dst_addr.sin_addr, &addr6->sin6_addr.s6_addr[12], 4);
    } else {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;
        client->dst_addr.sin_addr = addr4->sin_addr;
    }

    if (forward->proto == 3) {
        if (!nb_jaguar_forward_do_conn_req(
                client, (void *)s5_udp_conn_agent_resp)) {
            return;
        }
    } else {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            nb_client_log_error(client, 608,
                                "s5 to s5 udp create tcp dst socket failed");
            (void)s5_cmd_resp(client, 1, 0, 0, 0);
            nb_client_close(client);
            return;
        }
        if (!set_socket_default_opt(fd)) {
            nb_client_log_error(
                client, 609,
                "s5 to s5 udp set tcp dst socket default opt failed");
            close(fd);
            (void)s5_cmd_resp(client, 1, 0, 0, 0);
            nb_client_close(client);
            return;
        }
        client->tcp_dst_ev_data.fd = fd;
        ret = connect(fd, (struct sockaddr *)&client->dst_addr,
                      sizeof(client->dst_addr));
        if (ret < 0 && errno != EINPROGRESS) {
            nb_client_log_error(client, 612,
                                "s5 to s5 udp connect to dst failed");
            close(fd);
            (void)s5_cmd_resp(client, 3, 0, 0, 0);
            nb_client_close(client);
            return;
        }
        if (!ev_add_event(thread_epoll_fd_s5(thread),
                          &client->tcp_dst_ev_data, 4,
                          s5_s5_udp_on_connect_forward)) {
            nb_client_log_error(client, 602,
                                "s5 to s5 udp add dst event failed");
            (void)s5_cmd_resp(client, 3, 0, 0, 0);
            nb_client_close(client);
            return;
        }
    }

    timeout = (nb_timer_event_t *)&client->tcp_dst_timeout;
    timeout->ctx = client;
    timeout->callback = s5_on_connect_forward_timeout;
    nb_timer_reg((nb_timer_t *)((uint8_t *)client->thread + 0x138a8),
                 timeout,
                 *(const uint64_t *)((const uint8_t *)client->thread + 0x3778));
}

bool udp_relay_out_up(nb_client_t *client, nb_client_relay_t *relay)
{
    struct sockaddr *addr;
    socklen_t addr_len;
    ssize_t n;

    if (client->is_ipv6) {
        addr = (struct sockaddr *)&client->udp_dst_addr_ipv6;
        addr_len = sizeof(client->udp_dst_addr_ipv6);
    } else {
        addr = (struct sockaddr *)&client->udp_dst_addr;
        addr_len = sizeof(client->udp_dst_addr);
    }
    n = sendto(client->udp_dst_ev_data.fd, relay->buf.pos,
               (size_t)(relay->buf.last - relay->buf.pos), 0, addr,
               addr_len);
    if (n > 0) {
        relay->sum += (uint64_t)n;
        relay->buf.pos = relay->buf.start;
        relay->buf.last = relay->buf.start;
        return true;
    }
    return false;
}

bool udp_relay_out_down(nb_client_t *client, nb_client_relay_t *relay)
{
    ssize_t n = sendto(client->udp_src_ev_data.fd, relay->buf.pos,
                       (size_t)(relay->buf.last - relay->buf.pos), 0,
                       (struct sockaddr *)&client->udp_src_addr,
                       sizeof(client->udp_src_addr));
    if (n > 0) {
        relay->sum += (uint64_t)n;
        relay->buf.pos = relay->buf.start;
        relay->buf.last = relay->buf.start;
        return true;
    }
    return false;
}

bool udp_relay_up(nb_client_t *client, nb_client_relay_t *relay)
{
    s5_on_udp_relay(client->thread, relay->ev_data_in, 1);
    return true;
}

bool udp_relay_down(nb_client_t *client, nb_client_relay_t *relay)
{
    s5_on_udp_relay(client->thread, relay->ev_data_out, 1);
    return true;
}

bool udp_to_tcp_relay_out(nb_client_t *client, nb_client_relay_t *relay)
{
    size_t len = (size_t)(relay->buf.last - relay->buf.pos);
    ssize_t n;

    if (len == 0) {
        return true;
    }
    n = send(client->tcp_dst_ev_data.fd, relay->buf.pos, len, 0);
    if (n > 0) {
        relay->buf.pos += n;
        relay->sum += (uint64_t)n;
        if (relay->buf.pos >= relay->buf.last) {
            relay->buf.pos = relay->buf.start;
            relay->buf.last = relay->buf.start;
        }
        return true;
    }
    if (n < 0 && errno == EAGAIN) {
        return true;
    }
    return false;
}

bool tcp_to_udp_relay_out_down(nb_client_t *client, nb_client_relay_t *relay)
{
    ssize_t n = sendto(client->udp_src_ev_data.fd, relay->buf.pos,
                       (size_t)(relay->buf.last - relay->buf.pos), 0,
                       (struct sockaddr *)&client->udp_src_addr,
                       sizeof(client->udp_src_addr));
    if (n > 0) {
        relay->buf.pos = relay->buf.start;
        relay->buf.last = relay->buf.start;
        relay->sum += (uint64_t)n;
        return true;
    }
    return false;
}

bool tcp_to_udp_relay_out(nb_client_t *client, nb_client_relay_t *relay)
{
    size_t space;
    ssize_t n;

    if (relay->buf.last >= relay->buf.end) {
        relay->buf.pos = relay->buf.start;
        relay->buf.last = relay->buf.start;
    }
    space = (size_t)(relay->buf.end - relay->buf.last);
    n = recv(client->tcp_dst_ev_data.fd, relay->buf.last, space, 0);
    if (n > 0) {
        relay->buf.last += n;
        return tcp_to_udp_relay_out_down(client, relay);
    }
    if (n == 0 || errno != EAGAIN) {
        return false;
    }
    return true;
}

bool udp_to_tcp_relay_up(nb_client_t *client, nb_client_relay_t *relay)
{
    socklen_t addr_len = sizeof(client->udp_src_addr);
    ssize_t n = recvfrom(client->udp_src_ev_data.fd, relay->buf.last,
                         (size_t)(relay->buf.end - relay->buf.last), 0,
                         (struct sockaddr *)&client->udp_src_addr,
                         &addr_len);
    if (n > 0) {
        relay->buf.last += n;
        return udp_to_tcp_relay_out(client, relay);
    }
    if (n == 0 || errno != EAGAIN) {
        return false;
    }
    return true;
}

void s5_udp_to_tcp_connect_dst(event_data_t *ev_data)
{
    nb_client_t *client = ev_data->client;
    int fd;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        nb_client_close(client);
        return;
    }
    client->tcp_dst_ev_data.fd = fd;
    if (connect(fd, (struct sockaddr *)&client->dst_addr,
                sizeof(client->dst_addr)) < 0 &&
        errno != EINPROGRESS) {
        close(fd);
        nb_client_close(client);
        return;
    }
    if (!ev_add_event(thread_epoll_fd_s5(client->thread),
                      &client->tcp_dst_ev_data, 1,
                      s5_on_udp_to_tcp_relay)) {
        nb_client_close(client);
    }
}

void s5_udp_to_tcp_on_auth_acl_resp(nb_client_t *client, uint32_t code)
{
    if (code != 0) {
        nb_client_close(client);
        return;
    }
    s5_udp_to_tcp_connect_dst(&client->connect_ev_data);
}

void s5_on_udp_to_tcp_relay(work_thread_t *thread, event_data_t *ev_data,
                            uint32_t events)
{
    nb_client_t *client = ev_data->client;
    bool ok;

    (void)thread;
    (void)events;
    if (ev_data->fd == client->udp_src_ev_data.fd) {
        ok = udp_to_tcp_relay_up(client, &client->up);
    } else {
        ok = tcp_to_udp_relay_out(client, &client->down);
    }
    if (!ok) {
        nb_client_close(client);
    }
}

bool s5_udp_tun_tcp_relay_out(nb_client_t *client, nb_client_relay_t *relay)
{
    ssize_t n = send(client->tcp_dst_ev_data.fd, relay->buf.pos,
                     (size_t)(relay->buf.last - relay->buf.pos), 0);
    if (n > 0) {
        relay->buf.pos = relay->buf.start;
        relay->buf.last = relay->buf.start;
        relay->sum += (uint64_t)n;
        return true;
    }
    if (n < 0 && errno == EAGAIN) {
        return true;
    }
    return false;
}

bool s5_udp_tun_udp_relay_out_up(nb_client_t *client,
                                 nb_client_relay_t *relay)
{
    ssize_t n = sendto(client->udp_dst_ev_data.fd, relay->buf.pos,
                       (size_t)(relay->buf.last - relay->buf.pos), 0,
                       (struct sockaddr *)&client->udp_dst_addr,
                       sizeof(client->udp_dst_addr));
    if (n > 0) {
        relay->buf.pos = relay->buf.start;
        relay->buf.last = relay->buf.start;
        relay->sum += (uint64_t)n;
        return true;
    }
    return false;
}

void s5_udp_tun_udp_on_dns_resp(work_thread_t *thread, void *original,
                                int status, struct sockaddr_storage *addr)
{
    nb_client_t *client =
        dictFetchValue(*(dict **)((uint8_t *)thread + 0x13868), original);

    if (client == NULL) {
        return;
    }
    client->dns_query = NULL;
    if (status != 0) {
        nb_client_log_error(client, (uint32_t)status,
                            "s5 udp tun domain query failed");
        nb_client_close(client);
        return;
    }
    if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
        struct sockaddr_in6 *dst6 =
            (struct sockaddr_in6 *)&client->udp_dst_addr_ipv6;

        dst6->sin6_family = AF_INET6;
        dst6->sin6_addr = addr6->sin6_addr;
        client->is_ipv6 = true;
    } else {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;
        client->udp_dst_addr.sin_addr = addr4->sin_addr;
    }
    nproxy_access_log_connected(client);
    nproxy_count_log_connected(client);
    if (!s5_udp_tun_udp_relay_out_up(client, &client->up)) {
        nb_client_close(client);
    }
}

void s5_on_tcp_for_udp_relay(work_thread_t *thread, event_data_t *ev_data,
                             uint32_t events)
{
    nb_client_t *client = ev_data->client;

    (void)thread;
    (void)events;
    if (!s5_udp_tun_tcp_relay_out(client, &client->up)) {
        nb_client_close(client);
    }
}

bool s5_udp_tun_tcp_relay(nb_client_t *client, nb_client_relay_t *relay)
{
    return s5_udp_tun_tcp_relay_out(client, relay);
}

bool s5_udp_tun_udp_relay_out(nb_client_t *client, nb_client_relay_t *relay)
{
    return s5_udp_tun_udp_relay_out_up(client, relay);
}

bool s5_udp_tun_udp_relay_up(nb_client_t *client, nb_client_relay_t *relay)
{
    socklen_t addr_len = sizeof(client->udp_src_addr);
    ssize_t n = recvfrom(client->udp_src_ev_data.fd, relay->buf.last,
                         (size_t)(relay->buf.end - relay->buf.last), 0,
                         (struct sockaddr *)&client->udp_src_addr,
                         &addr_len);
    if (n > 0) {
        relay->buf.last += n;
        return s5_udp_tun_udp_relay_out_up(client, relay);
    }
    if (n == 0 || errno != EAGAIN) {
        return false;
    }
    return true;
}

bool s5_udp_tun_udp_relay_down(nb_client_t *client, nb_client_relay_t *relay)
{
    socklen_t addr_len = sizeof(client->udp_dst_addr);
    ssize_t n = recvfrom(client->udp_dst_ev_data.fd, relay->buf.last,
                         (size_t)(relay->buf.end - relay->buf.last), 0,
                         (struct sockaddr *)&client->udp_dst_addr,
                         &addr_len);
    if (n > 0) {
        relay->buf.last += n;
        {
            ssize_t sent = sendto(client->udp_src_ev_data.fd,
                                  relay->buf.pos,
                                  (size_t)(relay->buf.last - relay->buf.pos),
                                  0,
                                  (struct sockaddr *)&client->udp_src_addr,
                                  sizeof(client->udp_src_addr));
            relay->buf.pos = relay->buf.start;
            relay->buf.last = relay->buf.start;
            return sent > 0;
        }
    }
    if (n == 0 || errno != EAGAIN) {
        return false;
    }
    return true;
}

void s5_udp_tun_on_auth_resp(nb_client_t *client, uint32_t code)
{
    if (code != 0) {
        nb_client_close(client);
        return;
    }
    nb_auth_start_acl(client->thread, client,
                      (void *)s5_udp_tun_on_auth_acl_resp);
}

void s5_udp_tun_connect_dst(nb_client_t *client)
{
    struct sockaddr_in source = {0};
    int fd;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        nb_client_close(client);
        return;
    }
    source.sin_family = AF_INET;
    source.sin_addr.s_addr = client->listen_addr.sin_addr.s_addr;
    if (bind(fd, (struct sockaddr *)&source, sizeof(source)) < 0) {
        close(fd);
        nb_client_close(client);
        return;
    }
    client->udp_src_ev_data.fd = fd;
    if (!buf_alloc(&client->up.buf, 0x10000) ||
        !buf_alloc(&client->down.buf, 0x10000)) {
        nb_client_close(client);
        return;
    }
    if (!ev_add_event(thread_epoll_fd_s5(client->thread),
                      &client->udp_src_ev_data, 1,
                      s5_on_tcp_for_udp_relay)) {
        nb_client_close(client);
    }
}
