#include "n_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Source map: upstream HTTP core:
 *   http_on_auth_resp          0x40a480  line 868
 *   http_on_request_line       0x40bba0  line 1062
 *   http_do_conn_dst           0x40a990  line 669
 *   http_on_connect_dst        0x409410  line 203
 *
 * The vendor's relay/timer/dict services are not part of this reconstruction.
 * Calls that depend on them are kept as named operations so the state machine
 * can be audited without pretending those services were reconstructed too.
 */

#define NGX_OK 0
#define NGX_AGAIN (-2)
#ifndef SO_ERROR
#define SO_ERROR 4
#endif
#define HTTP_CONNECT_METHOD 0x10000U
#define N_PROXY_IO_BUFFER 1500U

static int thread_epoll_fd(work_thread_t *thread)
{
    return *(const int *)((const uint8_t *)thread + 0x18);
}

static uint64_t thread_now_ms(work_thread_t *thread)
{
    return *(const uint64_t *)((const uint8_t *)thread + 0x3778);
}

static bool set_nonblocking_cloexec(int fd)
{
    int flags;

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return false;
    }
    flags = fcntl(fd, F_GETFD, 0);
    return flags >= 0 && fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

static bool ipv6_is_set(const struct in6_addr *addr)
{
    size_t i;

    for (i = 0; i < sizeof(addr->s6_addr); ++i) {
        if (addr->s6_addr[i] != 0) {
            return true;
        }
    }
    return false;
}

void http_cmd_resp(nb_client_t *client)
{
    char response[1500];
    int len;

    len = snprintf(
        response, sizeof(response),
        "HTTP/%u.%u %d Internal Server Error\r\n"
        "Content-Length: 0\r\n"
        "Proxy-Connection: close\r\n\r\n",
        (unsigned)client->http_ctx.http_major,
        (unsigned)client->http_ctx.http_minor,
        (int)client->error_code);
    if (len < 0) {
        nb_client_log_error(client, 601,
                            "http fill server fail resp failed");
        nb_client_close(client);
        return;
    }
    (void)nproxy_send_all(client->connect_ev_data.fd, response,
                          (size_t)len);
    nb_client_close(client);
}

void http_on_get_header_timeout(void *ctx, nb_timer_event_t *event,
                                uint64_t now_time)
{
    nb_client_t *client = ctx;

    (void)event;
    (void)now_time;
    nb_client_log_error(client, 618, "http get header timeout");
    http_cmd_resp(client);
}

static void http_do_resolution_request_line(work_thread_t *thread,
                                             event_data_t *ev_data,
                                             uint32_t events)
{
    nb_client_t *client = ev_data->client;
    nb_timer_event_t *timeout = (nb_timer_event_t *)&client->tcp_conn_timeout;
    nb_timer_t *timer = (nb_timer_t *)((uint8_t *)thread + 0x13890);

    timeout->ctx = client;
    timeout->callback = http_on_get_header_timeout;
    nb_timer_reg(timer, timeout, *(const uint64_t *)((const uint8_t *)thread +
                                                     0x3778));
    ev_data->handler = http_on_request_line;
    http_on_request_line(thread, ev_data, events);
}

void http_on_first_byte(work_thread_t *thread, event_data_t *ev_data,
                        uint32_t events, uint8_t first_byte)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->up.buf;
    size_t size = first_byte == 'C' ? 1500 : 4096;
    size_t used;
    size_t capacity;

    if (!buf_alloc(buf, size)) {
        nb_client_log_error(client, 600, "http buf alloc failed");
        nb_client_close(client);
        return;
    }

    used = (size_t)(buf->last - buf->start);
    capacity = (size_t)(buf->end - buf->start);
    if (used + 1 > capacity) {
        size = capacity == 0 ? 1 : capacity;
        while (size < used + 1) {
            size *= 2;
        }
        if (!buf_alloc(buf, size)) {
            nb_client_log_error(client, 600, "http buf alloc failed");
            nb_client_close(client);
            return;
        }
    }
    *buf->last++ = first_byte;

    nproxy_register_header_timeout(client);
    ev_data->handler = http_on_request_line;
    http_on_request_line(thread, ev_data, events);
}

void http_on_request_line(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events)
{
    nb_client_t *client = ev_data->client;
    http_ctx_t *ctx = &client->http_ctx;
    buf_t *buf = &client->up.buf;
    int64_t rc;

    (void)events;
    if (client->listen_proto == 0) {
        client->listen_proto = 1; /* HTTP */
    }

    for (;;) {
        rc = ngx_http_parse_request_line_buf(ctx, buf);
        if (rc == NGX_OK) {
            break;
        }
        if (rc != NGX_AGAIN) {
            static const char forbidden_parse[] =
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";

            (void)nproxy_send_all(ev_data->fd, forbidden_parse,
                                  sizeof(forbidden_parse) - 1);
            nb_client_log_error(client, 617, "http parse header failed");
            nb_client_close(client);
            return;
        }

        {
            size_t capacity = (size_t)(buf->end - buf->start);
            ssize_t n;

            if (buf->last == buf->end) {
                size_t next_capacity =
                    capacity == 0 ? 1 : capacity * 2;

                if (capacity > SIZE_MAX / 2 ||
                    !http_ctx_adj_buf(ctx, buf, next_capacity)) {
                    nb_client_log_error(client, 600,
                                       "http request line adj buf failed");
                    http_cmd_resp(client);
                    return;
                }
            }

            n = recv(ev_data->fd, buf->last,
                     (size_t)(buf->end - buf->last), 0);
            if (n > 0) {
                buf->last += n;
                continue;
            }
            if (n == 0 || errno != EAGAIN) {
                nb_client_log_error(client, 615, "client active closed");
                nb_client_close(client);
            }
            return;
        }
    }

    {
        uint8_t *p = ctx->uri_start;
        uint8_t *end = ctx->uri_end;
        bool bracket = false;

        if (p != NULL && end != NULL && p < end) {
            if (ctx->method == HTTP_CONNECT_METHOD) {
                bracket = p[0] == '[';
            } else {
                uint8_t *q;

                for (q = p; q + 3 <= end; ++q) {
                    if (q[0] == ':' && q[1] == '/' && q[2] == '/') {
                        p = q + 3;
                        bracket = p < end && p[0] == '[';
                        break;
                    }
                }
            }
        }
        if (bracket) {
            uint8_t *close = memchr(p, ']', (size_t)(end - p));

            if (close != NULL) {
                size_t host_len = (size_t)(close - p - 1);
                uint16_t port = 0;

                if (!ngx_str_init(&ctx->host, p + 1, host_len)) {
                    nb_client_log_error(client, 600,
                                       "http save ipv6 target host failed");
                    nb_client_close(client);
                    return;
                }
                if (close + 1 < end && close[1] == ':') {
                    uint8_t *d = close + 2;

                    while (d < end && *d >= '0' && *d <= '9') {
                        port = (uint16_t)(port * 10U + (uint16_t)(*d - '0'));
                        ++d;
                    }
                }
                if (port == 0) {
                    port = ctx->method == HTTP_CONNECT_METHOD ? 443 : 80;
                }
                ctx->port = port;
            }
        }
    }

    if (ctx->host.data == NULL || ctx->host.len == 0) {
        static const char forbidden_host[] =
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";

        (void)nproxy_send_all(ev_data->fd, forbidden_host,
                              sizeof(forbidden_host) - 1);
        nb_client_log_error(client, 617, "http save target host failed");
        nb_client_close(client);
        return;
    }

    ctx->header_seg_count = 1;
    ctx->request_start = buf->start;
    ev_data->handler = http_on_request_header;
    http_on_request_header(thread, ev_data, events);
}

static bool http_skip_current_header(http_ctx_t *ctx)
{
    uint8_t *p = ctx->header_end;

    if (p == NULL || ctx->header_name_start == NULL) {
        return false;
    }
    if (*p == '\r') {
        if (p[1] == '\n') {
            p += 2;
        } else {
            p += 1;
        }
    }
    return http_skip_payload(ctx, ctx->header_name_start, p,
                             (uint8_t)(ctx->header_seg_count - 1));
}

static bool http_handle_header_proxy_authorization(nb_client_t *client,
                                                    http_ctx_t *ctx)
{
    size_t value_len;
    const uint8_t *value;
    nb_str_t src;
    nb_str_t decoded = {0};
    uint8_t *colon;

    (void)http_skip_current_header(ctx);
    value_len = (size_t)(ctx->header_end - ctx->header_start);
    if (value_len <= 6) {
        return true;
    }
    value = ctx->header_start;
    if (((value[0] | 0x20) != 'b') ||
        memcmp(value + 1, "asic ", 5) != 0) {
        return true;
    }

    src.len = value_len - 6;
    src.data = (uint8_t *)value + 6;
    if (!ngx_str_init(&decoded, NULL, ((value_len - 3) >> 2) * 3)) {
        nb_client_log_error(client, 600,
                            "proxy-authorization decode failed");
        nb_client_close(client);
        return false;
    }
    if (ngx_decode_base64(&decoded, &src) != 0) {
        nproxy_free(decoded.data);
        return true;
    }

    colon = memchr(decoded.data, ':', decoded.len);
    if (colon == NULL) {
        nproxy_free(decoded.data);
        return true;
    }
    if (!ngx_str_init(&client->username, decoded.data,
                      (size_t)(colon - decoded.data))) {
        nb_client_log_error(client, 600,
                            "http proxy fill auth request username failed");
        nb_client_close(client);
        nproxy_free(decoded.data);
        return false;
    }
    if (!ngx_str_init(&client->password, colon + 1,
                      decoded.len - (size_t)(colon - decoded.data) - 1)) {
        nb_client_log_error(client, 600,
                            "http proxy fill auth request password failed");
        nb_client_close(client);
        nproxy_free(decoded.data);
        return false;
    }
    nproxy_free(decoded.data);
    return true;
}

static bool http_handle_header(nb_client_t *client, http_ctx_t *ctx)
{
    if (ctx->lowcase_index == 19 &&
        memcmp(ctx->lowcase_header, "proxy-authorization", 19) == 0) {
        return http_handle_header_proxy_authorization(client, ctx);
    }
    if (ctx->lowcase_index == 16 &&
        memcmp(ctx->lowcase_header, "proxy-connection", 16) == 0) {
        (void)http_skip_current_header(ctx);
    }
    return true;
}

static bool http_handle_header_done(work_thread_t *thread,
                                    event_data_t *ev_data)
{
    nb_client_t *client = ev_data->client;
    http_ctx_t *ctx = &client->http_ctx;

    if (ctx->port == 0) {
        ctx->port = ctx->method == HTTP_CONNECT_METHOD ? 443 : 80;
    }

    {
        const uint8_t *host = ctx->host.data;
        size_t host_len = ctx->host.len;
        struct in_addr ip;

        if (host_len != 0 && host[host_len - 1] == '.') {
            --host_len;
        }
        if (!ngx_str_init(&client->acl_match.target_host, host, host_len)) {
            nb_client_log_error(client, 600, "http save target host failed");
            http_cmd_resp(client);
            return false;
        }
        if (inet_pton(AF_INET,
                      (const char *)client->acl_match.target_host.data,
                      &ip) == 1) {
            client->acl_match.target_ip = ip.s_addr;
        }
    }
    client->acl_match.target_port = ctx->port;

    if (!ev_del_event(thread_epoll_fd(client->thread),
                      &client->connect_ev_data)) {
        nb_client_log_error(client, 600, "http del connect event failed");
        http_cmd_resp(client);
        return false;
    }
    client->connect_ev_data.handler = NULL;

    if (client->auth_index == -1) {
        client->virtual_ip = 0;
        http_on_auth_resp(client, 0);
    } else {
        nb_auth_start_auth(thread, client, (void *)http_on_auth_resp);
    }
    return true;
}

void http_on_request_header(work_thread_t *thread, event_data_t *ev_data,
                            uint32_t events)
{
    nb_client_t *client = ev_data->client;
    http_ctx_t *ctx = &client->http_ctx;
    buf_t *buf = &client->up.buf;
    static const char forbidden[] =
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";

    (void)events;

    for (;;) {
        int64_t rc;

        if (buf->last >= buf->end) {
            size_t capacity = (size_t)(buf->end - buf->start);

            if (!http_ctx_adj_buf(ctx, buf, capacity * 2)) {
                nb_client_log_error(client, 600, "http adj buf failed");
                http_cmd_resp(client);
                return;
            }
        }

        if (buf->pos == buf->last) {
            ssize_t n = recv(ev_data->fd, buf->last,
                             (size_t)(buf->end - buf->last), 0);

            if (n > 0) {
                buf->last += n;
            } else if (n == 0 || errno != EAGAIN) {
                nb_client_log_error(client, 615, "client active closed");
                nb_client_close(client);
                return;
            } else {
                return;
            }
        }

        rc = ngx_http_parse_header_line_buf(ctx, buf, 0);
        if (rc == 0) {
            if (!http_handle_header(client, ctx)) {
                return;
            }
            continue;
        }

        if (rc == 1) {
            break;
        }
        if (rc == -2) {
            ssize_t n;
            if (buf->last == buf->end) {
                continue;
            }
            n = recv(ev_data->fd, buf->last,
                     (size_t)(buf->end - buf->last), 0);
            if (n > 0) {
                buf->last += n;
                continue;
            }
            if (n == 0 || errno != EAGAIN) {
                nb_client_log_error(client, 615, "client active closed");
                nb_client_close(client);
            }
            return;
        }

        (void)nproxy_send_all(ev_data->fd, forbidden, sizeof(forbidden) - 1);
        nb_client_log_error(client, 617, "http parse header failed");
        nb_client_close(client);
        return;
    }

    (void)http_handle_header_done(thread, ev_data);
}

void http_on_auth_resp(nb_client_t *client, uint32_t code)
{
    uint8_t *host;
    size_t host_len;

    if (code != 0) {
        char response[512];
        int len;

        if (code == N_PROXY_HTTP_AUTH_REQUIRED) {
            static const char required[] =
                "HTTP/1.1 407 Proxy Authentication Required\r\n"
                "Proxy-Authenticate: Basic realm=\"n-proxy\"\r\n"
                "Content-Length: 0\r\n\r\n";

            (void)nproxy_send_all(client->connect_ev_data.fd, required,
                                  sizeof(required) - 1);
            client->error_code = 0;
            nb_client_reset_auth(client);
            http_ctx_reset(&client->http_ctx);
            http_ctx_reset(&client->http_resp_ctx);
            client->up.buf.pos = client->up.buf.start;
            client->up.buf.last = client->up.buf.start;
            if (!ev_add_event(thread_epoll_fd(client->thread),
                              &client->connect_ev_data, 1,
                              http_on_request_line)) {
                nb_client_log_error(client, 602,
                                   "http add conn event fail");
                nb_client_close(client);
            }
            return;
        }

        if (code == N_PROXY_ACL_BLOCKED) {
            len = snprintf(
                response, sizeof(response),
                "HTTP/%u.%u 645 Proxy Authentication In Black List\r\n"
                "Content-Length: 0\r\n"
                "Proxy-Connection: close\r\n\r\n",
                client->http_ctx.http_major, client->http_ctx.http_minor);
        } else {
            len = snprintf(
                response, sizeof(response),
                "HTTP/%u.%u %u Proxy Authentication Failed\r\n"
                "Content-Length: 0\r\n"
                "Proxy-Connection: close\r\n\r\n",
                client->http_ctx.http_major, client->http_ctx.http_minor, code);
        }
        if (len > 0 && (size_t)len < sizeof(response)) {
            (void)nproxy_send_all(client->connect_ev_data.fd, response,
                                  (size_t)len);
        }
        nb_client_log_error(client, code,
                           code == N_PROXY_ACL_BLOCKED
                               ? "http dst acl block"
                               : "http fill auth fail errorcode resp failed");
        nb_client_close(client);
        return;
    }

    client->conn_start_time = thread_now_ms(client->thread);

    /*
     * Authentication header/payload consume.  The binary first skips the
     * forwarding proxy response payload, then cancels any prior DNS query.
     */
    if (client->http_ctx.schema_start != NULL &&
        client->http_ctx.uri_start != NULL &&
        !http_skip_payload(&client->http_ctx,
                           client->http_ctx.schema_start,
                           client->http_ctx.uri_start, 0)) {
        nb_client_log_error(client, 617, "http deal url failed");
        http_cmd_resp(client);
        return;
    }
    if (client->http_ctx.uri_end != NULL &&
        client->http_ctx.schema_start != NULL &&
        client->http_ctx.uri_end >= client->http_ctx.schema_start + 9 &&
        client->http_ctx.uri_end[0] != ' ' &&
        !http_skip_payload(&client->http_ctx,
                           client->http_ctx.schema_start,
                           client->http_ctx.uri_end - 9, 1)) {
        nb_client_log_error(client, 617, "http deal url failed");
        http_cmd_resp(client);
        return;
    }

    if (client->dns_query != NULL) {
        nb_dns_cancel(*(void **)((uint8_t *)client->thread + 0x13870),
                     client->dns_query);
        client->dns_query = NULL;
    }

    host = client->http_ctx.host.data;
    host_len = client->http_ctx.host.len;
    if (host == NULL || host_len == 0) {
        nb_client_log_error(client, N_PROXY_GENERIC_HTTP_FAILED,
                           "http save target host failed");
        http_cmd_resp(client);
        return;
    }

    if (client->forward == NULL || client->forward->host.len == 0) {
        struct sockaddr_storage direct_addr;
        struct sockaddr_in *v4 = (struct sockaddr_in *)&direct_addr;
        char host_buf[256];
        if (host_len < sizeof(host_buf)) {
            memcpy(host_buf, host, host_len);
            host_buf[host_len] = '\0';
            memset(&direct_addr, 0, sizeof(direct_addr));
            v4->sin_family = AF_INET;
            if (inet_pton(AF_INET, host_buf, &v4->sin_addr) == 1) {
                http_on_dns_resp(client->thread,
                                 (void *)(uintptr_t)client->session,
                                 0, &direct_addr);
                return;
            }
            {
                struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&direct_addr;

                memset(&direct_addr, 0, sizeof(direct_addr));
                v6->sin6_family = AF_INET6;
                v6->sin6_port = htons(client->acl_match.target_port);
                if (inet_pton(AF_INET6, host_buf, &v6->sin6_addr) == 1) {
                    http_on_dns_resp(client->thread,
                                     (void *)(uintptr_t)client->session,
                                     0, &direct_addr);
                    return;
                }
            }
        }
    }

    /*
     * Direct-list membership bypasses configured upstream forwarding.  This is
     * the path used by the current YouTube deployment: proxy_host=direct.
     */
    if (nb_target_match_in_cache(
            (nb_target_ruleset_t *)((uint8_t *)client->thread + 0x3380),
            &client->acl_match)) {
        nb_client_log_debug(client, 0, "is in direct do not forward");
        if (client->is_auth_forward && client->forward != NULL) {
            nb_forward_member_free(client->forward);
        }
        client->forward = NULL;
    }

    if (client->forward != NULL && client->forward->host.len != 0) {
        struct sockaddr_storage direct_addr;
        struct sockaddr_in *v4 = (struct sockaddr_in *)&direct_addr;
        char host_buf[256];
        if (client->forward->host.len < sizeof(host_buf)) {
            memcpy(host_buf, client->forward->host.data,
                   client->forward->host.len);
            host_buf[client->forward->host.len] = '\0';
            memset(&direct_addr, 0, sizeof(direct_addr));
            v4->sin_family = AF_INET;
            if (inet_pton(AF_INET, host_buf, &v4->sin_addr) == 1) {
                http_on_dns_resp(client->thread,
                                 (void *)(uintptr_t)client->session,
                                 0, &direct_addr);
                return;
            }
        }
        client->dns_query = nb_dns_query(
            *(void **)((uint8_t *)client->thread + 0x13870),
            (const char *)client->forward->host.data,
            client->forward->host.len,
            (void *)(uintptr_t)client->session,
            (void *)http_on_dns_resp, false);
    } else {
        client->dns_query = nb_dns_query(
            *(void **)((uint8_t *)client->thread + 0x13870),
            (const char *)host, host_len,
            (void *)(uintptr_t)client->session,
            (void *)http_on_dns_resp, false);
    }
    if (client->dns_query == NULL) {
        nb_client_log_error(client, 615, "http domain query failed");
        http_cmd_resp(client);
    }
}

void http_on_dns_resp(work_thread_t *thread, void *original, int status,
                      struct sockaddr_storage *addr)
{
    nb_client_t *client;
    dict *session_to_clients;
    in_port_t port;

    session_to_clients = *(dict **)((uint8_t *)thread + 0x13868);
    client = dictFetchValue(session_to_clients, original);
    if (client == NULL) {
        return;
    }
    client->dns_query = NULL;

    if (status != 0) {
        nb_client_log_error(client, (uint32_t)status,
                            "http domain query failed");
        http_cmd_resp(client);
        return;
    }

    if (client->forward != NULL && client->forward->host.len != 0) {
        port = client->forward->port;
    } else {
        port = client->acl_match.target_port;
    }

    if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
        struct sockaddr_in6 *dst6 =
            (struct sockaddr_in6 *)&client->dst_addr_ipv6;

        client->is_ipv6 = true;
        dst6->sin6_family = AF_INET6;
        dst6->sin6_port = htons(port);
        dst6->sin6_addr = addr6->sin6_addr;
    } else {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;

        client->dst_addr.sin_family = AF_INET;
        client->dst_addr.sin_port = htons(port);
        client->dst_addr.sin_addr = addr4->sin_addr;
    }

    nproxy_cancel_connect_timeout(client);

    if (client->forward != NULL && client->forward->proto == 3) {
        if (client->acl_match.target_host.data != NULL &&
            client->acl_match.target_host.data[0] == '[') {
            nb_client_log_error(client, 636,
                                "http request host type not supported");
            http_cmd_resp(client);
            return;
        }
        if (!nb_jaguar_forward_do_conn_req(
                client, (void *)http_conn_agent_resp)) {
            return;
        }
        nproxy_http_register_conn_timer(client);
        return;
    }

    http_do_conn_dst(client);
}

void http_s5_on_connect_forward(work_thread_t *thread,
                                event_data_t *ev_data, uint32_t events)
{
    nb_client_t *client = ev_data->client;
    nb_forward_t *forward = client->forward;
    ssize_t sent;

    (void)events;
    if (!buf_alloc(&client->down.buf, N_PROXY_IO_BUFFER)) {
        nb_client_log_error(client, 600, "http to s5 alloc buf failed");
        http_cmd_resp(client);
        return;
    }

    client->needrecv = 2;
    if (!ev_add_event(thread_epoll_fd(thread),
                      &client->tcp_dst_ev_data, 1,
                      http_s5_on_method_resp)) {
        nb_client_log_error(client, 602, "http to s5 add event failed");
        http_cmd_resp(client);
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
                            "http to s5 send method request failed");
        http_cmd_resp(client);
        return;
    }
    nb_client_log_debug(client, 0,
                        "http to s5 send method request succeed");
}

void http_s5_on_method_resp(work_thread_t *thread, event_data_t *ev_data,
                            uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    size_t available;
    uint8_t method;

    (void)thread;
    (void)events;
    if (!s5_recv(buf, ev_data, client->needrecv)) {
        nb_client_log_error(client, 616,
                            "http to s5 recv method resp failed");
        http_cmd_resp(client);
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
        http_s5_send_connect(ev_data);
        return;
    }
    if (method == 2) {
        if (!client->forward->has_username) {
            nb_client_log_error(client, 625,
                                "http to s5 need name but not had");
            http_cmd_resp(client);
            return;
        }
        client->needrecv = 2;
        ev_data->handler = http_s5_on_auth_resp;
        {
            ssize_t sent = send(ev_data->fd,
                                client->forward->s5_auth.data,
                                client->forward->s5_auth.len, 0);
            if (sent > 0) {
                nb_client_log_debug(
                    client, 0, "http to s5 send auth request succeed");
                return;
            }
            if (errno == EAGAIN) {
                return;
            }
        }
        nb_client_log_error(client, 614,
                            "http to s5 send auth request failed");
        http_cmd_resp(client);
        return;
    }

    nb_client_log_error(client, 625,
                        "http to s5 no acceptable methods");
    http_cmd_resp(client);
}

void http_s5_on_auth_resp(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    size_t available;

    (void)thread;
    (void)events;
    if (!s5_recv(buf, ev_data, client->needrecv)) {
        nb_client_log_error(client, 616,
                            "http to s5 recv auth resp failed");
        http_cmd_resp(client);
        return;
    }
    available = (size_t)(buf->last - buf->start);
    if (available <= 1) {
        client->needrecv = (uint16_t)(2 - available);
        return;
    }
    buf->last = buf->start;
    if (buf->start[1] != 0) {
        nb_client_log_error(client, 626, "http to s5 auth failed");
        http_cmd_resp(client);
        return;
    }
    http_s5_send_connect(ev_data);
}

void http_s5_send_connect(event_data_t *ev_data)
{
    nb_client_t *client = ev_data->client;
    uint8_t tx[262] = {0};
    in_addr_t addr;
    in_port_t port;
    size_t total;
    ssize_t sent;

    tx[0] = N_PROXY_S5_VERSION;
    tx[1] = 1;
    tx[2] = 0;
    nb_client_log_debug(client, 0, "http s5 send connect");

    addr = nproxy_is_ip_addr((const char *)client->acl_match.target_host.data,
                             client->acl_match.target_host.len);
    if (addr != 0) {
        tx[3] = 1;
        memcpy(tx + 4, &addr, sizeof(addr));
        port = htons(client->acl_match.target_port);
        memcpy(tx + 8, &port, sizeof(port));
        total = 10;
    } else {
        size_t host_len = client->acl_match.target_host.len;

        if (host_len > 253) {
            nb_client_log_error(client, 614,
                                "http to s5 request host is too long");
            http_cmd_resp(client);
            return;
        }
        tx[3] = 3;
        tx[4] = (uint8_t)host_len;
        memcpy(tx + 5, client->acl_match.target_host.data, host_len);
        port = htons(client->acl_match.target_port);
        memcpy(tx + 5 + host_len, &port, sizeof(port));
        total = 7 + host_len;
    }

    client->needrecv = 4;
    ev_data->handler = http_s5_on_connect_resp;
    sent = send(ev_data->fd, tx, total, 0);
    if (sent > 0) {
        nb_client_log_debug(client, 0,
                            "http to s5 send connect request succeed");
        return;
    }
    if (errno == EAGAIN) {
        return;
    }
    nb_client_log_error(client, 614,
                        "http to s5 send connect request failed");
    http_cmd_resp(client);
}

void http_s5_on_connect_resp(work_thread_t *thread, event_data_t *ev_data,
                             uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    size_t available;
    size_t total;
    uint8_t rep;
    uint8_t atyp;

    if (!s5_recv(buf, ev_data, client->needrecv)) {
        nb_client_log_error(client, 616,
                            "http to s5 recv connect failed");
        http_cmd_resp(client);
        return;
    }
    available = (size_t)(buf->last - buf->start);
    if (available <= 3) {
        client->needrecv = (uint16_t)(4 - available);
        return;
    }

    atyp = buf->start[3];
    if (atyp == 1) {
        total = 10;
    } else if (atyp == 4) {
        total = 22;
    } else if (atyp == 3) {
        total = 7 + buf->start[4];
    } else {
        nb_client_log_error(client, 616,
                            "http to s5 connect resp unknown atyp");
        http_cmd_resp(client);
        return;
    }
    if (available < total) {
        client->needrecv = (uint16_t)(total - available);
        return;
    }
    buf->last = buf->start;

    rep = buf->start[1];
    if (rep != 0) {
        if (*(const uint8_t *)((const uint8_t *)thread + 0x372d) == 1 &&
            client->retry == 0) {
            nproxy_s5_cancel_conn_timer(client);
            if (client->tcp_dst_ev_data.fd != 0) {
                if (!ev_del_event(thread_epoll_fd(thread),
                                  &client->tcp_dst_ev_data)) {
                    nb_client_log_error(
                        client, 602,
                        "http to s5 connect resp retry del event failed");
                    http_cmd_resp(client);
                    return;
                }
                close(client->tcp_dst_ev_data.fd);
                client->tcp_dst_ev_data.fd = 0;
            }
            client->down.buf.pos = client->down.buf.start;
            client->down.buf.last = client->down.buf.start;
            http_do_conn_dst(client);
            client->retry = 1;
            return;
        }
        {
            char message[1024];

            snprintf(message, sizeof(message),
                     "http to s5 connect resp failed code [%u]", rep);
            nb_client_log_error(client, 627, message);
            http_cmd_resp(client);
        }
        return;
    }

    nb_client_log_debug(client, 0,
                        "http to s5 connect resp succeed");
    http_on_connect_dst(thread, ev_data, events);
}

void http_http_on_connect_forward(work_thread_t *thread,
                                  event_data_t *ev_data, uint32_t events)
{
    nb_client_t *client = ev_data->client;
    nb_forward_t *forward = client->forward;
    uint8_t tx[N_PROXY_IO_BUFFER] = {0};
    int maxlen = (int)N_PROXY_IO_BUFFER - 2;
    int txlen;
    ssize_t sent;

    (void)events;
    if (!buf_alloc(&client->down.buf, N_PROXY_IO_BUFFER)) {
        nb_client_log_error(client, 600, "http to http alloc buf failed");
        http_cmd_resp(client);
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
                            "http to http fill connect request too long");
        http_cmd_resp(client);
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
                            "http to http send connect request failed");
        http_cmd_resp(client);
        return;
    }
    nb_client_log_debug(client, 0,
                        "http to http send connect request succeed");
    if (!ev_add_event(thread_epoll_fd(thread), &client->tcp_dst_ev_data, 1,
                      http_http_on_resp)) {
        nb_client_log_error(client, 602, "http to http add event failed");
        http_cmd_resp(client);
    }
}

void http_http_on_resp(work_thread_t *thread, event_data_t *ev_data,
                       uint32_t events)
{
    nb_client_t *client = ev_data->client;
    buf_t *buf = &client->down.buf;
    int64_t rc;

    for (;;) {
        if (buf->last >= buf->end) {
            nb_client_log_error(client, 628,
                                "http to http recv data too long");
            http_cmd_resp(client);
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
                if (buf->last > buf->start) {
                    break;
                }
                nb_client_log_error(client, 616,
                                    "http to http recv failed");
                http_cmd_resp(client);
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
                            "http to http http parse failed");
        http_cmd_resp(client);
        return;
    }

    if ((uint32_t)client->http_resp_ctx.status.code == 200) {
        nb_client_log_debug(client, 0,
                            "http to http connect reply succeed");
        http_on_connect_dst(thread, ev_data, events);
        return;
    }

    if (*(const uint8_t *)((const uint8_t *)thread + 0x372d) == 1 &&
        client->retry == 0) {
        nproxy_s5_cancel_conn_timer(client);
        if (client->tcp_dst_ev_data.fd != 0) {
            if (!ev_del_event(thread_epoll_fd(thread),
                              &client->tcp_dst_ev_data)) {
                nb_client_log_error(
                    client, 602,
                    "http to http connect resp retry del event failed");
                http_cmd_resp(client);
                return;
            }
            close(client->tcp_dst_ev_data.fd);
            client->tcp_dst_ev_data.fd = 0;
        }
        client->down.buf.pos = client->down.buf.start;
        client->down.buf.last = client->down.buf.start;
        http_ctx_reset(&client->http_resp_ctx);
        http_do_conn_dst(client);
        client->retry = 1;
        return;
    }

    {
        char message[1024];

        snprintf(message, sizeof(message),
                 "http to http connect resp failed code [%u]",
                 (uint32_t)client->http_resp_ctx.status.code);
        nb_client_log_error(client, 629, message);
        http_cmd_resp(client);
    }
}

void http_domain_in_ads(work_thread_t *thread, void *original, int status,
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
        nb_client_log_error(client, (uint32_t)status,
                            "http ads domain query failed");
        http_cmd_resp(client);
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
            nb_client_log_error(client, 600,
                                "http ads target save is error");
            http_cmd_resp(client);
            return;
        }
        ads.len = (size_t)target_host_len;
        ads.data = (uint8_t *)target_host;
        if (!ngx_str_update(&client->acl_match.target_host, &ads)) {
            nb_client_log_error(client, 600,
                                "http ads target save is error");
            http_cmd_resp(client);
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
        (nb_dns_callback)http_on_dns_resp, false);
}

void http_on_connect_dst_timeout(void *ctx, nb_timer_event_t *event,
                                 uint64_t now_time)
{
    nb_client_t *client = ctx;
    nb_forward_t *forward = client->forward;

    (void)event;
    (void)now_time;
    if (forward != NULL && forward->host.len != 0) {
        if (forward->proto == 3) {
            if (!client->is_ctrl_ready) {
                nb_client_log_error(client, 647,
                                    "http forward jaguar ctrl timeout");
            } else {
                nb_client_log_error(client, 631,
                                    "http forward jaguar agent timeout");
            }
        } else {
            nb_client_log_error(client, 630, "http forward timeout");
        }
    } else {
        nb_client_log_error(client, 635, "http connect timeout");
    }
    http_cmd_resp(client);
}

void http_forward_tls_ready(work_thread_t *thread, event_data_t *ev_data,
                            uint32_t events)
{
    nb_client_t *client = ev_data->client;

    if (client->forward == NULL) {
        http_cmd_resp(client);
        return;
    }
    if (!nb_tls_is_wrapped(client) &&
        !nb_tls_wrap(client, ev_data,
                     (const char *)client->forward->host.data)) {
        nb_client_log_error(client, 614, "http tls upstream wrap failed");
        http_cmd_resp(client);
        return;
    }
    if (nproxy_forward_uses_http(client->forward)) {
        http_http_on_connect_forward(thread, ev_data, events);
    } else {
        http_s5_on_connect_forward(thread, ev_data, events);
    }
}

void http_do_conn_dst(nb_client_t *client)
{
    int fd;
    int family = client->is_ipv6 ? AF_INET6 : AF_INET;
    int ret;
    event_handler handler = (event_handler)http_on_connect_dst;

    if (nb_http_upstream_pool_enabled() && client->forward == NULL &&
        !client->is_ipv6 && client->egress_if_name.len == 0 &&
        client->virtual_ip == 0) {
        int pooled = nb_http_upstream_pool_take(
            client->dst_addr.sin_addr.s_addr,
            ntohs(client->dst_addr.sin_port));
        if (pooled >= 0) {
            client->tcp_dst_ev_data.fd = pooled;
            if (client->http_ctx.method != 0x10000U) {
                nb_http_upstream_pool_attach(
                    client, client->dst_addr.sin_addr.s_addr,
                    ntohs(client->dst_addr.sin_port));
            }
            http_on_connect_dst(client->thread, &client->tcp_dst_ev_data, 4);
            return;
        }
    }

    fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0) {
        nb_client_log_error(client, 608, "http create tcp socket failed");
        http_cmd_resp(client);
        return;
    }
    if (!set_nonblocking_cloexec(fd)) {
        nb_client_log_error(client, 609, "http set socket flags failed");
        close(fd);
        http_cmd_resp(client);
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
                nb_client_log_error(client, 610, "http bind virtual ip failed");
                close(fd);
                http_cmd_resp(client);
                return;
            }
        }
    } else if (ipv6_is_set(&client->egress_ipv6_addr)) {
        struct sockaddr_in6 source = {0};

        source.sin6_family = AF_INET6;
        source.sin6_addr = client->egress_ipv6_addr;
        if (bind(fd, (struct sockaddr *)&source, sizeof(source)) < 0) {
            nb_client_log_error(client, 610, "http bind ipv6 failed");
            close(fd);
            http_cmd_resp(client);
            return;
        }
    }

    if (client->egress_if_name.len != 0) {
        /* Runtime helper in the binary: set_socket_bindtodevice(). */
        if (!nproxy_bind_to_device(fd, &client->egress_if_name)) {
            nb_client_log_error(client, 611, "http bind to device failed");
            close(fd);
            http_cmd_resp(client);
            return;
        }
    }

    if (client->is_ipv6) {
        ret = connect(fd, (struct sockaddr *)&client->dst_addr_ipv6,
                      sizeof(struct sockaddr_in6));
    } else {
        ret = connect(fd, (struct sockaddr *)&client->dst_addr,
                      sizeof(struct sockaddr_in));
    }
    if (ret < 0 && errno != EINPROGRESS) {
        nb_client_log_error(client, 612, "http connect to tcp dst failed");
        close(fd);
        http_cmd_resp(client);
        return;
    }

    client->tcp_dst_ev_data.fd = fd;
    client->tcp_dst_ev_data.reg_events = 0;
    if (nb_http_upstream_pool_enabled() &&
        client->http_ctx.method != 0x10000U) {
        nb_http_upstream_pool_attach(client, client->dst_addr.sin_addr.s_addr,
                                     ntohs(client->dst_addr.sin_port));
    }

    /*
     * The handler is selected by the configured chain:
     *   HTTP forwarding -> http_http_on_connect_forward
     *   SOCKS5 forwarding -> http_s5_on_connect_forward
     *   direct -> http_on_connect_dst
     */
    if (client->forward != NULL && nproxy_forward_uses_http(client->forward)) {
        handler = (event_handler)http_http_on_connect_forward;
    } else if (client->forward != NULL &&
               nproxy_forward_uses_socks5(client->forward)) {
        handler = (event_handler)http_s5_on_connect_forward;
    }
    if (client->forward != NULL &&
        client->forward->proto == NPROXY_FORWARD_PROTO_TLS) {
        handler = (event_handler)http_forward_tls_ready;
    }

    if (!ev_add_event(thread_epoll_fd(client->thread),
                      &client->tcp_dst_ev_data, 4, handler)) {
        nb_client_log_error(client, 602, "http add tcp dst connect event failed");
        close(fd);
        client->tcp_dst_ev_data.fd = 0;
        http_cmd_resp(client);
        return;
    }

    nproxy_register_connect_timeout(client);
}

void http_on_connect_dst(work_thread_t *thread, event_data_t *ev_data,
                         uint32_t events)
{
    nb_client_t *client = ev_data->client;
    http_ctx_t *ctx = &client->http_ctx;

    (void)events;
    nb_client_log_debug(client, 0, "http connected to dst");
    nproxy_cancel_connect_timeout(client);

    {
        int so_error = 0;
        socklen_t so_len = sizeof(so_error);
        if (getsockopt(ev_data->fd, SOL_SOCKET, SO_ERROR, &so_error,
                       &so_len) == 0 &&
            so_error != 0) {
            nb_client_log_error(client, 612,
                                "http connect to tcp dst failed");
            http_cmd_resp(client);
            return;
        }
    }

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
    if (client->down.mss == 0) {
        client->down.mss = 1460;
    }
    client->down.mss = 65536;
    client->down.bucket = client->bucket_down;
    client->down.global_bucket =
        *(token_bucket_t **)((uint8_t *)client->server + 0x100298);

    if (!buf_alloc(&client->down.buf, client->down.mss)) {
        nb_client_log_error(client, 600, "http down buf alloc fail");
        http_cmd_resp(client);
        return;
    }
    client->down.buf.last = client->down.buf.start + client->down.mss;
    client->tun_ready = true;

    nproxy_access_log_connected(client);
    nproxy_count_log_connected(client);
    nproxy_register_relay_timers(client);

    if (ctx->method == HTTP_CONNECT_METHOD) {
        char response[256];
        int len = snprintf(response, sizeof(response),
                           "HTTP/%u.%u 200 Connection established\r\n\r\n",
                           ctx->http_major, ctx->http_minor);

        if (len <= 0 ||
            !nproxy_send_all(client->connect_ev_data.fd, response,
                             (size_t)len)) {
            http_cmd_resp(client);
            return;
        }
    } else {
        /*
         * For ordinary proxy requests, the parsed request header is forwarded
         * to the destination.  Upstream bytes are charged to bucket_up and the
         * destination response is charged to bucket_down.
         */
        if (!nproxy_write_request_headers(client)) {
            nb_client_log_error(client, 617, "http writev header seg fail");
            http_cmd_resp(client);
            return;
        }
    }

    if (!ev_add_event(thread_epoll_fd(thread), &client->connect_ev_data, 1,
                      nproxy_http_on_recv_client)) {
        nb_client_log_error(client, 602, "http add dst event fail");
        http_cmd_resp(client);
        return;
    }
    if (!ev_add_event(thread_epoll_fd(thread), &client->tcp_dst_ev_data, 1,
                      nproxy_http_on_recv_dst)) {
        nb_client_log_error(client, 602, "http add dst event fail");
        http_cmd_resp(client);
        return;
    }

    if (ctx->method == HTTP_CONNECT_METHOD &&
        client->up.buf.pos < client->up.buf.last) {
        size_t pending = (size_t)(client->up.buf.last - client->up.buf.pos);
        if (send(client->tcp_dst_ev_data.fd, client->up.buf.pos, pending, 0) <
            (ssize_t)pending) {
            http_cmd_resp(client);
            return;
        }
    }

    client->up.buf.pos = client->up.buf.start;
    client->up.buf.last = client->up.buf.start;
    client->down.buf.pos = client->down.buf.start;
    client->down.buf.last = client->down.buf.start;
}
