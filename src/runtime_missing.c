#include "n_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef NGX_OK
#define NGX_OK 0
#endif
#ifndef NGX_AGAIN
#define NGX_AGAIN (-2)
#endif
#ifndef NGX_ERROR
#define NGX_ERROR (-1)
#endif
#ifndef N_PROXY_SERVER_MAIN_THREAD_OFFSET
#define N_PROXY_SERVER_MAIN_THREAD_OFFSET 0x100240U
#endif
#ifndef SO_REUSEADDR
#define SO_REUSEADDR 2
#endif
#ifndef SO_REUSEPORT
#define SO_REUSEPORT 15
#endif
#ifndef TCP_NODELAY
#define TCP_NODELAY 1
#endif
int epoll_create1(int flags);
int listen(int fd, int backlog);

void nb_forward_member_free(nb_forward_t *forward)
{
    if (forward == NULL) {
        return;
    }
    nproxy_free(forward->username.data);
    nproxy_free(forward->password.data);
    nproxy_free(forward->host.data);
    nproxy_free(forward->base64_auth.data);
    nproxy_free(forward->s5_auth.data);
    forward->username.data = NULL;
    forward->password.data = NULL;
    forward->host.data = NULL;
    forward->base64_auth.data = NULL;
    forward->s5_auth.data = NULL;
}

bool is_internal_ip(in_addr_t addr)
{
    uint32_t host = ntohl(addr);

    return (host >> 24) == 10 ||
           (host >> 24) == 127 ||
           (host >> 24) == 0 ||
           (host >> 16) == 0xa9feU ||
           (host >> 20) == 0xac1U ||
           (host >> 16) == 0xc0a8U ||
           (host >> 22) == 0x191U;
}

static const char base64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static bool base64_encode(const uint8_t *src, size_t len, nb_str_t *dst)
{
    size_t out_len = ((len + 2U) / 3U) * 4U;
    uint8_t *out;
    size_t i;
    size_t j = 0;

    out = nproxy_calloc(1, out_len + 1U);
    if (out == NULL) {
        return false;
    }
    for (i = 0; i < len; i += 3U) {
        uint32_t v = (uint32_t)src[i] << 16;
        bool b1 = i + 1U < len;
        bool b2 = i + 2U < len;
        if (b1) {
            v |= (uint32_t)src[i + 1U] << 8;
        }
        if (b2) {
            v |= src[i + 2U];
        }
        out[j++] = (uint8_t)base64_table[(v >> 18) & 0x3fU];
        out[j++] = (uint8_t)base64_table[(v >> 12) & 0x3fU];
        out[j++] = b1 ? (uint8_t)base64_table[(v >> 6) & 0x3fU] : '=';
        out[j++] = b2 ? (uint8_t)base64_table[v & 0x3fU] : '=';
    }
    dst->data = out;
    dst->len = out_len;
    return true;
}

static int base64_value(uint8_t c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

int64_t ngx_decode_base64(nb_str_t *dst, nb_str_t *src)
{
    uint8_t *out;
    size_t i;
    size_t j = 0;

    if (dst == NULL || src == NULL || src->len % 4U != 0) {
        return -1;
    }
    out = nproxy_calloc(1, src->len / 4U * 3U + 1U);
    if (out == NULL) {
        return -1;
    }
    for (i = 0; i < src->len; i += 4U) {
        int a = base64_value(src->data[i]);
        int b = base64_value(src->data[i + 1U]);
        int c = src->data[i + 2U] == '=' ? 0 : base64_value(src->data[i + 2U]);
        int d = src->data[i + 3U] == '=' ? 0 : base64_value(src->data[i + 3U]);
        uint32_t v;
        if (a < 0 || b < 0 || c < 0 || d < 0) {
            nproxy_free(out);
            return -1;
        }
        v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) |
            (uint32_t)d;
        out[j++] = (uint8_t)(v >> 16);
        if (src->data[i + 2U] != '=') {
            out[j++] = (uint8_t)(v >> 8);
        }
        if (src->data[i + 3U] != '=') {
            out[j++] = (uint8_t)v;
        }
    }
    dst->data = out;
    dst->len = j;
    return 0;
}

bool s5_create_s5_auth(const nb_str_t *user, const nb_str_t *pwd,
                       nb_str_t *s5_auth)
{
    size_t len;
    uint8_t *data;

    if (user == NULL || pwd == NULL || s5_auth == NULL ||
        user->len > 255 || pwd->len > 255) {
        return false;
    }
    len = 3U + user->len + pwd->len;
    data = nproxy_calloc(1, len);
    if (data == NULL) {
        return false;
    }
    data[0] = 1;
    data[1] = (uint8_t)user->len;
    memcpy(data + 2, user->data, user->len);
    data[2 + user->len] = (uint8_t)pwd->len;
    memcpy(data + 3 + user->len, pwd->data, pwd->len);
    s5_auth->data = data;
    s5_auth->len = len;
    return true;
}

bool http_create_base64_auth(const nb_str_t *user, const nb_str_t *pwd,
                             nb_str_t *base64_auth)
{
    uint8_t *plain;
    bool ok;

    if (user == NULL || pwd == NULL || base64_auth == NULL) {
        return false;
    }
    plain = nproxy_calloc(1, user->len + pwd->len + 1U);
    if (plain == NULL) {
        return false;
    }
    memcpy(plain, user->data, user->len);
    plain[user->len] = ':';
    memcpy(plain + user->len + 1U, pwd->data, pwd->len);
    ok = base64_encode(plain, user->len + pwd->len + 1U, base64_auth);
    nproxy_free(plain);
    return ok;
}

void http_ctx_reset(http_ctx_t *ctx)
{
    if (ctx != NULL) {
        memset(ctx, 0, sizeof(*ctx));
    }
}

bool http_ctx_adj_buf(http_ctx_t *ctx, buf_t *buf, size_t size)
{
    uint8_t *data;
    size_t used;
    size_t pos_off;

    (void)ctx;
    if (buf == NULL || size == 0) {
        return false;
    }
    if (size <= (size_t)(buf->end - buf->start)) {
        return true;
    }
    used = (size_t)(buf->last - buf->start);
    pos_off = (size_t)(buf->pos - buf->start);
    data = nproxy_calloc(1, size);
    if (data == NULL) {
        return false;
    }
    if (used != 0) {
        memcpy(data, buf->start, used);
    }
    nproxy_free(buf->start);
    buf->start = data;
    buf->end = data + size;
    buf->pos = data + pos_off;
    buf->last = data + used;
    return true;
}

static int http_find_crlf(const uint8_t *start, const uint8_t *end,
                          const uint8_t **line_end)
{
    const uint8_t *p;

    for (p = start; p + 1 < end; ++p) {
        if (p[0] == '\r' && p[1] == '\n') {
            *line_end = p;
            return 0;
        }
    }
    return -1;
}

int64_t ngx_http_parse_request_line_buf(http_ctx_t *ctx, buf_t *buf)
{
    uint8_t *line_end;
    uint8_t *space1;
    uint8_t *space2;
    size_t i;

    if (ctx == NULL || buf == NULL) {
        return NGX_ERROR;
    }
    if (http_find_crlf(buf->pos, buf->last, (const uint8_t **)&line_end) != 0) {
        return NGX_AGAIN;
    }
    space1 = memchr(buf->pos, ' ', (size_t)(line_end - buf->pos));
    space2 = space1 != NULL
                 ? memchr(space1 + 1, ' ', (size_t)(line_end - space1 - 1))
                 : NULL;
    if (space1 == NULL || space2 == NULL) {
        return NGX_ERROR;
    }
    ctx->method = (uintptr_t)buf->pos;
    ctx->method_end = space1;
    if ((size_t)(space1 - buf->pos) == 7 &&
        memcmp(buf->pos, "CONNECT", 7) == 0) {
        ctx->method = 0x10000U;
    } else {
        ctx->method = 0;
    }
    ctx->uri_start = space1 + 1;
    ctx->uri_end = space2;
    ctx->http_version = (uintptr_t)(space2 + 1);
    if (line_end - space2 > 5 && space2[1] == 'H' && space2[2] == 'T' &&
        space2[3] == 'T' && space2[4] == 'P' && space2[5] == '/') {
        ctx->http_major = (uint16_t)(space2[6] - '0');
        ctx->http_minor = (uint16_t)(space2[8] - '0');
    } else {
        ctx->http_major = 1;
        ctx->http_minor = 1;
    }
    {
        uint8_t *p = ctx->uri_start;
        uint8_t *host_start;
        uint8_t *host_end;
        bool connect = (size_t)(ctx->method_end - buf->pos) == 7 &&
                       memcmp(buf->pos, "CONNECT", 7) == 0;

        if (!connect && ctx->uri_end - p > 7 &&
            memcmp(p, "http://", 7) == 0) {
            p += 7;
        }
        host_start = p;
        host_end = p;
        while (host_end < ctx->uri_end && *host_end != ':' &&
               *host_end != '/') {
            ++host_end;
        }
        if (host_end > host_start) {
            ctx->host.data = host_start;
            ctx->host.len = (size_t)(host_end - host_start);
        }
        if (host_end < ctx->uri_end && *host_end == ':') {
            uint32_t port = 0;
            uint8_t *q = host_end + 1;
            while (q < ctx->uri_end && *q >= '0' && *q <= '9') {
                port = port * 10U + (uint32_t)(*q - '0');
                ++q;
            }
            ctx->port = (uint16_t)port;
        }
        if (ctx->port == 0) {
            ctx->port = connect ? 443 : 80;
        }
    }
    for (i = (size_t)(ctx->uri_start - buf->pos);
         i < (size_t)(ctx->uri_end - buf->pos); ++i) {
        if (buf->pos[i] == ':') {
            break;
        }
    }
    buf->pos = line_end + 2;
    ctx->request_start = buf->start;
    ctx->request_end = buf->pos;
    return NGX_OK;
}

int64_t ngx_http_parse_header_line_buf(http_ctx_t *ctx, buf_t *buf,
                                       int allow_underscores)
{
    uint8_t *line_end;
    uint8_t *colon;

    (void)allow_underscores;
    if (ctx == NULL || buf == NULL || buf->pos >= buf->last) {
        return NGX_AGAIN;
    }
    if (buf->pos[0] == '\r' && buf->pos + 1 < buf->last &&
        buf->pos[1] == '\n') {
        buf->pos += 2;
        return 1;
    }
    if (http_find_crlf(buf->pos, buf->last, (const uint8_t **)&line_end) != 0) {
        return NGX_AGAIN;
    }
    colon = memchr(buf->pos, ':', (size_t)(line_end - buf->pos));
    if (colon == NULL) {
        return NGX_ERROR;
    }
    ctx->header_name_start = buf->pos;
    ctx->header_name_end = colon;
    ctx->header_start = colon + 1;
    while (ctx->header_start < line_end && *ctx->header_start == ' ') {
        ++ctx->header_start;
    }
    ctx->header_end = line_end;
    {
        size_t hlen = (size_t)(colon - buf->pos);
        size_t i;
        ctx->lowcase_index = hlen < sizeof(ctx->lowcase_header)
                                 ? hlen
                                 : 0;
        if (ctx->lowcase_index != 0) {
            for (i = 0; i < hlen; ++i) {
                uint8_t c = buf->pos[i];
                if (c >= 'A' && c <= 'Z') {
                    c = (uint8_t)(c + ('a' - 'A'));
                }
                ctx->lowcase_header[i] = c;
            }
        }
    }
    buf->pos = line_end + 2;
    return NGX_OK;
}

int64_t ngx_http_parse_status_line_buf(http_ctx_t *ctx, buf_t *buf)
{
    uint8_t *line_end;
    uint8_t *space1;
    uint8_t *space2;

    if (ctx == NULL || buf == NULL) {
        return NGX_ERROR;
    }
    if (http_find_crlf(buf->pos, buf->last, (const uint8_t **)&line_end) != 0) {
        return NGX_AGAIN;
    }
    space1 = memchr(buf->pos, ' ', (size_t)(line_end - buf->pos));
    space2 = space1 != NULL
                 ? memchr(space1 + 1, ' ', (size_t)(line_end - space1 - 1))
                 : NULL;
    if (space1 == NULL) {
        return NGX_ERROR;
    }
    if (line_end - buf->pos >= 9 && buf->pos[0] == 'H') {
        ctx->http_major = (uint16_t)(buf->pos[5] - '0');
        ctx->http_minor = (uint16_t)(buf->pos[7] - '0');
    }
    {
        uint8_t *p;
        uintptr_t code = 0;

        for (p = space1 + 1;
             p < (space2 != NULL ? space2 : line_end) &&
             *p >= '0' && *p <= '9';
             ++p) {
            code = code * 10U + (uintptr_t)(*p - '0');
        }
        ctx->status.code = code;
        ctx->status.count = 0;
    }
    ctx->status.start = space1 + 1;
    ctx->status.end = space2 != NULL ? space2 : line_end;
    buf->pos = line_end + 2;
    return NGX_OK;
}

bool http_skip_payload(http_ctx_t *ctx, uint8_t *begin, uint8_t *end,
                       uint8_t index)
{
    (void)ctx;
    (void)begin;
    (void)end;
    (void)index;
    return true;
}

void http_conn_agent_resp(void *original, int status)
{
    nb_client_t *client = original;

    if (client == NULL) {
        return;
    }
    if (status == 0) {
        http_on_connect_dst(client->thread, &client->tcp_dst_ev_data, 0);
        return;
    }
    nb_client_log_error(client, (uint32_t)status,
                        "http forward jaguar agent error");
    http_cmd_resp(client);
}

bool set_socket_default_opt(int fd)
{
    int one = 1;

    if (fd < 0) {
        return false;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return true;
}

bool nproxy_bind_to_device(int fd, const nb_str_t *name)
{
    return set_socket_bindtodevice(fd, name);
}

bool nproxy_forward_uses_http(nb_forward_t *forward)
{
    return forward != NULL &&
           (forward->proto == 1 ||
            forward->proto == NPROXY_FORWARD_PROTO_TLS);
}

bool nproxy_forward_uses_socks5(nb_forward_t *forward)
{
    return forward != NULL && forward->proto == 2;
}

bool nproxy_forward_forward_exists(nb_forward_t *forward)
{
    return forward != NULL && forward->host.len != 0 && forward->port != 0;
}

void nproxy_get_local_addr(int fd, in_addr_t *addr, in_port_t *port)
{
    (void)get_local_addr(fd, addr, port);
}

uint32_t nproxy_get_tcp_mss(int fd)
{
    return get_tcp_mss(fd);
}

void nproxy_http_on_recv_client(work_thread_t *thread, event_data_t *ev_data,
                                uint32_t events)
{
    on_tcp_relay(thread, ev_data, events);
}

void nproxy_http_on_recv_dst(work_thread_t *thread, event_data_t *ev_data,
                             uint32_t events)
{
    on_tcp_relay(thread, ev_data, events);
}

void nproxy_s5_on_recv_client(work_thread_t *thread, event_data_t *ev_data,
                              uint32_t events)
{
    on_tcp_relay(thread, ev_data, events);
}

void nproxy_s5_on_recv_dst(work_thread_t *thread, event_data_t *ev_data,
                           uint32_t events)
{
    on_tcp_relay(thread, ev_data, events);
}

void nproxy_http_register_conn_timer(nb_client_t *client)
{
    nproxy_register_header_timeout(client);
}

static void nproxy_arm_relay_timer(nb_client_t *client,
                                  nb_timer_event_t *event,
                                  nb_timer_callback callback,
                                  size_t wheel_offset)
{
    uint64_t now;

    if (client == NULL || client->thread == NULL) {
        return;
    }
    now = *(const uint64_t *)((const uint8_t *)client->thread + 0x3778);
    event->ctx = client;
    event->callback = callback;
    nb_timer_reg((nb_timer_t *)((uint8_t *)client->thread + wheel_offset),
                 event, now);
}

void nproxy_register_relay_timers(nb_client_t *client)
{
    if (client != NULL && client->thread != NULL) {
        client->last_reply_time =
            *(const uint64_t *)((const uint8_t *)client->thread + 0x3778);
    }
    nproxy_arm_relay_timer(client, (nb_timer_event_t *)&client->reply_timeout,
                           nb_client_reply_timeout, 0x138d8);
    nproxy_arm_relay_timer(client, (nb_timer_event_t *)&client->flow_timeout,
                           nb_client_flow_timeout, 0x138c0);
}

void nproxy_s5_register_relay_timers(nb_client_t *client)
{
    (void)client;
}

bool nproxy_send_all(int fd, const void *data, size_t len)
{
    const uint8_t *p = data;
    size_t off = 0;

    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, 0);

        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd;

            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            if (poll(&pfd, 1, 5000) <= 0) {
                return false;
            }
            continue;
        }
        return false;
    }
    return true;
}

bool nproxy_write_request_headers(nb_client_t *client)
{
    http_ctx_t *ctx;
    buf_t *buf;
    uint8_t *method_start;
    uint8_t *method_end;
    uint8_t *uri_start;
    uint8_t *uri_end;
    uint8_t *headers_start;
    uint8_t *headers_end;
    char line[4096];
    int line_len;

    if (client == NULL) {
        return false;
    }
    ctx = &client->http_ctx;
    buf = &client->up.buf;
    method_start = ctx->request_start != NULL ? ctx->request_start
                                              : (uint8_t *)(uintptr_t)ctx->method;
    method_end = ctx->method_end;
    uri_start = ctx->uri_start;
    uri_end = ctx->uri_end;
    headers_start = ctx->request_end;
    headers_end = buf->pos;
    if (method_start == NULL || method_end == NULL || uri_start == NULL ||
        uri_end == NULL || headers_start == NULL || headers_end == NULL ||
        method_end < method_start || uri_end < uri_start ||
        headers_end < headers_start) {
        return false;
    }
    if ((size_t)(uri_end - uri_start) > 7 &&
        memcmp(uri_start, "http://", 7) == 0) {
        uint8_t *p = uri_start + 7;
        while (p < uri_end && *p != '/') {
            ++p;
        }
        if (p == uri_end) {
            uri_start = (uint8_t *)"/";
            uri_end = uri_start + 1;
        } else {
            uri_start = p;
        }
    }
    line_len = snprintf(line, sizeof(line), "%.*s %.*s HTTP/%u.%u\r\n",
                        (int)(method_end - method_start), method_start,
                        (int)(uri_end - uri_start), uri_start,
                        ctx->http_major, ctx->http_minor);
    if (line_len <= 0 || (size_t)line_len >= sizeof(line)) {
        return false;
    }
    if (!nproxy_send_all(client->tcp_dst_ev_data.fd, line,
                         (size_t)line_len)) {
        return false;
    }
    {
        uint8_t *p = headers_start;

        while (p < headers_end) {
            uint8_t *eol = memchr(p, '\n', (size_t)(headers_end - p));
            size_t length = eol != NULL ? (size_t)(eol - p + 1)
                                        : (size_t)(headers_end - p);
            bool skip = false;
            static const char *const hop_headers[] = {
                "proxy-authorization:", "proxy-connection:"
            };
            size_t h;

            for (h = 0; h < sizeof(hop_headers) / sizeof(hop_headers[0]);
                 ++h) {
                size_t k;
                size_t name_len = strlen(hop_headers[h]);

                if (length < name_len) {
                    continue;
                }
                skip = true;
                for (k = 0; k < name_len; ++k) {
                    uint8_t a = p[k];
                    uint8_t b = (uint8_t)hop_headers[h][k];

                    if (a >= 'A' && a <= 'Z') {
                        a = (uint8_t)(a - 'A' + 'a');
                    }
                    if (a != b) {
                        skip = false;
                        break;
                    }
                }
                if (skip) {
                    break;
                }
            }
            if (!skip && !nproxy_send_all(client->tcp_dst_ev_data.fd,
                                          p, length)) {
                return false;
            }
            p += length;
        }
    }
    return true;
}

void nproxy_access_log_connected(nb_client_t *client)
{
    if (client != NULL) {
        nb_access_log_send_msg(client, 1, 0);
    }
}

void nproxy_count_log_connected(nb_client_t *client)
{
    if (client != NULL) {
        nb_count_log_send_msg(client);
    }
}

void nproxy_nat_cache_entry_inc(void)
{
}

void nproxy_nat_cache_entry_inc_udp(void)
{
}

bool nproxy_s5_ipv6_tcp_supported(nb_client_t *client)
{
    (void)client;
    return true;
}

#define NPROXY_QPS_PORT_MAX 128

static token_bucket_t qps_global_bucket;
static token_bucket_t qps_port_buckets[NPROXY_QPS_PORT_MAX];
static bool qps_port_enabled[NPROXY_QPS_PORT_MAX];
static bool qps_global_enabled;

bool qps_limit_config(void *qps_limit, uint64_t global_limit,
                      uint64_t port_limit)
{
    size_t i;

    (void)qps_limit;
    qps_global_enabled = global_limit != 0;
    if (qps_global_enabled) {
        token_bucket_init(&qps_global_bucket, global_limit, global_limit);
    }
    for (i = 0; i < NPROXY_QPS_PORT_MAX; ++i) {
        qps_port_enabled[i] = port_limit != 0;
        if (port_limit != 0) {
            token_bucket_init(&qps_port_buckets[i], port_limit, port_limit);
        }
    }
    return true;
}

bool qps_limit_take(void *qps_limit, uint32_t port_id)
{
    (void)qps_limit;
    if (qps_global_enabled &&
        !token_bucket_take_udp(&qps_global_bucket, 1)) {
        return false;
    }
    if (port_id < NPROXY_QPS_PORT_MAX && qps_port_enabled[port_id] &&
        !token_bucket_take_udp(&qps_port_buckets[port_id], 1)) {
        return false;
    }
    return true;
}

typedef struct {
    work_thread_t *thread;
} nb_thread_arg_t;

static void *nb_thread_main(void *opaque)
{
    nb_thread_arg_t *arg = opaque;
    work_thread_t *thread = arg->thread;
    void *result;

    nproxy_free(arg);
    result = (void *)(intptr_t)work_thread_do(thread);
    nb_http_upstream_pool_close_all();
    return result;
}

bool work_thread_start(nb_server_t *server, work_thread_t *thread)
{
    pthread_t *ptid;
    nb_thread_arg_t *arg;
    int epfd;
    uint32_t dst_timeout;
    uint32_t src_timeout;

    if (server == NULL || thread == NULL) {
        return false;
    }
    *(nb_server_t **)thread = server;
    epfd = epoll_create1(0);
    if (epfd < 0) {
        return false;
    }
    *(int *)((uint8_t *)thread + 0x18) = epfd;
    *(uint64_t *)((uint8_t *)thread + 0x3778) = 0;
    *(dict **)((uint8_t *)thread + 0x13868) = dictCreateInt();
    if (*(dict **)((uint8_t *)thread + 0x13868) == NULL) {
        close(epfd);
        return false;
    }
    {
        nb_dns_t *dns = nproxy_calloc(1, sizeof(*dns));
        if (dns == NULL || !nb_dns_create(dns, thread, 0)) {
            nproxy_free(dns);
            close(epfd);
            return false;
        }
        *(nb_dns_t **)((uint8_t *)thread + 0x13870) = dns;
    }
    {
        work_thread_t *main_thread =
            *(work_thread_t **)((uint8_t *)server +
                                N_PROXY_SERVER_MAIN_THREAD_OFFSET);
        if (!nb_ipc_init((nb_ipc_t *)((uint8_t *)thread + 0x3040),
                         main_thread, thread, thread_on_auth_ipc)) {
            close(epfd);
            return false;
        }
    }

    dst_timeout = *(const uint32_t *)((const uint8_t *)thread + 0x3734);
    src_timeout = *(const uint32_t *)((const uint8_t *)thread + 0x3730);
    ((nb_timer_t *)((uint8_t *)thread + 0x13878))->timeout = dst_timeout;
    ((nb_timer_t *)((uint8_t *)thread + 0x13890))->timeout = src_timeout;
    ((nb_timer_t *)((uint8_t *)thread + 0x138a8))->timeout = dst_timeout;
    ((nb_timer_t *)((uint8_t *)thread + 0x138c0))->timeout = 1000;
    ((nb_timer_t *)((uint8_t *)thread + 0x138d8))->timeout = 1000;
    ((nb_timer_t *)((uint8_t *)thread + 0x138f0))->timeout = 1000;
    ((nb_timer_t *)((uint8_t *)thread + 0x13908))->timeout = 1000;
    ((nb_timer_t *)((uint8_t *)thread + 0x13920))->timeout = 1000;
    ((nb_timer_t *)((uint8_t *)thread + 0x13938))->timeout = 1000;

    {
        nb_config_server_t *conf =
            (nb_config_server_t *)((uint8_t *)server + 8);
        static event_data_t listen_events[2048];
        static size_t listen_count;
        uint32_t i;

        if (conf != NULL && conf->ports != NULL) {
            for (i = 0; i < conf->port_num; ++i) {
                nb_config_port_t *port = &conf->ports[i];
                uint32_t port_value;
                uint32_t port_last;

                if (port->port_start == 0) {
                    continue;
                }
                port_last = port->port_end != 0 ? port->port_end
                                                : port->port_start;
                if (port_last < port->port_start) {
                    port_last = port->port_start;
                }
                for (port_value = port->port_start;
                     port_value <= port_last; ++port_value) {
                    struct sockaddr_in addr;
                    int fd;
                    int one = 1;

                    if (listen_count >= sizeof(listen_events) /
                                            sizeof(listen_events[0])) {
                        return false;
                    }
                    fd = socket(AF_INET, SOCK_STREAM, 0);
                    if (fd < 0) {
                        continue;
                    }
                    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one,
                                     sizeof(one));
                    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT,
                                     &one, sizeof(one));
                    (void)fcntl(fd, F_SETFL,
                                fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
                    memset(&addr, 0, sizeof(addr));
                    addr.sin_family = AF_INET;
                    addr.sin_addr.s_addr = port->addr;
                    addr.sin_port = htons((uint16_t)port_value);
                    if (bind(fd, (struct sockaddr *)&addr,
                             sizeof(addr)) != 0 ||
                        listen(fd, 4096) != 0) {
                        close(fd);
                        continue;
                    }
                    memset(&listen_events[listen_count], 0,
                           sizeof(listen_events[0]));
                    listen_events[listen_count].fd = fd;
                    listen_events[listen_count].other_index = port->port_id;
                    if (!ev_add_event(epfd,
                                      &listen_events[listen_count],
                                      EPOLLIN, on_client_connect)) {
                        close(fd);
                        continue;
                    }
                    ++listen_count;
                }
            }
        }
    }

    {
        work_thread_t *main_thread =
            *(work_thread_t **)((uint8_t *)server +
                                N_PROXY_SERVER_MAIN_THREAD_OFFSET);
        if (thread == main_thread) {
            (void)monitor_init(server);
            return true;
        }
    }
    ptid = nproxy_calloc(1, sizeof(*ptid));
    arg = nproxy_calloc(1, sizeof(*arg));
    if (ptid == NULL || arg == NULL) {
        nproxy_free(ptid);
        nproxy_free(arg);
        return false;
    }
    arg->thread = thread;
    if (pthread_create(ptid, NULL, nb_thread_main, arg) != 0) {
        nproxy_free(ptid);
        nproxy_free(arg);
        return false;
    }
    *(pthread_t **)((uint8_t *)thread + 8) = ptid;
    {
        uint32_t index =
            (uint32_t)(((uint8_t *)thread -
                        *(uint8_t **)((uint8_t *)server +
                                      N_PROXY_SERVER_THREADS_OFFSET)) /
                       N_PROXY_THREAD_SIZE);
        *(uint32_t *)((uint8_t *)thread + 0x10) = index;
#ifdef __linux__
        {
            nb_config_server_t *conf =
                (nb_config_server_t *)((uint8_t *)server + 8);
            if (conf->threads != NULL && index < conf->thread_num &&
                conf->threads[index].thread_core >= 0) {
                cpu_set_t set;
                CPU_ZERO(&set);
                CPU_SET((unsigned)conf->threads[index].thread_core, &set);
                (void)pthread_setaffinity_np(*ptid, sizeof(set), &set);
            }
        }
#endif
    }
    return true;
}

void nproxy_thread_join(void *thread)
{
    if (thread != NULL) {
        pthread_join(*(pthread_t *)thread, NULL);
    }
}

void work_thread_free(work_thread_t *thread)
{
    pthread_t *ptid;
    dict *clients;
    int epfd;

    if (thread == NULL) {
        return;
    }
    nb_ipc_close((nb_ipc_t *)((uint8_t *)thread + 0x3040));
    ptid = *(pthread_t **)((uint8_t *)thread + 8);
    if (ptid != NULL) {
        *(pthread_t **)((uint8_t *)thread + 8) = NULL;
        nproxy_free(ptid);
    }
    clients = *(dict **)((uint8_t *)thread + 0x13868);
    if (clients != NULL) {
        dictRelease(clients);
        *(dict **)((uint8_t *)thread + 0x13868) = NULL;
    }
    epfd = *(int *)((uint8_t *)thread + 0x18);
    if (epfd >= 0) {
        close(epfd);
        *(int *)((uint8_t *)thread + 0x18) = -1;
    }
}

void pf_run(int (*func)(work_thread_t *), void *param)
{
    pthread_t tid;
    void *arg = param;
    int (*fn)(work_thread_t *) = func;

    struct nb_run_arg {
        int (*fn)(work_thread_t *);
        work_thread_t *param;
    } *run;

    run = nproxy_calloc(1, sizeof(*run));
    if (run == NULL) {
        return;
    }
    run->fn = fn;
    run->param = (work_thread_t *)arg;
    {
        void *(*runner)(void *) = NULL;
        (void)runner;
    }
    /* Keep the server on the calling thread, matching the vendor's main loop. */
    (void)tid;
    (void)run->fn(run->param);
    nb_http_upstream_pool_close_all();
    nproxy_free(run);
}
