#include "n_proxy.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef INADDR_ANY
#define INADDR_ANY ((in_addr_t)0x00000000U)
#endif
#ifndef SO_REUSEADDR
#define SO_REUSEADDR 2
#endif
int listen(int fd, int backlog);

#define NB_JAGUAR_THREAD_OFFSET 0x37e8U
#define NB_JAGUAR_LINK_PORT_OFFSET 0x3800U
#define NB_JAGUAR_NOW_OFFSET 0x3778U
#define NB_JAGUAR_CTRL_TIMER_OFFSET 0x13878U
#define NB_JAGUAR_DATA_TIMER_OFFSET 0x13890U
#define NB_JAGUAR_REQ_TIMEOUT_OFFSET 0x3734U
#define NB_JAGUAR_RETRY_INTERVAL_OFFSET 0x3740U
#define NB_JAGUAR_SHOW_MSG_OFFSET 0x3763U
#define NB_JAGUAR_DATA_FREE_HEAD_OFFSET 0x3100U
#define NB_JAGUAR_DATA_FREE_TAIL_OFFSET 0x3108U
#define NB_JAGUAR_CLIENT_CACHE_OFFSET 0x13868U
#define NB_JAGUAR_EPOLL_OFFSET 0x18U

#define NB_JAGUAR_AGENT_MAGIC 0x7bacU
#define NB_JAGUAR_RESP_HEADER_LEN 11U
#define NB_JAGUAR_AGENT_FAILED 633U

static nb_jaguar_forward_t *jaguar_of(work_thread_t *thread)
{
    return (nb_jaguar_forward_t *)((uint8_t *)thread +
                                  NB_JAGUAR_THREAD_OFFSET);
}

static uint64_t jaguar_now(work_thread_t *thread)
{
    return *(const uint64_t *)((const uint8_t *)thread +
                               NB_JAGUAR_NOW_OFFSET);
}

static int jaguar_epoll(work_thread_t *thread)
{
    return *(const int *)((const uint8_t *)thread + NB_JAGUAR_EPOLL_OFFSET);
}

static void jaguar_set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

static void jaguar_log(nb_jaguar_forward_t *jaguar_forward, const char *msg)
{
    (void)jaguar_forward;
    (void)msg;
}

static void jaguar_finish_data_connect(nb_data_connect_t *data_connect,
                                       uint16_t code, int fd,
                                       struct sockaddr_in *peer)
{
    work_thread_t *thread = data_connect->thread;
    dict *clients;
    nb_client_t *client;
    nb_forward_ctrl_request_t *request;
    uint64_t session;

    if (thread != NULL) {
        (void)ev_del_event(jaguar_epoll(thread),
                           &data_connect->connect_ev_data);
    }
    clients = *(dict **)((uint8_t *)thread + NB_JAGUAR_CLIENT_CACHE_OFFSET);
    request = dictFetchValue(data_connect->jaguar_forward->request_cache,
                             (void *)(uintptr_t)fd);
    if (request == NULL) {
        return;
    }
    session = request->client_session;
    client = clients != NULL
                 ? dictFetchValue(clients, (void *)(uintptr_t)session)
                 : NULL;
    if (client != NULL && request->callback != NULL) {
        uint16_t ack = 0;
        (void)send(fd, &ack, sizeof(ack), 0);
        client->code_key = (uint8_t)code;
        client->tcp_dst_ev_data.fd = fd;
        if (peer != NULL) {
            client->sdk_addr = *peer;
        }
        request->callback(client, (int)code);
    } else if (fd >= 0) {
        uint16_t failed = htons(0x0100U);
        (void)send(fd, &failed, sizeof(failed), 0);
        close(fd);
    }
    dictDelete(data_connect->jaguar_forward->request_cache,
               (void *)(uintptr_t)fd);
}

static void jaguar_data_connect_close(nb_data_connect_t *data_connect)
{
    work_thread_t *thread;
    nb_data_connect_list_t *list;

    if (data_connect == NULL) {
        return;
    }
    thread = data_connect->thread;
    if (thread == NULL) {
        nproxy_free(data_connect);
        return;
    }
    nb_timer_del(&data_connect->tcp_conn_timeout);
    if (data_connect->connect_ev_data.fd >= 0) {
        (void)ev_del_event(jaguar_epoll(thread),
                           &data_connect->connect_ev_data);
        close(data_connect->connect_ev_data.fd);
        data_connect->connect_ev_data.fd = -1;
    }
    list = (nb_data_connect_list_t *)((uint8_t *)thread +
                                     NB_JAGUAR_DATA_FREE_HEAD_OFFSET);
    data_connect->next = list->tail;
    if (list->tail == NULL) {
        list->head = data_connect;
    }
    list->tail = data_connect;
}

void nb_data_connect_close(nb_data_connect_t *data_connect)
{
    nb_data_connect_list_t *list;
    work_thread_t *thread;

    if (data_connect == NULL) {
        return;
    }
    thread = data_connect->thread;
    list = (nb_data_connect_list_t *)((uint8_t *)thread +
                                     NB_JAGUAR_DATA_FREE_HEAD_OFFSET);
    nb_timer_del(&data_connect->tcp_conn_timeout);
    if (data_connect->connect_ev_data.fd >= 0) {
        (void)ev_del_event(jaguar_epoll(thread),
                           &data_connect->connect_ev_data);
        close(data_connect->connect_ev_data.fd);
        data_connect->connect_ev_data.fd = -1;
    }
    data_connect->next = list->tail;
    if (list->tail == NULL) {
        list->head = data_connect;
    }
    list->tail = data_connect;
}

void nb_data_connect_check_to_free(nb_data_connect_list_t *list)
{
    nb_data_connect_t *node;
    nb_data_connect_t *next;

    if (list == NULL) {
        return;
    }
    node = list->head;
    while (node != NULL) {
        next = node->next;
        nproxy_free(node);
        node = next;
    }
    list->head = NULL;
    list->tail = NULL;
}

uint32_t get_request_id(void)
{
    static uint32_t jaguar_request_id;

    return __atomic_add_fetch(&jaguar_request_id, 1, __ATOMIC_RELAXED);
}

void xor_encrypt_data(uint8_t *data, uint32_t len, uint8_t key)
{
    uint32_t i;

    if (data == NULL) {
        return;
    }
    for (i = 0; i < len; ++i) {
        data[i] ^= key;
    }
}

bool nb_jaguar_forward_create_ctrl_request(nb_forward_ctrl_request_t *request,
                                           nb_client_t *client,
                                           nb_jaguar_forward_t *jaguar_forward)
{
    size_t key_lens[10];
    size_t key_count;
    bool domain;
    buf_t *buf;

    if (request == NULL || client == NULL || jaguar_forward == NULL ||
        client->forward == NULL || client->forward->host.len == 0 ||
        client->forward->password.data == NULL) {
        return false;
    }
    memset(request, 0, sizeof(*request));
    request->jaguar_forward = jaguar_forward;
    {
        uint32_t next = __atomic_add_fetch(&jaguar_forward->request_id, 1,
                                           __ATOMIC_RELAXED);
        if ((next & 0x0fffffffU) == 0) {
            next = (next & 0xf0000000U) | 1U;
            jaguar_forward->request_id = next;
        }
        request->request_id =
            (*(const uint32_t *)((const uint8_t *)client->thread + 0x10)
             << 28) |
            next;
    }
    request->retry_count = 1;
    request->client_session = client->session;
    request->start_time = jaguar_now(client->thread);
    request->ctrl_addr = client->dst_addr;
    buf = &request->buf;
    if (!buf_alloc(buf, 1024)) {
        return false;
    }

    domain = client->model == 1;
    key_count = 0;
    key_lens[key_count++] = 1; /* a */
    key_lens[key_count++] = 1; /* s */
    if (domain) {
        key_lens[key_count++] = 1; /* u */
        key_lens[key_count++] = 2; /* rd */
    } else {
        key_lens[key_count++] = 2; /* pa */
        key_lens[key_count++] = 2; /* ro */
        key_lens[key_count++] = 2; /* po */
        key_lens[key_count++] = 1; /* u */
        key_lens[key_count++] = 1; /* p */
    }
    if (client->replace_mode.len != 0) {
        key_lens[key_count++] = 2; /* rm */
    }
    if (client->log_token.len != 0) {
        key_lens[key_count++] = 2; /* lt */
    }
    key_lens[key_count++] = 1; /* c */
    if (!bjson_raw_write_object_by_array(buf, key_count,
                                         key_lens)) {
        return false;
    }
    if (!bjson_raw_write_object_key(buf, "a", 1) ||
        !bjson_raw_write_int(buf, 2) ||
        !bjson_raw_write_object_key(buf, "s", 1) ||
        !bjson_raw_write_int(buf, request->request_id)) {
        return false;
    }
    if (domain) {
        if (!bjson_raw_write_object_key(buf, "u", 1) ||
            !bjson_raw_write_int(buf, 1) ||
            !bjson_raw_write_object_key(buf, "rd", 2) ||
            !bjson_raw_write_string(buf, (const char *)client->acl_match.target_host.data,
                                    client->acl_match.target_host.len)) {
            return false;
        }
    } else {
        if (!bjson_raw_write_object_key(buf, "pa", 2) ||
            !bjson_raw_write_int(buf, (int64_t)client->localaddr.sin_addr.s_addr) ||
            !bjson_raw_write_object_key(buf, "ro", 2) ||
            !bjson_raw_write_int(buf, client->acl_match.target_port) ||
            !bjson_raw_write_object_key(buf, "po", 2) ||
            !bjson_raw_write_int(buf, jaguar_forward->link_port) ||
            !bjson_raw_write_object_key(buf, "u", 1) ||
            !bjson_raw_write_string(buf,
                                    (const char *)client->forward->username.data,
                                    client->forward->username.len) ||
            !bjson_raw_write_object_key(buf, "p", 1) ||
            !bjson_raw_write_string(buf,
                                    (const char *)client->forward->password.data,
                                    client->forward->password.len)) {
            return false;
        }
    }
    if (client->replace_mode.len != 0 &&
        (!bjson_raw_write_object_key(buf, "rm", 2) ||
         !bjson_raw_write_string(buf, (const char *)client->replace_mode.data,
                                 client->replace_mode.len))) {
        return false;
    }
    if (client->log_token.len != 0 &&
        (!bjson_raw_write_object_key(buf, "lt", 2) ||
         !bjson_raw_write_string(buf, (const char *)client->log_token.data,
                                 client->log_token.len))) {
        return false;
    }
    return bjson_raw_write_object_key(buf, "c", 1) &&
           bjson_raw_write_int(buf, client->idle_timeout);
}

void nb_jaguar_forward_show_log(nb_jaguar_forward_t *jaguar_forward,
                                const char *msg, buf_t *buf)
{
    (void)jaguar_forward;
    (void)msg;
    (void)buf;
}

bool nb_jaguar_forward_init_ctrl_handle(nb_jaguar_forward_t *jaguar_forward)
{
    struct sockaddr_in addr;
    int fd;

    if (jaguar_forward == NULL) {
        return false;
    }
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    jaguar_set_nonblock(fd);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return false;
    }
    jaguar_forward->ctrl_data.fd = fd;
    jaguar_forward->ctrl_data.other_ctx = jaguar_forward;
    if (!ev_add_event(jaguar_epoll(jaguar_forward->thread),
                      &jaguar_forward->ctrl_data, 1U,
                      nb_jaguar_forward_recv_ctr_message)) {
        close(fd);
        jaguar_forward->ctrl_data.fd = -1;
        return false;
    }
    return true;
}

bool nb_jaguar_forward_init_link_handle(nb_jaguar_forward_t *jaguar_forward)
{
    struct sockaddr_in addr;
    int fd;
    int reuse = 1;

    if (jaguar_forward == NULL) {
        return false;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    jaguar_set_nonblock(fd);
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(jaguar_forward->link_port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 4096) != 0) {
        close(fd);
        return false;
    }
    jaguar_forward->link_listen.fd = fd;
    jaguar_forward->link_listen.other_ctx = jaguar_forward;
    if (!ev_add_event(jaguar_epoll(jaguar_forward->thread),
                      &jaguar_forward->link_listen, 1U,
                      on_agent_data_connect)) {
        close(fd);
        jaguar_forward->link_listen.fd = -1;
        return false;
    }
    return true;
}

bool nb_jaguar_forward_init(nb_jaguar_forward_t *jaguar_forward,
                            work_thread_t *thread, uint16_t link_port)
{
    if (jaguar_forward == NULL || thread == NULL) {
        return false;
    }
    memset(jaguar_forward, 0, sizeof(*jaguar_forward));
    jaguar_forward->thread = thread;
    jaguar_forward->link_port = link_port;
    jaguar_forward->link_listen.fd = -1;
    jaguar_forward->ctrl_data.fd = -1;
    jaguar_forward->request_id = (uint32_t)get_request_id();
    if (!nb_jaguar_forward_init_link_handle(jaguar_forward)) {
        return false;
    }
    if (!nb_jaguar_forward_init_ctrl_handle(jaguar_forward)) {
        nb_jaguar_forward_close(jaguar_forward);
        return false;
    }
    jaguar_forward->request_cache = dictCreateInt();
    if (jaguar_forward->request_cache == NULL) {
        nb_jaguar_forward_close(jaguar_forward);
        return false;
    }
    jaguar_forward->is_init = true;
    return true;
}

void nb_jaguar_forward_close(nb_jaguar_forward_t *jaguar_forward)
{
    if (jaguar_forward == NULL) {
        return;
    }
    if (jaguar_forward->ctrl_data.fd >= 0) {
        (void)ev_del_event(jaguar_epoll(jaguar_forward->thread),
                           &jaguar_forward->ctrl_data);
        close(jaguar_forward->ctrl_data.fd);
        jaguar_forward->ctrl_data.fd = -1;
    }
    if (jaguar_forward->link_listen.fd >= 0) {
        (void)ev_del_event(jaguar_epoll(jaguar_forward->thread),
                           &jaguar_forward->link_listen);
        close(jaguar_forward->link_listen.fd);
        jaguar_forward->link_listen.fd = -1;
    }
    if (jaguar_forward->request_cache != NULL) {
        dictRelease(jaguar_forward->request_cache);
        jaguar_forward->request_cache = NULL;
    }
    jaguar_forward->is_init = false;
}

void forward_ctrl_request_free_cb(dict *d, nb_forward_ctrl_request_t *request)
{
    (void)d;
    if (request == NULL) {
        return;
    }
    nb_timer_del(&request->timeout);
    nproxy_free(request->buf.start);
    nproxy_free(request);
}

bool nb_jaguar_forward_do_conn_req(nb_client_t *client, void *callback)
{
    nb_jaguar_forward_t *jaguar_forward;
    nb_forward_ctrl_request_t *request;
    nb_timer_t *timer;

    if (client == NULL || callback == NULL || client->thread == NULL) {
        return false;
    }
    jaguar_forward = jaguar_of(client->thread);
    if (!jaguar_forward->is_init || client->forward == NULL ||
        client->forward->host.len == 0 ||
        client->forward->password.data == NULL) {
        ((nb_agent_callback)callback)(client, NB_JAGUAR_AGENT_FAILED);
        return false;
    }
    request = nproxy_calloc(1, sizeof(*request));
    if (request == NULL ||
        !nb_jaguar_forward_create_ctrl_request(request, client,
                                               jaguar_forward)) {
        if (request != NULL) {
            forward_ctrl_request_free_cb(NULL, request);
        }
        ((nb_agent_callback)callback)(client, NB_JAGUAR_AGENT_FAILED);
        return false;
    }
    request->callback = (nb_agent_callback)callback;
    if (dictAdd(jaguar_forward->request_cache,
                (void *)(uintptr_t)request->request_id, request) != 0) {
        forward_ctrl_request_free_cb(NULL, request);
        ((nb_agent_callback)callback)(client, NB_JAGUAR_AGENT_FAILED);
        return false;
    }
    timer = (nb_timer_t *)((uint8_t *)client->thread +
                          NB_JAGUAR_CTRL_TIMER_OFFSET);
    timer->timeout = *(const uint32_t *)((const uint8_t *)client->thread +
                                         NB_JAGUAR_REQ_TIMEOUT_OFFSET);
    request->timeout.ctx = request;
    request->timeout.callback = (nb_timer_callback)on_forward_ctrl_request_timeout;
    request->last_send_time = jaguar_now(client->thread);
    if (sendto(jaguar_forward->ctrl_data.fd, request->buf.start,
               (size_t)(request->buf.last - request->buf.start), 0,
               (struct sockaddr *)&request->ctrl_addr,
               sizeof(request->ctrl_addr)) < 0) {
        dictDelete(jaguar_forward->request_cache,
                   (void *)(uintptr_t)request->request_id);
        ((nb_agent_callback)callback)(client, NB_JAGUAR_AGENT_FAILED);
        return false;
    }
    nb_timer_reg(timer, &request->timeout, request->last_send_time);
    return true;
}

void do_agent_conn_resp(void *original, int status)
{
    (void)original;
    (void)status;
}

void on_forward_ctrl_request_timeout(nb_forward_ctrl_request_t *request,
                                     nb_timer_event_t *event,
                                     uint64_t now_time)
{
    work_thread_t *thread;
    nb_timer_t *timer;
    uint32_t overall_timeout;
    uint64_t retry_interval;

    (void)event;
    if (request == NULL || request->jaguar_forward == NULL) {
        return;
    }
    thread = request->jaguar_forward->thread;
    overall_timeout = *(const uint32_t *)((const uint8_t *)thread +
                                          NB_JAGUAR_REQ_TIMEOUT_OFFSET);
    if (now_time - request->start_time >= overall_timeout) {
        dictDelete(request->jaguar_forward->request_cache,
                   (void *)(uintptr_t)request->request_id);
        return;
    }
    if (request->retry_count > 2) {
        dictDelete(request->jaguar_forward->request_cache,
                   (void *)(uintptr_t)request->request_id);
        return;
    }
    retry_interval = *(const uint64_t *)((const uint8_t *)thread +
                                         NB_JAGUAR_RETRY_INTERVAL_OFFSET);
    if (request->last_send_time + retry_interval > now_time) {
        timer = (nb_timer_t *)((uint8_t *)thread +
                              NB_JAGUAR_CTRL_TIMER_OFFSET);
        nb_timer_reg(timer, &request->timeout, now_time);
        return;
    }
    ++request->retry_count;
    request->last_send_time = now_time;
    if (sendto(request->jaguar_forward->ctrl_data.fd, request->buf.start,
               (size_t)(request->buf.last - request->buf.start), 0,
               (struct sockaddr *)&request->ctrl_addr,
               sizeof(request->ctrl_addr)) < 0) {
        dictDelete(request->jaguar_forward->request_cache,
                   (void *)(uintptr_t)request->request_id);
        return;
    }
    timer = (nb_timer_t *)((uint8_t *)thread + NB_JAGUAR_CTRL_TIMER_OFFSET);
    nb_timer_reg(timer, &request->timeout, now_time);
}

void nb_jaguar_forward_recv_ctr_message(work_thread_t *thread,
                                        event_data_t *ev_data,
                                        uint32_t events)
{
    nb_jaguar_forward_t *jaguar_forward;
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    uint8_t buf[512];
    int recv_len;
    buf_t raw;
    bjson_raw_object_ctx_t ctx;
    int64_t code = 0;
    int64_t request_id = 0;
    nb_forward_ctrl_request_t *request;

    (void)events;
    if (thread == NULL || ev_data == NULL) {
        return;
    }
    jaguar_forward = ev_data->other_ctx != NULL ? ev_data->other_ctx
                                                : jaguar_of(thread);
    recv_len = (int)recvfrom(ev_data->fd, buf, sizeof(buf), 0,
                             (struct sockaddr *)&peer, &peer_len);
    if (recv_len <= 0) {
        return;
    }
    raw.start = buf;
    raw.end = buf + recv_len;
    raw.pos = buf;
    raw.last = buf + recv_len;
    if (!bjson_raw_read_object(&raw, &ctx)) {
        return;
    }
    while (ctx.count < ctx.len) {
        bjson_str_t key;
        if (!bjson_raw_read_object_key(&raw, &ctx, &key, false)) {
            return;
        }
        if (key.len == 1 && key.data[0] == 'c') {
            if (!bjson_raw_read_int(&raw, &code)) {
                return;
            }
        } else if (key.len == 1 && key.data[0] == 's') {
            if (!bjson_raw_read_int(&raw, &request_id)) {
                return;
            }
        } else if (!bjson_raw_read_skip(&raw)) {
            return;
        }
    }
    request = dictFetchValue(jaguar_forward->request_cache,
                             (void *)(uintptr_t)request_id);
    if (request == NULL) {
        return;
    }
    if (request->callback != NULL) {
        dict *clients = *(dict **)((uint8_t *)thread +
                                   NB_JAGUAR_CLIENT_CACHE_OFFSET);
        nb_client_t *client = clients != NULL
                                 ? dictFetchValue(
                                       clients,
                                       (void *)(uintptr_t)request->client_session)
                                 : NULL;
        if (client != NULL) {
            client->code_key = (uint8_t)code;
            request->callback(client, (int)code);
        }
    }
    dictDelete(jaguar_forward->request_cache, (void *)(uintptr_t)request_id);
}

void on_agent_data_connect(work_thread_t *thread, event_data_t *ev_data,
                           uint32_t events)
{
    nb_jaguar_forward_t *jaguar_forward;
    nb_data_connect_t *data_connect;
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    nb_timer_t *timer;
    int fd;

    (void)events;
    if (thread == NULL || ev_data == NULL) {
        return;
    }
    jaguar_forward = ev_data->other_ctx != NULL ? ev_data->other_ctx
                                                : jaguar_of(thread);
    fd = accept(ev_data->fd, (struct sockaddr *)&peer, &peer_len);
    if (fd < 0) {
        return;
    }
    jaguar_set_nonblock(fd);
    data_connect = nproxy_calloc(1, sizeof(*data_connect));
    if (data_connect == NULL) {
        close(fd);
        return;
    }
    data_connect->jaguar_forward = jaguar_forward;
    data_connect->thread = thread;
    data_connect->connect_ev_data.fd = fd;
    data_connect->connect_ev_data.other_ctx = data_connect;
    memcpy(&data_connect->sdk_addr, &peer, sizeof(struct sockaddr_in));
    if (!ev_add_event(jaguar_epoll(thread), &data_connect->connect_ev_data,
                      0x19U, on_agent_data_recv_data)) {
        close(fd);
        nproxy_free(data_connect);
        return;
    }
    timer = (nb_timer_t *)((uint8_t *)thread + NB_JAGUAR_DATA_TIMER_OFFSET);
    timer->timeout = *(const uint32_t *)((const uint8_t *)thread +
                                         NB_JAGUAR_REQ_TIMEOUT_OFFSET);
    data_connect->tcp_conn_timeout.ctx = data_connect;
    data_connect->tcp_conn_timeout.callback =
        (nb_timer_callback)on_agent_data_connect_timeout;
    nb_timer_reg(timer, &data_connect->tcp_conn_timeout, jaguar_now(thread));
}

void on_agent_data_connect_timeout(nb_data_connect_t *data_connect,
                                   nb_timer_event_t *event, uint64_t now_time)
{
    (void)event;
    (void)now_time;
    if (data_connect != NULL && data_connect->next == NULL) {
        nb_data_connect_close(data_connect);
    }
}

void on_agent_data_recv_data(work_thread_t *thread, event_data_t *ev_data,
                             uint32_t events)
{
    nb_data_connect_t *data_connect;
    int recv_len;
    uint16_t magic;
    uint32_t request_id;
    uint32_t code;

    (void)thread;

    if (ev_data == NULL || (events & 0x18U) != 0) {
        if (ev_data != NULL && ev_data->other_ctx != NULL) {
            nb_data_connect_t *dc = ev_data->other_ctx;
            if (dc->next == NULL) {
                nb_data_connect_close(dc);
            }
        }
        return;
    }
    data_connect = ev_data->other_ctx;
    if (data_connect == NULL) {
        return;
    }
    recv_len = (int)recv(ev_data->fd,
                         data_connect->buf + data_connect->pos,
                         sizeof(data_connect->buf) - data_connect->pos, 0);
    if (recv_len <= 0) {
        if (recv_len < 0) {
            nb_timer_del(&data_connect->tcp_conn_timeout);
        } else if (data_connect->next == NULL) {
            jaguar_data_connect_close(data_connect);
        }
        return;
    }
    data_connect->pos = (uint16_t)(data_connect->pos + (uint16_t)recv_len);
    if (data_connect->pos < NB_JAGUAR_RESP_HEADER_LEN) {
        return;
    }
    magic = (uint16_t)(((uint16_t)data_connect->buf[0] << 8) |
                       data_connect->buf[1]);
    if (magic != NB_JAGUAR_AGENT_MAGIC) {
        uint16_t ack = htons(0x0100U);
        (void)send(ev_data->fd, &ack, sizeof(ack), 0);
        nb_data_connect_close(data_connect);
        return;
    }
    code = data_connect->buf[2];
    request_id = ((uint32_t)data_connect->buf[3] << 24) |
                 ((uint32_t)data_connect->buf[4] << 16) |
                 ((uint32_t)data_connect->buf[5] << 8) |
                 (uint32_t)data_connect->buf[6];
    {
        nb_forward_ctrl_request_t *request;

        request = dictFetchValue(data_connect->jaguar_forward->request_cache,
                                 (void *)(uintptr_t)request_id);
        if (request == NULL) {
            nb_data_connect_close(data_connect);
            return;
        }
        (void)ev_del_event(jaguar_epoll(data_connect->thread),
                           &data_connect->connect_ev_data);
        {
            dict *clients = *(dict **)((uint8_t *)data_connect->thread +
                                       NB_JAGUAR_CLIENT_CACHE_OFFSET);
            nb_client_t *client =
                clients != NULL
                    ? dictFetchValue(clients,
                                     (void *)(uintptr_t)request->client_session)
                    : NULL;
            if (client != NULL && request->callback != NULL) {
                uint16_t ack = 0;
                (void)send(ev_data->fd, &ack, sizeof(ack), 0);
                client->code_key = (uint8_t)code;
                client->tcp_dst_ev_data.fd = ev_data->fd;
                client->sdk_addr = data_connect->sdk_addr;
                request->callback(client, (int)code);
            } else {
                uint16_t ack = htons(0x0100U);
                (void)send(ev_data->fd, &ack, sizeof(ack), 0);
                close(ev_data->fd);
            }
        }
        dictDelete(data_connect->jaguar_forward->request_cache,
                   (void *)(uintptr_t)request_id);
        nb_timer_del(&data_connect->tcp_conn_timeout);
        data_connect->connect_ev_data.fd = -1;
        jaguar_data_connect_close(data_connect);
    }
}
