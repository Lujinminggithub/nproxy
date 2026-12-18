#include "n_proxy.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/epoll.h>
#include <unistd.h>

void *nproxy_calloc(size_t n, size_t size)
{
    return calloc(n, size);
}

void nproxy_free(void *ptr)
{
    free(ptr);
}

bool ngx_str_init(nb_str_t *dst, const void *data, size_t len)
{
    if (dst == NULL) {
        return false;
    }
    dst->data = nproxy_calloc(1, len + 1U);
    if (dst->data == NULL) {
        return false;
    }
    if (len != 0 && data != NULL) {
        memcpy(dst->data, data, len);
    }
    dst->len = len;
    return true;
}

bool ngx_str_copy(nb_str_t *dst, const nb_str_t *src)
{
    if (dst == NULL || src == NULL) {
        return false;
    }
    return ngx_str_init(dst, src->data, src->len);
}

bool ngx_str_update(nb_str_t *dst, const nb_str_t *src)
{
    nb_str_t tmp;

    if (dst == NULL || src == NULL) {
        return false;
    }
    if (!ngx_str_copy(&tmp, src)) {
        return false;
    }
    nproxy_free(dst->data);
    *dst = tmp;
    return true;
}

bool nb_str_equals_ct(const nb_str_t *lhs, const nb_str_t *rhs)
{
    size_t i;
    uint8_t diff;

    if (lhs == NULL || rhs == NULL || lhs->len != rhs->len) {
        return false;
    }
    diff = 0;
    for (i = 0; i < lhs->len; ++i) {
        diff |= (uint8_t)(lhs->data[i] ^ rhs->data[i]);
    }
    return diff == 0;
}

bool ngx_str_equals(const nb_str_t *lhs, const nb_str_t *rhs)
{
    if (lhs == NULL || rhs == NULL || lhs->len != rhs->len) {
        return false;
    }
    return lhs->len == 0 ||
           memcmp(lhs->data, rhs->data, lhs->len) == 0;
}

bool ngx_str_equals_nocase(const nb_str_t *lhs, const nb_str_t *rhs)
{
    size_t i;

    if (lhs == NULL || rhs == NULL || lhs->len != rhs->len) {
        return false;
    }
    for (i = 0; i < lhs->len; ++i) {
        uint8_t a = lhs->data[i];
        uint8_t b = rhs->data[i];
        if (a >= 'A' && a <= 'Z') {
            a = (uint8_t)(a + ('a' - 'A'));
        }
        if (b >= 'A' && b <= 'Z') {
            b = (uint8_t)(b + ('a' - 'A'));
        }
        if (a != b) {
            return false;
        }
    }
    return true;
}

#define NB_BUF_MAGIC 0x42554646U

typedef struct nb_buf_hdr_s {
    uint32_t magic;
    uint32_t size;
    struct nb_buf_hdr_s *next;
} nb_buf_hdr_t;

static __thread nb_buf_hdr_t *nb_buf_pool[3];

static unsigned nb_buf_class(size_t size)
{
    if (size <= 2048) {
        return 0;
    }
    if (size <= 65536) {
        return 1;
    }
    return 2;
}

bool buf_alloc(buf_t *buf, size_t size)
{
    nb_buf_hdr_t *hdr;
    unsigned cls;

    if (buf == NULL || size == 0) {
        return false;
    }
    if (buf->start != NULL) {
        buf_free(buf);
    }
    cls = nb_buf_class(size);
    hdr = nb_buf_pool[cls];
    if (hdr != NULL && hdr->size >= size) {
        nb_buf_pool[cls] = hdr->next;
    } else {
        hdr = nproxy_calloc(1, sizeof(*hdr) + size);
        if (hdr == NULL) {
            return false;
        }
        hdr->size = (uint32_t)size;
    }
    hdr->magic = NB_BUF_MAGIC;
    hdr->next = NULL;
    buf->start = (uint8_t *)(hdr + 1);
    buf->end = buf->start + hdr->size;
    buf->pos = buf->start;
    buf->last = buf->start;
    return true;
}

void buf_free(buf_t *buf)
{
    nb_buf_hdr_t *hdr;

    if (buf == NULL || buf->start == NULL) {
        return;
    }
    hdr = (nb_buf_hdr_t *)buf->start - 1;
    if (hdr->magic == NB_BUF_MAGIC) {
        unsigned cls = nb_buf_class(hdr->size);
        hdr->next = nb_buf_pool[cls];
        nb_buf_pool[cls] = hdr;
    } else {
        nproxy_free(buf->start);
    }
    buf->start = NULL;
    buf->end = NULL;
    buf->pos = NULL;
    buf->last = NULL;
}

void buf_drain(buf_t *buf)
{
    size_t left;
    size_t consumed;

    if (buf == NULL || buf->start == NULL || buf->pos == NULL ||
        buf->last == NULL) {
        return;
    }
    consumed = (size_t)(buf->pos - buf->start);
    if (consumed == 0) {
        return;
    }
    left = (size_t)(buf->last - buf->pos);
    if (left != 0) {
        memmove(buf->start, buf->pos, left);
    }
    buf->pos = buf->start;
    buf->last = buf->start + left;
}

bool pf_socket_set_non_block(int fd)
{
    int flags;

    if (fd < 0) {
        return false;
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static uint64_t runtime_now_ms(void);
static void runtime_run_timers(work_thread_t *thread, uint64_t now);
static void runtime_dns_poll(void);

bool ev_add_event(int ep_fd, event_data_t *ev_data, uint32_t events,
                  event_handler handler)
{
    struct epoll_event ev;
    int op;

    if (ev_data == NULL || handler == NULL || ep_fd < 0 || ev_data->fd < 0) {
        return false;
    }
    ev_data->handler = handler;
    if (ev_data->reg_events == events) {
        return true;
    }
    if (events == 0) {
        return ev_del_event(ep_fd, ev_data);
    }

    op = ev_data->reg_events == 0 ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
    ev.events = events;
    ev.data.ptr = ev_data;
    if (epoll_ctl(ep_fd, op, ev_data->fd, &ev) < 0) {
        return false;
    }
    ev_data->reg_events = events;
    return true;
}

bool ev_del_event(int ep_fd, event_data_t *ev_data)
{
    if (ev_data == NULL || ep_fd < 0 || ev_data->fd < 0) {
        return false;
    }
    if (ev_data->reg_events == 0) {
        return true;
    }
    if (epoll_ctl(ep_fd, EPOLL_CTL_DEL, ev_data->fd, NULL) < 0) {
        return false;
    }
    ev_data->reg_events = 0;
    return true;
}

void nb_timer_del(nb_timer_event_t *event)
{
    nb_timer_t *timer;

    if (event == NULL || event->timer == NULL) {
        return;
    }
    timer = event->timer;
    if (timer->head == event) {
        timer->head = event->next;
    }
    if (timer->tail == event) {
        timer->tail = event->prev;
    }
    if (event->prev != NULL) {
        event->prev->next = event->next;
    }
    if (event->next != NULL) {
        event->next->prev = event->prev;
    }
    event->timer = NULL;
    event->prev = NULL;
    event->next = NULL;
}

void nb_timer_reg(nb_timer_t *timer, nb_timer_event_t *event,
                  uint64_t now_time)
{
    if (timer == NULL || event == NULL) {
        return;
    }
    if (event->timer != NULL) {
        nb_timer_del(event);
    }
    if (event->callback == NULL) {
        return;
    }
    event->time = now_time + timer->timeout;
    event->timer = timer;
    event->prev = timer->tail;
    event->next = NULL;
    if (timer->tail != NULL) {
        timer->tail->next = event;
    } else {
        timer->head = event;
    }
    timer->tail = event;
}

static uint64_t runtime_thread_now_ms(work_thread_t *thread)
{
    return *(const uint64_t *)((const uint8_t *)thread + 0x3778);
}

static nb_timer_t *runtime_thread_timer(work_thread_t *thread, size_t offset)
{
    return (nb_timer_t *)((uint8_t *)thread + offset);
}

void nproxy_register_connect_timeout(nb_client_t *client)
{
    nb_timer_event_t *event = (nb_timer_event_t *)&client->tcp_conn_timeout;

    event->ctx = client;
    event->callback = http_on_connect_dst_timeout;
    nb_timer_reg(runtime_thread_timer(client->thread, 0x13890), event,
                 runtime_thread_now_ms(client->thread));
}

void nproxy_cancel_connect_timeout(nb_client_t *client)
{
    nb_timer_del((nb_timer_event_t *)&client->tcp_conn_timeout);
}

void nproxy_s5_register_conn_timer(nb_client_t *client)
{
    nb_timer_event_t *event = (nb_timer_event_t *)&client->tcp_dst_timeout;

    event->ctx = client;
    event->callback = s5_on_connect_dst_timeout;
    nb_timer_reg(runtime_thread_timer(client->thread, 0x138a8), event,
                 runtime_thread_now_ms(client->thread));
}

void nproxy_s5_cancel_conn_timer(nb_client_t *client)
{
    nb_timer_del((nb_timer_event_t *)&client->tcp_dst_timeout);
}

void nproxy_register_header_timeout(nb_client_t *client)
{
    nb_timer_event_t *event = (nb_timer_event_t *)&client->tcp_conn_timeout;

    event->ctx = client;
    event->callback = http_on_get_header_timeout;
    nb_timer_reg(runtime_thread_timer(client->thread, 0x13890), event,
                 runtime_thread_now_ms(client->thread));
}

void nproxy_s5_register_header_timeout(nb_client_t *client)
{
    nb_timer_event_t *event = (nb_timer_event_t *)&client->tcp_conn_timeout;

    event->ctx = client;
    event->callback = s5_on_client_conn_timeout;
    nb_timer_reg(runtime_thread_timer(client->thread, 0x13890), event,
                 runtime_thread_now_ms(client->thread));
}

typedef struct runtime_dict_node_s {
    uint64_t ikey;
    const nb_str_t *skey;
    void *value;
    struct runtime_dict_node_s *next;
} runtime_dict_node_t;

struct dict {
    int kind;
    size_t count;
    runtime_dict_node_t *head;
};

static bool runtime_key_is_integer(const void *key)
{
    uintptr_t value = (uintptr_t)key;

    /*
     * Session ids are opaque unsigned 64-bit values and can exceed the normal
     * x86-64 heap range.  Small ids and ids above the canonical user-space
     * pointer window are treated as integers; normal heap pointers are treated
     * as nb_str_t keys.
     */
    return value < (1ULL << 40) || value > (1ULL << 48);
}

dict *dictCreate(void)
{
    dict *d = nproxy_calloc(1, sizeof(dict));
    if (d != NULL) {
        d->kind = 2;
    }
    return d;
}

dict *dictCreateInt(void)
{
    dict *d = nproxy_calloc(1, sizeof(dict));
    if (d != NULL) {
        d->kind = 1;
    }
    return d;
}

uint64_t dictGenHashFunction(const void *key, size_t len)
{
    const uint8_t *p = key;
    uint64_t h = 1469598103934665603ULL;
    size_t i;

    for (i = 0; i < len; ++i) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t dictGenCaseHashFunction(const void *key, size_t len)
{
    const uint8_t *p = key;
    uint64_t h = 1469598103934665603ULL;
    size_t i;

    for (i = 0; i < len; ++i) {
        uint8_t c = p[i];
        if (c >= 'A' && c <= 'Z') {
            c = (uint8_t)(c + ('a' - 'A'));
        }
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

static bool runtime_node_equals(const dict *d, const runtime_dict_node_t *node,
                                const void *key)
{
    if (d->kind == 1) {
        return node->ikey == (uint64_t)(uintptr_t)key;
    }
    return ngx_str_equals(node->skey, (const nb_str_t *)key);
}

int dictAdd(dict *d, void *key, void *value)
{
    runtime_dict_node_t *node;

    if (d == NULL) {
        return 1;
    }
    if (d->kind == 0) {
        d->kind = 2;
    }
    for (node = d->head; node != NULL; node = node->next) {
        if (runtime_node_equals(d, node, key)) {
            return 1;
        }
    }
    node = nproxy_calloc(1, sizeof(*node));
    if (node == NULL) {
        return 1;
    }
    if (d->kind == 1) {
        node->ikey = (uint64_t)(uintptr_t)key;
    } else {
        node->skey = (const nb_str_t *)key;
    }
    node->value = value;
    node->next = d->head;
    d->head = node;
    d->count++;
    return 0;
}

void *dictFind(dict *d, const void *key)
{
    runtime_dict_node_t *node;

    if (d == NULL) {
        return NULL;
    }
    for (node = d->head; node != NULL; node = node->next) {
        if (runtime_node_equals(d, node, key)) {
            return node;
        }
    }
    return NULL;
}

void *dictFetchValue(dict *d, const void *key)
{
    runtime_dict_node_t *node = dictFind(d, key);

    return node != NULL ? node->value : NULL;
}

int dictDelete(dict *d, const void *key)
{
    runtime_dict_node_t **link;

    if (d == NULL) {
        return 1;
    }
    link = &d->head;
    while (*link != NULL) {
        if (runtime_node_equals(d, *link, key)) {
            runtime_dict_node_t *node = *link;
            *link = node->next;
            nproxy_free(node);
            d->count--;
            return 0;
        }
        link = &(*link)->next;
    }
    return 1;
}

int dictEmpty(dict *d, void *privdata)
{
    runtime_dict_node_t *node;

    (void)privdata;
    if (d == NULL) {
        return 1;
    }
    node = d->head;
    while (node != NULL) {
        runtime_dict_node_t *next = node->next;
        nproxy_free(node);
        node = next;
    }
    d->head = NULL;
    d->count = 0;
    return 0;
}

size_t dictSize(dict *d)
{
    return d != NULL ? d->count : 0;
}

void dictRelease(dict *d)
{
    if (d == NULL) {
        return;
    }
    dictEmpty(d, NULL);
    nproxy_free(d);
}

int work_thread_do(work_thread_t *thread)
{
    int epfd = *(const int *)((const uint8_t *)thread + 0x18);
    struct epoll_event events[256];
    nb_server_t *server = *(nb_server_t **)thread;

    for (;;) {
        int count;
        int i;

        if (server == NULL || *(const int *)server == 0) {
            return 0;
        }
        {
            uint64_t now = runtime_now_ms();
            *(uint64_t *)((uint8_t *)thread + 0x3778) = now;
            nb_timer_check((nb_timer_t *)((uint8_t *)thread + 0x13878), now);
            nb_timer_check((nb_timer_t *)((uint8_t *)thread + 0x13890), now);
            nb_timer_check((nb_timer_t *)((uint8_t *)thread + 0x138a8), now);
            runtime_dns_poll();
        }
        count = epoll_wait(epfd, events, 256, 100);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        for (i = 0; i < count; ++i) {
            event_data_t *ev_data = events[i].data.ptr;

            if (ev_data != NULL && ev_data->handler != NULL) {
                ev_data->handler(thread, ev_data, events[i].events);
            }
        }
        {
            uint64_t now = runtime_now_ms();

            *(uint64_t *)((uint8_t *)thread + 0x3778) = now;
            runtime_run_timers(thread, now);
            client_relay_pace_check(thread, now);
            runtime_dns_poll();
            nb_http_upstream_pool_check(now);
        }
        nb_client_check_to_free(thread);
    }
}

static uint64_t runtime_now_ms(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL +
           (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void runtime_run_timer(nb_timer_t *timer, uint64_t now)
{
    nb_timer_event_t *event;

    if (timer == NULL) {
        return;
    }
    event = timer->head;
    while (event != NULL) {
        nb_timer_event_t *next = event->next;

        if (event->time <= now) {
            nb_timer_callback callback = event->callback;
            void *ctx = event->ctx;

            nb_timer_del(event);
            if (callback != NULL) {
                callback(ctx, event, now);
            }
        }
        event = next;
    }
}

static void runtime_run_timers(work_thread_t *thread, uint64_t now)
{
    static const size_t offsets[] = {
        0x13890, 0x138a8, 0x138c0, 0x138d8,
        0x138f0, 0x13908, 0x13920, 0x13938
    };
    size_t i;

    for (i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        runtime_run_timer((nb_timer_t *)((uint8_t *)thread + offsets[i]),
                          now);
    }
}

typedef struct {
    FILE *file;
    char path[256];
    uint32_t max_size;
    uint32_t max_num;
} runtime_log_t;

static void runtime_log_rotate(runtime_log_t *log)
{
    uint32_t i;
    long size;
    char old_path[320];
    char new_path[320];

    if (log == NULL || log->file == NULL || log->max_size == 0 ||
        log->max_num == 0) {
        return;
    }
    size = ftell(log->file);
    if (size < 0 || (uint32_t)size < log->max_size) {
        return;
    }
    fclose(log->file);
    for (i = log->max_num; i > 1; --i) {
        snprintf(old_path, sizeof(old_path), "%s.%u", log->path, i - 1);
        snprintf(new_path, sizeof(new_path), "%s.%u", log->path, i);
        (void)rename(old_path, new_path);
    }
    snprintf(new_path, sizeof(new_path), "%s.1", log->path);
    (void)rename(log->path, new_path);
    log->file = fopen(log->path, "a");
}

static void *runtime_log_create(const char *path, const char *kind,
                                uint32_t size, uint32_t num)
{
    runtime_log_t *log;
    FILE *file;

    if (path == NULL || path[0] == '\0') {
        return NULL;
    }
    file = fopen(path, "a");
    if (file == NULL) {
        return NULL;
    }
    log = nproxy_calloc(1, sizeof(*log));
    if (log == NULL) {
        fclose(file);
        return NULL;
    }
    log->file = file;
    log->max_size = size;
    log->max_num = num;
    snprintf(log->path, sizeof(log->path), "%s", path);
    fprintf(file, "# %s log opened\n", kind);
    fflush(file);
    return log;
}

static void runtime_log_write(void *handle, const char *kind, void *msg,
                              void *user)
{
    runtime_log_t *log = handle;
    time_t now;
    struct tm tm;
    char stamp[32];

    if (log == NULL || log->file == NULL) {
        return;
    }
    now = time(NULL);
    localtime_r(&now, &tm);
    strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tm);
    fprintf(log->file, "%s %s msg=%p user=%p\n", stamp, kind, msg, user);
    fflush(log->file);
    runtime_log_rotate(log);
    if (log->file == NULL) {
        log->file = fopen(log->path, "a");
    }
}

void *nb_access_log_create(uint16_t auth_index, const char *path,
                           uint32_t size, uint32_t num)
{
    (void)auth_index;
    (void)size;
    (void)num;
    return runtime_log_create(path, "access", size, num);
}

void *nb_flow_log_create(nb_server_t *server, uint16_t auth_index,
                         const char *path, uint32_t size, uint32_t num,
                         int type)
{
    (void)server;
    (void)auth_index;
    (void)type;
    return runtime_log_create(path, "flow", size, num);
}

void *nb_count_log_create(nb_server_t *server, uint16_t auth_index,
                          const char *path, uint32_t size, uint32_t num)
{
    (void)server;
    (void)auth_index;
    return runtime_log_create(path, "count", size, num);
}

void *nb_flow_report_create(nb_server_t *server, int type,
                            nb_config_auth_log_report_t *report,
                            const char *name)
{
    (void)server;
    (void)type;
    (void)name;
    if (report == NULL || report->log_path.data == NULL) {
        return NULL;
    }
    return runtime_log_create((const char *)report->log_path.data,
                              "report", report->log_num, report->log_num);
}

bool nb_flow_report_do_init(void *report, nb_server_t *server)
{
    (void)report;
    (void)server;
    return true;
}

void nb_flow_log_check(void *log, uint64_t now_time)
{
    (void)log;
    (void)now_time;
}

void nb_flow_report_check(void *report, uint64_t now_time)
{
    (void)report;
    (void)now_time;
}

void nb_count_log_check(void *log, uint64_t now_time)
{
    (void)log;
    (void)now_time;
}

void nb_access_log_do_msg(void *log, void *msg)
{
    runtime_log_write(log, "access", msg, NULL);
}

void nb_flow_log_do_msg(void *log, void *msg, void *user)
{
    runtime_log_write(log, "flow", msg, user);
}

void nb_flow_report_do_msg(void *report, void *msg, void *user)
{
    runtime_log_write(report, "report", msg, user);
}

void nb_count_log_do_msg(void *log, void *msg, void *user)
{
    runtime_log_write(log, "count", msg, user);
}

static void runtime_log_free(void *handle)
{
    runtime_log_t *log = handle;

    if (log == NULL) {
        return;
    }
    if (log->file != NULL) {
        fclose(log->file);
    }
    nproxy_free(log);
}

void nb_access_log_free(void *log) { runtime_log_free(log); }
void nb_flow_log_free(void *log) { runtime_log_free(log); }
void nb_flow_report_free(void *report) { runtime_log_free(report); }
void nb_count_log_free(void *log) { runtime_log_free(log); }

typedef struct runtime_dns_query_s {
    nb_dns_query_t query;
    volatile int cancelled;
    pthread_t owner;
    struct runtime_dns_query_s *next;
} runtime_dns_query_t;

typedef struct runtime_dns_job_s {
    runtime_dns_query_t *item;
    pthread_t owner;
    char *name;
    bool is_ipv6;
    int status;
    struct sockaddr_storage addr;
    struct runtime_dns_job_s *next;
} runtime_dns_job_t;

typedef struct {
    char name[256];
    struct sockaddr_storage addr;
    uint64_t expire;
} runtime_dns_cache_t;

static __thread runtime_dns_query_t *runtime_dns_pending;
static __thread runtime_dns_cache_t runtime_dns_cache[256];

static pthread_mutex_t runtime_dns_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t runtime_dns_cond = PTHREAD_COND_INITIALIZER;
static runtime_dns_job_t *runtime_dns_jobs_head;
static runtime_dns_job_t *runtime_dns_jobs_tail;
static runtime_dns_job_t *runtime_dns_done_head;
static runtime_dns_job_t *runtime_dns_done_tail;
static bool runtime_dns_workers_started;

static uint64_t runtime_dns_now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL +
           (uint64_t)ts.tv_nsec / 1000000ULL;
}

static bool runtime_dns_cache_get(const char *name,
                                  struct sockaddr_storage *addr,
                                  uint64_t now)
{
    size_t i;

    for (i = 0; i < sizeof(runtime_dns_cache) / sizeof(runtime_dns_cache[0]);
         ++i) {
        if (runtime_dns_cache[i].name[0] != '\0' &&
            runtime_dns_cache[i].expire > now &&
            strcmp(runtime_dns_cache[i].name, name) == 0) {
            *addr = runtime_dns_cache[i].addr;
            return true;
        }
    }
    return false;
}

static void runtime_dns_cache_put(const char *name,
                                  const struct sockaddr_storage *addr,
                                  uint64_t now)
{
    size_t i;
    size_t slot = 0;
    uint64_t oldest = UINT64_MAX;

    for (i = 0; i < sizeof(runtime_dns_cache) / sizeof(runtime_dns_cache[0]);
         ++i) {
        if (runtime_dns_cache[i].name[0] == '\0' ||
            runtime_dns_cache[i].expire <= now) {
            slot = i;
            break;
        }
        if (runtime_dns_cache[i].expire < oldest) {
            oldest = runtime_dns_cache[i].expire;
            slot = i;
        }
    }
    snprintf(runtime_dns_cache[slot].name,
             sizeof(runtime_dns_cache[slot].name), "%s", name);
    runtime_dns_cache[slot].addr = *addr;
    runtime_dns_cache[slot].expire = now + 60000U;
}

static void *runtime_dns_worker(void *arg)
{
    (void)arg;
    for (;;) {
        runtime_dns_job_t *job;
        struct addrinfo hints;
        struct addrinfo *result = NULL;
        int rc;

        pthread_mutex_lock(&runtime_dns_lock);
        while (runtime_dns_jobs_head == NULL) {
            pthread_cond_wait(&runtime_dns_cond, &runtime_dns_lock);
        }
        job = runtime_dns_jobs_head;
        runtime_dns_jobs_head = job->next;
        if (runtime_dns_jobs_head == NULL) {
            runtime_dns_jobs_tail = NULL;
        }
        pthread_mutex_unlock(&runtime_dns_lock);

        memset(&hints, 0, sizeof(hints));
        hints.ai_family = job->is_ipv6 ? AF_INET6 : AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        rc = getaddrinfo(job->name, NULL, &hints, &result);
        if (rc == 0 && result != NULL && result->ai_addr != NULL &&
            result->ai_addrlen <= sizeof(job->addr)) {
            memset(&job->addr, 0, sizeof(job->addr));
            memcpy(&job->addr, result->ai_addr, result->ai_addrlen);
            job->status = 0;
        } else {
            job->status = 1;
        }
        if (result != NULL) {
            freeaddrinfo(result);
        }

        pthread_mutex_lock(&runtime_dns_lock);
        job->next = NULL;
        if (runtime_dns_done_tail != NULL) {
            runtime_dns_done_tail->next = job;
        } else {
            runtime_dns_done_head = job;
        }
        runtime_dns_done_tail = job;
        pthread_mutex_unlock(&runtime_dns_lock);
    }
    return NULL;
}

static void runtime_dns_start_workers(void)
{
    int i;

    if (runtime_dns_workers_started) {
        return;
    }
    runtime_dns_workers_started = true;
    for (i = 0; i < 8; ++i) {
        pthread_t tid;

        if (pthread_create(&tid, NULL, runtime_dns_worker, NULL) == 0) {
            pthread_detach(tid);
        }
    }
}

nb_dns_query_t *nb_dns_query(nb_dns_t *dns, const char *host, size_t host_len,
                            void *original, nb_dns_callback callback,
                            bool is_ipv6)
{
    runtime_dns_query_t *item;

    if (dns == NULL || host == NULL || host_len == 0) {
        return NULL;
    }
    item = nproxy_calloc(1, sizeof(*item));
    if (item == NULL) {
        return NULL;
    }
    if (!ngx_str_init(&item->query.domain, host, host_len)) {
        nproxy_free(item);
        return NULL;
    }
    item->query.dns = dns;
    item->query.original = original;
    item->query.callback = callback;
    item->query.is_ipv6 = is_ipv6;
    item->cancelled = 0;
    item->owner = pthread_self();
    item->next = runtime_dns_pending;
    runtime_dns_pending = item;
    return &item->query;
}

void nb_dns_cancel(nb_dns_t *dns, nb_dns_query_t *query)
{
    runtime_dns_query_t **link = &runtime_dns_pending;

    (void)dns;
    if (query == NULL) {
        return;
    }
    while (*link != NULL) {
        runtime_dns_query_t *item = *link;

        if (&item->query == query) {
            *link = item->next;
            nproxy_free(item->query.domain.data);
            nproxy_free(item);
            return;
        }
        link = &item->next;
    }
    /* Already submitted: the owning thread still drains the completion. */
    {
        runtime_dns_query_t *item = (runtime_dns_query_t *)query;

        __atomic_store_n(&item->cancelled, 1, __ATOMIC_RELEASE);
    }
}

static void runtime_dns_poll(void)
{
    runtime_dns_query_t *item;
    runtime_dns_job_t *done;

    item = runtime_dns_pending;
    runtime_dns_pending = NULL;
    if (item != NULL) {
        runtime_dns_start_workers();
        pthread_mutex_lock(&runtime_dns_lock);
        while (item != NULL) {
            runtime_dns_query_t *next = item->next;
            runtime_dns_job_t *job;
            char *name = (char *)item->query.domain.data;
            struct sockaddr_storage cached_addr;

            if (!item->cancelled && name != NULL &&
                runtime_dns_cache_get(name, &cached_addr,
                                      runtime_dns_now_ms())) {
                if (item->query.callback != NULL) {
                    item->query.callback(item->query.dns->thread,
                                         item->query.original, 0,
                                         &cached_addr);
                }
                nproxy_free(name);
                nproxy_free(item);
                item = next;
                continue;
            }
            job = nproxy_calloc(1, sizeof(*job));
            if (job != NULL) {
                name = (char *)item->query.domain.data;
                if (name != NULL) {
                    job->item = item;
                    job->owner = item->owner;
                    job->name = name;
                    job->is_ipv6 = item->query.is_ipv6;
                    item->query.domain.data = NULL;
                    item->query.domain.len = 0;
                    if (runtime_dns_jobs_tail != NULL) {
                        runtime_dns_jobs_tail->next = job;
                    } else {
                        runtime_dns_jobs_head = job;
                    }
                    runtime_dns_jobs_tail = job;
                    item = next;
                    continue;
                }
            }
            if (!item->cancelled && item->query.callback != NULL) {
                item->query.callback(item->query.dns->thread,
                                     item->query.original, 1, NULL);
            }
            nproxy_free(item->query.domain.data);
            nproxy_free(item);
            item = next;
        }
        pthread_cond_broadcast(&runtime_dns_cond);
        pthread_mutex_unlock(&runtime_dns_lock);
    }

    pthread_mutex_lock(&runtime_dns_lock);
    done = runtime_dns_done_head;
    runtime_dns_done_head = NULL;
    runtime_dns_done_tail = NULL;
    pthread_mutex_unlock(&runtime_dns_lock);

    {
        runtime_dns_job_t *mine = NULL;
        runtime_dns_job_t *mine_tail = NULL;
        runtime_dns_job_t *others = NULL;
        runtime_dns_job_t *others_tail = NULL;
        pthread_t self = pthread_self();

        while (done != NULL) {
            runtime_dns_job_t *next = done->next;

            done->next = NULL;
            if (pthread_equal(done->owner, self)) {
                if (mine_tail != NULL) {
                    mine_tail->next = done;
                } else {
                    mine = done;
                }
                mine_tail = done;
            } else {
                if (others_tail != NULL) {
                    others_tail->next = done;
                } else {
                    others = done;
                }
                others_tail = done;
            }
            done = next;
        }
        if (others != NULL) {
            pthread_mutex_lock(&runtime_dns_lock);
            if (runtime_dns_done_tail != NULL) {
                runtime_dns_done_tail->next = others;
            } else {
                runtime_dns_done_head = others;
            }
            runtime_dns_done_tail = others_tail;
            pthread_mutex_unlock(&runtime_dns_lock);
        }
        done = mine;
    }

    while (done != NULL) {
        runtime_dns_job_t *next = done->next;
        runtime_dns_query_t *q = done->item;

        if (!q->cancelled) {
            if (done->status == 0) {
                runtime_dns_cache_put(done->name, &done->addr,
                                      runtime_dns_now_ms());
            }
            if (q->query.callback != NULL) {
                q->query.callback(q->query.dns->thread, q->query.original,
                                  done->status,
                                  done->status == 0 ? &done->addr : NULL);
            }
        }
        nproxy_free(q);
        nproxy_free(done->name);
        nproxy_free(done);
        done = next;
    }
}

void nb_timer_init(nb_timer_t *timer, uint64_t timeout)
{
    if (timer == NULL) {
        return;
    }
    timer->timeout = timeout;
    timer->head = NULL;
    timer->tail = NULL;
}

void nb_timer_check(nb_timer_t *timer, uint64_t now_time)
{
    if (timer == NULL) {
        return;
    }
    runtime_run_timer(timer, now_time);
}

void nb_timewheel_init(nb_timer_t *tw)
{
    if (tw == NULL) {
        return;
    }
    memset(tw, 0, sizeof(*tw));
}

void nb_timewheel_close(nb_timer_t *tw)
{
    (void)tw;
}

void nb_timewheel_node_init(nb_timer_event_t *event)
{
    if (event != NULL) {
        memset(event, 0, sizeof(*event));
    }
}

void nb_timewheel_schedule(nb_timer_t *tw, nb_timer_event_t *event,
                           uint64_t now_time)
{
    nb_timer_reg(tw, event, now_time);
}

void nb_timewheel_cancel(nb_timer_event_t *event)
{
    nb_timer_del(event);
}

void nb_timewheel_on_tick(nb_timer_t *tw, uint64_t now_time)
{
    nb_timer_check(tw, now_time);
}

void tw_append_slot(nb_timer_t *tw, nb_timer_event_t *event)
{
    if (tw == NULL || event == NULL) {
        return;
    }
    event->prev = tw->tail;
    event->next = NULL;
    if (tw->tail != NULL) {
        tw->tail->next = event;
    } else {
        tw->head = event;
    }
    tw->tail = event;
}

void tw_unlink_node(nb_timer_event_t *event)
{
    nb_timer_del(event);
}

void tw_scratch_push(void *scratch, nb_timer_event_t *event)
{
    (void)scratch;
    (void)event;
}

void tw_scratch_fire_all(void *scratch)
{
    (void)scratch;
}
