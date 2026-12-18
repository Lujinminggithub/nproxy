#include "n_proxy.h"

#ifdef NPROXY_TLS

#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct tls_wrap_s {
    nb_client_t *client;
    int real_fd;
    int plain_fd;
    char *host;
    volatile int stop;
    int refs;
    struct tls_wrap_s *next;
} tls_wrap_t;

static __thread tls_wrap_t *tls_wraps;
static SSL_CTX *tls_ctx;
static pthread_once_t tls_once = PTHREAD_ONCE_INIT;
static int tls_insecure;

static void tls_ctx_init(void)
{
    const char *value = getenv("NPROXY_TLS_INSECURE");

    tls_insecure = value != NULL && value[0] != '\0' && value[0] != '0';
    tls_ctx = SSL_CTX_new(TLS_client_method());
    if (tls_ctx == NULL) {
        return;
    }
    SSL_CTX_set_min_proto_version(tls_ctx, TLS1_2_VERSION);
    if (tls_insecure) {
        SSL_CTX_set_verify(tls_ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_verify(tls_ctx, SSL_VERIFY_PEER, NULL);
        (void)SSL_CTX_set_default_verify_paths(tls_ctx);
    }
}

static void tls_state_put(tls_wrap_t *w)
{
    if (__atomic_sub_fetch(&w->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        nproxy_free(w->host);
        nproxy_free(w);
    }
}

static int tls_set_blocking(int fd, bool blocking)
{
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags < 0) {
        return -1;
    }
    if (blocking) {
        flags &= ~O_NONBLOCK;
    } else {
        flags |= O_NONBLOCK;
    }
    return fcntl(fd, F_SETFL, flags);
}

static int tls_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);

        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return -1;
    }
    return 0;
}

static int tls_ssl_write_all(SSL *ssl, tls_wrap_t *w, const void *buf,
                             size_t len)
{
    const uint8_t *p = buf;
    size_t off = 0;

    while (off < len) {
        int n = SSL_write(ssl, p + off, (int)(len - off));

        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        {
            int err = SSL_get_error(ssl, n);
            struct pollfd pfd;

            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                return -1;
            }
            pfd.fd = w->real_fd;
            pfd.events = err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
            pfd.revents = 0;
            if (poll(&pfd, 1, 100) < 0 && errno != EINTR) {
                return -1;
            }
            if (__atomic_load_n(&w->stop, __ATOMIC_RELAXED)) {
                return -1;
            }
        }
    }
    return 0;
}

static void *tls_thread(void *arg)
{
    tls_wrap_t *w = arg;
    SSL *ssl = NULL;
    uint8_t buf[16384];

    ssl = SSL_new(tls_ctx);
    if (ssl == NULL) {
        goto out;
    }
    SSL_set_fd(ssl, w->real_fd);
    (void)SSL_set_tlsext_host_name(ssl, w->host);
    if (!tls_insecure) {
        (void)SSL_set1_host(ssl, w->host);
    }
    for (;;) {
        int rc = SSL_connect(ssl);

        if (rc == 1) {
            break;
        }
        {
            int err = SSL_get_error(ssl, rc);
            struct pollfd pfd;

            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                fprintf(stderr, "n-proxy: TLS handshake failed for %s\n",
                        w->host);
                goto out;
            }
            pfd.fd = w->real_fd;
            pfd.events = err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
            pfd.revents = 0;
            if (poll(&pfd, 1, 100) < 0 && errno != EINTR) {
                goto out;
            }
            if (__atomic_load_n(&w->stop, __ATOMIC_RELAXED)) {
                goto out;
            }
        }
    }

    for (;;) {
        if (__atomic_load_n(&w->stop, __ATOMIC_RELAXED)) {
            break;
        }
        if (SSL_pending(ssl) > 0) {
            int n = SSL_read(ssl, buf, (int)sizeof(buf));

            if (n > 0) {
                if (tls_write_all(w->plain_fd, buf, (size_t)n) != 0) {
                    break;
                }
                continue;
            }
            {
                int err = SSL_get_error(ssl, n);

                if (err == SSL_ERROR_WANT_READ ||
                    err == SSL_ERROR_WANT_WRITE) {
                    continue;
                }
            }
            break;
        }
        {
            struct pollfd pfd[2] = {
                { w->real_fd, POLLIN, 0 },
                { w->plain_fd, POLLIN, 0 }
            };
            int pr = poll(pfd, 2, 100);

            if (pr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (pr == 0) {
                continue;
            }
            if ((pfd[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                int n = SSL_read(ssl, buf, (int)sizeof(buf));

                if (n > 0) {
                    if (tls_write_all(w->plain_fd, buf, (size_t)n) != 0) {
                        break;
                    }
                } else {
                    int err = SSL_get_error(ssl, n);

                    if (err != SSL_ERROR_WANT_READ &&
                        err != SSL_ERROR_WANT_WRITE) {
                        break;
                    }
                }
            }
            if ((pfd[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                ssize_t n = read(w->plain_fd, buf, sizeof(buf));

                if (n > 0) {
                    if (tls_ssl_write_all(ssl, w, buf, (size_t)n) != 0) {
                        break;
                    }
                } else if (n == 0) {
                    break;
                } else if (errno != EINTR) {
                    break;
                }
            }
        }
    }

out:
    if (ssl != NULL) {
        (void)SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    close(w->real_fd);
    close(w->plain_fd);
    tls_state_put(w);
    return NULL;
}

bool nb_tls_is_wrapped(nb_client_t *client)
{
    tls_wrap_t *w;

    for (w = tls_wraps; w != NULL; w = w->next) {
        if (w->client == client) {
            return true;
        }
    }
    return false;
}

bool nb_tls_wrap(nb_client_t *client, event_data_t *ev_data, const char *host)
{
    tls_wrap_t *w;
    pthread_t tid;
    int sv[2];
    int epfd;

    if (client == NULL || ev_data == NULL || host == NULL ||
        client->thread == NULL) {
        return false;
    }
    if (nb_tls_is_wrapped(client)) {
        return true;
    }
    pthread_once(&tls_once, tls_ctx_init);
    if (tls_ctx == NULL) {
        fprintf(stderr, "n-proxy: TLS context init failed\n");
        return false;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return false;
    }
    if (tls_set_blocking(sv[0], false) != 0 ||
        tls_set_blocking(sv[1], true) != 0) {
        close(sv[0]);
        close(sv[1]);
        return false;
    }
    w = nproxy_calloc(1, sizeof(*w));
    if (w == NULL) {
        close(sv[0]);
        close(sv[1]);
        return false;
    }
    w->client = client;
    w->real_fd = ev_data->fd;
    w->plain_fd = sv[1];
    w->host = nproxy_calloc(1, strlen(host) + 1);
    if (w->host == NULL) {
        close(sv[0]);
        close(sv[1]);
        nproxy_free(w);
        return false;
    }
    memcpy(w->host, host, strlen(host));
    w->refs = 2;

    epfd = *(int *)((uint8_t *)client->thread + 0x18);
    (void)ev_del_event(epfd, ev_data);
    ev_data->fd = sv[0];
    ev_data->reg_events = 0;

    if (pthread_create(&tid, NULL, tls_thread, w) != 0) {
        ev_data->fd = w->real_fd;
        close(sv[0]);
        close(sv[1]);
        nproxy_free(w->host);
        nproxy_free(w);
        return false;
    }
    pthread_detach(tid);

    w->next = tls_wraps;
    tls_wraps = w;
    return true;
}

void nb_tls_close(nb_client_t *client)
{
    tls_wrap_t **link = &tls_wraps;

    while (*link != NULL) {
        tls_wrap_t *w = *link;

        if (w->client == client) {
            *link = w->next;
            __atomic_store_n(&w->stop, 1, __ATOMIC_RELAXED);
            (void)shutdown(w->plain_fd, SHUT_RDWR);
            tls_state_put(w);
            return;
        }
        link = &w->next;
    }
}

#else

bool nb_tls_is_wrapped(nb_client_t *client)
{
    (void)client;
    return false;
}

bool nb_tls_wrap(nb_client_t *client, event_data_t *ev_data, const char *host)
{
    (void)client;
    (void)ev_data;
    (void)host;
    return false;
}

void nb_tls_close(nb_client_t *client)
{
    (void)client;
}

#endif
