#include "n_proxy.h"

#ifdef __linux__
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

typedef struct splice_state_s {
    nb_client_t *client;
    nb_client_relay_t *relay;
    int pipe_fd[2];
    size_t pending;
    struct splice_state_s *next;
} splice_state_t;

static __thread splice_state_t *splice_states;

static splice_state_t *splice_get(nb_client_t *client,
                                  nb_client_relay_t *relay, bool create)
{
    splice_state_t *s;

    for (s = splice_states; s != NULL; s = s->next) {
        if (s->client == client && s->relay == relay) {
            return s;
        }
    }
    if (!create) {
        return NULL;
    }
    s = nproxy_calloc(1, sizeof(*s));
    if (s == NULL) {
        return NULL;
    }
    if (pipe(s->pipe_fd) != 0) {
        nproxy_free(s);
        return NULL;
    }
    s->client = client;
    s->relay = relay;
    s->next = splice_states;
    splice_states = s;
    return s;
}

static int splice_drain(splice_state_t *s, int out_fd)
{
    while (s->pending != 0) {
        ssize_t n = splice(s->pipe_fd[0], NULL, out_fd, NULL, s->pending,
                           SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        if (n > 0) {
            s->pending -= (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return -2;
        }
        if (n == 0) {
            return 0;
        }
        return -1;
    }
    return 1;
}

ssize_t nb_splice_relay(nb_client_t *client, nb_client_relay_t *relay)
{
    splice_state_t *s;
    ssize_t n;
    int rc;

    if (client == NULL || relay == NULL || relay->ev_data_in == NULL ||
        relay->ev_data_out == NULL) {
        return -1;
    }
    s = splice_get(client, relay, true);
    if (s == NULL) {
        return -1;
    }
    if (s->pending != 0) {
        rc = splice_drain(s, relay->ev_data_out->fd);
        if (rc == -2) {
            return -2;
        }
        return rc > 0 ? 1 : rc;
    }
    n = splice(relay->ev_data_in->fd, NULL, s->pipe_fd[1], NULL, 65536,
               SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
    if (n < 0) {
        return -1;
    }
    if (n == 0) {
        return 0;
    }
    s->pending = (size_t)n;
    rc = splice_drain(s, relay->ev_data_out->fd);
    if (rc == -2) {
        return -2;
    }
    return rc > 0 ? n : rc;
}

bool nb_splice_pending(nb_client_t *client, nb_client_relay_t *relay)
{
    splice_state_t *s = splice_get(client, relay, false);
    return s != NULL && s->pending != 0;
}

void nb_splice_clear(nb_client_t *client)
{
    splice_state_t **link = &splice_states;

    while (*link != NULL) {
        splice_state_t *s = *link;
        if (s->client == client) {
            *link = s->next;
            close(s->pipe_fd[0]);
            close(s->pipe_fd[1]);
            nproxy_free(s);
        } else {
            link = &s->next;
        }
    }
}

#else

ssize_t nb_splice_relay(nb_client_t *client, nb_client_relay_t *relay)
{
    (void)client;
    (void)relay;
    return -1;
}

bool nb_splice_pending(nb_client_t *client, nb_client_relay_t *relay)
{
    (void)client;
    (void)relay;
    return false;
}

void nb_splice_clear(nb_client_t *client)
{
    (void)client;
}

#endif
