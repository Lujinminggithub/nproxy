#include "n_proxy.h"

#include <errno.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

bool nb_ipc_send(nb_ipc_queue_t *queue, uint32_t from, uint32_t type,
                 void *data)
{
    uint32_t rear;
    uint64_t one = 1;

    if (queue == NULL || queue->queue == NULL || queue->queue_size == 0) {
        return false;
    }
    rear = queue->rear;
    if ((rear + 1) % queue->queue_size == queue->front) {
        return false;
    }
    queue->queue[rear].from = from;
    queue->queue[rear].type = type;
    queue->queue[rear].data = data;
    queue->rear = (rear + 1) % queue->queue_size;
    if (queue->ev_data.fd > 0) {
        (void)write(queue->ev_data.fd, &one, sizeof(one));
    }
    return true;
}

bool nb_ipc_set_callback(nb_ipc_queue_t *queue, work_thread_t *thread,
                         nb_ipc_callback callback)
{
    int fd;

    if (queue == NULL || thread == NULL) {
        return false;
    }
    fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    queue->thread = thread;
    queue->callback = callback;
    queue->ev_data.fd = fd;
    queue->ev_data.client = NULL;
    queue->ev_data.handler = nb_ipc_on_data;
    queue->ev_data.reg_events = 0;
    if (!ev_add_event(*(int *)((uint8_t *)thread + 0x18), &queue->ev_data,
                      EPOLLIN, nb_ipc_on_data)) {
        close(fd);
        queue->ev_data.fd = 0;
        return false;
    }
    return true;
}

void nb_ipc_on_data(work_thread_t *thread, event_data_t *ev_data,
                    uint32_t events)
{
    nb_ipc_queue_t *queue;
    uint64_t value;
    bool handled = false;

    (void)thread;
    (void)events;
    if (ev_data == NULL) {
        return;
    }
    queue = (nb_ipc_queue_t *)((uint8_t *)ev_data -
                              offsetof(nb_ipc_queue_t, ev_data));
    (void)read(ev_data->fd, &value, sizeof(value));
    while (queue->front != queue->rear) {
        nb_ipc_event_t *event = &queue->queue[queue->front];
        uint32_t from = event->from;
        uint32_t type = event->type;
        void *data = event->data;

        queue->front = (queue->front + 1) % queue->queue_size;
        if (queue->callback != NULL) {
            queue->callback(queue->thread, queue->id, from, type, data);
        }
        handled = true;
    }
    (void)handled;
}

bool nb_ipc_init(nb_ipc_t *ipc, work_thread_t *other_thread,
                 work_thread_t *self_thread, nb_ipc_callback callback)
{
    if (ipc == NULL || self_thread == NULL) {
        return false;
    }
    memset(ipc, 0, sizeof(*ipc));
    ipc->rx.id = 1;
    ipc->rx.queue_size = 0x40000;
    ipc->rx.queue =
        nproxy_calloc(ipc->rx.queue_size, sizeof(*ipc->rx.queue));
    ipc->tx.id = 2;
    ipc->tx.queue_size = 0x40000;
    ipc->tx.queue =
        nproxy_calloc(ipc->tx.queue_size, sizeof(*ipc->tx.queue));
    if (ipc->rx.queue == NULL || ipc->tx.queue == NULL) {
        nb_ipc_close(ipc);
        return false;
    }
    if (!nb_ipc_set_callback(&ipc->rx, self_thread, callback)) {
        nb_ipc_close(ipc);
        return false;
    }
    if (other_thread != NULL &&
        !nb_ipc_set_callback(&ipc->tx, other_thread, callback)) {
        nb_ipc_close(ipc);
        return false;
    }
    return true;
}

bool nb_ipc_send_to_other(void *ipc_ptr, int type, void *data)
{
    nb_ipc_t *ipc = ipc_ptr;

    if (ipc == NULL) {
        return false;
    }
    return nb_ipc_send(&ipc->tx, ipc->rx.id, (uint32_t)type, data);
}

bool nb_ipc_send_to_self(void *ipc_ptr, int type, void *data)
{
    nb_ipc_t *ipc = ipc_ptr;

    if (ipc == NULL) {
        return false;
    }
    return nb_ipc_send(&ipc->rx, ipc->rx.id, (uint32_t)type, data);
}

void nb_ipc_close(nb_ipc_t *ipc)
{
    if (ipc == NULL) {
        return;
    }
    if (ipc->rx.ev_data.fd > 0) {
        close(ipc->rx.ev_data.fd);
        ipc->rx.ev_data.fd = 0;
    }
    if (ipc->tx.ev_data.fd > 0) {
        close(ipc->tx.ev_data.fd);
        ipc->tx.ev_data.fd = 0;
    }
    nproxy_free(ipc->rx.queue);
    nproxy_free(ipc->tx.queue);
    ipc->rx.queue = NULL;
    ipc->tx.queue = NULL;
}
