#include "n_proxy.h"

#include <string.h>

void nb_flow_report_close(void *report)
{
    (void)report;
}

bool nb_flow_report_conn_server(void *report)
{
    (void)report;
    return true;
}

bool nb_flow_report_conn_server_on_addr(void *report)
{
    (void)report;
    return true;
}

bool nb_flow_report_on_dns_resp(work_thread_t *thread, void *original,
                                int status, struct sockaddr_storage *addr)
{
    (void)thread;
    (void)original;
    (void)status;
    (void)addr;
    return true;
}

bool nb_flow_report_on_connect_dst(work_thread_t *thread,
                                   event_data_t *ev_data, uint32_t events)
{
    (void)thread;
    (void)ev_data;
    (void)events;
    return true;
}

bool nb_flow_report_on_recv_data(work_thread_t *thread,
                                 event_data_t *ev_data, uint32_t events)
{
    (void)thread;
    (void)ev_data;
    (void)events;
    return true;
}

bool nb_flow_report_check_send_file(void *report)
{
    (void)report;
    return true;
}

bool nb_flow_report_write_file(void *report, uint8_t *data, uint32_t len)
{
    (void)report;
    (void)data;
    (void)len;
    return true;
}

bool nb_flow_report_del_file(void *report)
{
    (void)report;
    return true;
}

bool nb_flow_report_delete_all(void *report)
{
    (void)report;
    return true;
}

bool nb_flow_report_do_flow_data_ws(void *report, uint8_t *data,
                                    uint32_t len)
{
    (void)report;
    (void)data;
    (void)len;
    return true;
}

bool nb_flow_report_do_flow_resp_msg(void *report, void *msg)
{
    (void)report;
    (void)msg;
    return true;
}

bool nb_flow_report_init_list(void *report)
{
    (void)report;
    return true;
}

bool nb_flow_report_send_ws_handshake(void *report)
{
    (void)report;
    return true;
}

bool nb_flow_report_send_ws_pong(void *report)
{
    (void)report;
    return true;
}

size_t nb_flow_report_ws_fill_header(uint8_t *dst, uint8_t opcode,
                                     uint64_t len, bool mask)
{
    return nb_ws_client_fill_header(dst, opcode, len, mask);
}

void nb_flow_report_ws_fill_mask(uint8_t *mask)
{
    nb_ws_client_fill_mask(mask);
}

int nb_flow_report_buf_read_ws_head(buf_t *buf, uint8_t *opcode,
                                    uint64_t *len, bool *masked)
{
    return nb_ws_client_buf_read_ws_head(buf, opcode, len, masked);
}

void free_val_cb(dict *d, void *value)
{
    (void)d;
    nproxy_free(value);
}

int compare_cb_string(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return !ngx_str_equals(lhs, rhs);
}

uint64_t hash_cb_string(const void *key)
{
    const nb_str_t *str = key;
    return dictGenHashFunction(str->data, str->len);
}
