#ifndef N_PROXY_H
#define N_PROXY_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

/*
 * Type layouts in this header are reconstructed from DWARF in the 4.5
 * n-proxy reference build.
 * Function bodies in src/ are source-level reconstructions from the matching
 * DWARF line map, Intel disassembly and call graph.  This is audit code, not a
 * drop-in build of the vendor's complete tree: runtime services such as the
 * event loop, dict implementation and logging subsystem are declared here but
 * intentionally not reimplemented.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <time.h>
#include <regex.h>
#include <stdio.h>

#define N_PROXY_VERSION "4.5"
#define N_PROXY_SECTION_NAME "n-proxy"
#define N_PROXY_LOCAL_CHECK_INTERVAL_MS 10000U
#define N_PROXY_RULESET_CHECK_INTERVAL_MS 60000U
#define N_PROXY_S5_AUTH_VERSION 0x01U
#define N_PROXY_S5_VERSION 0x05U
#define N_PROXY_HTTP_AUTH_REQUIRED 407U
#define N_PROXY_ACL_BLOCKED 645U
#define N_PROXY_GENERIC_AUTH_FAILED 615U
#define N_PROXY_GENERIC_HTTP_FAILED 617U
#define N_PROXY_INTERNAL_ERROR 615U
#define N_PROXY_CLOSE_TIMEOUT 617U
#define N_PROXY_SERVER_THREADS_OFFSET 0x100248U
#define N_PROXY_SERVER_AUTHS_OFFSET 0x100258U
#define N_PROXY_THREAD_SIZE 0x23910U

typedef struct {
    size_t len;
    uint8_t *data;
} nb_str_t;

typedef struct nb_timer_s nb_timer_t;
typedef struct nb_timer_event_s nb_timer_event_t;
typedef void (*nb_timer_callback)(void *ctx, nb_timer_event_t *event,
                                 uint64_t now_time);

struct nb_timer_event_s {
    void *ctx;
    nb_timer_callback callback;
    uint64_t time;
    nb_timer_t *timer;
    nb_timer_event_t *prev;
    nb_timer_event_t *next;
};

struct nb_timer_s {
    uint64_t timeout;
    nb_timer_event_t *head;
    nb_timer_event_t *tail;
};


#define NPROXY_FORWARD_PROTO_TLS 4

typedef struct nb_forward_s {
    nb_str_t username;
    nb_str_t password;
    nb_str_t host;
    nb_str_t base64_auth;
    nb_str_t s5_auth;
    uint16_t port;
    uint8_t has_username;
    uint8_t proto;
    int udp_port;
} nb_forward_t;

typedef struct dict dict;
typedef struct work_thread_s work_thread_t;
typedef struct nb_server_s nb_server_t;
typedef struct nb_dns_query_s nb_dns_query_t;
typedef struct nb_dns_s nb_dns_t;
typedef struct nb_client_s nb_client_t;
typedef struct event_data_s event_data_t;
typedef void (*event_handler)(work_thread_t *, event_data_t *, uint32_t);

struct event_data_s {
    nb_client_t *client;
    void *xport;
    void *other_ctx;
    uint32_t other_index;
    event_handler handler;
    int fd;
    uint32_t reg_events;
};

typedef void (*nb_dns_callback)(work_thread_t *thread, void *original,
                               int status, struct sockaddr_storage *addr);

struct nb_dns_query_s {
    nb_str_t domain;
    uint32_t index;
    nb_dns_t *dns;
    void *original;
    nb_dns_callback callback;
    bool is_ipv6;
};

typedef struct {
    uint64_t rate;
    uint64_t full_time;
    uint64_t last_take;
} token_bucket_t;

typedef struct {
    uint8_t *start;
    uint8_t *end;
    uint8_t *pos;
    uint8_t *last;
} buf_t;

typedef struct {
    nb_str_t target_host;
    uint32_t target_ip;
    uint16_t target_port;
} nb_target_t;

typedef struct nb_target_ip_rule_s {
    uint32_t mask;
    bool any;
    dict *ip_pool;
    struct nb_target_ip_rule_s *next;
} nb_target_ip_rule_t;

typedef struct {
    nb_str_t rule;
    bool any;
    bool leaf;
    dict *domain_node_pool;
} nb_target_domain_node_t;

typedef struct {
    char filename[256];
    char prefix[16];
    uint32_t prefix_len;
    bool is_dir;
    bool need_check;
    uint64_t last_check_time;
    uint64_t last_modified_time;
    int st_nlink;
    dict *file_cache;
    dict *domain_node_pool;
    dict *port_pool;
    nb_target_ip_rule_t *ip_rule_list;
} nb_target_ruleset_t;

typedef struct {
    char filename[256];
    bool is_init;
    uint64_t last_check_time;
    uint64_t last_modified_time;
    dict *nat_cache;
} nb_nat_ruleset_t;

typedef struct {
    nb_str_t username;
    nb_str_t password;
    uint32_t rate_limit;
    nb_str_t egress_if_name;
    in_addr_t egress_ipv4_addr;
    struct in6_addr egress_ipv6_addr;
} nb_config_auth_local_user_t;

typedef struct {
    uint32_t user_num;
    nb_config_auth_local_user_t *users;
    bool merge_rate_limit;
} nb_config_auth_local_t;

typedef struct {
    nb_str_t server_host;
    uint16_t server_port;
} nb_config_remote_server_t;

typedef struct {
    uint32_t trans_type;
    uint32_t pool_size;
    nb_str_t if_name;
    in_addr_t bind_addr;
    uint32_t server_num;
    nb_config_remote_server_t *servers;
    nb_str_t server_path;
    bool use_virtual_ip;
    bool no_merge;
    bool no_whitelist;
    nb_str_t tag;
    uint32_t error_timeout;
    bool merge_rate_limit;
    bool is_priority;
    uint32_t cache_timeout;
    uint32_t retry_count;
    uint32_t retry_interval;
    regex_t stick_key;
    bool take_target_port;
    bool take_target_domain;
    nb_str_t egress_if_name;
    uint32_t egress_ip_interval_start;
    uint32_t egress_ip_interval_end;
    uint32_t egress_ip_mode;
    uint32_t egress_reload_interval;
} nb_config_auth_remote_t;

typedef struct {
    nb_str_t username;
    nb_str_t password;
    uint32_t rate_limit;
    uint32_t conn_limit;
    nb_forward_t forward;
} nb_config_auth_forward_user_t;

typedef struct {
    nb_str_t ip2location;
    uint32_t resource;
    nb_str_t resource_file;
    uint32_t user_num;
    nb_config_auth_forward_user_t *users;
} nb_config_auth_forward_t;

/* DWARF reports an empty jaguar configuration; keep one placeholder byte. */
typedef struct {
    uint8_t unused;
} nb_config_auth_jaguar_t;

typedef struct {
    uint32_t interval;
    nb_str_t log_path;
    uint32_t log_size;
    uint32_t log_num;
} nb_config_auth_log_t;

typedef struct {
    uint32_t server_num;
    nb_config_remote_server_t *servers;
    nb_str_t server_path;
    uint32_t interval;
    nb_str_t log_path;
    uint32_t log_num;
} nb_config_auth_log_report_t;

typedef struct {
    char filename[256];
    uint32_t ros_id;
    uint8_t no_bind;
    uint8_t forward_retry;
    uint32_t src_timeout;
    uint32_t dst_timeout;
    uint32_t reply_timeout;
    uint64_t jaguar_retry_interval;
    uint64_t global_limit;
    uint64_t port_limit;
    uint64_t rate_limit;
    bool merge_rate_limit;
    bool allow_internal_ip;
    bool show_auth_message;
    bool show_jaguar_message;
    bool is_ini;
    uint64_t last_check_time;
    uint64_t last_modified_time;
} nb_config_global_t;

typedef struct {
    uint16_t type;
    uint16_t index;
    bool need_start;
    union {
        nb_config_auth_local_t local;
        nb_config_auth_remote_t remote;
        nb_config_auth_forward_t forward;
        nb_config_auth_jaguar_t jaguar;
        uint8_t opaque[208];
    } config;
    nb_config_auth_log_t access_log;
    nb_config_auth_log_t flow_log;
    nb_config_auth_log_t stats_log;
    nb_config_auth_log_t detail_log;
    nb_config_auth_log_t count_log;
    nb_config_auth_log_report_t flow_report;
    nb_config_auth_log_report_t stats_report;
} nb_config_auth_t;

typedef struct {
    uint16_t port_agent_data;
    uint16_t port_health;
    int thread_core;
} nb_config_thread_t;

typedef struct {
    uint32_t port_id;
    in_addr_t addr;
    in_addr_t ipv4_addr;
    struct in6_addr ipv6_addr;
    union {
        in_addr_t egress_ipv4_addr[1024];
        struct in6_addr egress_ipv6_addr[1024];
    } egress;
    nb_str_t egress_if_names[1024];
    uint32_t egress_addr_total;
    nb_str_t name;
    nb_str_t egress_if_name;
    uint32_t port_start;
    uint32_t port_end;
    uint8_t listentbl;
    bool allow_udp;
    nb_forward_t forward;
    int8_t auth_index;
    uint8_t has_level;
    void *queue_level_ip[10];
    uint32_t max_level_user[10];
} nb_config_port_t;

typedef struct {
    uint32_t thread_num;
    uint32_t work_thread_num;
    nb_config_thread_t *threads;
    nb_config_global_t config_global;
    in_addr_t dns_server[3];
    uint32_t dns_ns_count;
    nb_str_t nat_file;
    nb_str_t white_list_file;
    nb_str_t black_list_file;
    nb_str_t ads_list_file;
    nb_str_t direct_list_file;
    uint16_t port_agent_data;
    uint16_t port_health;
    uint8_t ip_restrict_mode;
    nb_str_t ip_restrict_file;
    bool ipv6_model;
    bool auth_by_target;
    bool auth_follow;
    dict *auth_follow_dict;
    nb_str_t real_ip_header;
    uint32_t ipc_queue_size;
    uint32_t auth_num;
    nb_config_auth_t *auths;
    uint32_t listen_count;
    uint32_t port_num;
    nb_config_port_t *ports;
} nb_config_server_t;

typedef struct {
    nb_str_t uname;
    nb_str_t passwd;
    token_bucket_t bucket_up;
    token_bucket_t bucket_down;
    nb_str_t egress_if_name;
    in_addr_t egress_ipv4_addr;
    struct in6_addr egress_ipv6_addr;
} nb_auth_user_info_t;

typedef void (*nb_auth_callback)(void *arg, uint64_t session,
                                uint32_t code, uint32_t from_ipc_id,
                                nb_auth_user_info_t *info);

typedef struct {
    uint64_t session;
    nb_str_t username;
    nb_str_t password;
    int8_t auth_index;
    uint8_t listen_proto;
    uint32_t port_id;
    in_addr_t bind_addr;
    uint32_t localaddr;
    uint16_t localport;
    uint32_t peeraddr;
    nb_target_t acl_match;
    uint32_t from_ipc_id;
    nb_auth_callback auth_callback;
} nb_auth_request_msg_t;

typedef struct {
    uint64_t session;
    int8_t auth_index;
    uint32_t code;
    in_addr_t virtual_ip;
    uint64_t next_verify;
    nb_str_t log_token;
    token_bucket_t *bucket_up;
    token_bucket_t *bucket_down;
    nb_forward_t *forward;
    nb_str_t egress_if_name;
    in_addr_t egress_ipv4_addr;
    struct in6_addr egress_ipv6_addr;
    nb_str_t real_ip;
    nb_str_t replace_mode;
    nb_auth_callback auth_callback;
} nb_auth_result_msg_t;

typedef struct {
    uint64_t session;
    uint8_t listen_proto;
    nb_target_t acl_match;
    int8_t auth_index;
    uint32_t from_ipc_id;
    nb_auth_callback auth_callback;
} nb_acl_request_msg_t;

typedef struct {
    uint64_t session;
    uint32_t code;
    nb_auth_callback auth_callback;
} nb_acl_result_msg_t;

typedef struct {
    uint64_t session;
    int8_t auth_index;
    uint32_t from_ipc_id;
} nb_verify_request_msg_t;

typedef struct {
    uint64_t session;
    uint32_t code;
    uint64_t next_verify;
} nb_verify_result_msg_t;

typedef struct nb_conn_pool_s nb_conn_pool_t;

struct nb_conn_pool_s {
    work_thread_t *thread;
    char if_name[0x40];
    uint32_t bind_addr;
    uint32_t pool_size;
    uint32_t index;
    uint32_t _pad;
    nb_client_t *members[];
};

typedef struct bjson_val_s bjson_val_t;
typedef struct {
    size_t len;
    char *data;
} bjson_str_t;

uint32_t bjson_array_len(bjson_val_t *val);
bool bjson_array_get_string(bjson_val_t *val, uint32_t index,
                            char **out, size_t *len);
bjson_val_t *bjson_array_get(bjson_val_t *val, uint32_t index);
bjson_val_t *bjson_object_get(bjson_val_t *val, const char *key);
int64_t bjson_get_int(bjson_val_t *val);
uint64_t bjson_get_uint(bjson_val_t *val);
bool bjson_get_bool(bjson_val_t *val);
char *bjson_get_string(bjson_val_t *val);
size_t bjson_get_string_len(bjson_val_t *val);
uint32_t bjson_object_len(bjson_val_t *val);

typedef bool (*nb_auth_do_load_config)(void *, nb_config_auth_t *);
typedef bool (*nb_auth_do_init)(void *);
typedef void (*nb_auth_do_check)(void *, uint64_t);
typedef void (*nb_auth_do_free)(void *);
typedef void (*nb_auth_do_auth)(void *, nb_auth_request_msg_t *);
typedef void (*nb_auth_do_client_close)(void *, uint64_t);
typedef void (*nb_auth_do_acl)(void *, nb_acl_request_msg_t *);
typedef void (*nb_auth_do_flow_log)(void *, void *);
typedef void (*nb_auth_do_count_log)(void *, void *);

typedef struct {
    work_thread_t *thread;
    nb_server_t *server;
    uint32_t index;
    uint16_t type;
    bool need_start;
    nb_target_ruleset_t white_cache;
    uint64_t last_white_file_check_time;
    time_t last_white_file_modified_time;
    nb_target_ruleset_t black_cache;
    uint64_t last_black_file_check_time;
    time_t last_black_file_modified_time;
    nb_auth_do_load_config do_load_config;
    nb_auth_do_init do_init;
    nb_auth_do_check do_check;
    nb_auth_do_free do_free;
    nb_auth_do_auth do_auth;
    nb_auth_do_client_close do_client_close;
    nb_auth_do_acl do_acl;
    void *do_verify;
    nb_auth_do_flow_log do_flow_log;
    nb_auth_do_count_log do_count_log;
    void *access_log;
    void *charge_flow_log;
    void *stats_flow_log;
    void *detail_flow_log;
    void *charge_flow_report;
    void *stats_flow_report;
    void *count_log;
} nb_auth_base_t;

typedef struct {
    nb_auth_base_t base;
    nb_config_auth_t *conf;
    dict *user_db;
    dict *session_cache;
    uint64_t last_show_cache_time;
} nb_auth_local_t;

typedef struct {
    nb_str_t username;
    nb_str_t password;
    nb_forward_t *forward;
    uint32_t rate_limit;
    dict *session_cache;
    uint32_t conn_limit;
    token_bucket_t bucket_up;
    token_bucket_t bucket_down;
} nb_auth_forward_user_t;

typedef struct {
    nb_auth_base_t base;
    nb_config_auth_t *conf;
    dict *user_db;
    dict *resource_cache;
    uint64_t last_resource_file_check_time;
    time_t last_resource_file_modified_time;
    dict *session_cache;
} nb_auth_forward_t;

typedef struct {
    nb_auth_base_t base;
    dict *session_cache;
} nb_auth_jaguar_t;

typedef struct nb_auth_remote_s nb_auth_remote_t;

typedef struct {
    uint64_t session;
    uint32_t port_id;
    in_addr_t bind_addr;
    uint8_t listen_proto;
    nb_target_t acl_match;
    uint32_t from_ipc_id;
    nb_auth_callback callback;
    uint32_t white_version;
    uint32_t black_version;
    nb_str_t user_key;
    nb_str_t user_token;
    nb_str_t detail_token;
} nb_session_node_t;

typedef struct {
    nb_auth_remote_t *auth;
    nb_str_t user_token;
    uint32_t conn_limit;
    uint32_t user_level;
    uint32_t rate;
    token_bucket_t inline_bucket_up;
    token_bucket_t inline_bucket_down;
    token_bucket_t *bucket_up;
    token_bucket_t *bucket_down;
    dict *authenticated_session_cache;
    uint64_t auth_time;
    uint64_t cache_time;
    uint64_t cache_expire_time;
    nb_timer_event_t timeout;
} nb_user_token_node_t;

typedef struct {
    nb_auth_remote_t *auth;
    nb_str_t user_key;
    nb_str_t user_token;
    nb_str_t log_token;
    nb_str_t flow_token;
    nb_str_t stats_token;
    nb_str_t detail_token;
    nb_str_t real_ip;
    nb_str_t replace_mode;
    bool has_forword;
    nb_forward_t forward;
    uint32_t white_version;
    bool allow_all;
    nb_target_ruleset_t *white_cache;
    uint32_t black_version;
    nb_target_ruleset_t *black_cache;
    in_addr_t egress_ipv4_addr;
    struct in6_addr egress_ipv6_addr;
    bool auth_egress_addr;
    dict *pending_auth_session_cache;
    dict *pending_verify_session_cache;
    dict *authenticated_session_cache;
    uint64_t auth_time;
    uint64_t cache_time;
    uint64_t ip_distribute_time;
    uint64_t ip_expire_time;
    uint64_t cache_expire_time;
    uint64_t next_verify;
    uint64_t verify_time;
    nb_timer_event_t timeout;
} nb_user_key_node_t;

typedef struct {
    nb_auth_remote_t *auth;
    nb_str_t user_key;
    uint32_t code;
    nb_timer_event_t timeout;
} nb_user_key_failed_node_t;

typedef struct {
    nb_auth_remote_t *auth;
    uint32_t request_id;
    uint32_t type;
    uint64_t session;
    uint32_t port_id;
    in_addr_t bind_addr;
    nb_str_t user_key;
    buf_t request_buf;
    uint32_t retry_count;
    nb_timer_event_t timeout;
    uint64_t start_time;
} nb_auth_request_node_t;

struct nb_auth_remote_s {
    nb_auth_base_t base;
    nb_config_auth_t *conf;
    bool auth_follow;
    bool ipv6_model;
    in_addr_t egress_ipv4_addr[1024];
    uint32_t egress_addr_total;
    uint32_t egress_addr_pos;
    nb_conn_pool_t *auth_conn_pool;
    nb_conn_pool_t *verify_conn_pool;
    dict *auth_conn_pool_extra;
    dict *verify_conn_pool_extra;
    uint32_t request_id;
    dict *session_cache;
    dict *auth_request_cache;
    dict *user_key_cache;
    dict *user_token_cache;
    dict *user_key_failed_cache;
    event_data_t ev_data;
    int auth_fds[4];
    event_data_t auth_ev[4];
    uint32_t auth_fd_count;
    uint32_t auth_fd_index;
    nb_timer_t request_timer;
    nb_timer_t cache_timer;
    nb_timer_t error_timer;
    nb_timer_t user_key_timer;
    uint64_t last_load_egress_addr_time;
    uint64_t last_show_cache_time;
};

nb_auth_local_t *nb_auth_local_create(nb_server_t *server,
                                    work_thread_t *thread,
                                    uint32_t index);
bool nb_auth_local_do_load_config(nb_auth_local_t *auth,
                                 nb_config_auth_t *conf);
bool nb_auth_local_do_init(nb_auth_local_t *auth);
void nb_auth_local_do_check(nb_auth_local_t *auth, uint64_t now_ms);
void nb_auth_local_do_free(nb_auth_local_t *auth);
void nb_auth_local_do_auth(nb_auth_local_t *auth, nb_auth_request_msg_t *msg);
void nb_auth_local_do_client_close(nb_auth_local_t *auth, uint64_t session);
void nb_auth_local_do_acl(nb_auth_local_t *auth, nb_acl_request_msg_t *msg);
void nb_auth_local_do_flow_log(nb_auth_local_t *auth, void *msg);
void nb_auth_local_do_count_log(nb_auth_local_t *auth, void *msg);
void local_user_free_cb(dict *d, nb_auth_user_info_t *user);
int ngx_str_compare_cb(dict *d, const void *lhs, const void *rhs);
uint64_t ngx_str_hash_cb(const void *key);
int uint64_compare_cb(dict *d, const void *lhs, const void *rhs);
uint64_t uint64_hash_cb(const void *key);

typedef struct {
    size_t len;
    uint8_t *data;
} s5_method_request_t;

typedef struct {
    uint8_t ver;
    uint8_t nmethods;
    uint8_t methods[];
} s5_method_request_wire_t;

typedef struct {
    uint8_t ver;
    uint8_t method;
} s5_method_reply_t;

typedef struct {
    uint8_t ver;
    uint8_t ulen;
    uint8_t uname[];
} s5_auth_request_uname_t;

typedef struct {
    uint8_t plen;
    uint8_t passwd[];
} s5_auth_request_passwd_t;

typedef struct {
    uint8_t ver;
    s5_auth_request_uname_t uname;
} s5_auth_request_t;

typedef union {
    struct {
        in_addr_t addr;
        in_port_t port;
    } ipv4;
    struct {
        uint8_t len;
        uint8_t domain[];
    } domain;
    struct {
        struct in6_addr addr;
        in_port_t port;
    } ipv6;
    uint8_t raw[18];
} s5_dst_or_bnd_t;

typedef struct {
    uintptr_t http_version;
    uintptr_t code;
    uintptr_t count;
    uint8_t *start;
    uint8_t *end;
} ngx_http_status_t;

typedef struct {
    uint8_t ver;
    uint8_t cmd;
    uint8_t rsv;
    uint8_t atyp;
    s5_dst_or_bnd_t dst;
} s5_cmd_request_t;

typedef struct {
    uint8_t ver;
    uint8_t rep;
    uint8_t rsv;
    uint8_t atyp;
    s5_dst_or_bnd_t bnd;
} s5_cmd_reply_t;

typedef struct {
    struct iovec header_seg[10];
    size_t header_seg_count;
    uint32_t state;
    uint16_t http_minor;
    uint16_t http_major;
    uintptr_t method;
    uintptr_t http_version;
    uint8_t *header_name_start;
    uint8_t *header_name_end;
    uint8_t *header_start;
    uint8_t *header_end;
    uintptr_t lowcase_index;
    uint8_t lowcase_header[32];
    uint8_t *request_start;
    uint8_t *request_end;
    uint8_t *method_end;
    uint8_t *schema_start;
    uint8_t *schema_end;
    uint8_t *uri_start;
    uint8_t *uri_end;
    nb_str_t host;
    uint16_t port;
    uint32_t content_length;
    ngx_http_status_t status;
} http_ctx_t;

/*
 * Jaguar agent transport.
 *
 * The control channel is a non-blocking UDP socket.  Connection requests are
 * keyed by a 32-bit request id and retried up to three times.  The data channel
 * is a TCP listener; accepted sockets wait for an 11-byte frame whose first
 * two bytes are the big-endian magic 0x7bac, followed by the result code and
 * the big-endian request id.
 */
typedef void (*nb_agent_callback)(void *original, int status);

typedef struct nb_jaguar_forward_s {
    work_thread_t *thread;
    bool is_init;
    uint32_t request_id;
    dict *request_cache;
    uint16_t link_port;
    event_data_t link_listen;
    event_data_t ctrl_data;
    uint8_t buf[65536];
} nb_jaguar_forward_t;

typedef struct nb_data_connect_s {
    struct nb_data_connect_s *next;
    nb_jaguar_forward_t *jaguar_forward;
    work_thread_t *thread;
    uint8_t buf[11];
    uint16_t pos;
    struct sockaddr_in sdk_addr;
    event_data_t connect_ev_data;
    nb_timer_event_t tcp_conn_timeout;
} nb_data_connect_t;

typedef struct {
    nb_data_connect_t *head;
    nb_data_connect_t *tail;
} nb_data_connect_list_t;

typedef struct nb_forward_ctrl_request_s {
    nb_jaguar_forward_t *jaguar_forward;
    uint32_t request_id;
    uint32_t retry_count;
    uint64_t client_session;
    nb_agent_callback callback;
    uint64_t start_time;
    uint64_t last_send_time;
    buf_t buf;
    struct sockaddr_in ctrl_addr;
    nb_timer_event_t timeout;
} nb_forward_ctrl_request_t;

typedef struct {
    size_t len;
    buf_t key_len_buf;
    uint32_t count;
    uint32_t key_len;
    uint32_t c;
    int16_t half;
} bjson_raw_object_ctx_t;

bool bjson_raw_write_object(buf_t *buf, size_t count);
bool bjson_raw_write_object_by_array(buf_t *buf, size_t count,
                                     size_t *key_lens);
bool bjson_raw_write_object_key(buf_t *buf, const char *key, size_t len);
bool bjson_raw_write_string(buf_t *buf, const char *val, size_t len);
bool bjson_raw_write_int(buf_t *buf, int64_t val);
bool bjson_raw_write_uint(buf_t *buf, uint64_t val);
bool bjson_raw_write_bool(buf_t *buf, bool val);
bool bjson_raw_write_null(buf_t *buf);
bool bjson_raw_read_object(buf_t *buf, bjson_raw_object_ctx_t *ctx);
bool bjson_raw_read_object_key(buf_t *buf, bjson_raw_object_ctx_t *ctx,
                               bjson_str_t *val, bool copy);
bool bjson_raw_read_string(buf_t *buf, bjson_str_t *val, bool copy);
bool bjson_raw_read_int(buf_t *buf, int64_t *val);
bool bjson_raw_read_uint(buf_t *buf, uint64_t *val);
bool bjson_raw_read_bool(buf_t *buf, bool *val);
bool bjson_raw_read_skip(buf_t *buf);
void nb_md5(const uint8_t *data, size_t len, uint8_t digest[16]);

typedef struct nb_tcp_client_s nb_tcp_client_t;

typedef struct nb_log_file_s nb_log_file_t;

struct nb_log_file_s {
    FILE *file;
    char path[256];
    uint32_t max_size;
    uint32_t max_num;
};

typedef struct nb_ws_client_s nb_ws_client_t;

struct nb_ws_client_s {
    work_thread_t *thread;
    char if_name[0x40];
    uint32_t bind_addr;
    uint16_t state;
    uint16_t retry;
    char host[0x100];
    uint16_t port;
    char path[0x100];
    uint32_t reconn_inval;
    uint32_t reconn_cnt;
    uint32_t heartbeat_timeout;
    void *original;
    void *data_func;
    void *init_func;
    void *close_func;
    int fd;
    nb_dns_query_t *dns_query;
    event_data_t ws_ev;
    struct sockaddr_in addr;
    buf_t send_buf;
    buf_t recv_buf;
    bool handshake_done;
    uint64_t last_recv;
    uint64_t last_connect;
};

typedef struct nb_udp_client_s nb_udp_client_t;

struct nb_udp_client_s {
    work_thread_t *thread;
    char if_name[0x40];
    uint32_t bind_addr;
    uint16_t state;
    uint16_t retry;
    char host[0x100];
    uint16_t port;
    char server_path[0x100];
    uint32_t reconn_inval;
    uint32_t reconn_cnt;
    uint32_t heartbeat_timeout;
    void *original;
    void *data_func;
    void *init_func;
    void *close_func;
    int fd;
    nb_dns_query_t *dns_query;
    event_data_t udp_ev;
    struct sockaddr_in addr;
    uint64_t last_recv;
    uint64_t last_connect;
};


struct nb_tcp_client_s {
    work_thread_t *thread;
    char if_name[0x40];
    uint32_t bind_addr;
    uint16_t state;
    uint16_t retry;
    char host[0x100];
    uint16_t port;
    char server_path[0x100];
    uint32_t reconn_inval;
    uint32_t reconn_cnt;
    uint32_t heartbeat_timeout;
    void *original;
    void *data_func;
    void *init_func;
    void *close_func;
    int fd;
    nb_dns_query_t *dns_query;
    event_data_t connect_ev;
    struct sockaddr_in addr;
    buf_t send_buf;
    buf_t recv_buf;
    uint64_t last_recv;
    uint64_t last_connect;
};


typedef void (*nb_ipc_callback)(work_thread_t *thread, uint32_t self,
                               uint32_t from, uint32_t type, void *data);

typedef struct {
    uint32_t from;
    uint32_t type;
    void *data;
} nb_ipc_event_t;

typedef struct {
    uint32_t id;
    uint32_t queue_size;
    nb_ipc_event_t *queue;
    uint32_t front;
    uint32_t rear;
    event_data_t ev_data;
    work_thread_t *thread;
    nb_ipc_callback callback;
} nb_ipc_queue_t;

typedef struct {
    nb_ipc_queue_t rx;
    nb_ipc_queue_t tx;
} nb_ipc_t;


struct nb_dns_s {
    in_addr_t config_dns_server[3];
    struct sockaddr_in server_addr[3];
    uint32_t ns_count;
    work_thread_t *thread;
    uint32_t index;
    uint16_t tid;
    uint16_t _pad;
    dict *request_cache;
    dict *request_cache_v6;
    dict *pending;
    dict *cache;
    dict *cache_v6;
    event_data_t ev_data;
    uint64_t load_server_addr_time;
    time_t last_resolv_file_modified_time;
    nb_timer_t request_udp_timer;
    nb_timer_t request_tcp_timer;
    nb_timer_t cache_timer;
};

typedef struct {
    event_data_t *ev_data_in;
    event_data_t *ev_data_out;
    buf_t buf;
    uint64_t sum;
    uint32_t mss;
    token_bucket_t *bucket;
    token_bucket_t *global_bucket;
    uint8_t tw_node[40];
} nb_client_relay_t;

struct nb_client_s {
    struct nb_client_s *next;
    nb_server_t *server;
    work_thread_t *thread;
    nb_dns_query_t *dns_query;
    uint64_t session;
    bool do_auth;
    int8_t auth_index;
    uint32_t port_id;
    nb_str_t username;
    nb_str_t password;
    nb_target_t acl_match;
    in_addr_t virtual_ip;
    uint64_t last_verify;
    uint64_t next_verify;
    nb_str_t log_token;
    token_bucket_t *bucket_up;
    token_bucket_t *bucket_down;
    nb_str_t real_ip;
    nb_str_t replace_mode;
    struct sockaddr_in addr;
    event_data_t connect_ev_data;
    struct sockaddr_in localaddr;
    struct sockaddr_in dst_addr;
    event_data_t tcp_dst_ev_data;
    struct sockaddr_in udp_src_addr;
    struct sockaddr_in udp_dst_addr;
    event_data_t udp_src_ev_data;
    event_data_t udp_dst_ev_data;
    struct sockaddr_in listen_addr;
    struct sockaddr_in peer_addr;
    struct sockaddr_storage dst_addr_ipv6;
    struct sockaddr_in6 udp_dst_addr_ipv6;
    struct sockaddr_in6 peer_addr_ipv6;
    nb_str_t egress_if_name;
    in_addr_t egress_ipv4_addr;
    struct in6_addr egress_ipv6_addr;
    struct sockaddr_in sdk_addr;
    uint8_t tcp_conn_timeout[48];
    uint8_t tcp_dst_timeout[48];
    uint8_t flow_timeout[48];
    uint8_t reply_timeout[48];
    uint8_t verify_timeout[48];
    uint64_t last_reply_time;
    uint64_t create_time;
    uint64_t first_data_time;
    uint64_t conn_start_time;
    nb_client_relay_t up;
    nb_client_relay_t down;
    http_ctx_t http_ctx;
    http_ctx_t http_resp_ctx;
    uint16_t s5_udp_header_len;
    int8_t s5_auth_state;
    uint8_t retry;
    bool is_auth_forward;
    nb_forward_t *forward;
    uint16_t needrecv;
    uint16_t error_code;
    bool is_ipv6;
    bool tun_ready;
    uint8_t listen_proto;
    uint8_t is_udp;
    bool is_ctrl_ready;
    uint8_t code_key;
    uint8_t model;
    uint32_t idle_timeout;
    uint32_t request_id;
};

#if defined(__cplusplus)
#define N_PROXY_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define N_PROXY_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

N_PROXY_STATIC_ASSERT(sizeof(nb_str_t) == 16, "nb_str_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(token_bucket_t) == 24, "token_bucket_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_target_t) == 24, "nb_target_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_target_ip_rule_t) == 24,
                     "nb_target_ip_rule_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_target_domain_node_t) == 32,
                     "nb_target_domain_node_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_target_ruleset_t) == 336,
                     "nb_target_ruleset_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_nat_ruleset_t) == 288,
                     "nb_nat_ruleset_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_auth_local_user_t) == 80,
                     "nb_config_auth_local_user_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_forward_t) == 88, "nb_forward_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_remote_server_t) == 24,
                     "nb_config_remote_server_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_auth_forward_user_t) == 128,
                     "nb_config_auth_forward_user_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_auth_log_t) == 32,
                     "nb_config_auth_log_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_auth_log_report_t) == 64,
                     "nb_config_auth_log_report_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_auth_t) == 504, "nb_config_auth_t ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_config_auth_t, access_log) == 0xd8,
                     "nb_config_auth_t.access_log ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_config_auth_t, stats_report) == 0x1b8,
                     "nb_config_auth_t.stats_report ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_server_t) == 536,
                     "nb_config_server_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_thread_t) == 8,
                     "nb_config_thread_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_port_t) == 33072,
                     "nb_config_port_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_config_global_t) == 336,
                     "nb_config_global_t ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_config_server_t, config_global) == 0x10,
                     "nb_config_server_t.config_global ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_config_server_t, auth_num) == 0x1fc,
                     "nb_config_server_t.auth_num ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_config_server_t, auths) == 0x200,
                     "nb_config_server_t.auths ABI");
#if defined(__linux__)
N_PROXY_STATIC_ASSERT(sizeof(nb_config_auth_remote_t) == 208,
                     "nb_config_auth_remote_t ABI");
#endif
N_PROXY_STATIC_ASSERT(sizeof(nb_auth_user_info_t) == 120,
                     "nb_auth_user_info_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_auth_request_msg_t) == 104,
                     "nb_auth_request_msg_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_auth_result_msg_t) == 152,
                     "nb_auth_result_msg_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_acl_request_msg_t) == 56,
                     "nb_acl_request_msg_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_acl_result_msg_t) == 24,
                     "nb_acl_result_msg_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_auth_base_t) == 864, "nb_auth_base_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_jaguar_forward_t) == 65664,
                     "nb_jaguar_forward_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_data_connect_t) == 152,
                     "nb_data_connect_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_forward_ctrl_request_t) == 144,
                     "nb_forward_ctrl_request_t ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_auth_local_t) == 896, "nb_auth_local_t ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_auth_local_t, conf) == 0x360,
                     "nb_auth_local_t.conf ABI");
N_PROXY_STATIC_ASSERT(sizeof(http_ctx_t) == 384, "http_ctx_t ABI");
N_PROXY_STATIC_ASSERT(offsetof(http_ctx_t, host) == 0x140,
                     "http_ctx_t.host ABI");
N_PROXY_STATIC_ASSERT(offsetof(http_ctx_t, status) == 0x158,
                     "http_ctx_t.status ABI");
N_PROXY_STATIC_ASSERT(sizeof(nb_client_t) == 2056, "nb_client_t ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_client_t, http_ctx) == 0x4e0,
                     "nb_client_t.http_ctx ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_client_t, dst_addr) == 0x110,
                     "nb_client_t.dst_addr ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_client_t, tcp_dst_ev_data) == 0x120,
                     "nb_client_t.tcp_dst_ev_data ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_client_t, dst_addr_ipv6) == 0x1f0,
                     "nb_client_t.dst_addr_ipv6 ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_client_t, up) == 0x3f0,
                     "nb_client_t.up ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_client_t, down) == 0x468,
                     "nb_client_t.down ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_client_t, forward) == 0x7e8,
                     "nb_client_t.forward ABI");
N_PROXY_STATIC_ASSERT(offsetof(nb_client_t, request_id) == 0x800,
                     "nb_client_t.request_id ABI");

/* Runtime functions used by the reconstructed control flow. */
void *nproxy_calloc(size_t n, size_t size);
void nproxy_free(void *ptr);
dict *dictCreate(void);
dict *dictCreateInt(void);
int dictAdd(dict *d, void *key, void *value);
int dictDelete(dict *d, const void *key);
void *dictFetchValue(dict *d, const void *key);
void *dictFind(dict *d, const void *key);
int dictEmpty(dict *d, void *privdata);
size_t dictSize(dict *d);
void dictRelease(dict *d);
uint64_t dictGenHashFunction(const void *key, size_t len);
bool ngx_str_copy(nb_str_t *dst, const nb_str_t *src);
bool ngx_str_init(nb_str_t *dst, const void *data, size_t len);
bool ngx_str_update(nb_str_t *dst, const nb_str_t *src);
bool ngx_str_equals(const nb_str_t *lhs, const nb_str_t *rhs);
bool nb_str_equals_ct(const nb_str_t *lhs, const nb_str_t *rhs);
void nb_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void nb_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len, uint8_t out[32]);
void nb_pbkdf2_sha256(const uint8_t *pass, size_t pass_len,
                      const uint8_t *salt, size_t salt_len,
                      uint32_t iterations, uint8_t *out, size_t out_len);
bool nb_password_verify(const nb_str_t *stored, const nb_str_t *plain);
bool ngx_str_equals_nocase(const nb_str_t *lhs, const nb_str_t *rhs);
uint64_t dictGenCaseHashFunction(const void *key, size_t len);
void token_bucket_init(token_bucket_t *tb, uint64_t rate, uint64_t bucket_size);
uint64_t token_bucket_take(token_bucket_t *tb, uint64_t tokens);
void token_bucket_wait(token_bucket_t *tb, uint64_t tokens);
bool token_bucket_take_udp(token_bucket_t *tb, uint64_t tokens);
bool nb_auth_log_load_config(nb_auth_local_t *auth, nb_config_auth_t *conf);
bool nb_auth_log_init(nb_auth_local_t *auth);
void nb_auth_log_free(nb_auth_local_t *auth);
void nb_count_log_do_msg(void *log, void *msg, void *user);
void nb_flow_log_do_msg(void *log, void *msg, void *user);
void nb_flow_report_do_msg(void *report, void *msg, void *user);
void nb_auth_finish_auth(nb_server_t *server, uint32_t auth_index,
                        nb_auth_result_msg_t *result);
void nb_auth_finish_acl(nb_server_t *server, uint32_t auth_index,
                       nb_acl_result_msg_t *result);
void nb_forward_member_free(nb_forward_t *forward);
void nb_client_log_debug(nb_client_t *client, uint32_t code, const char *text);
void nb_client_log_error(nb_client_t *client, uint32_t code, const char *text);
void nb_client_close(nb_client_t *client);
void nb_client_reset_auth(nb_client_t *client);
nb_client_t *nb_client_new(work_thread_t *thread);
void nb_client_free(nb_client_t *client);
void nb_client_check_to_free(work_thread_t *thread);
int nb_http_upstream_pool_take(uint32_t ip, uint16_t port);
void nb_http_upstream_pool_attach(nb_client_t *client, uint32_t ip,
                                  uint16_t port);
bool nb_http_upstream_pool_release(nb_client_t *client);
bool nb_http_upstream_pool_enabled(void);
void nb_http_upstream_pool_check(uint64_t now_ms);
void nb_http_upstream_pool_close_all(void);
void nb_http_upstream_pool_close_all(void);
ssize_t nb_splice_relay(nb_client_t *client, nb_client_relay_t *relay);
bool nb_splice_pending(nb_client_t *client, nb_client_relay_t *relay);
void nb_splice_clear(nb_client_t *client);
void nb_client_flow_timeout(void *ctx, nb_timer_event_t *event,
                            uint64_t now_time);
void nb_client_reply_timeout(void *ctx, nb_timer_event_t *event,
                             uint64_t now_time);
void nb_client_verify_timeout(void *ctx, nb_timer_event_t *event,
                              uint64_t now_time);
void buf_free(buf_t *buf);
void buf_drain(buf_t *buf);
void on_client_first_data(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events);
void on_client_connect(work_thread_t *thread, event_data_t *ev_data,
                       uint32_t events);
void on_client_connect_timeout(void *ctx, nb_timer_event_t *event,
                               uint64_t now_time);
void relay_timewheel_cb(work_thread_t *thread, void *ctx);
int tcp_relay_out(nb_client_t *client, nb_client_relay_t *relay);
void client_relay_pace_check(work_thread_t *thread, uint64_t now);
bool tcp_relay(nb_client_t *client, nb_client_relay_t *relay);
void on_tcp_relay(work_thread_t *thread, event_data_t *ev_data,
                  uint32_t events);
void on_client_haproxy_first(work_thread_t *thread, event_data_t *ev_data,
                             uint32_t events);
void on_client_haproxy_v1_first(work_thread_t *thread,
                               event_data_t *ev_data, uint32_t events);
void on_client_haproxy_v2_first(work_thread_t *thread,
                               event_data_t *ev_data, uint32_t events);
void on_client_haproxy_v1(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events);
void on_client_haproxy_v2(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events);
void haproxy_add_handler(work_thread_t *thread, event_data_t *ev_data,
                         uint32_t events, uint8_t first_byte,
                         event_handler handler);
void haproxy_on_rcv_timeout(void *ctx, nb_timer_event_t *event,
                            uint64_t now_time);
bool get_realy_addr_by_haproxy_v1(const char *line, in_addr_t *addr,
                                  uint16_t *port);
bool haproxy_v1_to_http(char *line, size_t len);
bool nb_target_match_in_cache(nb_target_ruleset_t *cache, nb_target_t *match);
void nb_target_match_check(nb_target_ruleset_t *cache, uint64_t now_ms);
void nb_target_match_member_empty(nb_target_ruleset_t *cache);
bool nb_target_match_fill_cache_by_file(nb_target_ruleset_t *cache,
                                       const char *filename);
uint32_t nb_nat_match_in_cache(nb_nat_ruleset_t *cache, uint32_t src_ip);
void nb_nat_match_check(nb_nat_ruleset_t *cache, uint64_t now_ms);
bool nb_nat_match_fill_cache_by_file(nb_nat_ruleset_t *cache,
                                    const char *filename);
bool ev_add_event(int ep_fd, event_data_t *ev_data, uint32_t events,
                  event_handler handler);
bool buf_alloc(buf_t *buf, size_t size);
void http_ctx_reset(http_ctx_t *ctx);
bool http_ctx_adj_buf(http_ctx_t *ctx, buf_t *buf, size_t size);
int64_t ngx_http_parse_request_line_buf(http_ctx_t *ctx, buf_t *buf);
int64_t ngx_http_parse_header_line_buf(http_ctx_t *ctx, buf_t *buf,
                                       int allow_underscores);
int64_t ngx_http_parse_status_line_buf(http_ctx_t *ctx, buf_t *buf);
int64_t ngx_decode_base64(nb_str_t *dst, nb_str_t *src);
void stop_relay_cb(work_thread_t *thread, event_data_t *ev_data,
                   uint32_t events);
bool http_skip_payload(http_ctx_t *ctx, uint8_t *begin, uint8_t *end,
                       uint8_t index);
void http_cmd_resp(nb_client_t *client);
void http_on_request_line(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events);
void http_on_request_header(work_thread_t *thread, event_data_t *ev_data,
                            uint32_t events);
void http_on_auth_resp(nb_client_t *client, uint32_t code);
void http_do_conn_dst(nb_client_t *client);
void http_on_connect_dst(work_thread_t *thread, event_data_t *ev_data,
                         uint32_t events);
void s5_on_handshake(work_thread_t *thread, event_data_t *ev_data,
                     uint32_t events);
void s5_on_auth(work_thread_t *thread, event_data_t *ev_data,
                uint32_t events);
void s5_on_request(work_thread_t *thread, event_data_t *ev_data,
                   uint32_t events);
void s5_on_cmd_connect(work_thread_t *thread, event_data_t *ev_data,
                       s5_cmd_request_t *req);
void s5_do_conn_dst(nb_client_t *client);
void s5_on_connect_dst(work_thread_t *thread, event_data_t *ev_data,
                       uint32_t events);

/* Reconstructed helper ABI, kept distinct from the reconstructed functions. */
void http_on_dns_resp(work_thread_t *thread, void *original, int status,
                      struct sockaddr_storage *addr);
nb_dns_query_t *nb_dns_query(nb_dns_t *dns, const char *host, size_t host_len,
                           void *original, nb_dns_callback callback,
                           bool is_ipv6);
void nb_dns_cancel(nb_dns_t *dns, nb_dns_query_t *query);
bool nb_dns_create(nb_dns_t *dns, work_thread_t *thread, uint32_t index);
void nb_dns_close(nb_dns_t *dns);
void nb_dns_check(nb_dns_t *dns, uint64_t now_time);
bool nb_dns_has_request(nb_dns_t *dns, nb_str_t *domain, bool is_ipv6);
bool nb_dns_has_record(nb_dns_t *dns, nb_str_t *domain, bool is_ipv6);
void nb_dns_on_cache_timeout(void *ctx, nb_timer_event_t *event,
                             uint64_t now_time);
void nb_dns_on_cache_timeout_v6(void *ctx, nb_timer_event_t *event,
                                uint64_t now_time);
void nb_dns_on_resolve_resp(nb_dns_t *dns, void *msg);
void nb_dns_on_resolve_resp_v4(nb_dns_t *dns, void *msg);
void nb_dns_on_resolve_resp_v6(nb_dns_t *dns, void *msg);
bool nb_dns_tcp_connect_server(nb_dns_t *dns, int server_index);
bool nb_dns_do_request_all_query(nb_dns_t *dns);
void nb_dns_on_request_udp_timeout(void *ctx, nb_timer_event_t *event,
                                   uint64_t now_time);
void nb_dns_on_request_tcp_timeout(void *ctx, nb_timer_event_t *event,
                                   uint64_t now_time);
bool nb_dns_on_connect_server(work_thread_t *thread, event_data_t *ev_data,
                              uint32_t events);
bool nb_dns_on_tcp_relay(work_thread_t *thread, event_data_t *ev_data,
                         uint32_t events);
bool nb_dns_on_udp_data(work_thread_t *thread, event_data_t *ev_data,
                        uint32_t events);
bool nb_dns_add_query_in_request(dict *cache, nb_str_t *domain,
                                 nb_dns_query_t *query);
bool load_dns_server(nb_dns_t *dns, const char *servers);
bool skip_dns_name(const uint8_t *data, size_t len, size_t *offset);
bool is_dns_udp_reply_addr(nb_dns_t *dns, struct sockaddr_storage *addr);
void query_free_cb(dict *d, void *value);
void request_free_cb(dict *d, void *value);
int pending_compare_cb(dict *d, const void *lhs, const void *rhs);
uint64_t pending_hash_cb(const void *key);
void cache_free_cb(dict *d, void *value);
void cache_free_cb_v6(dict *d, void *value);
int cache_compare_cb(dict *d, const void *lhs, const void *rhs);
uint64_t cache_hash_cb(const void *key);
bool nproxy_bind_to_device(int fd, const nb_str_t *name);
bool nproxy_forward_uses_http(nb_forward_t *forward);
bool nb_tls_is_wrapped(nb_client_t *client);
bool nb_tls_wrap(nb_client_t *client, event_data_t *ev_data,
                 const char *host);
void nb_tls_close(nb_client_t *client);
bool nproxy_forward_uses_socks5(nb_forward_t *forward);
void nproxy_http_forward_on_connect(work_thread_t *thread,
                                    event_data_t *ev_data, uint32_t events);
void nproxy_s5_forward_on_connect(work_thread_t *thread,
                                  event_data_t *ev_data, uint32_t events);
void nproxy_register_connect_timeout(nb_client_t *client);
void nproxy_cancel_connect_timeout(nb_client_t *client);
uint32_t nproxy_get_tcp_mss(int fd);
void nproxy_access_log_connected(nb_client_t *client);
void nproxy_count_log_connected(nb_client_t *client);
void nproxy_register_relay_timers(nb_client_t *client);
bool nproxy_write_request_headers(nb_client_t *client);
bool nproxy_send_all(int fd, const void *data, size_t len);
void nproxy_http_on_recv_client(work_thread_t *thread,
                                event_data_t *ev_data, uint32_t events);
void nproxy_http_on_recv_dst(work_thread_t *thread,
                             event_data_t *ev_data, uint32_t events);
bool s5_recv(buf_t *buf, event_data_t *ev_data, uint16_t need);
void s5_on_auth_resp(nb_client_t *client, uint32_t code);
void nb_auth_start_auth(work_thread_t *thread, nb_client_t *client,
                       void *callback);
void nb_auth_start_acl(work_thread_t *thread, nb_client_t *client,
                      void *callback);
void s5_on_auth_acl_resp(nb_client_t *client, uint32_t code);
void s5_on_dns_resp(work_thread_t *thread, void *original, int status,
                    struct sockaddr_storage *addr);
void s5_domain_in_ads(work_thread_t *thread, void *original, int status,
                      struct sockaddr_storage *addr);
void s5_tcp_conn_agent_resp(void *original, int status);
void s5_on_connect_dst_timeout(void *ctx, nb_timer_event_t *event,
                               uint64_t now_time);
bool nb_jaguar_forward_do_conn_req(nb_client_t *client, void *callback);
void http_conn_agent_resp(void *original, int status);
void http_s5_on_connect_forward(work_thread_t *thread,
                                event_data_t *ev_data, uint32_t events);
void http_s5_send_connect(event_data_t *ev_data);
void http_s5_on_method_resp(work_thread_t *thread, event_data_t *ev_data,
                            uint32_t events);
void http_s5_on_auth_resp(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events);
void http_s5_on_connect_resp(work_thread_t *thread, event_data_t *ev_data,
                             uint32_t events);
void http_http_on_connect_forward(work_thread_t *thread,
                                  event_data_t *ev_data, uint32_t events);
void http_http_on_resp(work_thread_t *thread, event_data_t *ev_data,
                       uint32_t events);
void http_domain_in_ads(work_thread_t *thread, void *original, int status,
                        struct sockaddr_storage *addr);
void http_on_connect_dst_timeout(void *ctx, nb_timer_event_t *event,
                                 uint64_t now_time);
void http_on_get_header_timeout(void *ctx, nb_timer_event_t *event,
                                uint64_t now_time);
void http_on_first_byte(work_thread_t *thread, event_data_t *ev_data,
                        uint32_t events, uint8_t first_byte);
void nproxy_register_header_timeout(nb_client_t *client);
void nproxy_http_register_conn_timer(nb_client_t *client);
bool s5_cmd_resp(nb_client_t *client, uint8_t rep, uint8_t atyp,
                 in_addr_t addr, in_port_t port);
bool s5_auth_resp(nb_client_t *client, uint8_t status);
void s5_on_client_conn_timeout(void *ctx, nb_timer_event_t *event,
                               uint64_t now_time);
void s5_on_first_byte(work_thread_t *thread, event_data_t *ev_data,
                      uint32_t events, uint8_t first_byte);
void nproxy_s5_register_header_timeout(nb_client_t *client);
void s5_s5_on_connect_forward(work_thread_t *thread,
                              event_data_t *ev_data, uint32_t events);
void s5_http_on_connect_forward(work_thread_t *thread,
                                event_data_t *ev_data, uint32_t events);
void s5_http_on_resp(work_thread_t *thread, event_data_t *ev_data,
                     uint32_t events);
void s5_s5_on_method_resp(work_thread_t *thread, event_data_t *ev_data,
                          uint32_t events);
void s5_s5_on_auth_resp(work_thread_t *thread, event_data_t *ev_data,
                        uint32_t events);
void s5_s5_send_connect(event_data_t *ev_data);
void s5_s5_on_connect_resp(work_thread_t *thread, event_data_t *ev_data,
                           uint32_t events);
bool ev_del_event(int ep_fd, event_data_t *ev_data);
void nb_timer_reg(nb_timer_t *timer, nb_timer_event_t *event,
                  uint64_t now_time);
void nb_timer_del(nb_timer_event_t *event);
void nb_timer_init(nb_timer_t *timer, uint64_t timeout);
void nb_timer_check(nb_timer_t *timer, uint64_t now_time);
void nb_timewheel_init(nb_timer_t *tw);
void nb_timewheel_close(nb_timer_t *tw);
void nb_timewheel_node_init(nb_timer_event_t *event);
void nb_timewheel_schedule(nb_timer_t *tw, nb_timer_event_t *event,
                           uint64_t now_time);
void nb_timewheel_cancel(nb_timer_event_t *event);
void nb_timewheel_on_tick(nb_timer_t *tw, uint64_t now_time);
void nproxy_s5_cancel_conn_timer(nb_client_t *client);
in_addr_t nproxy_is_ip_addr(const char *host, size_t host_len);
void s5_on_cmd_udp(work_thread_t *thread, event_data_t *ev_data,
                   s5_cmd_request_t *req);
void s5_on_cmd_udp_tun(work_thread_t *thread, event_data_t *ev_data,
                       s5_cmd_request_t *req);
void s5_udp_on_auth_resp(nb_client_t *client, uint32_t code);
void s5_udp_on_forward_dns_resp(work_thread_t *thread, void *original,
                                int status, struct sockaddr_storage *addr);
void s5_udp_connect_dst(work_thread_t *thread, event_data_t *ev_data);
void s5_on_udp_relay(work_thread_t *thread, event_data_t *ev_data,
                     uint32_t events);
bool udp_relay_out(nb_client_t *client, nb_client_relay_t *relay);
void s5_s5_udp_on_connect_forward(work_thread_t *thread,
                                   event_data_t *ev_data, uint32_t events);
void s5_s5_udp_send_connect(event_data_t *ev_data);
void s5_s5_udp_on_method_resp(work_thread_t *thread, event_data_t *ev_data,
                              uint32_t events);
void s5_s5_udp_on_auth_resp(work_thread_t *thread, event_data_t *ev_data,
                            uint32_t events);
void s5_s5_udp_on_connect_resp(work_thread_t *thread, event_data_t *ev_data,
                               uint32_t events);
void s5_s5_udp_on_forward_udp_dns_resp(work_thread_t *thread, void *original,
                                       int status,
                                       struct sockaddr_storage *addr);
bool set_socket_default_opt(int fd);
void nproxy_udp_set_buffers(int fd);
void s5_on_connect_forward_timeout(void *ctx, nb_timer_event_t *event,
                                   uint64_t now_time);
bool udp_relay_up(nb_client_t *client, nb_client_relay_t *relay);
bool udp_relay_down(nb_client_t *client, nb_client_relay_t *relay);
bool udp_relay_out_up(nb_client_t *client, nb_client_relay_t *relay);
bool udp_relay_out_down(nb_client_t *client, nb_client_relay_t *relay);
bool udp_to_tcp_relay_up(nb_client_t *client, nb_client_relay_t *relay);
bool udp_to_tcp_relay_out(nb_client_t *client, nb_client_relay_t *relay);
bool tcp_to_udp_relay_out(nb_client_t *client, nb_client_relay_t *relay);
bool tcp_to_udp_relay_out_down(nb_client_t *client, nb_client_relay_t *relay);
void s5_udp_to_tcp_connect_dst(event_data_t *ev_data);
void s5_udp_to_tcp_on_auth_acl_resp(nb_client_t *client, uint32_t code);
void s5_on_udp_to_tcp_relay(work_thread_t *thread, event_data_t *ev_data,
                            uint32_t events);
bool s5_udp_tun_tcp_relay_out(nb_client_t *client, nb_client_relay_t *relay);
bool s5_udp_tun_udp_relay_out_up(nb_client_t *client,
                                 nb_client_relay_t *relay);
void s5_udp_tun_udp_on_dns_resp(work_thread_t *thread, void *original,
                                int status, struct sockaddr_storage *addr);
void s5_on_tcp_for_udp_relay(work_thread_t *thread, event_data_t *ev_data,
                             uint32_t events);
void s5_udp_tun_on_auth_resp(nb_client_t *client, uint32_t code);
void s5_udp_tun_connect_dst(nb_client_t *client);
bool s5_udp_tun_tcp_relay(nb_client_t *client, nb_client_relay_t *relay);
bool s5_udp_tun_udp_relay_up(nb_client_t *client, nb_client_relay_t *relay);
bool s5_udp_tun_udp_relay_down(nb_client_t *client, nb_client_relay_t *relay);
bool s5_udp_tun_udp_relay_out(nb_client_t *client, nb_client_relay_t *relay);
void s5_udp_on_auth_acl_resp(nb_client_t *client, uint32_t code);
void s5_udp_on_auth_resp(nb_client_t *client, uint32_t code);
void s5_udp_conn_agent_resp(void *original, int status);
void s5_udp_on_dns_resp(work_thread_t *thread, void *original, int status,
                        struct sockaddr_storage *addr);
void s5_udp_tun_on_auth_acl_resp(nb_client_t *client, uint32_t code);
void s5_udp_tun_udp_on_dns_resp(work_thread_t *thread, void *original,
                                int status, struct sockaddr_storage *addr);
void s5_udp_tun_on_auth_resp(nb_client_t *client, uint32_t code);
void s5_udp_tun_connect_dst(nb_client_t *client);
void nproxy_s5_on_recv_client(work_thread_t *thread,
                              event_data_t *ev_data, uint32_t events);
void nproxy_s5_on_recv_dst(work_thread_t *thread,
                           event_data_t *ev_data, uint32_t events);
void nproxy_s5_register_conn_timer(nb_client_t *client);
void nproxy_s5_register_relay_timers(nb_client_t *client);
void nproxy_nat_cache_entry_inc(void);
void nproxy_nat_cache_entry_inc_udp(void);
bool nproxy_s5_ipv6_tcp_supported(nb_client_t *client);
bool nproxy_forward_forward_exists(nb_forward_t *forward);
void nproxy_s5_http_forward_on_connect(work_thread_t *thread,
                                       event_data_t *ev_data,
                                       uint32_t events);
void nproxy_s5_s5_forward_on_connect(work_thread_t *thread,
                                     event_data_t *ev_data,
                                     uint32_t events);
void nproxy_get_local_addr(int fd, in_addr_t *addr, in_port_t *port);
int64_t ini_get_int64(void *ini, const char *section, const char *key);
bool ini_has_section(void *ini, const char *section);
int64_t ini_opt_int64(void *ini, const char *section, const char *key,
                      int64_t fallback);
const char *ini_get_string(void *ini, const char *section, const char *key);
const char *ini_opt_string(void *ini, const char *section, const char *key,
                           const char *fallback);
in_addr_t ini_opt_ip(void *ini, const char *section, const char *key,
                     in_addr_t fallback);
void nb_server_load_ini_global_config(nb_config_global_t *config, void *ini);
bool nb_server_load_ini_auth_config(nb_config_server_t *config_server, void *ini);
bool nb_server_load_ini_thread_config(nb_config_server_t *config_server,
                                     void *ini, uint16_t port_agent_data);
bool nb_server_load_ini_port_config(nb_config_server_t *config_server,
                                   void *ini);
bool nb_server_load_ini_auth_local_config(nb_config_auth_t *config_auth,
                                          void *ini, const char *section);
bool nb_server_load_ini_auth_remote_config(nb_config_auth_t *config_auth,
                                           void *ini, const char *section);
bool nb_server_load_ini_auth_forward_config(nb_config_auth_t *config_auth,
                                            void *ini, const char *section);
bool nb_server_load_json_config(nb_config_server_t *config_server,
                                bjson_val_t *param);
bool nb_server_load_json_server_config(nb_config_server_t *config_server,
                                       bjson_val_t *param);
bool nb_server_load_json_global_config(nb_config_global_t *config,
                                       bjson_val_t *param);
bool nb_server_load_json_thread_config(nb_config_server_t *config_server,
                                       bjson_val_t *param);
bool nb_server_load_json_port_config(nb_config_server_t *config_server,
                                     bjson_val_t *param);
bool nb_server_load_json_auth_config(nb_config_server_t *config_server,
                                     bjson_val_t *param);
void nb_server_load_if_egress_addr(nb_config_port_t *xport,
                                    bool ipv6_model);
bool nb_server_load_json_auth_local_config(nb_config_auth_t *config_auth,
                                           bjson_val_t *param);
bool nb_server_load_json_auth_remote_config(nb_config_auth_t *config_auth,
                                            bjson_val_t *param);
bool nb_server_load_json_auth_forward_config(nb_config_auth_t *config_auth,
                                             bjson_val_t *param);
bool nb_server_load_json_auth_log_config(nb_config_auth_log_t *config_auth_log,
                                         bjson_val_t *param);
bool nb_server_load_json_auth_log_report_config(
    nb_config_auth_log_report_t *config_auth_log, bjson_val_t *param);
bool nb_server_load_json_forward_config(nb_config_auth_t *config_auth,
                                        bjson_val_t *param);
bool nb_server_load_ini_config(nb_config_server_t *config_server,
                                const char *config);
bool nb_server_load_config(nb_config_server_t *config_server,
                           const char *config);
bool nb_server_reload_config(nb_config_global_t *config_global,
                             uint64_t now_time);
void nb_server_free_config(nb_config_server_t *config_server);
void *ini_load(const char *path);
void ini_free(void *ini);
char *read_file(const char *path);
bjson_val_t *bjson_decode_from_str(const char *str);
void bjson_free(bjson_val_t *val);
bool nb_server_load_ini_fill_servers(nb_config_remote_server_t *servers,
                                    const char *host_str,
                                    uint32_t host_str_len,
                                    const char *port_str,
                                    uint32_t port_str_len);
bool nb_server_parse_forward_url(nb_forward_t *xfw, const char *furl);
bool nb_server_load_ini_auth_log_config(nb_config_auth_log_t *config_auth_log,
                                       void *ini, const char *section);
bool nb_server_load_ini_auth_log_report_config(
    nb_config_auth_log_report_t *config_auth_log, void *ini,
    const char *section);
bool nb_config_auth_load_ini_local(nb_config_auth_t *auth, void *ini,
                                  const char *section, uint16_t index);
bool nb_config_auth_load_ini_remote(nb_config_auth_t *auth, void *ini,
                                   const char *section, uint16_t index);
bool nb_config_auth_load_ini_forward(nb_config_auth_t *auth, void *ini,
                                    const char *section, uint16_t index);
void nb_config_auth_load_ini_jaguar(nb_config_auth_t *auth, uint16_t index);
bool s5_create_s5_auth(const nb_str_t *user, const nb_str_t *pwd,
                       nb_str_t *s5_auth);
bool http_create_base64_auth(const nb_str_t *user, const nb_str_t *pwd,
                             nb_str_t *base64_auth);
uint32_t ini_get_section_count(void *ini, const char *prefix);
bool nb_server_start(nb_server_t *server);
nb_server_t *nb_server_create(void);
void nb_server_run(nb_server_t *server);
void nb_server_close(nb_server_t *server);
int on_ev_loop(work_thread_t *thread);
int work_thread_do(work_thread_t *thread);
void work_thread_free(work_thread_t *thread);
void pf_run(int (*func)(work_thread_t *), void *param);
void nb_server_free_config(nb_config_server_t *config);
void nproxy_thread_join(void *thread);
bool qps_limit_config(void *qps_limit, uint64_t global_limit,
                      uint64_t port_limit);
bool qps_limit_take(void *qps_limit, uint32_t port_id);
bool work_thread_start(nb_server_t *server, work_thread_t *thread);
bool nb_auth_remote_do_load_config(void *auth, nb_config_auth_t *conf);
bool nb_auth_remote_do_init(void *auth);
void nb_auth_remote_do_free(void *auth);
void nb_auth_remote_do_auth(void *auth, nb_auth_request_msg_t *msg);
void nb_auth_remote_on_auth_resp(work_thread_t *thread,
                                 event_data_t *ev_data, uint32_t events);
bool nb_auth_remote_send_auth_request(nb_auth_remote_t *auth,
                                      nb_auth_request_msg_t *msg,
                                      nb_session_node_t *session_node);
bool nb_auth_remote_send_verify_request(nb_auth_remote_t *auth,
                                        nb_session_node_t *session_node,
                                        nb_user_key_node_t *user_key_node);
nb_auth_base_t *nb_auth_remote_create(nb_server_t *server,
                                     work_thread_t *thread, uint32_t index);
nb_auth_base_t *nb_auth_jaguar_create(nb_server_t *server,
                                     work_thread_t *thread, uint32_t index);
void nb_auth_jaguar_do_auth(void *auth, nb_auth_request_msg_t *msg);
void nb_auth_jaguar_do_free(void *auth);
nb_auth_base_t *nb_auth_forward_create(nb_server_t *server,
                                      work_thread_t *thread, uint32_t index);
bool nb_auth_acl_init(nb_auth_base_t *auth);
void nb_auth_request_msg_free(nb_auth_request_msg_t *msg);
void nb_auth_result_msg_free(nb_auth_result_msg_t *msg);
void nb_auth_acl_check(nb_auth_base_t *auth, uint64_t now_time);
void nb_auth_acl_free(nb_auth_base_t *auth);
bool is_internal_ip(in_addr_t addr);
bool ip_restrict_init(nb_server_t *server);
bool ip_restrict_check(in_addr_t addr);
bool ip_restrict_check_v6(const struct in6_addr *addr);
void ip_restrict_uninit(void);
bool monitor_init(nb_server_t *server);
void monitor_connection_inc(void);
void monitor_connection_dec(void);
bool nb_ipc_send_to_other(void *ipc, int type, void *msg);
bool nb_ipc_send_to_self(void *ipc, int type, void *msg);
bool nb_ipc_send(nb_ipc_queue_t *queue, uint32_t from, uint32_t type,
                 void *data);
bool nb_ipc_set_callback(nb_ipc_queue_t *queue, work_thread_t *thread,
                         nb_ipc_callback callback);
void nb_ipc_on_data(work_thread_t *thread, event_data_t *ev_data,
                    uint32_t events);
bool nb_ipc_init(nb_ipc_t *ipc, work_thread_t *other_thread,
                 work_thread_t *self_thread, nb_ipc_callback callback);
void nb_ipc_close(nb_ipc_t *ipc);
void thread_on_auth_ipc(work_thread_t *thread, uint32_t self, uint32_t from,
                        uint32_t type, void *data);
in_addr_t inet_ntoaddr(const char *host, size_t len);
const char *addr2str(in_addr_t addr, char *buf, size_t len);
in_addr_t inet_ntoaddr_s(const char *host);
bool get_local_addr(int fd, in_addr_t *addr, in_port_t *port);
bool get_peer_addr(int fd, in_addr_t *addr, in_port_t *port);
uint32_t get_tcp_mss(int fd);
in_addr_t is_ip_addr(const char *host, size_t len);
bool set_socket_bindtodevice(int fd, const nb_str_t *name);
bool egress_addr_is_global(in_addr_t addr);
bool clean_netcard_virtual_ip(void *ctx);
bool set_netcard_virtual_ip(void *ctx);
uint64_t work_thread_get_session(work_thread_t *thread);
void nb_access_log_send_msg(nb_client_t *client, int type, int code);
void nb_count_log_send_msg(nb_client_t *client);
void nb_flow_log_send_msg(nb_client_t *client);
void nb_count_log_timeout(void *ctx, nb_timer_event_t *event,
                          uint64_t now_time);
void nb_flow_log_timeout(void *ctx, nb_timer_event_t *event,
                         uint64_t now_time);
nb_conn_pool_t *nb_conn_pool_create(work_thread_t *thread,
                                    const char *if_name,
                                    uint32_t bind_addr, int pool_size);
bool nb_conn_pool_add(nb_conn_pool_t *pool, int trans_type,
                      nb_config_remote_server_t *servers,
                      uint32_t server_num, const char *server_path,
                      uint32_t reconn_inval, uint32_t heartbeat_timeout,
                      void *original, void *data_func, void *init_func,
                      void *close_func);
void nb_conn_pool_conn_check(nb_conn_pool_t *pool);
void nb_conn_pool_free(nb_conn_pool_t *pool);
bool nb_conn_pool_send(nb_conn_pool_t *pool, uint8_t *buf,
                       uint32_t buf_len);
nb_tcp_client_t *nb_tcp_client_create(work_thread_t *thread,
                                      const char *if_name,
                                      uint32_t bind_addr);
bool nb_tcp_client_init(nb_tcp_client_t *client, const char *host,
                        uint16_t port, const char *server_path,
                        uint32_t reconn_inval, uint32_t reconn_cnt,
                        uint32_t heartbeat_timeout, void *original,
                        void *data_func, void *init_func, void *close_func);
void nb_tcp_client_free(nb_tcp_client_t *client);
void nb_tcp_client_close(nb_tcp_client_t *client);
void nb_tcp_client_check(nb_tcp_client_t *client);
bool nb_tcp_client_send(nb_tcp_client_t *client, uint8_t *buf,
                        uint32_t buf_len);
bool nb_tcp_client_conn_server(nb_tcp_client_t *client);
bool nb_tcp_client_do_send(nb_tcp_client_t *client);
void nb_tcp_client_on_recv_data(work_thread_t *thread,
                                event_data_t *ev_data, uint32_t events);
bool nb_tcp_client_do_recv_data(nb_tcp_client_t *client);
void nb_tcp_client_on_dns_resp(work_thread_t *thread, void *original,
                               int status, struct sockaddr_storage *addr);
void nb_tcp_client_on_connect_dst(work_thread_t *thread,
                                  event_data_t *ev_data, uint32_t events);
void nb_tcp_client_on_tcp_relay(work_thread_t *thread,
                                event_data_t *ev_data, uint32_t events);
void nb_tcp_client_conn_server_on_addr(nb_tcp_client_t *client);
nb_ws_client_t *nb_ws_client_create(work_thread_t *thread,
                                    const char *if_name,
                                    uint32_t bind_addr);
bool nb_ws_client_init(nb_ws_client_t *client, const char *host,
                       uint16_t port, const char *path,
                       uint32_t reconn_inval, uint32_t reconn_cnt,
                       uint32_t heartbeat_timeout, void *original,
                       void *data_func, void *init_func, void *close_func);
void nb_ws_client_free(nb_ws_client_t *client);
void nb_ws_client_close(nb_ws_client_t *client);
void nb_ws_client_check(nb_ws_client_t *client);
bool nb_ws_client_send(nb_ws_client_t *client, uint8_t *buf,
                       uint32_t buf_len);
bool nb_ws_client_conn_server(nb_ws_client_t *client);
void nb_ws_client_server_on_addr(nb_ws_client_t *client);
void nb_ws_client_on_dns_resp(work_thread_t *thread, void *original,
                              int status, struct sockaddr_storage *addr);
void nb_ws_client_on_connect_dst(work_thread_t *thread,
                                 event_data_t *ev_data, uint32_t events);
void nb_ws_client_on_tcp_relay(work_thread_t *thread,
                               event_data_t *ev_data, uint32_t events);
bool nb_ws_client_tcp_send(nb_ws_client_t *client, uint8_t *buf,
                           uint32_t buf_len);
bool nb_ws_client_send_ws_handshake(nb_ws_client_t *client);
bool nb_ws_client_send_ws_pong(nb_ws_client_t *client);
size_t nb_ws_client_fill_header(uint8_t *dst, uint8_t opcode,
                                uint64_t len, bool mask);
void nb_ws_client_fill_mask(uint8_t *mask);
int nb_ws_client_buf_read_ws_head(buf_t *buf, uint8_t *opcode,
                                  uint64_t *len, bool *masked);
bool nb_ws_client_do_recv_data_ws(nb_ws_client_t *client);
nb_log_file_t *nb_log_file_create(const char *name, const char *path,
                                  const char *prefix, uint32_t size,
                                  uint32_t num);
void nb_log_file_write(nb_log_file_t *node, uint8_t *data, uint32_t datalen);
void nb_log_file_amend(nb_log_file_t *node);
uint64_t nb_log_file_get_last(nb_log_file_t *node);
void nb_log_file_free(nb_log_file_t *node);
void nb_log_file_delete_old_limit(nb_log_file_t *node);
void nb_log_file_check_limit(nb_log_file_t *node);
void nb_flow_report_close(void *report);
bool nb_jaguar_forward_init(nb_jaguar_forward_t *jaguar_forward,
                            work_thread_t *thread, uint16_t link_port);
void nb_jaguar_forward_close(nb_jaguar_forward_t *jaguar_forward);
bool nb_jaguar_forward_do_conn_req(nb_client_t *client, void *callback);
void do_agent_conn_resp(void *original, int status);
uint32_t get_request_id(void);
void nb_data_connect_close(nb_data_connect_t *data_connect);
void nb_data_connect_check_to_free(nb_data_connect_list_t *list);
bool nb_jaguar_forward_create_ctrl_request(nb_forward_ctrl_request_t *request,
                                           nb_client_t *client,
                                           nb_jaguar_forward_t *jaguar_forward);
bool nb_jaguar_forward_init_ctrl_handle(nb_jaguar_forward_t *jaguar_forward);
bool nb_jaguar_forward_init_link_handle(nb_jaguar_forward_t *jaguar_forward);
void nb_jaguar_forward_show_log(nb_jaguar_forward_t *jaguar_forward,
                                const char *msg, buf_t *buf);
void on_agent_data_connect(work_thread_t *thread, event_data_t *ev_data,
                           uint32_t events);
void on_agent_data_connect_timeout(nb_data_connect_t *data_connect,
                                   nb_timer_event_t *event,
                                   uint64_t now_time);
void on_agent_data_recv_data(work_thread_t *thread, event_data_t *ev_data,
                             uint32_t events);
void on_forward_ctrl_request_timeout(nb_forward_ctrl_request_t *request,
                                     nb_timer_event_t *event,
                                     uint64_t now_time);
void forward_ctrl_request_free_cb(dict *d, nb_forward_ctrl_request_t *request);
void xor_encrypt_data(uint8_t *data, uint32_t len, uint8_t key);
void nb_jaguar_forward_recv_ctr_message(work_thread_t *thread,
                                        event_data_t *ev_data,
                                        uint32_t events);
bool nb_flow_report_conn_server(void *report);
bool nb_flow_report_conn_server_on_addr(void *report);
bool nb_flow_report_on_dns_resp(work_thread_t *thread, void *original,
                                int status,
                                struct sockaddr_storage *addr);
bool nb_flow_report_on_connect_dst(work_thread_t *thread,
                                   event_data_t *ev_data, uint32_t events);
bool nb_flow_report_on_recv_data(work_thread_t *thread,
                                 event_data_t *ev_data, uint32_t events);
bool nb_flow_report_check_send_file(void *report);
bool nb_flow_report_write_file(void *report, uint8_t *data, uint32_t len);
bool nb_flow_report_del_file(void *report);
bool nb_flow_report_delete_all(void *report);
bool nb_flow_report_do_flow_data_ws(void *report, uint8_t *data,
                                    uint32_t len);
bool nb_flow_report_do_flow_resp_msg(void *report, void *msg);
bool nb_flow_report_init_list(void *report);
bool nb_flow_report_send_ws_handshake(void *report);
bool nb_flow_report_send_ws_pong(void *report);
size_t nb_flow_report_ws_fill_header(uint8_t *dst, uint8_t opcode,
                                     uint64_t len, bool mask);
void nb_flow_report_ws_fill_mask(uint8_t *mask);
int nb_flow_report_buf_read_ws_head(buf_t *buf, uint8_t *opcode,
                                    uint64_t *len, bool *masked);
void free_val_cb(dict *d, void *value);
int compare_cb_string(dict *d, const void *lhs, const void *rhs);
uint64_t hash_cb_string(const void *key);
void nb_ws_client_on_recv_data(work_thread_t *thread,
                               event_data_t *ev_data, uint32_t events);
nb_udp_client_t *nb_udp_client_create(work_thread_t *thread,
                                      const char *if_name,
                                      uint32_t bind_addr);
bool nb_udp_client_init(nb_udp_client_t *client, const char *host,
                        uint16_t port, const char *server_path,
                        uint32_t reconn_inval, uint32_t reconn_cnt,
                        uint32_t heartbeat_timeout, void *original,
                        void *data_func, void *init_func, void *close_func);
void nb_udp_client_free(nb_udp_client_t *client);
void nb_udp_client_close(nb_udp_client_t *client);
void nb_udp_client_check(nb_udp_client_t *client);
bool nb_udp_client_send(nb_udp_client_t *client, uint8_t *buf,
                        uint32_t buf_len);
bool nb_udp_client_conn_server(nb_udp_client_t *client);
void nb_udp_client_server_on_addr(nb_udp_client_t *client);
void nb_udp_client_on_dns_resp(work_thread_t *thread, void *original,
                               int status, struct sockaddr_storage *addr);
void nb_udp_client_reload_on_dns_resp(work_thread_t *thread, void *original,
                                      int status,
                                      struct sockaddr_storage *addr);
void nb_udp_client_reload_server(nb_udp_client_t *client);
void nb_udp_client_on_udp_data(work_thread_t *thread,
                               event_data_t *ev_data, uint32_t events);
void nb_auth_on_ipc_auth_req(work_thread_t *thread,
                             nb_auth_request_msg_t *msg);
void nb_auth_on_ipc_auth_resp(work_thread_t *thread,
                              nb_auth_result_msg_t *msg);
void nb_auth_on_ipc_acl_req(work_thread_t *thread,
                            nb_acl_request_msg_t *msg);
void nb_auth_on_ipc_acl_resp(work_thread_t *thread,
                             nb_acl_result_msg_t *msg);
bool nb_auth_start_verify(work_thread_t *thread, nb_client_t *client);
void nb_auth_finish_verify(nb_server_t *server, uint32_t auth_index,
                           nb_verify_result_msg_t *msg);
void nb_auth_on_ipc_verify_req(work_thread_t *thread,
                               nb_verify_request_msg_t *msg);
void nb_auth_on_ipc_verify_resp(work_thread_t *thread,
                                nb_verify_result_msg_t *msg);
void thread_on_auth_ipc(work_thread_t *thread, uint32_t self, uint32_t from,
                        uint32_t type, void *data);
bool nb_auth_result_msg_fill_forward(nb_auth_result_msg_t *msg,
                                     nb_str_t *host, uint16_t port,
                                     uint8_t proto, nb_str_t *username,
                                     nb_str_t *password, int udp_port);
void nb_auth_to_client_close(work_thread_t *thread, nb_client_t *client);
void nb_acl_request_msg_free(nb_acl_request_msg_t *msg);
void nb_auth_on_ipc_client_close(work_thread_t *thread, void *msg);
void nb_auth_on_ipc_access_log(work_thread_t *thread, void *msg);
void nb_auth_on_ipc_flow_log(work_thread_t *thread, void *msg);
void nb_auth_on_ipc_count_log(work_thread_t *thread, void *msg);
void nb_access_log_do_msg(void *log, void *msg);
void *nb_access_log_create(uint16_t auth_index, const char *path,
                          uint32_t size, uint32_t num);
void *nb_flow_log_create(nb_server_t *server, uint16_t auth_index,
                         const char *path, uint32_t size, uint32_t num,
                         int type);
void *nb_count_log_create(nb_server_t *server, uint16_t auth_index,
                          const char *path, uint32_t size, uint32_t num);
void *nb_flow_report_create(nb_server_t *server, int type,
                            nb_config_auth_log_report_t *report,
                            const char *name);
bool nb_flow_report_do_init(void *report, nb_server_t *server);
void nb_flow_log_check(void *log, uint64_t now_time);
void nb_flow_report_check(void *report, uint64_t now_time);
void nb_count_log_check(void *log, uint64_t now_time);
void nb_access_log_free(void *log);
void nb_flow_log_free(void *log);
void nb_flow_report_free(void *report);
void nb_count_log_free(void *log);
bool nb_target_match_init_cache_by_file(nb_target_ruleset_t *cache,
                                        const char *filename,
                                        const char *name);
void nb_target_match_member_free(nb_target_ruleset_t *cache);
bool nb_target_match_init_cache_by_str(nb_target_ruleset_t *cache,
                                       const char *str, uint32_t str_len);
bool nb_target_match_init_cache_by_array(nb_target_ruleset_t *cache,
                                         uint32_t count, bjson_str_t *param);
bool nb_target_match_init_cache_by_json(nb_target_ruleset_t *cache,
                                        bjson_val_t *param);
bool nb_target_match_insert_cache(nb_target_ruleset_t *cache, nb_str_t *str);
bool nb_nat_match_init_cache_by_file(nb_nat_ruleset_t *cache,
                                     const char *filename);
void nb_nat_match_member_empty(nb_nat_ruleset_t *cache);
void nb_nat_match_member_free(nb_nat_ruleset_t *cache);

#endif
