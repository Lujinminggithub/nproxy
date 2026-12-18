#include "n_proxy.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Exact restoration of nb_server_load_ini_global_config at 0x441580.
 *
 * Note the binary cleverly points the third numeric key at the "rate_limit"
 * suffix inside the adjacent "merge_rate_limit" literal.  The names below are
 * equivalent but clearer.
 */
static void nproxy_str_release(nb_str_t *str)
{
    if (str->data != NULL) {
        nproxy_free(str->data);
    }
    str->data = NULL;
    str->len = 0;
}

static void nproxy_local_users_clear(nb_config_auth_local_t *local)
{
    uint32_t i;

    if (local->users == NULL) {
        return;
    }
    for (i = 0; i < local->user_num; ++i) {
        nproxy_str_release(&local->users[i].username);
        nproxy_str_release(&local->users[i].password);
        nproxy_str_release(&local->users[i].egress_if_name);
    }
    nproxy_free(local->users);
    local->users = NULL;
    local->user_num = 0;
}

void nb_server_load_ini_global_config(nb_config_global_t *config, void *ini)
{
    const char *section = N_PROXY_SECTION_NAME;

    config->ros_id = (uint32_t)ini_get_int64(ini, section, "ros_id");
    config->no_bind =
        ini_opt_int64(ini, section, "no_bind", 0) != 0;
    config->src_timeout = (uint32_t)ini_opt_int64(
        ini, section, "src_timeout", 5000);
    config->dst_timeout = (uint32_t)ini_opt_int64(
        ini, section, "dst_timeout", 5000);
    config->reply_timeout = (uint32_t)ini_opt_int64(
        ini, section, "reply_timeout", 60000);
    config->jaguar_retry_interval = (uint64_t)ini_opt_int64(
        ini, section, "jaguar_retry_interval", 500);
    config->forward_retry =
        ini_opt_int64(ini, section, "forward_retry", 0) != 0;
    config->allow_internal_ip =
        ini_opt_int64(ini, section, "allow_internal_ip", 0) != 0;
    config->global_limit = (uint64_t)ini_opt_int64(
        ini, section, "qps_limit", 0);
    config->port_limit = (uint64_t)ini_opt_int64(
        ini, section, "port_limit", 0);
    config->rate_limit = (uint64_t)ini_opt_int64(
        ini, section, "rate_limit", 0);
    config->merge_rate_limit =
        ini_opt_int64(ini, section, "merge_rate_limit", 0) != 0;
    config->show_auth_message =
        ini_opt_int64(ini, section, "show_auth_message", 0) != 0;
    config->show_jaguar_message =
        ini_opt_int64(ini, section, "show_jaguar_message", 0) != 0;
}

bool nb_config_auth_load_ini_local(nb_config_auth_t *auth, void *ini,
                                  const char *section, uint16_t index)
{
    nb_config_auth_local_t *local = &auth->config.local;
    uint64_t section_rate;
    uint32_t user_count = 0;
    uint32_t i;

    auth->type = 1; /* local */
    auth->index = index;

    section_rate = (uint64_t)ini_opt_int64(
        ini, section, "rate_limit", 0);
    local->merge_rate_limit =
        ini_opt_int64(ini, section, "merge_rate_limit", 0) != 0;

    /*
     * The original parser probes user1, user2, ... until the first missing
     * key.  A hole therefore terminates the user list.
     */
    for (;;) {
        char key[16];

        snprintf(key, sizeof(key), "user%u", user_count + 1);
        if (ini_opt_string(ini, section, key, NULL) == NULL) {
            break;
        }
        ++user_count;
    }

    local->user_num = user_count;
    if (user_count == 0) {
        return false;
    }

    local->users = nproxy_calloc(user_count, sizeof(*local->users));
    if (local->users == NULL) {
        local->user_num = 0;
        return false;
    }

    for (i = 0; i < user_count; ++i) {
        nb_config_auth_local_user_t *user = &local->users[i];
        const char *credential;
        const char *colon;
        const char *egress_if;
        const char *ipv6;
        char key[32];
        int64_t user_rate;

        snprintf(key, sizeof(key), "user%u", i + 1);
        credential = ini_opt_string(ini, section, key, NULL);
        if (credential == NULL) {
            goto fail;
        }

        colon = strchr(credential, ':');
        if (colon == NULL || !ngx_str_init(&user->username, credential,
                                           (size_t)(colon - credential)) ||
            !ngx_str_init(&user->password, colon + 1, strlen(colon + 1))) {
            goto fail;
        }

        snprintf(key, sizeof(key), "rate_limit%u", i + 1);
        user_rate = ini_opt_int64(ini, section, key, -1);
        if (user_rate == -1) {
            user_rate = (int64_t)section_rate;
        }
        user->rate_limit = (uint32_t)user_rate;

        snprintf(key, sizeof(key), "egress_if_name_%u", i + 1);
        egress_if = ini_opt_string(ini, section, key, NULL);
        if (egress_if != NULL && egress_if[0] != '\0' &&
            !ngx_str_init(&user->egress_if_name, egress_if,
                          strlen(egress_if))) {
            goto fail;
        }

        snprintf(key, sizeof(key), "egress_ipv4_%u", i + 1);
        user->egress_ipv4_addr = ini_opt_ip(ini, section, key, 0);

        snprintf(key, sizeof(key), "egress_ipv6_%u", i + 1);
        ipv6 = ini_opt_string(ini, section, key, "::");
        if (inet_pton(AF_INET6, ipv6, &user->egress_ipv6_addr) != 1) {
            goto fail;
        }
    }

    return true;

fail:
    nproxy_local_users_clear(local);
    return false;
}

static uint32_t nproxy_count_commas(const char *str, size_t len)
{
    uint32_t count = 0;
    size_t i;

    /*
     * The reference loops over [0, len - 1), so it counts separators only
     * between elements.  A trailing comma is deliberately not counted.
     */
    for (i = 0; i + 1 < len; ++i) {
        if (str[i] == ',') {
            ++count;
        }
    }
    return count;
}

static void nproxy_remote_servers_clear(nb_config_auth_remote_t *remote)
{
    uint32_t i;

    if (remote->servers == NULL) {
        return;
    }
    for (i = 0; i < remote->server_num; ++i) {
        nproxy_str_release(&remote->servers[i].server_host);
    }
    nproxy_free(remote->servers);
    remote->servers = NULL;
    remote->server_num = 0;
}

static void nproxy_remote_clear(nb_config_auth_remote_t *remote)
{
    nproxy_str_release(&remote->if_name);
    nproxy_str_release(&remote->server_path);
    nproxy_str_release(&remote->tag);
    nproxy_str_release(&remote->egress_if_name);
    nproxy_remote_servers_clear(remote);
}

static void nproxy_forward_clear(nb_config_auth_forward_t *forward)
{
    uint32_t i;

    nproxy_str_release(&forward->ip2location);
    nproxy_str_release(&forward->resource_file);
    if (forward->users != NULL) {
        for (i = 0; i < forward->user_num; ++i) {
            nb_config_auth_forward_user_t *user = &forward->users[i];

            nproxy_str_release(&user->username);
            nproxy_str_release(&user->password);
            nproxy_str_release(&user->forward.username);
            nproxy_str_release(&user->forward.password);
            nproxy_str_release(&user->forward.host);
            nproxy_str_release(&user->forward.base64_auth);
            nproxy_str_release(&user->forward.s5_auth);
        }
        nproxy_free(forward->users);
        forward->users = NULL;
        forward->user_num = 0;
    }
}

static void nproxy_auth_entry_clear(nb_config_auth_t *auth)
{
    switch (auth->type) {
    case 1:
        nproxy_local_users_clear(&auth->config.local);
        break;
    case 2:
        nproxy_remote_clear(&auth->config.remote);
        break;
    case 4:
        nproxy_forward_clear(&auth->config.forward);
        break;
    default:
        break;
    }
    nproxy_str_release(&auth->access_log.log_path);
    nproxy_str_release(&auth->flow_log.log_path);
    nproxy_str_release(&auth->stats_log.log_path);
    nproxy_str_release(&auth->detail_log.log_path);
    nproxy_str_release(&auth->count_log.log_path);
    nproxy_str_release(&auth->flow_report.server_path);
    nproxy_str_release(&auth->flow_report.log_path);
    nproxy_str_release(&auth->stats_report.server_path);
    nproxy_str_release(&auth->stats_report.log_path);
}

bool nb_server_load_ini_fill_servers(nb_config_remote_server_t *servers,
                                    const char *host_str,
                                    uint32_t host_str_len,
                                    const char *port_str,
                                    uint32_t port_str_len)
{
    uint32_t index = 0;
    uint32_t start = 0;
    uint32_t i;

    for (i = 0; i < host_str_len; ++i) {
        if (host_str[i] == ',') {
            if (!ngx_str_init(&servers[index].server_host, host_str + start,
                              i - start)) {
                return false;
            }
            start = i + 1;
            ++index;
        }
    }
    if (start < host_str_len) {
        if (!ngx_str_init(&servers[index].server_host, host_str + start,
                          host_str_len - start)) {
            return false;
        }
    }

    index = 0;
    start = 0;
    for (i = 0; i < port_str_len; ++i) {
        if (port_str[i] == ',') {
            servers[index].server_port =
                (uint16_t)strtol(port_str + start, NULL, 10);
            start = i + 1;
            ++index;
        }
    }
    if (start < port_str_len) {
        servers[index].server_port =
            (uint16_t)strtol(port_str + start, NULL, 10);
    }
    return true;
}

bool nb_server_parse_forward_url(nb_forward_t *xfw, const char *furl)
{
    const char *split;
    const char *rest;
    const char *at;
    const char *colon;

    if (xfw == NULL || furl == NULL) {
        return false;
    }

    split = strstr(furl, "://");
    if (split == NULL) {
        if (strcmp(furl, "http") == 0) {
            xfw->proto = 1;
            return true;
        }
        if (strcmp(furl, "https") == 0) {
            xfw->proto = NPROXY_FORWARD_PROTO_TLS;
            xfw->port = 443;
            return true;
        }
        if (strcmp(furl, "socks5") == 0) {
            xfw->proto = 2;
            return true;
        }
        if (strcmp(furl, "jaguar") == 0) {
            xfw->proto = 3;
            return true;
        }
        return false;
    }

    {
        size_t proto_len = (size_t)(split - furl);
        char fproto[8];

        if (proto_len >= sizeof(fproto)) {
            return false;
        }
        memcpy(fproto, furl, proto_len);
        fproto[proto_len] = '\0';
        if (strcmp(fproto, "http") == 0) {
            xfw->proto = 1;
        } else if (strcmp(fproto, "https") == 0) {
            xfw->proto = NPROXY_FORWARD_PROTO_TLS;
        } else if (strcmp(fproto, "socks5") == 0) {
            xfw->proto = 2;
        } else if (strcmp(fproto, "jaguar") == 0) {
            xfw->proto = 3;
        } else {
            return false;
        }
    }

    rest = split + 3;
    at = strchr(rest, '@');
    if (at != NULL) {
        colon = strchr(rest, ':');
        if (colon == NULL || colon >= at) {
            return false;
        }
        if (!ngx_str_init(&xfw->username, rest, (size_t)(colon - rest)) ||
            !ngx_str_init(&xfw->password, colon + 1, (size_t)(at - colon - 1))) {
            return false;
        }
        xfw->has_username = 1;
        rest = at + 1;
    }

    xfw->port = xfw->proto == NPROXY_FORWARD_PROTO_TLS ? 443 : 80;
    colon = strchr(rest, ':');
    if (colon == NULL) {
        if (!ngx_str_init(&xfw->host, rest, strlen(rest))) {
            return false;
        }
    } else {
        if (!ngx_str_init(&xfw->host, rest, (size_t)(colon - rest))) {
            return false;
        }
        xfw->port = (uint16_t)strtol(colon + 1, NULL, 10);
    }
    xfw->udp_port = -1;
    return true;
}

bool nb_config_auth_load_ini_remote(nb_config_auth_t *auth, void *ini,
                                   const char *section, uint16_t index)
{
    nb_config_auth_remote_t *remote = &auth->config.remote;
    const char *server_ip;
    const char *server_port;
    const char *value;
    uint32_t host_commas;
    uint32_t port_commas;
    size_t server_ip_len;
    size_t server_port_len;
    bool ok = false;

    auth->type = 2;
    auth->index = index;

    server_ip = ini_opt_string(ini, section, "server_ip", NULL);
    server_port = ini_opt_string(ini, section, "server_port", NULL);
    if (server_ip == NULL || server_port == NULL) {
        return false;
    }

    server_ip_len = strlen(server_ip);
    server_port_len = strlen(server_port);
    host_commas = nproxy_count_commas(server_ip, server_ip_len);
    port_commas = nproxy_count_commas(server_port, server_port_len);
    if (host_commas != port_commas) {
        return false;
    }

    remote->server_num = host_commas + 1;
    remote->servers = nproxy_calloc(remote->server_num,
                                    sizeof(*remote->servers));
    if (remote->servers == NULL) {
        remote->server_num = 0;
        return false;
    }
    if (!nb_server_load_ini_fill_servers(remote->servers, server_ip,
                                        (uint32_t)server_ip_len, server_port,
                                        (uint32_t)server_port_len)) {
        goto out;
    }

    value = ini_opt_string(ini, section, "server_path", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&remote->server_path, value, strlen(value))) {
        goto out;
    }

    value = ini_opt_string(ini, section, "if_name", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&remote->if_name, value, strlen(value))) {
        goto out;
    }

    remote->use_virtual_ip =
        ini_opt_int64(ini, section, "use_virtual_ip", 0) != 0;
    remote->no_merge = ini_opt_int64(ini, section, "no_merge", 0) != 0;
    remote->no_whitelist =
        ini_opt_int64(ini, section, "no_whitelist", 0) != 0;

    remote->trans_type = (uint32_t)ini_opt_int64(ini, section, "trans_type", 2);
    remote->pool_size = (uint32_t)ini_opt_int64(ini, section, "pool_size", 0);
    remote->bind_addr = ini_opt_ip(ini, section, "bind_addr", 0);
    remote->error_timeout =
        (uint32_t)ini_opt_int64(ini, section, "error_timeout", 10000);
    remote->merge_rate_limit =
        ini_opt_int64(ini, section, "merge_rate_limit", 0) != 0;
    remote->is_priority =
        ini_opt_int64(ini, section, "is_priority", 0) != 0;
    remote->cache_timeout =
        (uint32_t)ini_opt_int64(ini, section, "cache_timeout", 0);
    remote->take_target_port =
        ini_opt_int64(ini, section, "take_target_port", 0) != 0;
    remote->take_target_domain =
        ini_opt_int64(ini, section, "take_target_domain", 0) != 0;
    remote->retry_count =
        (uint32_t)ini_opt_int64(ini, section, "retry_count", 2);
    remote->retry_interval =
        (uint32_t)ini_opt_int64(ini, section, "retry_interval", 1000);

    value = ini_opt_string(ini, section, "tag", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&remote->tag, value, strlen(value))) {
        goto out;
    }

    value = ini_opt_string(ini, section, "stick_key", "session-|sid-");
    if (value == NULL || regcomp(&remote->stick_key, value, 1) != 0) {
        goto out;
    }

    value = ini_opt_string(ini, section, "egress_if_name", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&remote->egress_if_name, value, strlen(value))) {
        goto out;
    }

    remote->egress_ip_interval_start =
        (uint32_t)ini_opt_int64(ini, section, "egress_ip_interval_start",
                                60000);
    remote->egress_ip_interval_end =
        (uint32_t)ini_opt_int64(ini, section, "egress_ip_interval_end", 60000);
    remote->egress_ip_mode =
        (uint32_t)ini_opt_int64(ini, section, "egress_ip_mode", 0);
    remote->egress_reload_interval =
        (uint32_t)ini_opt_int64(ini, section, "egress_reload_interval", 60000);
    ok = true;

out:
    if (!ok) {
        nproxy_remote_clear(remote);
    }
    return ok;
}

bool nb_config_auth_load_ini_forward(nb_config_auth_t *auth, void *ini,
                                    const char *section, uint16_t index)
{
    nb_config_auth_forward_t *forward = &auth->config.forward;
    const char *value;
    uint32_t user_count;
    uint32_t i;
    bool ok = false;

    auth->type = 4;
    auth->index = index;

    value = ini_opt_string(ini, section, "ip2location", NULL);
    if (value != NULL && value[0] != '\0') {
        if (access(value, F_OK) != 0 ||
            !ngx_str_init(&forward->ip2location, value, strlen(value))) {
            goto out;
        }
    }

    forward->resource =
        (uint32_t)ini_opt_int64(ini, section, "resource", 0);
    if (forward->resource == 2) {
        ok = true;
        goto out;
    }

    value = ini_opt_string(ini, section, "resource_file", NULL);
    if (value != NULL && value[0] != '\0') {
        if (access(value, F_OK) != 0 ||
            !ngx_str_init(&forward->resource_file, value, strlen(value))) {
            goto out;
        }
    }

    /*
     * The reference starts the probe at user1 and stores the first missing
     * index as user_num.  With one configured user this leaves one zeroed
     * trailing entry; that quirk is preserved here.
     */
    user_count = 1;
    for (;;) {
        char key[16];

        snprintf(key, sizeof(key), "user%u", user_count);
        if (ini_opt_string(ini, section, key, NULL) == NULL) {
            break;
        }
        ++user_count;
    }

    forward->user_num = user_count;
    forward->users = nproxy_calloc(user_count, sizeof(*forward->users));
    if (forward->users == NULL) {
        forward->user_num = 0;
        goto out;
    }

    for (i = 0; i < user_count; ++i) {
        nb_config_auth_forward_user_t *user = &forward->users[i];
        const char *credential;
        const char *colon;
        const char *furl;
        char key[32];
        int64_t rate;
        int64_t conn;

        snprintf(key, sizeof(key), "user%u", i + 1);
        credential = ini_opt_string(ini, section, key, NULL);
        if (credential == NULL) {
            break;
        }

        colon = strchr(credential, ':');
        if (colon == NULL ||
            !ngx_str_init(&user->username, credential,
                          (size_t)(colon - credential)) ||
            !ngx_str_init(&user->password, colon + 1,
                          strlen(colon + 1))) {
            goto out;
        }

        snprintf(key, sizeof(key), "rate_limit%u", i + 1);
        rate = ini_opt_int64(ini, section, key, 0);
        snprintf(key, sizeof(key), "conn_limit%u", i + 1);
        conn = ini_opt_int64(ini, section, key, 0);
        user->rate_limit = (uint32_t)rate;
        user->conn_limit = (uint32_t)conn;

        snprintf(key, sizeof(key), "forward%u", i + 1);
        furl = ini_opt_string(ini, section, key, NULL);
        if (furl == NULL) {
            goto out;
        }
        if (!nb_server_parse_forward_url(&user->forward, furl)) {
            goto out;
        }
        if (user->forward.has_username) {
            /*
             * nb_forward_t starts with username/password, so the reference
             * passes the forward object itself as the credential pair.
             */
            if (!s5_create_s5_auth(&user->forward.username,
                                   &user->forward.password,
                                   &user->forward.s5_auth) ||
                !http_create_base64_auth(&user->forward.username,
                                         &user->forward.password,
                                         &user->forward.base64_auth)) {
                goto out;
            }
        }
    }

    ok = true;

out:
    if (!ok) {
        nproxy_forward_clear(forward);
    }
    return ok;
}

void nb_config_auth_load_ini_jaguar(nb_config_auth_t *auth, uint16_t index)
{
    auth->type = 3;
    auth->index = index;
}

bool nb_server_load_ini_auth_log_config(nb_config_auth_log_t *config_auth_log,
                                       void *ini, const char *section)
{
    const char *log_path;
    size_t log_path_len;

    log_path = ini_opt_string(ini, section, "log_path", NULL);
    if (log_path == NULL || log_path[0] == '\0') {
        return false;
    }
    log_path_len = strlen(log_path);
    if (access(log_path, F_OK) != 0) {
        return false;
    }
    if (!ngx_str_init(&config_auth_log->log_path, log_path, log_path_len)) {
        return false;
    }

    config_auth_log->interval =
        (uint32_t)ini_opt_int64(ini, section, "interval", 3);
    config_auth_log->log_size =
        (uint32_t)ini_get_int64(ini, section, "log_size");
    config_auth_log->log_num =
        (uint32_t)ini_get_int64(ini, section, "log_num");
    return true;
}

bool nb_server_load_ini_auth_log_report_config(
    nb_config_auth_log_report_t *config_auth_log, void *ini,
    const char *section)
{
    const char *server_ip;
    const char *server_port;
    const char *value;
    uint32_t host_commas;
    uint32_t port_commas;
    size_t server_ip_len;
    size_t server_port_len;
    bool ok = false;

    server_ip = ini_opt_string(ini, section, "server_ip", "");
    server_port = ini_opt_string(ini, section, "server_port", "");
    server_ip_len = strlen(server_ip);
    server_port_len = strlen(server_port);
    host_commas = nproxy_count_commas(server_ip, server_ip_len);
    port_commas = nproxy_count_commas(server_port, server_port_len);
    if (host_commas != port_commas) {
        return false;
    }

    config_auth_log->server_num = host_commas + 1;
    config_auth_log->servers =
        nproxy_calloc(config_auth_log->server_num,
                      sizeof(*config_auth_log->servers));
    if (config_auth_log->servers == NULL) {
        config_auth_log->server_num = 0;
        return false;
    }
    if (!nb_server_load_ini_fill_servers(config_auth_log->servers, server_ip,
                                        (uint32_t)server_ip_len, server_port,
                                        (uint32_t)server_port_len)) {
        goto out;
    }

    value = ini_opt_string(ini, section, "server_path", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&config_auth_log->server_path, value, strlen(value))) {
        goto out;
    }

    value = ini_opt_string(ini, section, "log_path", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&config_auth_log->log_path, value, strlen(value))) {
        goto out;
    }

    config_auth_log->interval =
        (uint32_t)ini_opt_int64(ini, section, "interval", 3);
    config_auth_log->log_num =
        (uint32_t)ini_get_int64(ini, section, "log_num");
    ok = true;

out:
    if (!ok) {
        uint32_t i;

        for (i = 0; i < config_auth_log->server_num; ++i) {
            nproxy_str_release(&config_auth_log->servers[i].server_host);
        }
        nproxy_free(config_auth_log->servers);
        config_auth_log->servers = NULL;
        config_auth_log->server_num = 0;
        nproxy_str_release(&config_auth_log->server_path);
        nproxy_str_release(&config_auth_log->log_path);
    }
    return ok;
}

static bool nproxy_load_optional_log(void *ini, const char *auth_section,
                                     const char *suffix, uint32_t index,
                                     nb_config_auth_log_t *log)
{
    char section[32];

    snprintf(section, sizeof(section), "%s_%s", auth_section, suffix);
    (void)index;
    if (!ini_has_section(ini, section)) {
        return true;
    }
    return nb_server_load_ini_auth_log_config(log, ini, section);
}

static bool nproxy_load_optional_report(void *ini, const char *auth_section,
                                        const char *suffix,
                                        nb_config_auth_log_report_t *report)
{
    char section[32];

    snprintf(section, sizeof(section), "%s_%s", auth_section, suffix);
    if (!ini_has_section(ini, section)) {
        return true;
    }
    return nb_server_load_ini_auth_log_report_config(report, ini, section);
}

bool nb_server_load_ini_auth_config(nb_config_server_t *config_server, void *ini)
{
    uint32_t auth_num;
    uint32_t i;

    if (config_server == NULL) {
        return false;
    }

    auth_num = ini_get_section_count(ini, "auth");
    config_server->auth_num = auth_num;
    if (auth_num == 0) {
        return true;
    }

    config_server->auths = nproxy_calloc(auth_num,
                                         sizeof(*config_server->auths));
    if (config_server->auths == NULL) {
        config_server->auth_num = 0;
        return false;
    }

    for (i = 0; i < auth_num; ++i) {
        nb_config_auth_t *auth = &config_server->auths[i];
        char section[32];
        const char *type;
        bool loaded;

        snprintf(section, sizeof(section), "auth%u", i);
        type = ini_get_string(ini, section, "type");
        if (type == NULL) {
            goto fail;
        }

        if (strcmp(type, "local") == 0) {
            loaded = nb_config_auth_load_ini_local(auth, ini, section,
                                                  (uint16_t)i);
        } else if (strcmp(type, "remote") == 0) {
            loaded = nb_config_auth_load_ini_remote(auth, ini, section,
                                                   (uint16_t)i);
        } else if (strcmp(type, "jaguar") == 0) {
            nb_config_auth_load_ini_jaguar(auth, (uint16_t)i);
            loaded = true;
        } else if (strcmp(type, "forward") == 0) {
            loaded = nb_config_auth_load_ini_forward(auth, ini, section,
                                                    (uint16_t)i);
        } else {
            loaded = false;
        }
        if (!loaded) {
            goto fail;
        }
        auth->need_start = true;

        if (!nproxy_load_optional_log(ini, section, "reportlog", i,
                                      &auth->access_log) ||
            !nproxy_load_optional_log(ini, section, "flowlog", i,
                                      &auth->flow_log) ||
            !nproxy_load_optional_log(ini, section, "statslog", i,
                                      &auth->stats_log) ||
            !nproxy_load_optional_log(ini, section, "detaillog", i,
                                      &auth->detail_log) ||
            !nproxy_load_optional_log(ini, section, "countlog", i,
                                      &auth->count_log) ||
            !nproxy_load_optional_report(ini, section, "flowreport",
                                         &auth->flow_report) ||
            !nproxy_load_optional_report(ini, section, "statsreport",
                                         &auth->stats_report)) {
            goto fail;
        }
    }

    return true;

fail:
    for (i = 0; i < auth_num; ++i) {
        nproxy_auth_entry_clear(&config_server->auths[i]);
    }
    nproxy_free(config_server->auths);
    config_server->auths = NULL;
    config_server->auth_num = 0;
    return false;
}

bool nb_server_load_ini_thread_config(nb_config_server_t *config_server,
                                     void *ini, uint16_t port_agent_data)
{
    int64_t thread_num;
    int64_t core_start;
    uint32_t i;

    if (config_server == NULL || ini == NULL) {
        return false;
    }
    thread_num = ini_opt_int64(ini, N_PROXY_SECTION_NAME, "thread_num", 1);
    core_start = ini_opt_int64(ini, N_PROXY_SECTION_NAME,
                               "thread_core_start", -1);
    if (thread_num <= 0 || thread_num > 4096) {
        return false;
    }
    config_server->threads =
        nproxy_calloc((size_t)thread_num, sizeof(*config_server->threads));
    if (config_server->threads == NULL) {
        return false;
    }
    config_server->thread_num = (uint32_t)thread_num;
    for (i = 0; i < (uint32_t)thread_num; ++i) {
        nb_config_thread_t *thread = &config_server->threads[i];

        thread->port_agent_data = (uint16_t)(port_agent_data + i);
        thread->port_health = config_server->port_health;
        thread->thread_core =
            core_start < 0 ? -1 : (int)(core_start + (int64_t)i);
    }
    return true;
}

bool nb_server_load_ini_port_config(nb_config_server_t *config_server,
                                   void *ini)
{
    uint32_t count = 0;
    uint32_t i;
    char section[32];

    if (config_server == NULL || ini == NULL) {
        return false;
    }
    for (;;) {
        snprintf(section, sizeof(section), "port%u", count);
        if (!ini_has_section(ini, section)) {
            break;
        }
        ++count;
    }
    if (count == 0) {
        return true;
    }
    config_server->ports =
        nproxy_calloc(count, sizeof(*config_server->ports));
    if (config_server->ports == NULL) {
        return false;
    }
    config_server->port_num = count;

    for (i = 0; i < count; ++i) {
        nb_config_port_t *port = &config_server->ports[i];
        const char *value;
        const char *protocol;
        int64_t port_end;

        snprintf(section, sizeof(section), "port%u", i);
        port->port_id = i;
        port->addr = ini_opt_ip(ini, section, "addr", 0);
        port->port_start =
            (uint32_t)ini_opt_int64(ini, section, "port_start", 0);
        port_end = ini_opt_int64(ini, section, "port_end",
                                 (int64_t)port->port_start);
        port->port_end = (uint32_t)port_end;
        port->allow_udp =
            ini_opt_int64(ini, section, "allow_udp", 0) != 0;
        port->auth_index =
            (int8_t)ini_opt_int64(ini, section, "auth", -1);

        protocol = ini_opt_string(ini, section, "listen_protocol", "auto");
        if (protocol != NULL && strcmp(protocol, "tcp") == 0) {
            port->listentbl = 1;
        } else if (protocol != NULL && strcmp(protocol, "udp") == 0) {
            port->listentbl = 2;
        } else if (protocol != NULL && strcmp(protocol, "haproxy") == 0) {
            port->listentbl = 3;
        } else {
            port->listentbl = 0;
        }

        value = ini_opt_string(ini, section, "name", NULL);
        if (value != NULL && value[0] != '\0' &&
            !ngx_str_init(&port->name, value, strlen(value))) {
            return false;
        }
        value = ini_opt_string(ini, section, "egress_if_name", NULL);
        if (value != NULL && value[0] != '\0' &&
            !ngx_str_init(&port->egress_if_name, value, strlen(value))) {
            return false;
        }
        value = ini_opt_string(ini, section, "forward", NULL);
        if (value != NULL && value[0] != '\0' &&
            !nb_server_parse_forward_url(&port->forward, value)) {
            return false;
        }
    }
    return true;
}

bool nb_server_load_ini_auth_local_config(nb_config_auth_t *config_auth,
                                          void *ini, const char *section)
{
    return nb_config_auth_load_ini_local(config_auth, ini, section,
                                         config_auth->index);
}

bool nb_server_load_ini_auth_remote_config(nb_config_auth_t *config_auth,
                                           void *ini, const char *section)
{
    return nb_config_auth_load_ini_remote(config_auth, ini, section,
                                          config_auth->index);
}

bool nb_server_load_ini_auth_forward_config(nb_config_auth_t *config_auth,
                                            void *ini, const char *section)
{
    return nb_config_auth_load_ini_forward(config_auth, ini, section,
                                           config_auth->index);
}

static int64_t nb_json_int(bjson_val_t *obj, const char *key, int64_t def)
{
    bjson_val_t *val = bjson_object_get(obj, key);

    return val != NULL ? bjson_get_int(val) : def;
}

static bool nb_json_bool(bjson_val_t *obj, const char *key, bool def)
{
    bjson_val_t *val = bjson_object_get(obj, key);

    return val != NULL ? bjson_get_bool(val) : def;
}

static bool nb_json_str(bjson_val_t *obj, const char *key, nb_str_t *dst)
{
    bjson_val_t *val = bjson_object_get(obj, key);
    char *data;
    size_t len;

    if (val == NULL) {
        return true;
    }
    data = bjson_get_string(val);
    len = bjson_get_string_len(val);
    if (data == NULL || len == 0) {
        return true;
    }
    return ngx_str_init(dst, data, len);
}

bool nb_server_load_json_global_config(nb_config_global_t *config,
                                       bjson_val_t *param)
{
    if (config == NULL || param == NULL) {
        return false;
    }
    config->ros_id = (uint32_t)nb_json_int(param, "ros_id", 0);
    config->no_bind = nb_json_bool(param, "no_bind", false);
    config->forward_retry = nb_json_bool(param, "forward_retry", false);
    config->src_timeout = (uint32_t)nb_json_int(param, "src_timeout", 5000);
    config->dst_timeout = (uint32_t)nb_json_int(param, "dst_timeout", 5000);
    config->reply_timeout =
        (uint32_t)nb_json_int(param, "reply_timeout", 60000);
    config->jaguar_retry_interval =
        (uint64_t)nb_json_int(param, "jaguar_retry_interval", 500);
    config->global_limit = (uint64_t)nb_json_int(param, "qps_limit", 0);
    config->port_limit = (uint64_t)nb_json_int(param, "port_limit", 0);
    config->rate_limit = (uint64_t)nb_json_int(param, "rate_limit", 0);
    config->merge_rate_limit =
        nb_json_bool(param, "merge_rate_limit", false);
    config->allow_internal_ip =
        nb_json_bool(param, "allow_internal_ip", false);
    config->show_auth_message =
        nb_json_bool(param, "show_auth_message", false);
    config->show_jaguar_message =
        nb_json_bool(param, "show_jaguar_message", false);
    return true;
}

bool nb_server_load_json_thread_config(nb_config_server_t *config_server,
                                       bjson_val_t *param)
{
    uint32_t count;
    uint32_t i;

    if (config_server == NULL || param == NULL) {
        return true;
    }
    count = bjson_array_len(param);
    if (count == 0) {
        return true;
    }
    config_server->threads =
        nproxy_calloc(count, sizeof(*config_server->threads));
    if (config_server->threads == NULL) {
        return false;
    }
    config_server->thread_num = count;
    for (i = 0; i < count; ++i) {
        bjson_val_t *thread = bjson_array_get(param, i);
        nb_config_thread_t *dst = &config_server->threads[i];

        if (thread == NULL) {
            return false;
        }
        dst->port_agent_data =
            (uint16_t)nb_json_int(thread, "port_agent_data",
                                  config_server->port_agent_data + i);
        dst->port_health =
            (uint16_t)nb_json_int(thread, "port_health",
                                  config_server->port_health);
        dst->thread_core =
            (int)nb_json_int(thread, "thread_core", -1);
    }
    return true;
}

bool nb_server_load_json_port_config(nb_config_server_t *config_server,
                                     bjson_val_t *param)
{
    uint32_t count;
    uint32_t i;

    if (config_server == NULL || param == NULL) {
        return true;
    }
    count = bjson_array_len(param);
    if (count == 0) {
        return true;
    }
    config_server->ports =
        nproxy_calloc(count, sizeof(*config_server->ports));
    if (config_server->ports == NULL) {
        return false;
    }
    config_server->port_num = count;
    for (i = 0; i < count; ++i) {
        bjson_val_t *item = bjson_array_get(param, i);
        nb_config_port_t *port = &config_server->ports[i];
        const char *protocol;

        if (item == NULL) {
            return false;
        }
        port->port_id = i;
        port->addr =
            (in_addr_t)nb_json_int(item, "addr", 0);
        port->port_start =
            (uint32_t)nb_json_int(item, "port_start", 0);
        port->port_end =
            (uint32_t)nb_json_int(item, "port_end", port->port_start);
        port->allow_udp = nb_json_bool(item, "allow_udp", false);
        port->auth_index =
            (int8_t)nb_json_int(item, "auth", -1);
        protocol = bjson_get_string(bjson_object_get(item,
                                                     "listen_protocol"));
        if (protocol != NULL && strcmp(protocol, "tcp") == 0) {
            port->listentbl = 1;
        } else if (protocol != NULL && strcmp(protocol, "udp") == 0) {
            port->listentbl = 2;
        } else if (protocol != NULL && strcmp(protocol, "haproxy") == 0) {
            port->listentbl = 3;
        }
        if (!nb_json_str(item, "name", &port->name) ||
            !nb_json_str(item, "egress_if_name", &port->egress_if_name)) {
            return false;
        }
        {
            bjson_val_t *fwd = bjson_object_get(item, "forward");
            char *url = bjson_get_string(fwd);

            if (url != NULL && url[0] != '\0' &&
                !nb_server_parse_forward_url(&port->forward, url)) {
                return false;
            }
        }
    }
    return true;
}

bool nb_server_load_json_auth_config(nb_config_server_t *config_server,
                                     bjson_val_t *param)
{
    uint32_t count;
    uint32_t i;

    if (config_server == NULL || param == NULL) {
        return true;
    }
    count = bjson_array_len(param);
    if (count == 0) {
        return true;
    }
    config_server->auths =
        nproxy_calloc(count, sizeof(*config_server->auths));
    if (config_server->auths == NULL) {
        return false;
    }
    config_server->auth_num = count;
    for (i = 0; i < count; ++i) {
        bjson_val_t *item = bjson_array_get(param, i);
        nb_config_auth_t *auth = &config_server->auths[i];
        const char *type;
        bjson_val_t *users;
        uint32_t user_count;
        uint32_t j;

        if (item == NULL) {
            return false;
        }
        type = bjson_get_string(bjson_object_get(item, "type"));
        if (type == NULL) {
            return false;
        }
        if (strcmp(type, "local") == 0) {
            auth->type = 1;
            auth->index = (uint16_t)i;
            users = bjson_object_get(item, "users");
            user_count = users != NULL ? bjson_array_len(users) : 0;
            if (user_count != 0) {
                auth->config.local.users = nproxy_calloc(
                    user_count, sizeof(*auth->config.local.users));
                if (auth->config.local.users == NULL) {
                    return false;
                }
                auth->config.local.user_num = user_count;
                for (j = 0; j < user_count; ++j) {
                    bjson_val_t *user = bjson_array_get(users, j);
                    nb_config_auth_local_user_t *dst =
                        &auth->config.local.users[j];

                    if (user == NULL ||
                        !nb_json_str(user, "username", &dst->username) ||
                        !nb_json_str(user, "password", &dst->password) ||
                        !nb_json_str(user, "egress_if_name",
                                     &dst->egress_if_name)) {
                        return false;
                    }
                    dst->rate_limit =
                        (uint32_t)nb_json_int(user, "rate_limit", 0);
                    dst->egress_ipv4_addr =
                        (in_addr_t)nb_json_int(user, "egress_ipv4", 0);
                }
            }
            auth->config.local.merge_rate_limit =
                nb_json_bool(item, "merge_rate_limit", false);
        } else if (strcmp(type, "remote") == 0) {
            auth->type = 2;
            auth->index = (uint16_t)i;
        } else if (strcmp(type, "jaguar") == 0) {
            auth->type = 3;
            auth->index = (uint16_t)i;
        } else if (strcmp(type, "forward") == 0) {
            auth->type = 4;
            auth->index = (uint16_t)i;
        } else {
            return false;
        }
    }
    return true;
}

bool nb_server_load_json_server_config(nb_config_server_t *config_server,
                                       bjson_val_t *param)
{
    bjson_val_t *value;
    bjson_val_t *dns;
    uint32_t i;

    if (config_server == NULL || param == NULL) {
        return false;
    }
    value = bjson_object_get(param, "global");
    if (value != NULL &&
        !nb_server_load_json_global_config(&config_server->config_global,
                                           value)) {
        return false;
    }
    value = bjson_object_get(param, "thread");
    if (value != NULL &&
        !nb_server_load_json_thread_config(config_server, value)) {
        return false;
    }
    dns = bjson_object_get(param, "dns_server");
    if (dns != NULL) {
        uint32_t count = bjson_array_len(dns);
        config_server->dns_ns_count =
            count < 3 ? count : 3;
        for (i = 0; i < config_server->dns_ns_count; ++i) {
            char *addr = bjson_get_string(bjson_array_get(dns, i));
            in_addr_t ip;

            if (addr != NULL && inet_pton(AF_INET, addr, &ip) == 1) {
                config_server->dns_server[i] = ip;
            }
        }
    }
    if (!nb_json_str(param, "nat_file", &config_server->nat_file) ||
        !nb_json_str(param, "black_list_file",
                     &config_server->black_list_file) ||
        !nb_json_str(param, "ads_list_file",
                     &config_server->ads_list_file) ||
        !nb_json_str(param, "white_list_file",
                     &config_server->white_list_file) ||
        !nb_json_str(param, "direct_list_file",
                     &config_server->direct_list_file) ||
        !nb_json_str(param, "ip_restrict_file",
                     &config_server->ip_restrict_file) ||
        !nb_json_str(param, "real_ip_header",
                     &config_server->real_ip_header)) {
        return false;
    }
    config_server->port_health =
        (uint16_t)nb_json_int(param, "port_health", 0);
    config_server->ip_restrict_mode =
        (uint8_t)nb_json_int(param, "ip_restrict_mode", 0);
    config_server->ipv6_model = nb_json_bool(param, "ipv6_model", false);
    config_server->auth_by_target =
        nb_json_bool(param, "auth_by_target", false);
    config_server->auth_follow = nb_json_bool(param, "auth_follow", false);
    config_server->ipc_queue_size =
        (uint32_t)nb_json_int(param, "ipc_queue_size", 0x40000);

    value = bjson_object_get(param, "port");
    if (value != NULL &&
        !nb_server_load_json_port_config(config_server, value)) {
        return false;
    }
    value = bjson_object_get(param, "auth");
    if (value != NULL &&
        !nb_server_load_json_auth_config(config_server, value)) {
        return false;
    }
    return true;
}

bool nb_server_load_json_config(nb_config_server_t *config_server,
                                bjson_val_t *param)
{
    return nb_server_load_json_server_config(config_server, param);
}

char *read_file(const char *path)
{
    FILE *file;
    long size;
    char *data;

    file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return NULL;
    }
    size = ftell(file);
    if (size < 0) {
        fclose(file);
        return NULL;
    }
    rewind(file);
    data = nproxy_calloc((size_t)size + 1, 1);
    if (data == NULL) {
        fclose(file);
        return NULL;
    }
    if (fread(data, 1, (size_t)size, file) != (size_t)size) {
        nproxy_free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    return data;
}

static int compare_cb(dict *d, const void *lhs, const void *rhs)
{
    (void)d;
    return *(const uint32_t *)lhs != *(const uint32_t *)rhs;
}

static uint64_t hash_cb(const void *key)
{
    return dictGenHashFunction(key, sizeof(uint32_t));
}

void nb_server_load_if_egress_addr(nb_config_port_t *xport, bool ipv6_model)
{
    (void)xport;
    (void)ipv6_model;
}

bool nb_server_load_ini_config(nb_config_server_t *config_server,
                               const char *config)
{
    void *conf;
    const char *value;
    char *copy;
    char *token;
    char *save;
    uint32_t dns_count = 0;

    if (config_server == NULL || config == NULL) {
        return false;
    }
    conf = ini_load(config);
    if (conf == NULL) {
        return false;
    }
    nb_server_load_ini_global_config(&config_server->config_global, conf);

    value = ini_opt_string(conf, N_PROXY_SECTION_NAME, "dns_server", NULL);
    if (value != NULL) {
        copy = nproxy_calloc(strlen(value) + 1, 1);
        if (copy == NULL) {
            ini_free(conf);
            return false;
        }
        memcpy(copy, value, strlen(value));
        token = strtok_r(copy, ", ", &save);
        while (token != NULL && dns_count < 3) {
            in_addr_t ip;
            if (inet_pton(AF_INET, token, &ip) == 1) {
                config_server->dns_server[dns_count++] = ip;
            }
            token = strtok_r(NULL, ", ", &save);
        }
        nproxy_free(copy);
        config_server->dns_ns_count = dns_count;
    }

    value = ini_opt_string(conf, N_PROXY_SECTION_NAME, "nat_file", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&config_server->nat_file, value, strlen(value))) {
        ini_free(conf);
        return false;
    }
    value = ini_opt_string(conf, N_PROXY_SECTION_NAME, "black_list_file", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&config_server->black_list_file, value, strlen(value))) {
        ini_free(conf);
        return false;
    }
    value = ini_opt_string(conf, N_PROXY_SECTION_NAME, "ads_list_file", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&config_server->ads_list_file, value, strlen(value))) {
        ini_free(conf);
        return false;
    }
    value = ini_opt_string(conf, N_PROXY_SECTION_NAME, "white_list_file", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&config_server->white_list_file, value, strlen(value))) {
        ini_free(conf);
        return false;
    }
    value = ini_opt_string(conf, N_PROXY_SECTION_NAME, "direct_list_file", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&config_server->direct_list_file, value, strlen(value))) {
        ini_free(conf);
        return false;
    }
    value = ini_opt_string(conf, N_PROXY_SECTION_NAME, "real_ip_header", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&config_server->real_ip_header, value, strlen(value))) {
        ini_free(conf);
        return false;
    }
    value = ini_opt_string(conf, N_PROXY_SECTION_NAME, "ip_restrict_file", NULL);
    if (value != NULL && value[0] != '\0' &&
        !ngx_str_init(&config_server->ip_restrict_file, value, strlen(value))) {
        ini_free(conf);
        return false;
    }
    config_server->port_agent_data =
        (uint16_t)ini_opt_int64(conf, N_PROXY_SECTION_NAME,
                                "port_agent_data", 0);
    config_server->port_health =
        (uint16_t)ini_opt_int64(conf, N_PROXY_SECTION_NAME,
                                "port_health", 0);
    config_server->ip_restrict_mode =
        (uint8_t)ini_opt_int64(conf, N_PROXY_SECTION_NAME,
                               "ip_restrict_mode", 0);
    config_server->ipv6_model =
        ini_opt_int64(conf, N_PROXY_SECTION_NAME, "ipv6_model", 0) != 0;
    config_server->auth_by_target =
        ini_opt_int64(conf, N_PROXY_SECTION_NAME, "auth_by_target", 0) != 0;
    config_server->auth_follow =
        ini_opt_int64(conf, N_PROXY_SECTION_NAME, "auth_follow", 0) != 0;
    config_server->ipc_queue_size =
        (uint32_t)ini_opt_int64(conf, N_PROXY_SECTION_NAME,
                                "ipc_queue_size", 0x40000);

    if (!nb_server_load_ini_auth_config(config_server, conf) ||
        !nb_server_load_ini_thread_config(config_server, conf,
                                          config_server->port_agent_data) ||
        !nb_server_load_ini_port_config(config_server, conf)) {
        ini_free(conf);
        return false;
    }
    ini_free(conf);
    return true;
}

bool nb_server_load_config(nb_config_server_t *config_server,
                           const char *config)
{
    const char *dot;
    struct stat st;

    if (config_server == NULL || config == NULL) {
        return false;
    }
    if (stat(config, &st) != 0) {
        return false;
    }
    dot = strrchr(config, '.');
    if (dot != NULL && strcmp(dot, ".json") == 0) {
        char *data = read_file(config);
        bjson_val_t *root;
        bool ok;

        if (data == NULL) {
            return false;
        }
        root = bjson_decode_from_str(data);
        nproxy_free(data);
        if (root == NULL) {
            return false;
        }
        ok = nb_server_load_json_config(config_server, root);
        bjson_free(root);
        return ok;
    }
    return nb_server_load_ini_config(config_server, config);
}

bool nb_server_reload_config(nb_config_global_t *config_global,
                             uint64_t now_time)
{
    struct stat st;

    if (config_global == NULL || config_global->filename[0] == '\0') {
        return false;
    }
    if (stat(config_global->filename, &st) != 0) {
        return false;
    }
    if (config_global->last_modified_time == (uint64_t)st.st_mtime) {
        return true;
    }
    config_global->last_modified_time = (uint64_t)st.st_mtime;
    config_global->last_check_time = now_time;
    return true;
}

void nb_server_free_config(nb_config_server_t *config_server)
{
    uint32_t i;

    if (config_server == NULL) {
        return;
    }
    if (config_server->auths != NULL) {
        for (i = 0; i < config_server->auth_num; ++i) {
            nb_config_auth_t *auth = &config_server->auths[i];
            nproxy_str_release(&auth->access_log.log_path);
            nproxy_str_release(&auth->flow_log.log_path);
            nproxy_str_release(&auth->stats_log.log_path);
            nproxy_str_release(&auth->detail_log.log_path);
            nproxy_str_release(&auth->count_log.log_path);
            nproxy_str_release(&auth->flow_report.server_path);
            nproxy_str_release(&auth->flow_report.log_path);
            nproxy_str_release(&auth->stats_report.server_path);
            nproxy_str_release(&auth->stats_report.log_path);
            if (auth->type == 1) {
                nproxy_local_users_clear(&auth->config.local);
            }
        }
        nproxy_free(config_server->auths);
    }
    if (config_server->ports != NULL) {
        for (i = 0; i < config_server->port_num; ++i) {
            nb_config_port_t *port = &config_server->ports[i];
            nproxy_str_release(&port->name);
            nproxy_str_release(&port->egress_if_name);
            nproxy_str_release(&port->forward.username);
            nproxy_str_release(&port->forward.password);
            nproxy_str_release(&port->forward.host);
            nproxy_str_release(&port->forward.base64_auth);
            nproxy_str_release(&port->forward.s5_auth);
        }
        nproxy_free(config_server->ports);
    }
    nproxy_free(config_server->threads);
    nproxy_str_release(&config_server->nat_file);
    nproxy_str_release(&config_server->black_list_file);
    nproxy_str_release(&config_server->ads_list_file);
    nproxy_str_release(&config_server->white_list_file);
    nproxy_str_release(&config_server->direct_list_file);
    nproxy_str_release(&config_server->ip_restrict_file);
    nproxy_str_release(&config_server->real_ip_header);
    memset(config_server, 0, sizeof(*config_server));
}

bool nb_server_load_json_auth_local_config(nb_config_auth_t *config_auth,
                                           bjson_val_t *param)
{
    bjson_val_t *users;
    uint32_t count;
    uint32_t i;

    if (config_auth == NULL || param == NULL) {
        return false;
    }
    config_auth->type = 1;
    config_auth->config.local.merge_rate_limit =
        nb_json_bool(param, "merge_rate_limit", false);
    users = bjson_object_get(param, "users");
    count = users != NULL ? bjson_array_len(users) : 0;
    if (count == 0) {
        return true;
    }
    config_auth->config.local.users =
        nproxy_calloc(count, sizeof(*config_auth->config.local.users));
    if (config_auth->config.local.users == NULL) {
        return false;
    }
    config_auth->config.local.user_num = count;
    for (i = 0; i < count; ++i) {
        bjson_val_t *item = bjson_array_get(users, i);
        nb_config_auth_local_user_t *user =
            &config_auth->config.local.users[i];

        if (item == NULL ||
            !nb_json_str(item, "username", &user->username) ||
            !nb_json_str(item, "password", &user->password) ||
            !nb_json_str(item, "egress_if_name", &user->egress_if_name)) {
            return false;
        }
        user->rate_limit = (uint32_t)nb_json_int(item, "rate_limit", 0);
        user->egress_ipv4_addr =
            (in_addr_t)nb_json_int(item, "egress_ipv4", 0);
    }
    return true;
}

bool nb_server_load_json_auth_remote_config(nb_config_auth_t *config_auth,
                                            bjson_val_t *param)
{
    nb_config_auth_remote_t *remote = &config_auth->config.remote;
    bjson_val_t *servers;

    if (config_auth == NULL || param == NULL) {
        return false;
    }
    config_auth->type = 2;
    remote->trans_type = (uint32_t)nb_json_int(param, "trans_type", 2);
    remote->pool_size = (uint32_t)nb_json_int(param, "pool_size", 0);
    remote->bind_addr = (in_addr_t)nb_json_int(param, "bind_addr", 0);
    remote->error_timeout =
        (uint32_t)nb_json_int(param, "error_timeout", 10000);
    remote->cache_timeout =
        (uint32_t)nb_json_int(param, "cache_timeout", 0);
    remote->retry_count = (uint32_t)nb_json_int(param, "retry_count", 2);
    remote->retry_interval =
        (uint32_t)nb_json_int(param, "retry_interval", 1000);
    remote->merge_rate_limit =
        nb_json_bool(param, "merge_rate_limit", false);
    remote->is_priority = nb_json_bool(param, "is_priority", false);
    remote->take_target_port =
        nb_json_bool(param, "take_target_port", false);
    remote->take_target_domain =
        nb_json_bool(param, "take_target_domain", false);
    remote->egress_ip_interval_start =
        (uint32_t)nb_json_int(param, "egress_ip_interval_start", 60000);
    remote->egress_ip_interval_end =
        (uint32_t)nb_json_int(param, "egress_ip_interval_end", 60000);
    remote->egress_ip_mode =
        (uint32_t)nb_json_int(param, "egress_ip_mode", 0);
    remote->egress_reload_interval =
        (uint32_t)nb_json_int(param, "egress_reload_interval", 60000);
    if (!nb_json_str(param, "if_name", &remote->if_name) ||
        !nb_json_str(param, "server_path", &remote->server_path) ||
        !nb_json_str(param, "tag", &remote->tag) ||
        !nb_json_str(param, "egress_if_name", &remote->egress_if_name)) {
        return false;
    }
    servers = bjson_object_get(param, "servers");
    if (servers != NULL) {
        uint32_t count = bjson_array_len(servers);
        uint32_t i;

        remote->server_num = count;
        remote->servers = nproxy_calloc(count, sizeof(*remote->servers));
        if (remote->servers == NULL) {
            return false;
        }
        for (i = 0; i < count; ++i) {
            bjson_val_t *node = bjson_array_get(servers, i);
            if (node == NULL ||
                !nb_json_str(node, "host", &remote->servers[i].server_host)) {
                return false;
            }
            remote->servers[i].server_port =
                (uint16_t)nb_json_int(node, "port", 0);
        }
    }
    return true;
}

bool nb_server_load_json_auth_forward_config(nb_config_auth_t *config_auth,
                                             bjson_val_t *param)
{
    nb_config_auth_forward_t *forward = &config_auth->config.forward;
    bjson_val_t *users;
    uint32_t count;
    uint32_t i;

    if (config_auth == NULL || param == NULL) {
        return false;
    }
    config_auth->type = 4;
    forward->resource = (uint32_t)nb_json_int(param, "resource", 0);
    if (!nb_json_str(param, "ip2location", &forward->ip2location) ||
        !nb_json_str(param, "resource_file", &forward->resource_file)) {
        return false;
    }
    users = bjson_object_get(param, "users");
    count = users != NULL ? bjson_array_len(users) : 0;
    if (count == 0) {
        return true;
    }
    forward->users =
        nproxy_calloc(count, sizeof(*forward->users));
    if (forward->users == NULL) {
        return false;
    }
    forward->user_num = count;
    for (i = 0; i < count; ++i) {
        bjson_val_t *item = bjson_array_get(users, i);
        nb_config_auth_forward_user_t *user = &forward->users[i];
        bjson_val_t *fwd;
        char *url;

        if (item == NULL ||
            !nb_json_str(item, "username", &user->username) ||
            !nb_json_str(item, "password", &user->password)) {
            return false;
        }
        user->rate_limit = (uint32_t)nb_json_int(item, "rate_limit", 0);
        user->conn_limit = (uint32_t)nb_json_int(item, "conn_limit", 0);
        fwd = bjson_object_get(item, "forward");
        url = bjson_get_string(fwd);
        if (url != NULL && !nb_server_parse_forward_url(&user->forward, url)) {
            return false;
        }
        if (user->forward.has_username &&
            (!s5_create_s5_auth(&user->forward.username,
                                &user->forward.password,
                                &user->forward.s5_auth) ||
             !http_create_base64_auth(&user->forward.username,
                                      &user->forward.password,
                                      &user->forward.base64_auth))) {
            return false;
        }
    }
    return true;
}

bool nb_server_load_json_auth_log_config(nb_config_auth_log_t *config_auth_log,
                                         bjson_val_t *param)
{
    if (config_auth_log == NULL || param == NULL) {
        return true;
    }
    if (!nb_json_str(param, "log_path", &config_auth_log->log_path)) {
        return false;
    }
    config_auth_log->interval =
        (uint32_t)nb_json_int(param, "interval", 3);
    config_auth_log->log_size =
        (uint32_t)nb_json_int(param, "log_size", 0);
    config_auth_log->log_num =
        (uint32_t)nb_json_int(param, "log_num", 0);
    return true;
}

bool nb_server_load_json_auth_log_report_config(
    nb_config_auth_log_report_t *config_auth_log, bjson_val_t *param)
{
    bjson_val_t *servers;

    if (config_auth_log == NULL || param == NULL) {
        return true;
    }
    if (!nb_json_str(param, "server_path", &config_auth_log->server_path) ||
        !nb_json_str(param, "log_path", &config_auth_log->log_path)) {
        return false;
    }
    config_auth_log->interval =
        (uint32_t)nb_json_int(param, "interval", 3);
    config_auth_log->log_num =
        (uint32_t)nb_json_int(param, "log_num", 0);
    servers = bjson_object_get(param, "servers");
    if (servers != NULL) {
        uint32_t count = bjson_array_len(servers);
        uint32_t i;

        config_auth_log->server_num = count;
        config_auth_log->servers =
            nproxy_calloc(count, sizeof(*config_auth_log->servers));
        if (config_auth_log->servers == NULL) {
            return false;
        }
        for (i = 0; i < count; ++i) {
            bjson_val_t *node = bjson_array_get(servers, i);
            if (node == NULL ||
                !nb_json_str(node, "host",
                             &config_auth_log->servers[i].server_host)) {
                return false;
            }
            config_auth_log->servers[i].server_port =
                (uint16_t)nb_json_int(node, "port", 0);
        }
    }
    return true;
}

bool nb_server_load_json_forward_config(nb_config_auth_t *config_auth,
                                        bjson_val_t *param)
{
    return nb_server_load_json_auth_forward_config(config_auth, param);
}
