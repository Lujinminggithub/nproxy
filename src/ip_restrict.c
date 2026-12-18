#include "n_proxy.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t network;
    uint32_t mask;
    struct in6_addr network6;
    uint8_t prefix6;
    bool is_v6;
} ip_restrict_rule_t;

static ip_restrict_rule_t ip_rules[4096];
static size_t ip_rule_count;
static uint8_t ip_restrict_mode;

static bool ip_parse_rule(char *line)
{
    char *slash = strchr(line, '/');
    int bits = 32;

    if (ip_rule_count >= sizeof(ip_rules) / sizeof(ip_rules[0])) {
        return false;
    }
    if (slash != NULL) {
        *slash = '\0';
        bits = atoi(slash + 1);
    }
    if (strchr(line, ':') != NULL) {
        struct in6_addr addr6;

        if (bits < 0 || bits > 128 ||
            inet_pton(AF_INET6, line, &addr6) != 1) {
            return false;
        }
        ip_rules[ip_rule_count].is_v6 = true;
        ip_rules[ip_rule_count].network6 = addr6;
        ip_rules[ip_rule_count].prefix6 = (uint8_t)bits;
    } else {
        struct in_addr addr;

        if (bits < 0 || bits > 32 ||
            inet_pton(AF_INET, line, &addr) != 1) {
            return false;
        }
        ip_rules[ip_rule_count].is_v6 = false;
        ip_rules[ip_rule_count].network =
            bits == 0 ? 0
                      : ntohl(addr.s_addr) & (0xffffffffU << (32 - bits));
        ip_rules[ip_rule_count].mask =
            bits == 0 ? 0 : 0xffffffffU << (32 - bits);
    }
    ++ip_rule_count;
    return true;
}

bool ip_restrict_init(nb_server_t *server)
{
    nb_config_server_t *conf;
    FILE *file;
    char line[256];

    if (server == NULL) {
        return false;
    }
    conf = (nb_config_server_t *)((uint8_t *)server + 8);
    ip_restrict_mode = conf->ip_restrict_mode;
    ip_rule_count = 0;
    if (ip_restrict_mode == 0 || conf->ip_restrict_file.data == NULL) {
        return true;
    }
    file = fopen((const char *)conf->ip_restrict_file.data, "r");
    if (file == NULL) {
        return false;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        char *p = line;
        size_t len;
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        len = strlen(p);
        while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' ||
                           p[len - 1] == ' ' || p[len - 1] == '\t')) {
            p[--len] = '\0';
        }
        if (*p == '\0' || *p == '#') {
            continue;
        }
        (void)ip_parse_rule(p);
    }
    fclose(file);
    return true;
}

bool ip_restrict_check(in_addr_t addr)
{
    size_t i;
    uint32_t host = ntohl(addr);

    if (ip_restrict_mode == 0) {
        return true;
    }
    for (i = 0; i < ip_rule_count; ++i) {
        if (!ip_rules[i].is_v6 &&
            (host & ip_rules[i].mask) == ip_rules[i].network) {
            return ip_restrict_mode == 1;
        }
    }
    return ip_restrict_mode != 1;
}

bool ip_restrict_check_v6(const struct in6_addr *addr)
{
    size_t i;

    if (ip_restrict_mode == 0) {
        return true;
    }
    for (i = 0; i < ip_rule_count; ++i) {
        uint8_t full;
        uint8_t rem;
        size_t j;

        if (!ip_rules[i].is_v6) {
            continue;
        }
        full = (uint8_t)(ip_rules[i].prefix6 / 8U);
        rem = (uint8_t)(ip_rules[i].prefix6 % 8U);
        for (j = 0; j < full; ++j) {
            if (addr->s6_addr[j] != ip_rules[i].network6.s6_addr[j]) {
                break;
            }
        }
        if (j != full) {
            continue;
        }
        if (rem != 0 &&
            (addr->s6_addr[full] >> (8U - rem)) !=
                (ip_rules[i].network6.s6_addr[full] >> (8U - rem))) {
            continue;
        }
        return ip_restrict_mode == 1;
    }
    return ip_restrict_mode != 1;
}

void ip_restrict_uninit(void)
{
    ip_rule_count = 0;
    ip_restrict_mode = 0;
}
