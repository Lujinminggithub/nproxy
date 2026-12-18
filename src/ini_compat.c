#include "n_proxy.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *section;
    char *key;
    char *value;
} ini_entry_t;

typedef struct {
    ini_entry_t *items;
    size_t count;
    size_t capacity;
} ini_t;

static char *ini_trim(char *s)
{
    char *end;

    while (*s != '\0' && isspace((unsigned char)*s)) {
        ++s;
    }
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) {
        --end;
    }
    *end = '\0';
    return s;
}

static char *ini_strdup(const char *s)
{
    size_t len = strlen(s);
    char *out = nproxy_calloc(1, len + 1U);
    if (out != NULL) {
        memcpy(out, s, len);
    }
    return out;
}

static bool ini_add(ini_t *ini, const char *section, const char *key,
                    const char *value)
{
    ini_entry_t *entry;
    size_t i;

    for (i = 0; i < ini->count; ++i) {
        if (strcmp(ini->items[i].section, section) == 0 &&
            strcmp(ini->items[i].key, key) == 0) {
            char *copy = ini_strdup(value);
            if (copy == NULL) {
                return false;
            }
            nproxy_free(ini->items[i].value);
            ini->items[i].value = copy;
            return true;
        }
    }
    if (ini->count == ini->capacity) {
        size_t next = ini->capacity == 0 ? 16U : ini->capacity * 2U;
        ini_entry_t *items = nproxy_calloc(next, sizeof(*items));
        if (items == NULL) {
            return false;
        }
        if (ini->items != NULL) {
            memcpy(items, ini->items, ini->count * sizeof(*items));
            nproxy_free(ini->items);
        }
        ini->items = items;
        ini->capacity = next;
    }
    entry = &ini->items[ini->count];
    entry->section = ini_strdup(section);
    entry->key = ini_strdup(key);
    entry->value = ini_strdup(value);
    if (entry->section == NULL || entry->key == NULL || entry->value == NULL) {
        nproxy_free(entry->section);
        nproxy_free(entry->key);
        nproxy_free(entry->value);
        return false;
    }
    ++ini->count;
    return true;
}

void *ini_load(const char *path)
{
    FILE *file;
    ini_t *ini;
    char line[4096];
    char section[256] = "";

    if (path == NULL) {
        return NULL;
    }
    file = fopen(path, "r");
    if (file == NULL) {
        return NULL;
    }
    ini = nproxy_calloc(1, sizeof(*ini));
    if (ini == NULL) {
        fclose(file);
        return NULL;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        char *p = ini_trim(line);
        char *eq;
        if (*p == '\0' || *p == ';' || *p == '#') {
            continue;
        }
        if (*p == '[') {
            char *close = strchr(p, ']');
            if (close != NULL) {
                *close = '\0';
                snprintf(section, sizeof(section), "%s", ini_trim(p + 1));
            }
            continue;
        }
        eq = strchr(p, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        {
            char *key = ini_trim(p);
            char *value = ini_trim(eq + 1);
            size_t len = strlen(value);
            if (len >= 2 && ((value[0] == '"' && value[len - 1] == '"') ||
                             (value[0] == '\'' && value[len - 1] == '\''))) {
                value[len - 1] = '\0';
                ++value;
            }
            if (!ini_add(ini, section[0] != '\0' ? section : "n-proxy",
                         key, value)) {
                ini_free(ini);
                fclose(file);
                return NULL;
            }
        }
    }
    fclose(file);
    return ini;
}

void ini_free(void *opaque)
{
    ini_t *ini = opaque;
    size_t i;

    if (ini == NULL) {
        return;
    }
    for (i = 0; i < ini->count; ++i) {
        nproxy_free(ini->items[i].section);
        nproxy_free(ini->items[i].key);
        nproxy_free(ini->items[i].value);
    }
    nproxy_free(ini->items);
    nproxy_free(ini);
}

const char *ini_get_string(void *opaque, const char *section, const char *key)
{
    ini_t *ini = opaque;
    size_t i;

    if (ini == NULL || section == NULL || key == NULL) {
        return NULL;
    }
    for (i = 0; i < ini->count; ++i) {
        if (strcmp(ini->items[i].section, section) == 0 &&
            strcmp(ini->items[i].key, key) == 0) {
            return ini->items[i].value;
        }
    }
    return NULL;
}

int64_t ini_get_int64(void *opaque, const char *section, const char *key)
{
    const char *value = ini_get_string(opaque, section, key);
    return value != NULL ? strtoll(value, NULL, 0) : 0;
}

int64_t ini_opt_int64(void *opaque, const char *section, const char *key,
                      int64_t def)
{
    const char *value = ini_get_string(opaque, section, key);
    return value != NULL ? strtoll(value, NULL, 0) : def;
}

const char *ini_opt_string(void *opaque, const char *section, const char *key,
                           const char *def)
{
    const char *value = ini_get_string(opaque, section, key);
    return value != NULL ? value : def;
}

in_addr_t ini_opt_ip(void *opaque, const char *section, const char *key,
                     in_addr_t def)
{
    const char *value = ini_get_string(opaque, section, key);
    return value != NULL ? inet_ntoaddr_s(value) : def;
}

bool ini_has_section(void *opaque, const char *section)
{
    ini_t *ini = opaque;
    size_t i;

    if (ini == NULL || section == NULL) {
        return false;
    }
    for (i = 0; i < ini->count; ++i) {
        if (strcmp(ini->items[i].section, section) == 0) {
            return true;
        }
    }
    return false;
}

uint32_t ini_get_section_count(void *opaque, const char *prefix)
{
    ini_t *ini = opaque;
    size_t i;
    uint32_t count = 0;
    size_t plen;

    if (ini == NULL || prefix == NULL) {
        return 0;
    }
    plen = strlen(prefix);
    for (i = 0; i < ini->count; ++i) {
        if (strncmp(ini->items[i].section, prefix, plen) == 0) {
            bool seen = false;
            size_t j;
            for (j = 0; j < i; ++j) {
                if (strcmp(ini->items[j].section,
                           ini->items[i].section) == 0) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                ++count;
            }
        }
    }
    return count;
}
