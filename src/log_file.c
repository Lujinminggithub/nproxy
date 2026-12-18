#include "n_proxy.h"

#include <stdio.h>
#include <string.h>

nb_log_file_t *nb_log_file_create(const char *name, const char *path,
                                  const char *prefix, uint32_t size,
                                  uint32_t num)
{
    nb_log_file_t *node;
    FILE *file;

    (void)name;
    (void)prefix;
    if (path == NULL) {
        return NULL;
    }
    file = fopen(path, "a");
    if (file == NULL) {
        return NULL;
    }
    node = nproxy_calloc(1, sizeof(*node));
    if (node == NULL) {
        fclose(file);
        return NULL;
    }
    node->file = file;
    node->max_size = size;
    node->max_num = num;
    snprintf(node->path, sizeof(node->path), "%s", path);
    return node;
}

void nb_log_file_delete_old_limit(nb_log_file_t *node)
{
    uint32_t i;
    char path[320];

    if (node == NULL || node->max_num == 0) {
        return;
    }
    for (i = node->max_num + 1; i < node->max_num + 64; ++i) {
        snprintf(path, sizeof(path), "%s.%u", node->path, i);
        if (remove(path) != 0) {
            break;
        }
    }
}

void nb_log_file_check_limit(nb_log_file_t *node)
{
    long size;
    uint32_t i;
    char old_path[320];
    char new_path[320];

    if (node == NULL || node->file == NULL || node->max_size == 0) {
        return;
    }
    size = ftell(node->file);
    if (size < 0 || (uint32_t)size < node->max_size) {
        return;
    }
    fclose(node->file);
    for (i = node->max_num; i > 1; --i) {
        snprintf(old_path, sizeof(old_path), "%s.%u", node->path, i - 1);
        snprintf(new_path, sizeof(new_path), "%s.%u", node->path, i);
        (void)rename(old_path, new_path);
    }
    snprintf(new_path, sizeof(new_path), "%s.1", node->path);
    (void)rename(node->path, new_path);
    node->file = fopen(node->path, "a");
    nb_log_file_delete_old_limit(node);
}

void nb_log_file_write(nb_log_file_t *node, uint8_t *data, uint32_t datalen)
{
    if (node == NULL || node->file == NULL || data == NULL) {
        return;
    }
    (void)fwrite(data, 1, datalen, node->file);
    fflush(node->file);
    nb_log_file_check_limit(node);
}

void nb_log_file_amend(nb_log_file_t *node)
{
    if (node == NULL) {
        return;
    }
    if (node->file != NULL) {
        fclose(node->file);
    }
    node->file = fopen(node->path, "a");
}

uint64_t nb_log_file_get_last(nb_log_file_t *node)
{
    long size;

    if (node == NULL || node->file == NULL) {
        return 0;
    }
    size = ftell(node->file);
    return size < 0 ? 0 : (uint64_t)size;
}

void nb_log_file_free(nb_log_file_t *node)
{
    if (node == NULL) {
        return;
    }
    if (node->file != NULL) {
        fclose(node->file);
    }
    nproxy_free(node);
}
