#include "n_proxy.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <sys/resource.h>
#endif

static volatile sig_atomic_t g_stop;
static nb_server_t *g_server;

static void nproxy_on_signal(int signo)
{
    (void)signo;
    g_stop = 1;
    if (g_server != NULL) {
        *(volatile int *)g_server = 0;
    }
}

int main(int argc, char **argv)
{
    nb_server_t *server;
    nb_config_server_t *config;

#ifdef __linux__
    {
        struct rlimit limit;
        if (getrlimit(RLIMIT_NOFILE, &limit) == 0) {
            limit.rlim_cur = limit.rlim_max;
            (void)setrlimit(RLIMIT_NOFILE, &limit);
        }
    }
#endif
    if (argc != 2) {
        fprintf(stderr, "usage: %s <config.ini|config.json>\n", argv[0]);
        return 2;
    }

    server = nb_server_create();
    if (server == NULL) {
        fprintf(stderr, "create server failed\n");
        return 1;
    }
    config = (nb_config_server_t *)((uint8_t *)server + 8);
    if (!nb_server_load_config(config, argv[1])) {
        fprintf(stderr, "load config failed: %s\n", argv[1]);
        nproxy_free(server);
        return 1;
    }

    g_server = server;
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif
    signal(SIGINT, nproxy_on_signal);
    signal(SIGTERM, nproxy_on_signal);
    if (!nb_server_start(server)) {
        fprintf(stderr, "start server failed\n");
        nb_server_close(server);
        return 1;
    }

    nb_server_run(server);
    if (!g_stop) {
        *(volatile int *)server = 0;
    }
    nb_server_close(server);
    return 0;
}
