CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Wno-unused-function

TLS ?= 1
ifeq ($(TLS),1)
CFLAGS += -DNPROXY_TLS
LDLIBS += -lssl -lcrypto
endif

SOURCES := \
	src/bjson_raw.c \
	src/bjson_compat.c \
	src/config.c \
	src/md5.c \
	src/main.c \
	src/match.c \
	src/token_bucket.c \
	src/sha256.c \
	src/password.c \
	src/auth.c \
	src/auth_backends.c \
	src/auth_local.c \
	src/client.c \
	src/dns.c \
	src/http_core.c \
	src/http_pool.c \
	src/haproxy.c \
	src/ini_compat.c \
	src/ip_restrict.c \
	src/ipc.c \
	src/jaguar.c \
	src/flow_report.c \
	src/log_file.c \
	src/monitor.c \
	src/runtime.c \
	src/runtime_missing.c \
	src/server.c \
	src/socket_util.c \
	src/socks5.c \
	src/tls_client.c \
	src/splice_relay.c \
	src/ws_client.c

EXTRA_SOURCES := \
	src/conn_pool.c \
	src/tcp_client.c \
	src/udp_client.c

.PHONY: check
check:
	$(CC) $(CFLAGS) -fsyntax-only -Iinclude $(SOURCES)

.PHONY: check-extra
check-extra:
	$(CC) $(CFLAGS) -fsyntax-only -Iinclude $(EXTRA_SOURCES)

.PHONY: build
build:
	$(CC) $(CFLAGS) -Iinclude $(SOURCES) -o nproxy $(LDLIBS)

.PHONY: test
test:
	$(CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		src/token_bucket.c tests/test_token_bucket.c -o tests/test_token_bucket
	./tests/test_token_bucket
	$(CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		src/sha256.c tests/test_password.c -o tests/test_password
	./tests/test_password
	$(CC) -std=c11 -Wall -Wextra -Werror -Wno-unused-function -Iinclude \
		src/config.c tests/test_config.c -o tests/test_config
	./tests/test_config
	$(CC) -std=c11 -Wall -Wextra -Werror -Wno-unused-function -Iinclude \
		src/match.c tests/test_match.c -o tests/test_match
	./tests/test_match
	$(CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		src/bjson_raw.c src/md5.c tests/test_bjson_raw.c -o tests/test_bjson_raw
	./tests/test_bjson_raw
	$(CC) -std=c11 -Wall -Wextra -Werror -Wno-unused-function -Iinclude \
		src/bjson_raw.c src/md5.c src/jaguar.c \
		tests/test_jaguar_integration.c -o tests/test_jaguar_integration
	./tests/test_jaguar_integration
	$(CC) -std=c11 -Wall -Wextra -Werror -Wno-unused-function -Iinclude \
		src/bjson_raw.c src/md5.c src/auth_backends.c \
		tests/test_auth_remote_integration.c -o tests/test_auth_remote_integration
	./tests/test_auth_remote_integration

.PHONY: smoke
smoke: build
	bash tests/smoke_proxy.sh
	bash tests/smoke_ipv6.sh
	bash tests/smoke_haproxy.sh
	bash tests/smoke_tls.sh
	bash tests/smoke_ops.sh
	bash tests/stress_socks5.sh 2

.PHONY: soak
soak: build
	bash tests/soak_proxy.sh 60 8

.PHONY: ci
ci: check check-extra build test smoke
