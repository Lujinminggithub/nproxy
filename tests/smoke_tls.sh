#!/usr/bin/env bash
set -u
pkill -x nproxy 2>/dev/null || true
for i in $(seq 1 50); do pgrep -x nproxy >/dev/null || break; sleep 0.1; done
pkill -9 -x nproxy 2>/dev/null || true
pkill -f '[t]ls_upstream_server.py' 2>/dev/null || true
sleep 1
cd "$(dirname "$0")/.."
if [ ! -f /tmp/np-tls-cert.pem ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
        -keyout /tmp/np-tls-key.pem -out /tmp/np-tls-cert.pem \
        -subj "/CN=127.0.0.1" >/dev/null 2>&1
fi
python3 tests/tls_upstream_server.py /tmp/np-tls-cert.pem /tmp/np-tls-key.pem 18443 >/tmp/np-tls-server.log 2>&1 &
TPID=$!
for i in $(seq 1 25); do ss -ltn | grep -q ':18443 ' && break; sleep 0.2; done
cat > /tmp/np-tls.ini <<'EOF'
[n-proxy]
ros_id = 1
thread_num = 1
src_timeout = 5000
dst_timeout = 5000
reply_timeout = 10000
allow_internal_ip = 1

[port0]
addr = 127.0.0.1
port_start = 18080
allow_udp = 0
listen_protocol = auto
auth = 0
forward = https://127.0.0.1:18443

[auth0]
type = local
user1 = test:test
EOF
NPROXY_TLS_INSECURE=1 ./nproxy /tmp/np-tls.ini >/tmp/np-tls.log 2>&1 &
NPID=$!
for i in $(seq 1 25); do ss -ltn | grep -q ':18080 ' && break; sleep 0.2; done
body=$(curl -s --noproxy '' -m 8 -x http://test:test@127.0.0.1:18080 http://example.com/ 2>/tmp/np-tls.err || true)
if [ "$body" = "tls-upstream-ok" ]; then
    echo "PASS: https:// upstream TLS forward"
    rc=0
else
    echo "FAIL: TLS upstream body=[$body] err=$(cat /tmp/np-tls.err) log=$(tail -3 /tmp/np-tls.log | tr '\n' ' ')"
    rc=1
fi
kill $NPID $TPID 2>/dev/null || true
wait $NPID 2>/dev/null || true
exit $rc
