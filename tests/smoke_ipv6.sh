#!/usr/bin/env bash
set -u
pkill -x nproxy 2>/dev/null || true
for i in $(seq 1 50); do pgrep -x nproxy >/dev/null || break; sleep 0.1; done
pkill -9 -x nproxy 2>/dev/null || true
sleep 1
pkill -f '[h]ttp.server 18082' 2>/dev/null || true
for i in $(seq 1 30); do pgrep -f '[h]ttp.server 18082' >/dev/null || break; sleep 0.1; done
pkill -9 -f '[h]ttp.server 18082' 2>/dev/null || true
mkdir -p /tmp/np-www-v6
echo hello-ipv6 > /tmp/np-www-v6/index.html
cd /tmp/np-www-v6
python3 -m http.server 18082 --bind ::1 >/tmp/np-http6.log 2>&1 &
for i in $(seq 1 25); do ss -ltn | grep -q ':18082 ' && break; sleep 0.2; done
HPID=$!
cd ~/new-proxy
./nproxy /tmp/np-smoke.ini >/tmp/np-proxy6.log 2>&1 &
NPID=$!
sleep 1
PASS=0; FAIL=0
ok(){ echo "PASS: $1"; PASS=$((PASS+1)); }
bad(){ echo "FAIL: $1"; FAIL=$((FAIL+1)); }
out=$(python3 - <<'PY'
import socket, struct
s = socket.create_connection(("127.0.0.1", 18080), timeout=5)
s.sendall(b"\x05\x01\x02"); s.recv(2)
s.sendall(b"\x01\x04test\x04test"); s.recv(2)
s.sendall(b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6,"::1") + struct.pack("!H",18082))
rep = s.recv(10)
if len(rep) < 2 or rep[1] != 0:
    print("CONNECT_FAIL"); raise SystemExit
s.sendall(b"GET /index.html HTTP/1.0\r\nHost: localhost\r\n\r\n")
data=b""
while True:
    c=s.recv(4096)
    if not c: break
    data+=c
print(data.decode(errors="replace").strip().splitlines()[-1])
PY
)
[ "$out" = "hello-ipv6" ] && ok "SOCKS5 IPv6 literal CONNECT" || bad "SOCKS5 IPv6: $out"
body=$(curl -s --noproxy '' -m 8 -x http://test:test@127.0.0.1:18080 'http://[::1]:18082/index.html' || true)
[ "$body" = "hello-ipv6" ] && ok "HTTP CONNECT IPv6 literal" || bad "HTTP IPv6: $body"
kill $NPID $HPID 2>/dev/null || true
wait $NPID 2>/dev/null || true
echo "RESULT pass=$PASS fail=$FAIL"
[ "$FAIL" -eq 0 ]
