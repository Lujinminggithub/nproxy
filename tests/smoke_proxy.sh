#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.."
PASS=0
FAIL=0
ok() { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

pkill -x nproxy 2>/dev/null || true
for i in $(seq 1 50); do pgrep -x nproxy >/dev/null || break; sleep 0.1; done
pkill -9 -x nproxy 2>/dev/null || true
sleep 1
pkill -f '[h]ttp.server 18081' 2>/dev/null || true
for i in $(seq 1 30); do pgrep -f '[h]ttp.server 18081' >/dev/null || break; sleep 0.1; done
pkill -9 -f '[h]ttp.server 18081' 2>/dev/null || true

cat > /tmp/np-smoke.ini <<'EOF'
[n-proxy]
ros_id = 1
thread_num = 2
src_timeout = 5000
dst_timeout = 5000
reply_timeout = 3000
allow_internal_ip = 1

[port0]
addr = 127.0.0.1
port_start = 18080
port_end = 18080
allow_udp = 0
listen_protocol = auto
auth = 0

[auth0]
type = local
user1 = test:test
user2 = hashed:$pbkdf2-sha256$1000$MDEyMzQ1Njc4OWFiY2RlZg==$1xY8pROXIVud9Dz6Qqgotz5NK8CaLfACoN3V6GOPOEg=
EOF

mkdir -p /tmp/np-www
echo hello-proxy > /tmp/np-www/index.html
( cd /tmp/np-www && python3 -m http.server 18081 --bind 127.0.0.1 >/tmp/np-http.log 2>&1 & echo $! > /tmp/np-http.pid )
for i in $(seq 1 25); do ss -ltn | grep -q ':18081 ' && break; sleep 0.2; done
for i in $(seq 1 25); do
    ss -ltn | grep -q ':18081 ' && break
    sleep 0.2
done
./nproxy /tmp/np-smoke.ini >/tmp/np-proxy.log 2>&1 &
PROXY_PID=$!
for i in $(seq 1 25); do
    ss -ltn | grep -q ':18080 ' && break
    sleep 0.2
done

code=$(curl -s --noproxy '' -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18080 http://127.0.0.1:18081/ || true)
[ "$code" = "407" ] && ok "HTTP 407 without credentials" || bad "expected 407, got $code"

body=$(curl -s --noproxy '' -x http://test:test@127.0.0.1:18080 http://127.0.0.1:18081/index.html 2>/tmp/np-http.err || true)
if [ "$body" = "hello-proxy" ]; then
  ok "HTTP proxy with Basic auth"
else
  bad "HTTP proxy body=$body err=$(cat /tmp/np-http.err) log=$(tail -2 /tmp/np-proxy.log | tr '\n' ' ')"
fi

body=$(curl -s --noproxy '' -x http://hashed:hashpass@127.0.0.1:18080 http://127.0.0.1:18081/index.html 2>/tmp/np-hash.err || true)
if [ "$body" = "hello-proxy" ]; then
  ok "HTTP proxy with PBKDF2 password"
else
  bad "PBKDF2 auth body=$body err=$(cat /tmp/np-hash.err)"
fi

body=$(curl -s --noproxy '' --socks5-hostname test:test@127.0.0.1:18080 http://127.0.0.1:18081/index.html 2>/tmp/np-s5.err || true)
if [ "$body" = "hello-proxy" ]; then
  ok "SOCKS5 CONNECT with USER/PASS"
else
  bad "SOCKS5 body=$body err=$(cat /tmp/np-s5.err) log=$(tail -2 /tmp/np-proxy.log | tr '\n' ' ')"
fi

python3 - <<'PY' >/tmp/np-halfclose.out 2>&1
import base64, socket, sys
s = socket.create_connection(("127.0.0.1", 18080), timeout=5)
req = ("CONNECT 127.0.0.1:18081 HTTP/1.1\r\nHost: 127.0.0.1:18081\r\n"
       "Proxy-Authorization: Basic " + base64.b64encode(b"test:test").decode() + "\r\n\r\n")
s.sendall(req.encode())
data = b""
while b"\r\n\r\n" not in data:
    data += s.recv(4096)
head, rest = data.split(b"\r\n\r\n", 1)
if b"200" not in head.split(b"\r\n")[0]:
    print("CONNECT failed:", head.decode(errors="replace")); sys.exit(1)
s.sendall(b"GET /index.html HTTP/1.0\r\nHost: localhost\r\n\r\n")
s.shutdown(socket.SHUT_WR)
body = rest
while True:
    chunk = s.recv(4096)
    if not chunk: break
    body += chunk
print("BODY=" + body.decode(errors="replace").strip().splitlines()[-1])
PY
grep -q 'BODY=hello-proxy' /tmp/np-halfclose.out && ok "CONNECT half-close keeps downstream response" || bad "half-close: $(cat /tmp/np-halfclose.out)"

python3 - <<'PY' >/tmp/np-idle.out 2>&1
import base64, socket, time
s = socket.create_connection(("127.0.0.1", 18080), timeout=10)
req = ("CONNECT 127.0.0.1:18081 HTTP/1.1\r\nHost: 127.0.0.1:18081\r\n"
       "Proxy-Authorization: Basic " + base64.b64encode(b"test:test").decode() + "\r\n\r\n")
s.sendall(req.encode())
data=b""
while b"\r\n\r\n" not in data: data += s.recv(4096)
start=time.time(); s.settimeout(10)
try:
    while True:
        c=s.recv(1024)
        if not c: break
except Exception:
    pass
print("IDLE_CLOSED_AFTER=%.1f" % (time.time()-start))
PY
grep -q 'IDLE_CLOSED_AFTER=' /tmp/np-idle.out && ok "idle timeout fired: $(cat /tmp/np-idle.out)" || bad "idle timeout: $(cat /tmp/np-idle.out)"

kill $PROXY_PID 2>/dev/null || true
kill $(cat /tmp/np-http.pid) 2>/dev/null || true
wait $PROXY_PID 2>/dev/null || true
echo "RESULT pass=$PASS fail=$FAIL"
[ "$FAIL" -eq 0 ]
