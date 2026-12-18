#!/usr/bin/env bash
set -u
pkill -x nproxy 2>/dev/null || true
for i in $(seq 1 50); do pgrep -x nproxy >/dev/null || break; sleep 0.1; done
pkill -9 -x nproxy 2>/dev/null || true
pkill -f '[h]ttp.server 18081' 2>/dev/null || true
sleep 1
cd "$(dirname "$0")/.."
mkdir -p /tmp/np-www
echo hello-proxy > /tmp/np-www/index.html
( cd /tmp/np-www && python3 -m http.server 18081 --bind 127.0.0.1 >/tmp/np-http.log 2>&1 & )
for i in $(seq 1 25); do ss -ltn | grep -q ':18081 ' && break; sleep 0.2; done
cat > /tmp/np-haproxy.ini <<'EOF'
[n-proxy]
ros_id = 1
thread_num = 2
src_timeout = 5000
dst_timeout = 5000
reply_timeout = 10000
allow_internal_ip = 1

[port0]
addr = 127.0.0.1
port_start = 18080
allow_udp = 0
listen_protocol = haproxy
auth = 0

[auth0]
type = local
user1 = test:test
EOF
./nproxy /tmp/np-haproxy.ini >/tmp/np-haproxy.log 2>&1 &
NPID=$!
for i in $(seq 1 25); do ss -ltn | grep -q ':18080 ' && break; sleep 0.2; done
python3 - <<'PY'
import base64, socket, struct, sys

def socks(prefix):
    s = socket.create_connection(("127.0.0.1", 18080), timeout=6)
    s.sendall(prefix)
    s.sendall(b"\x05\x01\x02"); s.recv(2)
    s.sendall(b"\x01\x04test\x04test"); s.recv(2)
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 18081))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        return "CONNECT_FAIL %s" % rep.hex()
    s.sendall(b"GET /index.html HTTP/1.0\r\nHost: localhost\r\n\r\n")
    data = b""
    while True:
        c = s.recv(4096)
        if not c: break
        data += c
    return data.decode(errors="replace").strip().splitlines()[-1]

v1 = b"PROXY TCP4 1.2.3.4 5.6.7.8 12345 18080\r\n"
sig = b"\r\n\r\n\x00\r\nQUIT\n"
v2 = (sig + b"\x21\x11" + struct.pack("!H", 12) +
      socket.inet_aton("1.2.3.4") + socket.inet_aton("127.0.0.1") +
      struct.pack("!HH", 12345, 18080))
print("v1=", socks(v1))
print("v2=", socks(v2))
PY
out=$(python3 - <<'PY'
import base64, socket
s = socket.create_connection(("127.0.0.1", 18080), timeout=6)
s.sendall(b"PROXY TCP4 1.2.3.4 5.6.7.8 12345 18080\r\n")
req = ("GET http://127.0.0.1:18081/index.html HTTP/1.1\r\n"
       "Host: 127.0.0.1:18081\r\n"
       "Proxy-Authorization: Basic " + base64.b64encode(b"test:test").decode() + "\r\n\r\n")
s.sendall(req.encode())
data = b""
while True:
    c = s.recv(4096)
    if not c: break
    data += c
print(data.decode(errors="replace").strip().splitlines()[-1])
PY
)
echo "http=$out"
kill $NPID 2>/dev/null || true
pkill -f '[h]ttp.server 18081' 2>/dev/null || true
wait $NPID 2>/dev/null || true
