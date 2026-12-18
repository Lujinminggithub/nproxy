#!/usr/bin/env bash
set -u
T=${1:-2}
pkill -x nproxy 2>/dev/null || true
for i in $(seq 1 30); do pgrep -x nproxy >/dev/null || break; sleep 0.1; done
pkill -9 -x nproxy 2>/dev/null || true
pkill -f 'http.server 18081' 2>/dev/null || true
sleep 1
mkdir -p /tmp/np-www
echo hello-proxy > /tmp/np-www/index.html
cd /tmp/np-www
python3 -m http.server 18081 --bind 127.0.0.1 >/tmp/np-http.log 2>&1 &
HPID=$!
for i in $(seq 1 25); do ss -ltn | grep -q ':18081 ' && break; sleep 0.2; done
sed "s/thread_num = 2/thread_num = $T/" /tmp/np-smoke.ini > /tmp/np-t.ini
cd ~/new-proxy
./nproxy /tmp/np-t.ini >/tmp/np-proxy.log 2>&1 &
NPID=$!
for i in $(seq 1 25); do ss -ltn | grep -q ':18080 ' && break; sleep 0.2; done
python3 - "$T" <<'PY'
import socket, struct, sys, time
ok=bad=0
for i in range(10):
    try:
        s=socket.create_connection(("127.0.0.1",18080),timeout=7)
        s.sendall(b"\x05\x01\x02"); s.recv(2)
        s.sendall(b"\x01\x04test\x04test"); s.recv(2)
        host=b"127.0.0.1"
        s.sendall(b"\x05\x01\x00\x03"+bytes([len(host)])+host+struct.pack("!H",18081))
        rep=s.recv(10)
        if len(rep)<2 or rep[1]!=0:
            print(i,"CONNECT_FAIL",rep.hex()); bad+=1; s.close(); continue
        s.sendall(b"GET /index.html HTTP/1.0\r\nHost: localhost\r\n\r\n")
        d=b""
        while True:
            c=s.recv(4096)
            if not c: break
            d+=c
        if b"hello-proxy" in d: ok+=1
        else: print(i,"BODY_FAIL"); bad+=1
        s.close()
    except Exception as e:
        print(i,"EXC",e); bad+=1
    time.sleep(0.05)
print("THREADS",sys.argv[1],"OK",ok,"BAD",bad)
sys.exit(1 if bad else 0)
PY
kill $NPID $HPID 2>/dev/null || true
wait $NPID 2>/dev/null || true
tail -3 /tmp/np-proxy.log
