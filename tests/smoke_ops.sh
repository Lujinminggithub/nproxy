#!/usr/bin/env bash
set -u
PASS=0; FAIL=0
ok(){ echo "PASS: $1"; PASS=$((PASS+1)); }
bad(){ echo "FAIL: $1"; FAIL=$((FAIL+1)); }
pkill -x nproxy 2>/dev/null || true
for i in $(seq 1 50); do pgrep -x nproxy >/dev/null || break; sleep 0.1; done
pkill -9 -x nproxy 2>/dev/null || true
sleep 1
pkill -f '[h]ttp.server 18081' 2>/dev/null || true
for i in $(seq 1 30); do pgrep -f '[h]ttp.server 18081' >/dev/null || break; sleep 0.1; done
pkill -9 -f '[h]ttp.server 18081' 2>/dev/null || true

# rate limit config (128 KiB/s)
cat > /tmp/np-rate.ini <<'EOF'
[n-proxy]
ros_id = 1
thread_num = 2
src_timeout = 5000
dst_timeout = 5000
reply_timeout = 30000
allow_internal_ip = 1
port_health = 18083

[port0]
addr = 127.0.0.1
port_start = 18090
port_end = 18092
allow_udp = 0
listen_protocol = auto
auth = 0

[auth0]
type = local
user1 = test:test
rate_limit1 = 128
EOF

mkdir -p /tmp/np-big
dd if=/dev/zero of=/tmp/np-big/big.bin bs=1024 count=1024 status=none
( cd /tmp/np-big && python3 -m http.server 18081 --bind 127.0.0.1 >/tmp/np-http.log 2>&1 & )
for i in $(seq 1 25); do ss -ltn | grep -q ':18081 ' && break; sleep 0.2; done
cd ~/new-proxy
NPROXY_HEALTH_TOKEN=secret ./nproxy /tmp/np-rate.ini >/tmp/np-ops.log 2>&1 &
NPID=$!
sleep 1

# port range
count=$(ss -ltn | grep -c ':1809[0-2] ' || true)
[ "$count" -ge 3 ] && ok "port range 18090-18092 listening ($count)" || bad "port range count=$count"

# health endpoint: loopback only + token
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18083/ || true)
[ "$code" = "401" ] && ok "health requires token (401 without)" || bad "health no-token code=$code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer secret' http://127.0.0.1:18083/ || true)
[ "$code" = "200" ] && ok "health accepts token (200)" || bad "health token code=$code"
code=$(curl -s -o /dev/null -w '%{http_code}' -m 2 http://192.168.152.128:18083/ || true)
[ "$code" = "000" ] && ok "health not exposed on LAN IP" || bad "health LAN code=$code"

# rate limit: 1 MiB at 128 KiB/s should take >4s
start=$(date +%s%N)
curl -s --noproxy '' -x http://test:test@127.0.0.1:18090 http://127.0.0.1:18081/big.bin -o /tmp/np-big.out
end=$(date +%s%N)
ms=$(( (end-start)/1000000 ))
size=$(stat -c %s /tmp/np-big.out)
if [ "$size" = "1048576" ] && [ "$ms" -ge 4000 ]; then
  ok "rate limit 128KiB/s: 1MiB in ${ms}ms"
else
  bad "rate limit: size=$size ms=$ms"
fi

kill $NPID 2>/dev/null || true
wait $NPID 2>/dev/null || true
echo "RESULT pass=$PASS fail=$FAIL"
[ "$FAIL" -eq 0 ]
