#!/usr/bin/env bash
set -u
DURATION=${1:-60}
CONCURRENCY=${2:-8}
pkill -x nproxy 2>/dev/null || true
for i in $(seq 1 50); do pgrep -x nproxy >/dev/null || break; sleep 0.1; done
pkill -9 -x nproxy 2>/dev/null || true
pkill -f '[h]ttp.server 18081' 2>/dev/null || true
sleep 1
cd "$(dirname "$0")/.."
mkdir -p /tmp/np-soak
dd if=/dev/zero of=/tmp/np-soak/big.bin bs=1M count=1 status=none
( cd /tmp/np-soak && python3 -m http.server 18081 --bind 127.0.0.1 >/tmp/np-soak-http.log 2>&1 & )
for i in $(seq 1 25); do ss -ltn | grep -q ':18081 ' && break; sleep 0.2; done
cat > /tmp/np-soak.ini <<'EOF'
[n-proxy]
ros_id = 1
thread_num = 4
src_timeout = 5000
dst_timeout = 5000
reply_timeout = 30000
allow_internal_ip = 1

[port0]
addr = 127.0.0.1
port_start = 18080
allow_udp = 0
listen_protocol = auto
auth = 0

[auth0]
type = local
user1 = test:test
EOF
./nproxy /tmp/np-soak.ini >/tmp/np-soak.log 2>&1 &
NPID=$!
for i in $(seq 1 25); do ss -ltn | grep -q ':18080 ' && break; sleep 0.2; done
rm -rf /tmp/np-soak-res
mkdir -p /tmp/np-soak-res
START=$(date +%s)
for w in $(seq 1 "$CONCURRENCY"); do
    (
        ok=0; fail=0
        while [ $(( $(date +%s) - START )) -lt "$DURATION" ]; do
            if curl -s --noproxy '' -m 10 -o /dev/null -x http://test:test@127.0.0.1:18080 http://127.0.0.1:18081/big.bin; then
                ok=$((ok+1))
            else
                fail=$((fail+1))
            fi
        done
        echo "$ok $fail" > "/tmp/np-soak-res/$w"
    ) &
done
MAX_FD=0
MIN_FD=999999
MAX_RSS=0
MIN_RSS=999999
while [ $(( $(date +%s) - START )) -lt "$DURATION" ]; do
    fd=$(ls /proc/"$NPID"/fd 2>/dev/null | wc -l)
    rss=$(ps -o rss= -p "$NPID" 2>/dev/null | tr -d ' ')
    [ -n "$fd" ] && [ "$fd" -gt "$MAX_FD" ] && MAX_FD=$fd
    [ -n "$fd" ] && [ "$fd" -lt "$MIN_FD" ] && MIN_FD=$fd
    [ -n "$rss" ] && [ "$rss" -gt "$MAX_RSS" ] && MAX_RSS=$rss
    [ -n "$rss" ] && [ "$rss" -lt "$MIN_RSS" ] && MIN_RSS=$rss
    sleep 1
done
for i in $(seq 1 30); do
    n=$(ls /tmp/np-soak-res 2>/dev/null | wc -l)
    [ "$n" -ge "$CONCURRENCY" ] && break
    sleep 1
done
TOTAL_OK=0
TOTAL_FAIL=0
for f in /tmp/np-soak-res/*; do
    read -r a b < "$f"
    TOTAL_OK=$((TOTAL_OK + a))
    TOTAL_FAIL=$((TOTAL_FAIL + b))
done
echo "SOAK duration=${DURATION}s concurrency=${CONCURRENCY} ok=${TOTAL_OK} fail=${TOTAL_FAIL} fd=${MIN_FD}-${MAX_FD} rss_kb=${MIN_RSS}-${MAX_RSS}"
kill $NPID 2>/dev/null || true
pkill -f '[h]ttp.server 18081' 2>/dev/null || true
wait $NPID 2>/dev/null || true
if [ "$TOTAL_FAIL" -gt $((TOTAL_OK / 100 + 1)) ]; then
    echo "SOAK FAIL: error rate above 1%"
    exit 1
fi
if [ "$MAX_FD" -gt 400 ]; then
    echo "SOAK FAIL: fd growth"
    exit 1
fi
if [ "$MAX_RSS" -gt $((MIN_RSS + 102400)) ]; then
    echo "SOAK FAIL: RSS growth over 100MB"
    exit 1
fi
echo "SOAK PASS"
