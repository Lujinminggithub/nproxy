#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NPROXY_PID=""
IPERF_PID=""
SOCAT_PID=""

cleanup() {
    [ -n "$SOCAT_PID" ] && kill "$SOCAT_PID" 2>/dev/null || true
    [ -n "$IPERF_PID" ] && kill "$IPERF_PID" 2>/dev/null || true
    [ -n "$NPROXY_PID" ] && kill "$NPROXY_PID" 2>/dev/null || true
    fuser -k 5201/tcp 5202/tcp 18080/tcp 2>/dev/null || true
}
trap cleanup EXIT

fuser -k 5201/tcp 5202/tcp 18080/tcp 2>/dev/null || true
sleep 1

cd "$ROOT"
./nproxy "${1:-smoke.ini}" >/tmp/nproxy-iperf.log 2>&1 &
NPROXY_PID=$!

iperf3 -s -p 5201 >/tmp/iperf-server.log 2>&1 &
IPERF_PID=$!

socat TCP-LISTEN:5202,reuseaddr,fork \
    PROXY:127.0.0.1:127.0.0.1:5201,proxyport=18080,proxyauth=alice:secret \
    >/tmp/socat-iperf.log 2>&1 &
SOCAT_PID=$!

sleep 2

for _ in $(seq 1 20); do
    if ss -lnt 2>/dev/null | grep -q ':18080 '; then
        break
    fi
    sleep 0.2
done

ok=0
for i in 1 2 3 4 5; do
    if timeout 8 iperf3 -c 127.0.0.1 -p 5202 -t 2 -f m \
        >"/tmp/iperf-client-$i.log" 2>&1; then
        ok=$((ok + 1))
    fi
done

echo "iperf_connect_ok=$ok/5"
[ "$ok" -eq 5 ]
