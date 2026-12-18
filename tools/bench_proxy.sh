#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   tools/bench_proxy.sh http://user:pass@127.0.0.1:18080 http://127.0.0.1:18081/ 30
#
# Requires: curl.  Optional: wrk, iperf3, ss, pidstat.

proxy_url="${1:-http://alice:secret@127.0.0.1:18080}"
target_url="${2:-http://127.0.0.1:18081/}"
duration="${3:-30}"

echo "proxy=$proxy_url target=$target_url duration=${duration}s"

if command -v wrk >/dev/null 2>&1; then
    echo "[HTTP latency/throughput]"
    wrk -t4 -c128 -d"${duration}" --latency -H "Proxy-Connection: close" \
        --proxy "$proxy_url" "$target_url" || true
else
    echo "wrk not found; running curl loop"
    end=$((SECONDS + duration))
    count=0
    while [ "$SECONDS" -lt "$end" ]; do
        curl -sS -o /dev/null -x "$proxy_url" "$target_url" || true
        count=$((count + 1))
    done
    echo "curl_requests=$count"
fi

if command -v iperf3 >/dev/null 2>&1; then
    echo "For TCP tunnel throughput:"
    echo "  iperf3 -s -p 5201"
    echo "  curl --proxy $proxy_url --proxytunnel http://127.0.0.1:5201/"
fi
