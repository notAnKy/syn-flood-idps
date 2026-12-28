#!/bin/bash
# Live detection demo:
#   sudo bash scripts/demo_ids.sh
# Runs the live detector while we send normal traffic (quiet) then a SYN flood (ALERTS).
# No pcap written. Attack is packet-capped. ~70s total.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"; [ -x "$PY" ] || PY=python3
[ "$(id -u)" -eq 0 ] || { echo "Run this with sudo."; exit 1; }
for c in hping3 curl python3; do command -v $c >/dev/null || { echo "Missing: $c (sudo apt install $c)"; exit 1; }; done
OUT="$ROOT/runs"; mkdir -p "$OUT"
T=127.0.0.1; P=8000
cd "$OUT"
rm -f alerts.csv

python3 -m http.server $P --bind $T >/dev/null 2>&1 &  S=$!
sleep 1

echo "=== Starting live IDS for 70s (watch the colored lines) ==="
"$PY" "$ROOT/src/ids.py" --iface lo --duration 70 &  IDS=$!
sleep 4

echo ">>> Sending NORMAL traffic for 20s (expect green 'normal' lines)..."
( e=$((SECONDS+20)); while [ $SECONDS -lt $e ]; do
    for i in 1 2 3; do curl -s -o /dev/null http://$T:$P/ & done
    ping -c 1 $T >/dev/null 2>&1 & sleep 0.4
  done ) 
sleep 2

echo ">>> Launching SYN FLOOD for ~18s (expect red ALERT lines)..."
timeout 12 hping3 -S -p $P -i u500 -c 24000 $T >/dev/null 2>&1
timeout 8  hping3 -S -p $P -i u500 --rand-source -c 16000 $T >/dev/null 2>&1

echo ">>> Attack over. Sending NORMAL again for 10s (alerts should stop)..."
( e=$((SECONDS+10)); while [ $SECONDS -lt $e ]; do
    for i in 1 2 3; do curl -s -o /dev/null http://$T:$P/ & done; sleep 0.4
  done )

wait $IDS 2>/dev/null
kill $S 2>/dev/null
[ -n "$SUDO_USER" ] && chown -R "$SUDO_USER" "$OUT" 2>/dev/null
echo ""
echo "=== ALERT LOG (alerts.csv) ==="
column -s, -t alerts.csv 2>/dev/null | head -40
echo ""
echo "Total attack alerts logged: $(($(wc -l < alerts.csv)-1))"
