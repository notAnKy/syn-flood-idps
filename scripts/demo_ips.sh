#!/bin/bash
# Live detection + blocking demo:
#   sudo bash scripts/demo_ips.sh
# Detects a SYN flood and AUTO-BLOCKS the attacker with iptables.
# Attacker uses loopback IP 127.0.0.66 so the block never touches 127.0.0.1.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"; [ -x "$PY" ] || PY=python3
[ "$(id -u)" -eq 0 ] || { echo "Run this with sudo."; exit 1; }
for c in hping3 curl iptables; do command -v $c >/dev/null || { echo "Missing: $c (sudo apt install $c)"; exit 1; }; done
OUT="$ROOT/runs"; mkdir -p "$OUT"
T=127.0.0.1; P=8000; ATT=127.0.0.66
cd "$OUT"; rm -f ips_actions.log

if ! iptables -L >/dev/null 2>&1; then
  echo "[!!] iptables is not functional in this kernel - cannot run the IPS demo."
  exit 1
fi
echo "[*] iptables ready: $(iptables --version 2>/dev/null | head -1)"

python3 -m http.server $P --bind $T >/dev/null 2>&1 &  S=$!
sleep 1
echo "=== Starting live IDPS (detect + auto-block) for 60s ==="
"$PY" "$ROOT/src/ips.py" --iface lo --duration 60 &  IPS=$!
sleep 4

echo ">>> NORMAL traffic 12s (expect green 'normal')..."
( e=$((SECONDS+12)); while [ $SECONDS -lt $e ]; do for i in 1 2 3; do curl -s -o /dev/null http://$T:$P/ & done; sleep 0.4; done )
sleep 1

echo ">>> SYN FLOOD from fake attacker $ATT (~18s): expect ALERT then BLOCK..."
timeout 18 hping3 -S -a $ATT -p $P -i u300 -c 60000 $T >/dev/null 2>&1 &  HP=$!
sleep 9
echo ""
echo "============ PROOF: firewall rule the IPS installed ============"
iptables -L IDPS -v -n --line-numbers
echo "   ^ look at the DROP rule for $ATT and its 'pkts' counter rising"
echo "==============================================================="
echo ">>> A legitimate user (127.0.0.1) still reaches the server:"
for i in 1 2 3; do
  code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 http://$T:$P/ 2>/dev/null)
  echo "    legit request -> HTTP ${code:-TIMEOUT}"
done
wait $HP 2>/dev/null
echo ">>> attack stopped."
wait $IPS 2>/dev/null
kill $S 2>/dev/null
[ -n "$SUDO_USER" ] && chown -R "$SUDO_USER" "$OUT" 2>/dev/null
echo ""
echo "=== IPS ACTION LOG (ips_actions.log) ==="
cat ips_actions.log 2>/dev/null
