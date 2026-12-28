#!/bin/bash
# =============================================================
#  Record normal and attack traffic on loopback (~15 min).
#    sudo bash scripts/capture_traffic.sh
#  Loopback only: nothing leaves the machine.
#  SAFETY: stops if the disk has less than MIN_FREE_GB left (default 10),
#          150 MB limit per file, packet caps, never uses hping3 --flood.
# =============================================================
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"; [ -x "$PY" ] || PY=python3
[ "$(id -u)" -eq 0 ] || { echo "Run this with sudo."; exit 1; }
for c in hping3 curl tcpdump; do command -v $c >/dev/null || { echo "Missing: $c (sudo apt install $c)"; exit 1; }; done
OUT="$ROOT/captures"; mkdir -p "$OUT"
IFACE=lo
P1=8000; P2=8080
T=127.0.0.1
cd "$OUT"
rm -f normal.pcap attack.pcap

MIN_FREE=$((${MIN_FREE_GB:-10}*1024*1024*1024))
MAX_PCAP=$((150*1024*1024))         # 150 MB per file

check_disk() {   # /mnt/c = the real Windows disk when running in WSL2
  for d in "$OUT" /mnt/c; do
    avail=$(df -B1 --output=avail "$d" 2>/dev/null | tail -1 | tr -d ' ')
    if [ -n "$avail" ] && [ "$avail" -lt "$MIN_FREE" ]; then
      echo "[!!] Less than ${MIN_FREE_GB:-10} GB free on $d - stopping for safety."
      pkill -x hping3 2>/dev/null; pkill -x tcpdump 2>/dev/null
      exit 1
    fi
  done
}
size_guard() {
  while pgrep -x tcpdump >/dev/null; do
    sz=$(stat -c%s "$1" 2>/dev/null || echo 0)
    if [ "$sz" -gt "$MAX_PCAP" ]; then
      echo "[!] 150MB guard hit on $1 - stopping."
      pkill -x hping3 2>/dev/null; pkill -x tcpdump 2>/dev/null; break
    fi
    check_disk
    sleep 2
  done
}

echo "[*] Checking free disk space ..."; check_disk
python3 -m http.server $P1 --bind $T >/dev/null 2>&1 &  S1=$!
python3 -m http.server $P2 --bind $T >/dev/null 2>&1 &  S2=$!
sleep 2

# ---------------- NORMAL (label 0, ~10 min) ----------------
echo "[*] Part 1/2: NORMAL traffic (~10 min) ..."
tcpdump -Z root -i $IFACE -c 2000000 -w normal.pcap "tcp port $P1 or tcp port $P2 or icmp" >/dev/null 2>&1 &  TD=$!
size_guard normal.pcap &  G=$!
sleep 1
kill -0 $TD 2>/dev/null || { echo "[!!] tcpdump did not start - nothing was recorded."; kill $S1 $S2 $G 2>/dev/null; exit 1; }
NEND=$((SECONDS+600))
while [ $SECONDS -lt $NEND ]; do
  r=$((RANDOM % 10))
  if [ $r -lt 5 ]; then
    for i in 1 2 3; do curl -s -o /dev/null http://$T:$P1/ & curl -s -o /dev/null http://$T:$P2/ & done
    ping -c 1 $T >/dev/null 2>&1 &
    sleep 0.4
  elif [ $r -lt 7 ]; then
    for i in $(seq 1 25); do curl -s -o /dev/null http://$T:$P1/ & done
    sleep 0.6
  else
    ping -c 1 $T >/dev/null 2>&1
    sleep 1.0
  fi
done
sleep 2; kill $TD 2>/dev/null; kill $G 2>/dev/null; sleep 1; check_disk

# ---------------- ATTACK (label 1, ~5 min) ----------------
echo "[*] Part 2/2: SYN FLOOD traffic (~5 min, controlled) ..."
tcpdump -Z root -i $IFACE -c 2000000 -w attack.pcap "tcp port $P1 or tcp port $P2" >/dev/null 2>&1 &  TD=$!
size_guard attack.pcap &  G=$!
sleep 1
kill -0 $TD 2>/dev/null || { echo "[!!] tcpdump did not start - nothing was recorded."; kill $S1 $S2 $G 2>/dev/null; exit 1; }
echo "   - slow ~100/s";     timeout 45 hping3 -S -p $P1 -i u10000 -c 4000   $T >/dev/null 2>&1
echo "   - medium ~500/s";   timeout 65 hping3 -S -p $P1 -i u2000  -c 30000  $T >/dev/null 2>&1
echo "   - high ~2000/s";    timeout 65 hping3 -S -p $P1 -i u500   -c 120000 $T >/dev/null 2>&1
echo "   - spoofed ~1000/s"; timeout 65 hping3 -S -p $P1 -i u1000 --rand-source -c 60000 $T >/dev/null 2>&1
echo "   - spoofed + background normal"
( e=$((SECONDS+40)); while [ $SECONDS -lt $e ]; do for i in 1 2 3; do curl -s -o /dev/null http://$T:$P1/ & done; sleep 0.4; done ) &
timeout 45 hping3 -S -p $P1 -i u500 --rand-source -c 80000 $T >/dev/null 2>&1
sleep 2; kill $TD 2>/dev/null; kill $G 2>/dev/null; sleep 1

kill $S1 $S2 2>/dev/null
[ -n "$SUDO_USER" ] && chown -R "$SUDO_USER" "$OUT" 2>/dev/null
check_disk
echo ""; echo "[*] DONE."
ls -lh "$OUT"/normal.pcap "$OUT"/attack.pcap
echo "Next: .venv/bin/python ml/extract_features.py"
