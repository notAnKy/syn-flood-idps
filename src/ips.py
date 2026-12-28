#!/usr/bin/env python3
"""
Live IDPS - detects SYN Flood (IDS) AND auto-blocks the attacker (IPS).
Run as root:  sudo .venv/bin/python src/ips.py --iface lo [--duration 90]

IPS actions on a detected attack:
  - single dominant source IP (not whitelisted) -> iptables DROP that IP (temporary)
  - many spoofed sources -> install a SYN rate-limit rule (once)
  - low confidence -> alert only
Safety: dedicated 'IDPS' iptables chain (never touches your other rules),
        whitelist (127.0.0.1/::1 never blocked), blocks auto-expire, SYN cookies on.
All actions logged to runs/ips_actions.log.
"""
import argparse, time, subprocess, threading
from datetime import datetime
from collections import Counter
from pathlib import Path
import pandas as pd, joblib
from scapy.all import sniff, TCP, IP

ROOT=Path(__file__).resolve().parents[1]
LOG=ROOT/"runs"/"ips_actions.log"
R="\033[91m"; G="\033[92m"; Y="\033[93m"; C="\033[96m"; B="\033[1m"; X="\033[0m"
WHITELIST={"127.0.0.1","::1","0.0.0.0"}
BLOCK_MIN=50          # min packets from one IP in a window to block it
SPOOF_THRESHOLD=40    # distinct source IPs => treat as spoofed flood
BLOCK_SECONDS=25      # auto-remove a block after this many seconds

def run(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

def ips_log(msg):
    LOG.parent.mkdir(exist_ok=True)
    with open(LOG,"a") as f:
        f.write(f"{datetime.now().strftime('%H:%M:%S')}  {msg}\n")

def setup_firewall():
    run("iptables -N IDPS 2>/dev/null")
    if run("iptables -C INPUT -j IDPS").returncode!=0:
        run("iptables -I INPUT -j IDPS")
    run("sysctl -w net.ipv4.tcp_syncookies=1 >/dev/null 2>&1")
    ips_log("firewall ready (IDPS chain), SYN cookies ON")

def cleanup_firewall():
    run("iptables -D INPUT -j IDPS 2>/dev/null")
    run("iptables -F IDPS 2>/dev/null")
    run("iptables -X IDPS 2>/dev/null")
    ips_log("firewall cleaned up (all IDPS rules removed)")

def unblock_later(ip):
    def _u():
        time.sleep(BLOCK_SECONDS)
        run(f"iptables -D IDPS -s {ip} -j DROP 2>/dev/null")
        ips_log(f"auto-unblocked {ip} after {BLOCK_SECONDS}s")
        print(f"{Y}[IPS] auto-unblocked {ip} (temporary block expired){X}")
    threading.Thread(target=_u, daemon=True).start()

def features_from(pkts, window):
    syn=synack=ack=rst=fin=nbytes=sizes=n=0
    src_ips=set(); src_ports=set(); dst_ports=set(); src=Counter()
    for p in pkts:
        if IP not in p: continue
        n+=1; ln=len(p); nbytes+=ln; sizes+=ln
        src_ips.add(p[IP].src); src[p[IP].src]+=1
        if TCP in p:
            t=p[TCP]; src_ports.add(int(t.sport)); dst_ports.add(int(t.dport))
            f=int(t.flags); s=bool(f&0x02); a=bool(f&0x10)
            if s and a: synack+=1
            elif s: syn+=1
            elif a: ack+=1
            if f&0x04: rst+=1
            if f&0x01: fin+=1
    feat={"pkts_per_sec":n/window,"bytes_per_sec":nbytes/window,"syn_count":syn,
          "synack_count":synack,"ack_count":ack,"rst_count":rst,"fin_count":fin,
          "syn_ack_ratio":syn/(ack+1),"syn_synack_ratio":syn/(synack+1),
          "distinct_src_ips":len(src_ips),"distinct_src_ports":len(src_ports),
          "distinct_dst_ports":len(dst_ports),"avg_pkt_size":(sizes/n if n else 0)}
    return feat,n,src

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--iface",default="lo")
    ap.add_argument("--model",default=str(ROOT/"models"/"ids_model.joblib"))
    ap.add_argument("--duration",type=float,default=0)
    a=ap.parse_args()
    bundle=joblib.load(a.model); model=bundle["model"]; FEAT=bundle["features"]; window=bundle.get("window",1.0)

    setup_firewall()
    blocked=set(); ratelimited=False
    print(f"{B}{C}[IDPS] Live detector + auto-blocker{X}  iface={a.iface}  window={window}s")
    print(f"{C}[IDPS] Watching... attacks will be blocked automatically.{X}\n")
    start=time.time(); nalert=0
    try:
        while True:
            pkts=sniff(iface=a.iface,timeout=window,store=True)
            feat,n,src=features_from(pkts,window)
            row=pd.DataFrame([feat])[FEAT]
            if n==0 or feat["syn_count"]==0:
                pred=0; conf=1.0
            else:
                pred=int(model.predict(row)[0])
                try: conf=float(model.predict_proba(row)[0][pred])
                except Exception: conf=1.0
            ts=datetime.now().strftime("%H:%M:%S")
            if pred==1:
                nalert+=1
                cand=[(ip,c) for ip,c in src.most_common() if ip not in WHITELIST]
                print(f"{R}{B}[ALERT {ts}] 🚨 SYN FLOOD  conf={conf:.0%}  "
                      f"{feat['pkts_per_sec']:.0f} pkt/s  syn={feat['syn_count']}  srcIPs={feat['distinct_src_ips']}{X}")
                if conf < 0.6:
                    print(f"{Y}[IPS] low confidence -> alert only (no block){X}")
                elif cand and cand[0][1] >= BLOCK_MIN:
                    ip=cand[0][0]
                    if ip not in blocked:
                        run(f"iptables -A IDPS -s {ip} -j DROP")
                        blocked.add(ip); unblock_later(ip)
                        print(f"{Y}{B}[IPS] ⛔ BLOCKED attacker {ip} via iptables (auto-expires {BLOCK_SECONDS}s){X}")
                        ips_log(f"BLOCKED {ip} (DROP) - {feat['pkts_per_sec']:.0f} pkt/s, syn={feat['syn_count']}")
                    else:
                        print(f"{Y}[IPS] {ip} already blocked - traffic being dropped{X}")
                elif feat["distinct_src_ips"] >= SPOOF_THRESHOLD:
                    if not ratelimited:
                        run("iptables -A IDPS -p tcp --syn -m limit --limit 50/s --limit-burst 100 -j ACCEPT")
                        run("iptables -A IDPS -p tcp --syn -j DROP")
                        ratelimited=True
                        print(f"{Y}{B}[IPS] ⛔ spoofed flood -> SYN rate-limit rule installed (50/s){X}")
                        ips_log("spoofed flood -> SYN rate-limit installed")
                    else:
                        print(f"{Y}[IPS] spoofed flood - rate-limit active{X}")
            else:
                if n>0:
                    print(f"{G}[ok    {ts}] normal     {feat['pkts_per_sec']:.0f} pkt/s  syn={feat['syn_count']}{X}")
            if a.duration and time.time()-start>=a.duration: break
    except KeyboardInterrupt:
        pass
    finally:
        cleanup_firewall()
        print(f"\n{C}[IDPS] Stopped. Alerts: {nalert}. Firewall rules cleaned up. Log: {LOG}{X}")

if __name__=="__main__":
    main()
