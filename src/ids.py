#!/usr/bin/env python3
"""
Live IDS - real-time SYN Flood detector.
Sniffs traffic in 1-second windows, extracts the same 13 features as the
dataset, classifies each window with the trained model, and raises alerts.
Run as root:  sudo .venv/bin/python src/ids.py --iface lo [--duration 90]
Alerts are printed and logged to runs/alerts.csv (time, verdict, confidence, stats).
"""
import argparse, csv, time, os
from datetime import datetime
from collections import Counter
from pathlib import Path
import pandas as pd, joblib
from scapy.all import sniff, TCP, IP

ROOT = Path(__file__).resolve().parents[1]
R="\033[91m"; G="\033[92m"; Y="\033[93m"; C="\033[96m"; B="\033[1m"; X="\033[0m"

def features_from(pkts, window):
    syn=synack=ack=rst=fin=nbytes=0
    src_ips=set(); src_ports=set(); dst_ports=set(); sizes=0; src_counter=Counter()
    n=0
    for p in pkts:
        if IP not in p: continue
        n+=1; ln=len(p); nbytes+=ln; sizes+=ln
        src_ips.add(p[IP].src); src_counter[p[IP].src]+=1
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
    return feat, n, src_counter

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--iface",default="lo")
    ap.add_argument("--model",default=str(ROOT/"models"/"ids_model.joblib"))
    ap.add_argument("--log",default=str(ROOT/"runs"/"alerts.csv"))
    ap.add_argument("--duration",type=float,default=0)   # 0 = run until Ctrl+C
    args=ap.parse_args()

    bundle=joblib.load(args.model); model=bundle["model"]; FEAT=bundle["features"]
    window=bundle.get("window",1.0)
    print(f"{B}{C}[IDS] Live SYN-Flood detector{X}  iface={args.iface}  window={window}s")
    print(f"{C}[IDS] Model loaded. Watching traffic... (Ctrl+C to stop){X}\n")

    os.makedirs(os.path.dirname(os.path.abspath(args.log)), exist_ok=True)
    newlog = not os.path.exists(args.log)
    logf=open(args.log,"a",newline=""); w=csv.writer(logf)
    if newlog: w.writerow(["time","verdict","confidence","pkts_per_sec","syn_count",
                            "syn_ack_ratio","distinct_src_ips","top_source"])
    start=time.time(); nwin=0; nalert=0
    try:
        while True:
            pkts=sniff(iface=args.iface, timeout=window, store=True)
            feat,n,src=features_from(pkts, window)
            row=pd.DataFrame([feat])[FEAT]
            if n==0:
                # no packets at all this window = idle = nothing to attack
                pred=0; conf=1.0
            elif feat["syn_count"]==0:
                # a SYN flood requires SYN packets; none here -> normal
                pred=0
                try: conf=float(model.predict_proba(row)[0][0])
                except Exception: conf=1.0
            else:
                pred=int(model.predict(row)[0])
                try: conf=float(model.predict_proba(row)[0][pred])
                except Exception: conf=1.0
            ts=datetime.now().strftime("%H:%M:%S")
            top=src.most_common(1)[0][0] if src else "-"
            nwin+=1
            if pred==1:
                nalert+=1
                print(f"{R}{B}[ALERT {ts}] 🚨 SYN FLOOD  conf={conf:.0%}  "
                      f"{feat['pkts_per_sec']:.0f} pkt/s  syn={feat['syn_count']}  "
                      f"syn/ack={feat['syn_ack_ratio']:.0f}  srcIPs={feat['distinct_src_ips']}  "
                      f"top={top}{X}")
                w.writerow([ts,"ATTACK",f"{conf:.2f}",f"{feat['pkts_per_sec']:.0f}",
                            feat['syn_count'],f"{feat['syn_ack_ratio']:.1f}",
                            feat['distinct_src_ips'],top]); logf.flush()
            else:
                if n>0:
                    print(f"{G}[ok    {ts}] normal     conf={conf:.0%}  "
                          f"{feat['pkts_per_sec']:.0f} pkt/s  syn={feat['syn_count']}{X}")
            if args.duration and time.time()-start>=args.duration: break
    except KeyboardInterrupt:
        pass
    finally:
        logf.close()
        print(f"\n{C}[IDS] Stopped. Windows seen: {nwin}, attack alerts: {nalert}. Log: {args.log}{X}")

if __name__=="__main__":
    main()
