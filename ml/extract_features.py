#!/usr/bin/env python3
# captures/normal.pcap (label 0) + captures/attack.pcap (label 1) -> data/dataset.csv
# One row per 1-second window, 13 features. Reads packet by packet, so big files are fine.
import sys
from pathlib import Path
import pandas as pd
from scapy.all import PcapReader, TCP, IP

ROOT = Path(__file__).resolve().parents[1]
CAP = ROOT / "captures"
OUT = ROOT / "data" / "dataset.csv"
WINDOW = 1.0

def newwin():
    return {"pkts":0,"bytes":0,"syn":0,"synack":0,"ack":0,"rst":0,"fin":0,
            "src_ips":set(),"src_ports":set(),"dst_ports":set(),"sizes":0}

def extract(pcap, label):
    windows = {}
    t0 = None
    try:
        pr = PcapReader(str(pcap))
    except FileNotFoundError:
        print("!! missing:", pcap); return []
    with pr:
        for pkt in pr:
            if IP not in pkt:
                continue
            ts = float(pkt.time)
            if t0 is None: t0 = ts
            w = int((ts - t0)//WINDOW)
            d = windows.setdefault(w, newwin())
            d["pkts"] += 1
            ln = len(pkt); d["bytes"] += ln; d["sizes"] += ln
            d["src_ips"].add(pkt[IP].src)
            if TCP in pkt:
                tcp = pkt[TCP]
                d["src_ports"].add(int(tcp.sport)); d["dst_ports"].add(int(tcp.dport))
                f = int(tcp.flags)
                syn=bool(f&0x02); ack=bool(f&0x10)
                if syn and ack: d["synack"]+=1
                elif syn: d["syn"]+=1
                elif ack: d["ack"]+=1
                if f&0x04: d["rst"]+=1
                if f&0x01: d["fin"]+=1
    rows=[]
    for w in sorted(windows):
        d=windows[w]; p=d["pkts"]
        rows.append({
            "pkts_per_sec":p/WINDOW,"bytes_per_sec":d["bytes"]/WINDOW,
            "syn_count":d["syn"],"synack_count":d["synack"],"ack_count":d["ack"],
            "rst_count":d["rst"],"fin_count":d["fin"],
            "syn_ack_ratio":d["syn"]/(d["ack"]+1),"syn_synack_ratio":d["syn"]/(d["synack"]+1),
            "distinct_src_ips":len(d["src_ips"]),"distinct_src_ports":len(d["src_ports"]),
            "distinct_dst_ports":len(d["dst_ports"]),
            "avg_pkt_size":d["sizes"]/p if p else 0,"label":label})
    print(f"  {pcap}: {len(rows)} windows, {sum(x['pkts'] for x in windows.values())} packets")
    return rows

def main():
    rows=[]
    rows += extract(CAP/"normal.pcap",0)
    normal=len(rows)
    rows += extract(CAP/"attack.pcap",1)
    if not normal or len(rows)==normal:   # never overwrite the dataset with half of the data
        print("Need both captures. Run scripts/capture_traffic.sh first."); sys.exit(1)
    df=pd.DataFrame(rows)
    df.to_csv(OUT,index=False)
    print("\n=== class balance ==="); print(df["label"].value_counts())
    print("\n=== saved:", OUT, "rows:", len(df), "===")

if __name__=="__main__":
    main()
