# SYN Flood IDPS with Machine Learning

A small Python system that **detects** a SYN flood (a denial-of-service attack) with machine learning and **blocks** the attacker automatically with `iptables`.

I recorded my own traffic, compared 7 models, then put the chosen one in a live detector.

![The attacker is detected and blocked](docs/screenshots/ips_block.png)

> **Lab project.** Everything runs on loopback (`127.0.0.1`), so no attack traffic leaves the machine. Never send a flood to a system you don't own or have written permission to test.

## Presentation

**[View the presentation](https://syn-flood-idps-presentation.vercel.app)**: the project in 12 animated 3D slides. Arrow keys to move, F for full screen. It also works offline: download [presentation/index.html](presentation/index.html) and open it in a browser.

## How it works

```mermaid
flowchart LR
  A[Capture<br>1-second windows] --> B[Measure<br>13 features]
  B --> C[Decide<br>Random Forest]
  C -->|normal| A
  C -->|attack| D[Alert<br>IDS]
  D --> E[Block<br>iptables, 25 s]
```

- **Features:** packet and byte rates, SYN / SYN-ACK / ACK / RST / FIN counts, SYN/ACK ratios, number of source addresses and ports, average packet size.
- **One attacker address:** it is dropped, and the block ends by itself after 25 s.
- **Many fake addresses:** new connections are rate-limited instead (50 SYN/s).
- **Safety:** the rules live in their own `IDPS` chain, `127.0.0.1` is never blocked, low-confidence alerts don't block, and the rules are removed on exit.

## Results

| | |
|---|---|
| Dataset | 882 one-second windows: 599 normal, 283 attack |
| Models compared | KNN, Decision Tree, Random Forest, XGBoost, SVM, Logistic Regression, Naive Bayes |
| Test score | 100% for all seven (135 windows not used in training) |
| Decision time (Random Forest) | about 0.05 ms per window |
| Live detection demo | 18 alerts during the attack, none before or after it |
| Live blocking demo | 23,209 attack packets dropped, real user still got HTTP 200 |

**Why 100%?** A SYN flood looks very different from normal traffic, and my lab traffic is clean. It does not mean the system would be perfect on a real network. The models tie, so I kept Random Forest because it is robust and shows which features matter.

**Why not a simple limit?** I compared both on the 448 unique windows:

| | Attacks missed (of 187) | False alarms (of 261) |
|---|---|---|
| Best fixed rule: more than 635 packets/s | 4 | 0 |
| Random Forest (5-fold cross-validation) | 1 | 1 |

The rule misses slow attacks. The model also looks at the SYN/ACK ratio, so it catches most of them.

![Normal and attack windows](results/figures/09_why_ml_2d.png)

## Run it

You need Linux (tested on Kali in WSL2).

```bash
sudo apt install python3-venv hping3 tcpdump curl iptables
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

**See it detect, then block (about 1 minute each):**

```bash
sudo bash scripts/demo_ids.sh
sudo bash scripts/demo_ips.sh
```

**Without sudo**, in an isolated network that disappears afterwards and never touches your real firewall:

```bash
unshare -rn bash -c "ip link set lo up; bash scripts/demo_ips.sh"
```

**Watch an interface yourself:**

```bash
sudo .venv/bin/python src/ids.py --iface lo     # alerts only
sudo .venv/bin/python src/ips.py --iface lo     # alerts and blocks
```

**Redo the analysis, or the whole experiment:**

```bash
.venv/bin/python ml/compare_models.py           # 7 models, figures, tables
.venv/bin/python ml/threshold_vs_ml.py          # fixed rule against the model

sudo bash scripts/capture_traffic.sh            # new recording, about 15 min
.venv/bin/python ml/extract_features.py         # recording -> data/dataset.csv
.venv/bin/python ml/train_ids_model.py          # dataset -> models/ids_model.joblib
```

## What is in the folder

| Folder | Content |
|---|---|
| `src/` | The live detector (`ids.py`) and the detector that also blocks (`ips.py`) |
| `ml/` | Feature extraction, model comparison, training |
| `scripts/` | Traffic recording and the two demos |
| `data/`, `models/` | The dataset and the trained model |
| `results/` | Figures, tables and sample logs |
| `presentation/` | The 3D slides, one HTML file that works offline |
| `docs/` | Technical report and screenshots |

## Limits

- It knows one attack only: the SYN flood.
- All the traffic is synthetic, recorded on one machine. Real traffic is much more varied, so the model would need new data and training.
- It decides once per second, so an attack always gets through for up to about a second.
- It needs root to read traffic and change the firewall.

## Next steps

- More attacks: UDP flood, HTTP flood, port scan
- Unsupervised models, to catch attacks that were never recorded
- Tests on a public dataset, and a comparison with Suricata

## Author

AnKy. University Python project, 2026–2027.
