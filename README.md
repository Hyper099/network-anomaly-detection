# Network Anomaly Detection

Classify network traffic from a packet capture (**tcpdump / Wireshark pcap**, or a Wireshark CSV export) into attack categories. Packets are grouped into flows, 18 behavioural features are extracted per flow, and an **XGBoost** model labels each flow as **Benign, Brute Force, Exploit, Flood, Malware or Probe**.

It is tested against real attacks: a Docker **attack lab** runs nmap scans, hping3 floods, an HTTP flood and hydra brute force against a victim server on an isolated network, and the captures are scored against the known ground truth.

**Live demo:** https://jayneel-network-anomaly.streamlit.app (upload a pcap or CSV, or pick a bundled capture from the attack lab)

[![CI](https://github.com/Hyper099/network-anomaly-detection/actions/workflows/ci.yml/badge.svg)](https://github.com/Hyper099/network-anomaly-detection/actions/workflows/ci.yml)

---

## How it works

A single packet from an HTTP flood looks like normal browsing, so the model classifies **flows** (behaviour over time), the same way IDS tools such as Snort and Suricata reason about traffic.

```
pcap (scapy) ─┐
              ├─> clean packets ──> group into flows ──> 18 flow features ──> scale ──> XGBoost ──> label + confidence
Wireshark CSV ┘   (protocol         (src, dst, protocol,   (rates, inter-arrival            (below 80% confidence
                   normalisation,    5-second window,       stats, TCP flags,                 the flow is reported
                   TCP flags,        flows < 5 packets      port spread, ...)                 as Benign)
                   dst ports)        dropped)
```

`utils/pcap.py` turns a raw capture into the same seven columns as Wireshark's CSV export (`No., Time, Source, Destination, Protocol, Length, Info`), reproducing exactly the parts the features read: the `sport  >  dport [FLAGS]` TCP info in Wireshark's flag order, HTTP request lines, on-wire frame length and the top-level protocol name. On the bundled public capture, the pcap path and Wireshark's own CSV export give the same verdict (Probe for 80 of 88 flows vs 100 of 100).

| Feature group | Features |
|---|---|
| Volume | `packet_count`, `bytes_per_second`, `packets_per_second`, `duration` |
| Packet size | `avg_length`, `std_length`, `min_length`, `max_length` |
| Timing | `avg_iat`, `std_iat` (inter-arrival time) |
| TCP behaviour | `syn_count`, `ack_count`, `fin_count`, `rst_count` |
| Application | `http_request_count`, `http_response_count` |
| Scanning | `unique_dst_ports` |
| Protocol | `protocol_encoded` (fixed vocabulary, see below) |

The same feature code (`utils/feature_engineering.py`) is used for training and inference, so the two cannot drift apart.

## Results (honest evaluation)

### Public dataset

Dataset: [NADW network-attacks dataset](https://huggingface.co/datasets/boy177/NADW-network-attacks-dataset), 36 Wireshark captures (one attack type per capture), giving **2,586 flows**.

| Evaluation | Public data only | Public data + lab training run (shipped model) |
|---|---|---|
| Random stratified split (flows from the same capture can be in train and test) | accuracy 0.971, macro-F1 **0.940** | accuracy 0.969, macro-F1 **0.924** |
| **Capture-level grouped CV** (4 folds; no capture is in both train and test) | accuracy 0.692, macro-F1 **0.377** (5 classes: Probe had only one capture) | accuracy 0.680, macro-F1 **0.396** (all 6 classes) |

**What this means:** the model is very good at recognising traffic from captures it has seen, but it generalises poorly to **new** captures from a different network. Per-class F1 on unseen captures (shipped model): Benign 0.88, Malware 0.53, Brute Force 0.46, Flood 0.32, Exploit 0.11, Probe 0.01 (the only public Probe capture looks nothing like the lab's nmap scans). A random split alone hides this gap.

### Attack lab (held-out run)

`lab/docker-compose.yml` starts a **victim** (nginx with a password-protected `/admin`, OpenSSH, tcpdump as the sensor) and an **attacker** (nmap, hping3, hydra, ab, curl) on an internal Docker network with no route to the internet. `scripts/run_lab.py` records one capture per scenario, **twice**: a training run, and a held-out test run with different rates, ports, thread counts and pacing. Full tables: [lab/RESULTS.md](lab/RESULTS.md).

| On the held-out run (75 attack flows, 42 benign flows) | Public data only | + lab training run |
|---|---|---|
| Attack scenarios detected (most flows flagged) | 7 of 9 | **8 of 9** |
| Attack scenarios given the right class | 5 of 9 | **8 of 9** |
| Attack flows given the right class | 42 of 75 | **67 of 75** |
| Benign flows wrongly flagged | 20 of 42 | **10 of 42** |

Scenarios: normal browsing and downloads (curl), SYN / connect / version scans (nmap), SYN / UDP / ICMP floods (hping3), HTTP flood (ab), SSH and HTTP basic-auth brute force (hydra).

**Limits, stated plainly:** both lab runs come from the same two containers, so the held-out run tests new attack *settings*, not a new network. The public-data model alone mislabelled port scans as floods and flagged half of normal browsing; adding one run of local traffic fixed most of that, which says more about how network-specific flow features are than about the model. The HTTP brute force is still missed (4 flows, mostly called Benign), and about a quarter of fast browsing flows are still flagged.

SMOTE is applied to the training folds only, and the test data is never used for early stopping or model selection.

## What changed in this version (v2)

| Issue found | Fix |
|---|---|
| Training data was counted **twice**: every capture appeared under two path names, so 2,196 of 4,782 flows (46%) were exact duplicates that landed in both train and test, inflating the original 99.5% accuracy | Features rebuilt once per capture: **2,586** unique flows |
| `protocol_encoded` used category codes **recomputed per file**, so "TCP" could be 0 in one capture and 3 in another (train/inference skew) | Fixed protocol vocabulary (`PROTOCOL_VOCAB`), with unknown protocols mapped to `OTHER` |
| Flow ids used Python's `hash()`, which is randomised per process | Deterministic `groupby().ngroup()` ids |
| XGBoost used the test set as its `eval_set` | Test data is now kept out of training |
| Evaluation only on a random split | Added capture-level `StratifiedGroupKFold` |
| Notebook-only workflow | `scripts/train.py` (reproducible training), `utils/inference.py`, Streamlit app, tests, Docker, CI |
| Only Wireshark CSV exports could be analysed, and no test on live attacks | `utils/pcap.py` reads raw captures; the Docker attack lab produces labelled captures and a held-out evaluation |

## Run it

```bash
pip install -r requirements.txt
streamlit run app/streamlit_app.py          # analyzer UI on http://localhost:8501
pytest -q tests                             # unit, pcap parsing and end-to-end tests

# Attack lab (Docker): record captures, retrain, score the held-out run
docker compose -f lab/docker-compose.yml up -d --build
python scripts/run_lab.py                   # lab/captures/{train,test}/*.pcap (about 10 minutes)
python scripts/train.py --no-lab --out models/baseline
python scripts/train.py                     # public data + lab training run -> models/
python scripts/evaluate_lab.py              # -> lab/RESULTS.md
docker compose -f lab/docker-compose.yml down
```

With Docker:

```bash
docker build -t network-anomaly-detection .
docker run -p 8501:8501 network-anomaly-detection
```

**Analyse your own traffic:** upload a `.pcap` / `.pcapng` from tcpdump or Wireshark (first 200,000 packets), or a Wireshark CSV export (File → Export Packet Dissections → As CSV) with the default columns.

## Project structure

```
├── app/streamlit_app.py           # Upload a capture, get per-flow alerts and charts
├── lab/                           # Docker attack lab (victim + attacker) and its RESULTS.md
├── scripts/run_lab.py             # Record one pcap per attack scenario (training and held-out runs)
├── scripts/evaluate_lab.py        # Score the held-out run against the ground truth
├── scripts/train.py               # Feature build, random + grouped evaluation, final model
├── utils/pcap.py                  # pcap/pcapng -> Wireshark CSV columns (scapy)
├── utils/feature_engineering.py   # Shared packet -> flow -> feature logic
├── utils/inference.py             # Load artefacts, classify a capture, summarise
├── tests/                         # Determinism, protocol encoding, pcap parsing, end-to-end inference
├── models/                        # Shipped model (public + lab data); models/baseline = public data only
├── captures/                      # Sample captures used by the demo (public CSV + 3 lab pcaps)
├── 01_data_loading.ipynb ... 05_inference_pipeline.ipynb   # Original exploratory notebooks
├── Dockerfile
└── .github/workflows/ci.yml       # Tests + Docker build on every push
```

## Credits

- **Manan Kapkar** ([@manan75](https://github.com/manan75)) and **Jayneel Mahival** ([@Hyper099](https://github.com/Hyper099)) built the original project together (April 2026): data loading, EDA, flow feature engineering, model training and the inference notebooks. The original commits are preserved in this repository's history.
- **Jayneel Mahival** built v2 (December 2026): the leakage and encoding fixes, capture-level evaluation, training script, Streamlit app, tests, Docker and CI, then the pcap reader and the Docker attack lab with its held-out evaluation.
- Dataset: NADW network-attacks dataset (`onurkya7/NADW-network-attacks-dataset` on Hugging Face).
