# Network Anomaly Detection

Classify network traffic captured with **Wireshark** into attack categories. Packets are grouped into flows, 18 behavioural features are extracted per flow, and an **XGBoost** model labels each flow as **Benign, Brute Force, Exploit, Flood, Malware or Probe**.

**Live demo:** https://jayneel-network-anomaly.streamlit.app (upload a Wireshark CSV, or use the bundled sample capture)

[![CI](https://github.com/Hyper099/network-anomaly-detection/actions/workflows/ci.yml/badge.svg)](https://github.com/Hyper099/network-anomaly-detection/actions/workflows/ci.yml)

---

## How it works

A single packet from an HTTP flood looks like normal browsing, so the model classifies **flows** (behaviour over time), the same way IDS tools such as Snort and Suricata reason about traffic.

```
Wireshark CSV ──> clean packets ──> group into flows ──> 18 flow features ──> scale ──> XGBoost ──> label + confidence
                  (protocol         (src, dst, protocol,   (rates, inter-arrival            (below 80% confidence
                   normalisation,    5-second window,       stats, TCP flags,                 the flow is reported
                   TCP flags,        flows < 5 packets      port spread, ...)                 as Benign)
                   dst ports)        dropped)
```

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

Dataset: [NADW network-attacks dataset](https://huggingface.co/datasets/boy177/NADW-network-attacks-dataset), 36 Wireshark captures (one attack type per capture), giving **2,586 flows**.

| Evaluation | Accuracy | Macro-F1 |
|---|---|---|
| Random stratified split (flows from the same capture can be in train and test) | **0.971** | **0.940** |
| **Capture-level grouped CV** (4 folds; no capture is in both train and test; Probe excluded because it has only one capture) | 0.692 | **0.377** |

**What this means:** the model is very good at recognising traffic from captures it has seen, but it generalises poorly to **new** captures of the same attack type. Per-class F1 on unseen captures: Benign 0.88, Malware 0.42, Brute Force 0.31, Exploit 0.22, Flood 0.05. A random split alone hides this gap. Fixing it needs more and more varied captures per attack, so that is the next step, not a bigger model.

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

## Run it

```bash
pip install -r requirements.txt
streamlit run app/streamlit_app.py          # analyzer UI on http://localhost:8501
python scripts/train.py                     # rebuild features, evaluate, retrain, save models/
pytest -q tests                             # unit + end-to-end tests
```

With Docker:

```bash
docker build -t network-anomaly-detection .
docker run -p 8501:8501 network-anomaly-detection
```

**Analyse your own traffic:** in Wireshark, File → Export Packet Dissections → As CSV, keeping the default columns (`No., Time, Source, Destination, Protocol, Length, Info`). Then upload the file in the app.

## Project structure

```
├── app/streamlit_app.py           # Upload a capture, get per-flow alerts and charts
├── scripts/train.py               # Feature build, random + grouped evaluation, final model
├── utils/feature_engineering.py   # Shared packet -> flow -> feature logic
├── utils/inference.py             # Load artefacts, classify a capture, summarise
├── tests/test_pipeline.py         # Determinism, protocol encoding, end-to-end inference
├── models/                        # XGBoost model, scaler, label encoder, metadata (with metrics)
├── captures/attack1.csv           # Sample capture used by the demo
├── 01_data_loading.ipynb ... 05_inference_pipeline.ipynb   # Original exploratory notebooks
├── Dockerfile
└── .github/workflows/ci.yml       # Tests + Docker build on every push
```

## Credits

- **Manan Kapkar** ([@manan75](https://github.com/manan75)) and **Jayneel Mahival** ([@Hyper099](https://github.com/Hyper099)) built the original project together (April 2026): data loading, EDA, flow feature engineering, model training and the inference notebooks. The original commits are preserved in this repository's history.
- **Jayneel Mahival** built v2 (December 2026): the leakage and encoding fixes, capture-level evaluation, training script, Streamlit app, tests, Docker and CI.
- Dataset: NADW network-attacks dataset (`onurkya7/NADW-network-attacks-dataset` on Hugging Face).
