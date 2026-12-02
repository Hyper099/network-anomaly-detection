# Attack-lab results

Run 2026-12-02T03:27:03Z. The lab (`lab/docker-compose.yml`) puts a victim (nginx, OpenSSH, tcpdump) and an attacker (nmap, hping3, hydra, ab, curl) on an isolated Docker network. `scripts/run_lab.py` records one capture per scenario, twice: a **training run** and a **held-out test run** with different rates, ports, thread counts and pacing. All numbers below are on the **test run**, which no model was trained on.

| | baseline | lab-trained |
|---|---:|---:|
| Trained on | 2586 flows from 36 captures | 2722 flows from 47 captures |
| Attack scenarios detected (most flows flagged) | 7 of 9 | 8 of 9 |
| Attack scenarios with the right class | 5 of 9 | 8 of 9 |
| Attack flows flagged | 51 of 75 | 69 of 75 |
| Attack flows with the right class | 42 of 75 | 67 of 75 |
| Benign flows wrongly flagged (false alarms) | 20 of 42 | 10 of 42 |

## baseline

| Scenario | True class | Tool | Packets | Flows | Right class | Flagged as attack | Predicted |
|---|---|---|---:|---:|---:|---:|---|
| benign_browsing | Benign | curl | 1,500 | 32 | 44% | 56% | Benign 14, Probe 8, Brute_Force 8, Malware 1, Flood 1 |
| benign_downloads | Benign | curl | 318 | 10 | 80% | 20% | Benign 8, Brute_Force 2 |
| probe_syn_scan | Probe | nmap | 6,004 | 2 | 0% | 100% | Flood 2 |
| probe_connect_scan | Probe | nmap | 1,006 | 2 | 0% | 100% | Flood 2 |
| probe_version_scan | Probe | nmap | 99 | 6 | 17% | 33% | Benign 4, Malware 1, Probe 1 |
| flood_syn | Flood | hping3 | 45,795 | 6 | 100% | 100% | Flood 6 |
| flood_udp | Flood | hping3 | 15,489 | 5 | 60% | 60% | Flood 3, Benign 2 |
| flood_icmp | Flood | hping3 | 31,382 | 6 | 100% | 100% | Flood 6 |
| flood_http | Flood | ab | 14,110 | 4 | 100% | 100% | Flood 4 |
| brute_ssh | Brute_Force | hydra | 675 | 40 | 55% | 62% | Brute_Force 22, Benign 15, Probe 3 |
| brute_http | Brute_Force | hydra | 878 | 4 | 0% | 25% | Benign 3, Probe 1 |

## lab-trained

| Scenario | True class | Tool | Packets | Flows | Right class | Flagged as attack | Predicted |
|---|---|---|---:|---:|---:|---:|---|
| benign_browsing | Benign | curl | 1,500 | 32 | 72% | 28% | Benign 23, Probe 7, Brute_Force 2 |
| benign_downloads | Benign | curl | 318 | 10 | 90% | 10% | Benign 9, Brute_Force 1 |
| probe_syn_scan | Probe | nmap | 6,004 | 2 | 100% | 100% | Probe 2 |
| probe_connect_scan | Probe | nmap | 1,006 | 2 | 50% | 50% | Probe 1, Benign 1 |
| probe_version_scan | Probe | nmap | 99 | 6 | 100% | 100% | Probe 6 |
| flood_syn | Flood | hping3 | 45,795 | 6 | 100% | 100% | Flood 6 |
| flood_udp | Flood | hping3 | 15,489 | 5 | 80% | 80% | Flood 4, Benign 1 |
| flood_icmp | Flood | hping3 | 31,382 | 6 | 100% | 100% | Flood 6 |
| flood_http | Flood | ab | 14,110 | 4 | 100% | 100% | Flood 4 |
| brute_ssh | Brute_Force | hydra | 675 | 40 | 95% | 98% | Brute_Force 38, Probe 1, Benign 1 |
| brute_http | Brute_Force | hydra | 878 | 4 | 0% | 25% | Benign 3, Probe 1 |

Flows are (source, destination, protocol, 5-second window) with at least 5 packets, so a scan or flood between two hosts is only a handful of flows. Predictions under 80% confidence are reported as Benign.
