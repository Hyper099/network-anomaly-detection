"""
Run the attack lab: one packet capture per scenario, recorded on the victim.

    docker compose -f lab/docker-compose.yml up -d --build
    python scripts/run_lab.py                  # both runs -> lab/captures/{train,test}/<scenario>.pcap
    python scripts/run_lab.py test flood_syn   # one scenario of one run
    python scripts/evaluate_lab.py             # score the held-out test run -> lab/RESULTS.md

Every scenario runs between two containers on an internal Docker network
(victim 172.30.0.10, attacker 172.30.0.20), so the ground truth for each
capture is known: all traffic in it belongs to that scenario.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ["docker", "compose", "-f", str(ROOT / "lab" / "docker-compose.yml")]
VICTIM = "172.30.0.10"

def browsing(rounds: int, pause: str) -> str:
    return (
        f"for i in $(seq 1 {rounds}); do "
        "  for p in / about.html docs.html news.html pricing.html contact.html; do "
        f"    curl -s -o /dev/null http://{VICTIM}/$p; "
        "  done; "
        f"  sleep {pause}; "
        "done"
    )


def downloads(count: int, pause: int) -> str:
    return f"for i in $(seq 1 {count}); do curl -s -o /dev/null http://{VICTIM}/report.txt; sleep {pause}; done"


# Two runs of every scenario with different settings (rates, ports, threads, pacing):
#   train - added to the training data
#   test  - held out; the model is scored on it to check it generalises beyond the exact settings it saw
# name -> (true class, {run: command on the attacker})
SCENARIOS: dict[str, tuple[str, dict[str, str]]] = {
    "benign_browsing": ("Benign", {
        "train": browsing(45, "0.$(( (RANDOM % 9) + 1 ))"),
        "test": browsing(25, "1.$(( RANDOM % 9 ))"),
    }),
    "benign_downloads": ("Benign", {
        "train": downloads(12, 2),
        "test": downloads(8, 3),
    }),
    "probe_syn_scan": ("Probe", {
        "train": f"nmap -sS -T4 -p 1-5000 {VICTIM}",
        "test": f"nmap -sS -T3 -p 1-3000 {VICTIM}",
    }),
    "probe_connect_scan": ("Probe", {
        "train": f"nmap -sT -T4 --top-ports 1000 {VICTIM}",
        "test": f"nmap -sT -T4 --top-ports 500 {VICTIM}",
    }),
    "probe_version_scan": ("Probe", {
        "train": f"nmap -sV -T4 -p 22,80,443,3306,8080 {VICTIM}",
        "test": f"nmap -sV -T4 -p 21,22,25,80,110 {VICTIM}",
    }),
    "flood_syn": ("Flood", {
        "train": f"timeout 15 hping3 -S -p 80 -i u1000 {VICTIM}",
        "test": f"timeout 12 hping3 -S -p 22 -i u700 {VICTIM}",
    }),
    "flood_udp": ("Flood", {
        "train": f"timeout 15 hping3 --udp -p 53 -d 120 -i u1000 {VICTIM}",
        "test": f"timeout 12 hping3 --udp -p 123 -d 200 -i u700 {VICTIM}",
    }),
    "flood_icmp": ("Flood", {
        "train": f"timeout 15 hping3 --icmp -d 120 -i u1000 {VICTIM}",
        "test": f"timeout 12 hping3 --icmp -d 64 -i u700 {VICTIM}",
    }),
    "flood_http": ("Flood", {
        "train": f"ab -q -n 6000 -c 50 http://{VICTIM}/",
        "test": f"ab -q -n 4000 -c 30 http://{VICTIM}/about.html",
    }),
    "brute_ssh": ("Brute_Force", {
        "train": f"hydra -l root -P /passwords.txt -t 4 -f -I ssh://{VICTIM}",
        "test": f"tail -n 80 /passwords.txt > /p2.txt && hydra -l root -P /p2.txt -t 6 -f -I ssh://{VICTIM}",
    }),
    "brute_http": ("Brute_Force", {
        "train": f"hydra -l admin -P /passwords.txt -t 8 -f -I {VICTIM} http-get /admin",
        "test": f"tail -n 80 /passwords.txt > /p2.txt && hydra -l admin -P /p2.txt -t 4 -f -I {VICTIM} http-get /admin",
    }),
}

TOOLS = ("curl", "nmap", "hping3", "ab", "hydra")


def tool_of(command: str) -> str:
    return next((t for t in TOOLS if f"{t} " in command), command.split()[0])


def sh(service: str, command: str, detach: bool = False) -> None:
    args = [*COMPOSE, "exec", "-T", *(["-d"] if detach else []), service, "bash", "-c", command]
    subprocess.run(args, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run(name: str, run_set: str) -> None:
    label, commands = SCENARIOS[name]
    command = commands[run_set]
    out = f"/captures/{run_set}/{name}.pcap"
    print(f"{run_set}/{name:20s} ({label}) ... ", end="", flush=True)
    sh("victim", f"mkdir -p /captures/{run_set} && rm -f {out}")
    # snaplen 256 keeps all headers and the first line of HTTP; Length uses the on-wire size.
    sh("victim", f"tcpdump -i eth0 -n -s 256 -U -w {out}", detach=True)
    time.sleep(2)
    started = time.time()
    sh("attacker", command)
    time.sleep(2)
    sh("victim", "pkill -INT tcpdump")
    time.sleep(1)
    size = (ROOT / "lab" / "captures" / run_set / f"{name}.pcap").stat().st_size
    print(f"{time.time() - started:5.1f}s, {size / 1e6:.1f} MB")


if __name__ == "__main__":
    args = sys.argv[1:]
    sets = [a for a in args if a in ("train", "test")] or ["train", "test"]
    names = [a for a in args if a in SCENARIOS] or list(SCENARIOS)
    for run_set in sets:
        for scenario in names:
            run(scenario, run_set)
