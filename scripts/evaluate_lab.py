"""
Classify the attack-lab captures and compare with the known ground truth.

    python scripts/evaluate_lab.py     # scores lab/captures/test/*.pcap, writes lab/RESULTS.md and lab/results.json

Two models are compared on the lab's held-out test run (different rates, ports,
threads and pacing from the training run, and never used for training):
  - baseline     models/baseline, trained on the public dataset only
  - lab-trained  models/, trained on the public dataset plus the lab's training run

Each capture holds one scenario, so every flow in it has that scenario's class.
Reported per scenario:
  - flows       flows with at least 5 packets (the model's minimum)
  - correct     share of flows given the true class
  - flagged     share of flows reported as any attack (for benign captures this is the false-alarm rate)
  - predicted   how the flows were labelled
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.run_lab import SCENARIOS, tool_of  # noqa: E402
from utils.inference import classify_capture, load_artifacts  # noqa: E402
from utils.pcap import read_pcap  # noqa: E402

CAPTURES = ROOT / "lab" / "captures"
MODELS = {"baseline": ROOT / "models" / "baseline", "lab-trained": ROOT / "models"}


def evaluate(models_dir: Path, run_set: str = "test") -> dict:
    arts = load_artifacts(models_dir)
    rows = []
    for name, (label, commands) in SCENARIOS.items():
        command = commands[run_set]
        path = CAPTURES / run_set / f"{name}.pcap"
        if not path.exists():
            continue
        packets = read_pcap(path)
        results = classify_capture(packets, arts)
        n = len(results)
        predicted = Counter(results["prediction"]) if n else Counter()
        correct = predicted.get(label, 0)
        flagged = n - predicted.get("Benign", 0)
        rows.append({
            "scenario": name,
            "true_class": label,
            "tool": tool_of(command),
            "packets": len(packets),
            "flows": n,
            "correct": correct,
            "correct_pct": round(100 * correct / n, 1) if n else None,
            "flagged_pct": round(100 * flagged / n, 1) if n else None,
            "predicted": dict(predicted.most_common()),
        })
    attack = [r for r in rows if r["true_class"] != "Benign" and r["flows"]]
    benign = [r for r in rows if r["true_class"] == "Benign" and r["flows"]]
    summary = {
        "model": arts.metadata.get("best_model"),
        "trained_on": f"{arts.metadata['n_flows']} flows from {arts.metadata['n_capture_files']} captures",
        "attack_scenarios": len(attack),
        "attack_scenarios_detected": sum(1 for r in attack if r["flagged_pct"] >= 50),
        "attack_scenarios_correct_class": sum(1 for r in attack if r["correct_pct"] >= 50),
        "attack_flows": sum(r["flows"] for r in attack),
        "attack_flows_flagged": sum(round(r["flows"] * r["flagged_pct"] / 100) for r in attack),
        "attack_flows_correct": sum(r["correct"] for r in attack),
        "benign_flows": sum(r["flows"] for r in benign),
        "benign_flows_flagged": sum(round(r["flows"] * r["flagged_pct"] / 100) for r in benign),
    }
    return {"summary": summary, "scenarios": rows}


def _pct(v) -> str:
    return "n/a" if v is None else f"{v:.0f}%"


def to_markdown(reports: dict[str, dict], run_at: str) -> str:
    names = list(reports)
    lines = [
        "# Attack-lab results",
        "",
        f"Run {run_at}. The lab (`lab/docker-compose.yml`) puts a victim (nginx, OpenSSH, tcpdump) and an attacker "
        "(nmap, hping3, hydra, ab, curl) on an isolated Docker network. `scripts/run_lab.py` records one capture "
        "per scenario, twice: a **training run** and a **held-out test run** with different rates, ports, thread "
        "counts and pacing. All numbers below are on the **test run**, which no model was trained on.",
        "",
        "| | " + " | ".join(names) + " |",
        "|---|" + "---:|" * len(names),
    ]
    def row(label, fn):
        lines.append(f"| {label} | " + " | ".join(fn(reports[n]["summary"]) for n in names) + " |")
    row("Trained on", lambda s: s["trained_on"])
    row("Attack scenarios detected (most flows flagged)", lambda s: f"{s['attack_scenarios_detected']} of {s['attack_scenarios']}")
    row("Attack scenarios with the right class", lambda s: f"{s['attack_scenarios_correct_class']} of {s['attack_scenarios']}")
    row("Attack flows flagged", lambda s: f"{s['attack_flows_flagged']} of {s['attack_flows']}")
    row("Attack flows with the right class", lambda s: f"{s['attack_flows_correct']} of {s['attack_flows']}")
    row("Benign flows wrongly flagged (false alarms)", lambda s: f"{s['benign_flows_flagged']} of {s['benign_flows']}")
    for n in names:
        lines += [
            "",
            f"## {n}",
            "",
            "| Scenario | True class | Tool | Packets | Flows | Right class | Flagged as attack | Predicted |",
            "|---|---|---|---:|---:|---:|---:|---|",
        ]
        for r in reports[n]["scenarios"]:
            pred = ", ".join(f"{k} {v}" for k, v in r["predicted"].items()) or "no flow with 5+ packets"
            lines.append(
                f"| {r['scenario']} | {r['true_class']} | {r['tool']} | {r['packets']:,} | {r['flows']} | "
                f"{_pct(r['correct_pct'])} | {_pct(r['flagged_pct'])} | {pred} |"
            )
    lines += [
        "",
        "Flows are (source, destination, protocol, 5-second window) with at least 5 packets, so a scan or flood "
        "between two hosts is only a handful of flows. Predictions under 80% confidence are reported as Benign.",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    run_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    reports = {name: evaluate(path) for name, path in MODELS.items() if (path / "best_model.pkl").exists()}
    (ROOT / "lab" / "results.json").write_text(json.dumps({"run_at": run_at, **reports}, indent=2))
    markdown = to_markdown(reports, run_at)
    (ROOT / "lab" / "RESULTS.md").write_text(markdown, encoding="utf-8")
    print(markdown)
