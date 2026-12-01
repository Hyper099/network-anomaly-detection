import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils.feature_engineering import (  # noqa: E402
    FEATURE_COLS,
    OTHER_PROTOCOL_CODE,
    encode_protocol,
    extract_flow_features,
    preprocess_packets,
)
from utils.inference import classify_capture, load_artifacts, read_wireshark_csv  # noqa: E402

SAMPLE = ROOT / "captures" / "attack1.csv"


def _syn_flood(n: int = 20) -> pd.DataFrame:
    return pd.DataFrame({
        "No.": range(1, n + 1),
        "Time": [i * 0.01 for i in range(n)],
        "Source": ["10.0.0.5"] * n,
        "Destination": ["10.0.0.9"] * n,
        "Protocol": ["TCP"] * n,
        "Length": [60] * n,
        "Info": [f"{40000 + i} > 80 [SYN] Seq=0 Win=1024" for i in range(n)],
    })


def test_protocol_codes_are_stable_across_files():
    # The same protocol must get the same code no matter which file it appears in.
    assert encode_protocol("TCP") == encode_protocol("tcp") == 0
    assert encode_protocol("TLSv1.3") == encode_protocol("TLS")
    assert encode_protocol("SOMETHING-NEW") == OTHER_PROTOCOL_CODE


def test_flow_features_are_deterministic():
    packets = preprocess_packets(_syn_flood())
    first = extract_flow_features(packets)
    second = extract_flow_features(packets)
    pd.testing.assert_frame_equal(first, second)
    assert list(first.columns[1:]) == FEATURE_COLS
    assert first.loc[0, "syn_count"] == 20
    assert first.loc[0, "unique_dst_ports"] == 1


def test_micro_flows_are_dropped():
    flows = extract_flow_features(preprocess_packets(_syn_flood(3)))
    assert flows.empty


def test_classify_sample_capture():
    arts = load_artifacts()
    results = classify_capture(read_wireshark_csv(SAMPLE), arts)
    assert len(results) > 0
    assert set(results["prediction"]) <= set(arts.metadata["classes"])
    assert results["confidence"].between(0, 100).all()
