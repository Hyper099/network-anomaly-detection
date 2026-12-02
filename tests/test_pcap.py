import sys
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.run_lab import SCENARIOS  # noqa: E402
from utils.feature_engineering import extract_flow_features, preprocess_packets  # noqa: E402
from utils.inference import classify_capture, load_artifacts  # noqa: E402
from utils.pcap import COLUMNS, read_pcap  # noqa: E402

A, B = "10.0.0.5", "10.0.0.9"


def _write(tmp_path, packets):
    for i, pkt in enumerate(packets):
        pkt.time = 1000 + i * 0.01
    path = tmp_path / "capture.pcap"
    wrpcap(str(path), packets)
    return path


def test_columns_match_the_wireshark_csv_export(tmp_path):
    path = _write(tmp_path, [Ether() / IP(src=A, dst=B) / TCP(sport=40000, dport=80, flags="S")])
    df = read_pcap(path)
    assert list(df.columns) == COLUMNS
    row = df.iloc[0]
    assert (row["Source"], row["Destination"], row["Protocol"]) == (A, B, "TCP")
    assert row["Time"] == 0.0
    assert row["Info"].startswith("40000  >  80 [SYN] ")


def test_tcp_flags_use_wireshark_order_and_feed_the_flag_counts(tmp_path):
    pkts = [
        Ether() / IP(src=A, dst=B) / TCP(sport=40000, dport=80, flags="S"),
        Ether() / IP(src=B, dst=A) / TCP(sport=80, dport=40000, flags="SA"),
        Ether() / IP(src=A, dst=B) / TCP(sport=40000, dport=80, flags="A"),
        Ether() / IP(src=A, dst=B) / TCP(sport=40000, dport=80, flags="FPA"),
        Ether() / IP(src=B, dst=A) / TCP(sport=80, dport=40000, flags="RA"),
    ]
    info = read_pcap(_write(tmp_path, pkts))["Info"].tolist()
    assert "[SYN, ACK]" in info[1]
    assert "[FIN, PSH, ACK]" in info[3]
    assert "[RST, ACK]" in info[4]
    packets = preprocess_packets(read_pcap(_write(tmp_path, pkts)))
    # Like the Wireshark CSV features, only single-flag packets count as SYN / ACK.
    assert packets["syn"].tolist() == [1, 0, 0, 0, 0]
    assert packets["ack"].tolist() == [0, 0, 1, 0, 0]
    assert packets["dst_port"].tolist() == [80, 40000, 80, 80, 40000]


def test_application_protocols(tmp_path):
    pkts = [
        Ether() / IP(src=A, dst=B) / TCP(sport=40000, dport=80, flags="PA") / Raw(b"GET /admin HTTP/1.1\r\nHost: x\r\n\r\n"),
        Ether() / IP(src=B, dst=A) / TCP(sport=80, dport=40000, flags="PA") / Raw(b"HTTP/1.1 401 Unauthorized\r\n\r\n"),
        Ether() / IP(src=A, dst=B) / TCP(sport=40001, dport=22, flags="PA") / Raw(b"\x00\x00\x00\x2c" + b"x" * 40),
        Ether() / IP(src=A, dst=B) / UDP(sport=5000, dport=53) / Raw(b"q"),
        Ether() / IP(src=A, dst=B) / ICMP(type=8),
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=A, pdst=B),
    ]
    df = read_pcap(_write(tmp_path, pkts))
    assert df["Protocol"].tolist() == ["HTTP", "HTTP", "SSHv2", "DNS", "ICMP", "ARP"]
    assert df["Info"].iloc[0] == "GET /admin HTTP/1.1 "
    assert df["Destination"].iloc[5] == "Broadcast"
    packets = preprocess_packets(df)
    assert packets["http_req"].iloc[0] == 1


def test_syn_scan_pcap_becomes_a_flow_with_many_ports(tmp_path):
    pkts = [Ether() / IP(src=A, dst=B) / TCP(sport=50000, dport=port, flags="S") for port in range(1, 41)]
    flows = extract_flow_features(preprocess_packets(read_pcap(_write(tmp_path, pkts))))
    assert len(flows) == 1
    assert flows.loc[0, "syn_count"] == 40
    assert flows.loc[0, "unique_dst_ports"] == 40


def test_bundled_lab_samples_classify():
    arts = load_artifacts()
    for name in ("lab_probe_syn_scan.pcap", "lab_brute_ssh.pcap", "lab_benign_browsing.pcap"):
        results = classify_capture(read_pcap(ROOT / "captures" / name), arts)
        assert len(results) > 0
        assert set(results["prediction"]) <= set(arts.metadata["classes"])


def test_every_lab_scenario_has_a_training_and_a_held_out_run():
    for label, commands in SCENARIOS.values():
        assert label in {"Benign", "Probe", "Flood", "Brute_Force"}
        assert set(commands) == {"train", "test"}
        assert commands["train"] != commands["test"]
