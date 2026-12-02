"""
utils/pcap.py
-------------
Read a .pcap / .pcapng file and return the same seven columns that Wireshark's
"Export Packet Dissections -> As CSV" produces (No., Time, Source, Destination,
Protocol, Length, Info), so raw captures go through exactly the same feature
code as the CSV exports the model was trained on.

Only the parts of each column that the features use are reproduced exactly:
  - Info for TCP: "<sport>  >  <dport> [FLAGS] ..." in Wireshark's flag order,
    so SYN / ACK / FIN / RST counts and destination ports match.
  - Info for HTTP: the request or status line ("GET / HTTP/1.1 ").
  - Protocol: the top-level protocol Wireshark would show for common traffic
    (TCP, UDP, ICMP, ARP, DNS, HTTP, TLS, SSHv2, MySQL, SMB2, RESP, QUIC, NTP).
Anything else falls back to TCP / UDP / IPv4, which is what Wireshark shows
when it has no dissector for the payload.
"""

from __future__ import annotations

import io
from pathlib import Path

import pandas as pd
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.utils import PcapReader

COLUMNS = ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"]

# Wireshark prints TCP flags in this order, e.g. "[SYN, ACK]" or "[FIN, PSH, ACK]".
_TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
              (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]

_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ")

# Application protocols recognised by port when the segment carries a payload.
_TCP_PORT_PROTOCOLS = {22: "SSHv2", 3306: "MySQL", 445: "SMB2", 6379: "RESP", 21: "FTP", 25: "SMTP"}
_UDP_PORT_PROTOCOLS = {53: "DNS", 123: "NTP", 443: "QUIC", 137: "NBNS", 1900: "SSDP", 5353: "MDNS"}

_ICMP_TYPES = {0: "Echo (ping) reply", 3: "Destination unreachable", 8: "Echo (ping) request",
               11: "Time-to-live exceeded"}


def _tcp_flags(flags: int) -> str:
    return ", ".join(name for bit, name in _TCP_FLAGS if flags & bit)


def _first_line(payload: bytes) -> str:
    return payload.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")


def _tcp(pkt, ip) -> tuple[str, str]:
    tcp = pkt[TCP]
    payload = bytes(tcp.payload)
    sport, dport = int(tcp.sport), int(tcp.dport)
    if payload.startswith(_HTTP_METHODS) or payload.startswith(b"HTTP/"):
        return "HTTP", _first_line(payload) + " "
    if payload[:1] in (b"\x14", b"\x15", b"\x16", b"\x17") and payload[1:2] == b"\x03":
        return "TLS", "Application Data" if payload[:1] == b"\x17" else "Handshake"
    if payload:
        for port in (dport, sport):
            if port in _TCP_PORT_PROTOCOLS:
                proto = _TCP_PORT_PROTOCOLS[port]
                side = "Client" if port == dport else "Server"
                return proto, f"{side}: Encrypted packet (len={len(payload)})"
        if 53 in (sport, dport):
            return "DNS", "Standard query"
    info = f"{sport}  >  {dport} [{_tcp_flags(int(tcp.flags))}] Seq={tcp.seq}"
    if int(tcp.flags) & 0x10:
        info += f" Ack={tcp.ack}"
    info += f" Win={tcp.window} Len={len(payload)}"
    return "TCP", info


def _udp(pkt) -> tuple[str, str]:
    udp = pkt[UDP]
    sport, dport = int(udp.sport), int(udp.dport)
    for port in (dport, sport):
        if port in _UDP_PORT_PROTOCOLS:
            return _UDP_PORT_PROTOCOLS[port], f"{sport}  >  {dport} Len={len(udp.payload)}"
    return "UDP", f"{sport}  >  {dport} Len={len(udp.payload)}"


def packet_row(no: int, t0: float, pkt) -> dict | None:
    """One Wireshark-style row for a scapy packet (None for frames with no address)."""
    ip = pkt[IP] if IP in pkt else (pkt[IPv6] if IPv6 in pkt else None)
    if ip is not None:
        src, dst = ip.src, ip.dst
        if TCP in pkt:
            proto, info = _tcp(pkt, ip)
        elif UDP in pkt:
            proto, info = _udp(pkt)
        elif ICMP in pkt:
            proto, info = "ICMP", _ICMP_TYPES.get(int(pkt[ICMP].type), "ICMP")
        else:
            proto, info = ("IPv4" if IP in pkt else "IPv6"), ""
    elif ARP in pkt:
        arp = pkt[ARP]
        src = arp.hwsrc
        dst = "Broadcast" if pkt[Ether].dst == "ff:ff:ff:ff:ff:ff" else pkt[Ether].dst
        proto = "ARP"
        info = f"Who has {arp.pdst}? Tell {arp.psrc}" if arp.op == 1 else f"{arp.psrc} is at {arp.hwsrc}"
    elif Ether in pkt:
        src, dst, proto, info = pkt[Ether].src, pkt[Ether].dst, "ETH", ""
    else:
        return None
    return {
        "No.": no,
        "Time": round(float(pkt.time) - t0, 6),
        "Source": src,
        "Destination": dst,
        "Protocol": proto,
        "Length": int(getattr(pkt, "wirelen", None) or len(pkt)),  # on-wire size, as Wireshark shows
        "Info": info,
    }


def read_pcap(data: bytes | str | Path, max_packets: int | None = 200_000) -> pd.DataFrame:
    """Parse a pcap/pcapng file (path or raw bytes) into Wireshark CSV columns."""
    source = io.BytesIO(data) if isinstance(data, bytes) else str(data)
    rows: list[dict] = []
    t0 = None
    with PcapReader(source) as reader:
        for pkt in reader:
            if t0 is None:
                t0 = float(pkt.time)
            row = packet_row(len(rows) + 1, t0, pkt)
            if row is not None:
                rows.append(row)
            if max_packets and len(rows) >= max_packets:
                break
    return pd.DataFrame(rows, columns=COLUMNS)
