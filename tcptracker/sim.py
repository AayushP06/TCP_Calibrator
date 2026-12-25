"""Synthetic traffic generator fixture (tcptracker/sim.py).

NOTE: Per mission rules, this simulator is strictly a unit-test fixture
and an ablation baseline ('does sim-pretraining help?').
IT MUST NEVER SUPPLY A README HEADLINE NUMBER.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Iterator, List, Optional

from tcptracker.pcapio import Packet, TH_ACK, TH_FIN, TH_PUSH, TH_RST, TH_SYN


def generate_simulated_benign_flow(
    start_time: float,
    duration: float,
    src_ip: str = "192.168.1.100",
    dst_ip: str = "192.168.1.1",
    dst_port: int = 80,
    pps: float = 10.0,
) -> List[Packet]:
    """Generate simulated benign HTTP client-server session packets."""
    packets: List[Packet] = []
    current_time = start_time
    end_time = start_time + duration
    src_port = random.randint(1024, 65535)

    # 1. 3-way handshake
    # SYN (client -> server)
    packets.append(Packet(current_time, src_ip, dst_ip, src_port, dst_port, TH_SYN, 0))
    current_time += 0.002
    # SYN-ACK (server -> client)
    packets.append(Packet(current_time, dst_ip, src_ip, dst_port, src_port, TH_SYN | TH_ACK, 0))
    current_time += 0.002
    # ACK (client -> server)
    packets.append(Packet(current_time, src_ip, dst_ip, src_port, dst_port, TH_ACK, 0))
    current_time += 0.005

    interval = 1.0 / max(pps, 1.0)
    while current_time < end_time:
        # Request PSH+ACK
        packets.append(Packet(current_time, src_ip, dst_ip, src_port, dst_port, TH_PUSH | TH_ACK, random.randint(200, 800)))
        current_time += 0.005
        # Response ACK / Data
        packets.append(Packet(current_time, dst_ip, src_ip, dst_port, src_port, TH_ACK, random.randint(500, 1400)))
        current_time += interval + random.uniform(-0.01, 0.01)

    # Teardown FIN
    packets.append(Packet(current_time, src_ip, dst_ip, src_port, dst_port, TH_FIN | TH_ACK, 0))
    current_time += 0.002
    packets.append(Packet(current_time, dst_ip, src_ip, dst_port, src_port, TH_ACK, 0))

    return packets


def generate_simulated_syn_flood(
    start_time: float,
    duration: float,
    dst_ip: str = "192.168.1.1",
    dst_port: int = 80,
    rate_pps: int = 1000,
    spoofed: bool = True,
) -> List[Packet]:
    """Generate simulated high-rate SYN flood packets."""
    packets: List[Packet] = []
    current_time = start_time
    total_packets = int(rate_pps * duration)
    interval = 1.0 / rate_pps

    for i in range(total_packets):
        src_ip = (
            f"10.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
            if spoofed else "192.168.1.50"
        )
        src_port = random.randint(1024, 65535)
        packets.append(Packet(
            ts=current_time,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            flags=TH_SYN,
            payload_len=0,
        ))
        current_time += interval

    return packets


def write_test_pcap(packets: List[Packet], output_path: Union[str, Path]) -> None:
    """Write packet sequence to a valid PCAP file for testing."""
    import dpkt
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for pkt in sorted(packets, key=lambda p: p.ts):
            import socket
            ip = dpkt.ip.IP(
                src=socket.inet_aton(pkt.src_ip),
                dst=socket.inet_aton(pkt.dst_ip),
                p=dpkt.ip.IP_PROTO_TCP,
            )
            tcp = dpkt.tcp.TCP(
                sport=pkt.src_port,
                dport=pkt.dst_port,
                flags=pkt.flags,
                data=b"\x00" * pkt.payload_len,
            )
            ip.data = tcp
            ip.len = len(ip)
            eth = dpkt.ethernet.Ethernet(data=ip)
            writer.writepkt(eth, pkt.ts)
