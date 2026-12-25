"""Streaming PCAP reader and packet abstraction for TCPTracker."""

from __future__ import annotations

import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Generator, Iterator, Optional, Union

# TCP Flag Masks
TH_FIN = 0x01
TH_SYN = 0x02
TH_RST = 0x04
TH_PUSH = 0x08
TH_ACK = 0x10
TH_URG = 0x20


@dataclass(frozen=True, slots=True)
class Packet:
    """Lightweight representation of an IP/TCP packet."""
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    flags: int
    payload_len: int

    @property
    def is_syn(self) -> bool:
        return bool(self.flags & TH_SYN)

    @property
    def is_ack(self) -> bool:
        return bool(self.flags & TH_ACK)

    @property
    def is_psh(self) -> bool:
        return bool(self.flags & TH_PUSH)

    @property
    def is_rst(self) -> bool:
        return bool(self.flags & TH_RST)

    @property
    def is_fin(self) -> bool:
        return bool(self.flags & TH_FIN)


def read_pcap(
    pcap_path: Union[str, Path],
    max_packets: Optional[int] = None,
) -> Iterator[Packet]:
    """Stream IP/TCP packets from a PCAP file using dpkt.

    Does NOT load the entire file into memory. Yields Packet instances.
    """
    path = Path(pcap_path)
    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    import dpkt

    with open(path, "rb") as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except (dpkt.dpkt.NeedData, ValueError) as exc:
            # Try pcapng if standard pcap fails
            f.seek(0)
            try:
                reader = dpkt.pcapng.Reader(f)
            except Exception:
                raise ValueError(f"Could not parse PCAP/PCAPNG header from {path}: {exc}") from exc

        count = 0
        for ts, buf in reader:
            try:
                # Handle Ethernet or raw IP
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                    ip = eth.data
                except Exception:
                    # Raw IP or Loopback framing
                    try:
                        ip = dpkt.ip.IP(buf)
                    except Exception:
                        continue

                # Check for IPv4
                if isinstance(ip, dpkt.ip.IP):
                    if not isinstance(ip.data, dpkt.tcp.TCP):
                        continue
                    tcp = ip.data
                    src_ip = socket.inet_ntoa(ip.src)
                    dst_ip = socket.inet_ntoa(ip.dst)
                # Check for IPv6
                elif isinstance(ip, dpkt.ip6.IP6):
                    if not isinstance(ip.data, dpkt.tcp.TCP):
                        continue
                    tcp = ip.data
                    src_ip = socket.inet_ntop(socket.AF_INET6, ip.src)
                    dst_ip = socket.inet_ntop(socket.AF_INET6, ip.dst)
                else:
                    continue

                payload_len = len(tcp.data)
                yield Packet(
                    ts=float(ts),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=int(tcp.sport),
                    dst_port=int(tcp.dport),
                    flags=int(tcp.flags),
                    payload_len=payload_len,
                )
                count += 1
                if max_packets is not None and count >= max_packets:
                    break
            except Exception:
                continue
