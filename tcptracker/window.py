"""WindowEngine: Slices raw TCP packets into 1-second per-target windows.

This is the exact same windowing logic used for training, offline evaluation,
and real-time inference to prevent train/serve skew.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Generator, Iterable, Iterator, List, Optional, Set, Tuple

from tcptracker.pcapio import Packet


@dataclass
class Window:
    """Aggregated metrics for a single per-target time slice."""
    target_ip: str
    target_port: int
    start_time: float
    end_time: float
    packet_count: int = 0
    fwd_packets: int = 0
    bwd_packets: int = 0
    syn_count: int = 0
    ack_count: int = 0
    psh_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    payload_bytes: int = 0
    unique_sources: int = 0

    @property
    def duration(self) -> float:
        return max(self.end_time - self.start_time, 0.0001)

    @property
    def flow_packets_per_sec(self) -> float:
        return self.packet_count / self.duration

    @property
    def fwd_packets_per_sec(self) -> float:
        return self.fwd_packets / self.duration

    @property
    def bwd_packets_per_sec(self) -> float:
        return self.bwd_packets / self.duration

    @property
    def ack_ratio(self) -> float:
        """Ratio of ACKs to SYNs, indicating handshake completion."""
        return self.ack_count / max(self.syn_count, 1)

    @property
    def syn_ratio(self) -> float:
        """Ratio of SYNs to total packets."""
        return self.syn_count / max(self.packet_count, 1)


class _TargetWindowState:
    """Internal accumulator for an active target window."""
    def __init__(self, target_ip: str, target_port: int, window_start: float, window_duration: float):
        self.target_ip = target_ip
        self.target_port = target_port
        self.window_start = window_start
        self.window_end = window_start + window_duration
        self.last_ts = window_start

        self.packet_count = 0
        self.fwd_packets = 0
        self.bwd_packets = 0
        self.syn_count = 0
        self.ack_count = 0
        self.psh_count = 0
        self.rst_count = 0
        self.fin_count = 0
        self.payload_bytes = 0
        self.sources: Set[str] = set()

    def add(self, packet: Packet) -> None:
        self.packet_count += 1
        self.last_ts = max(self.last_ts, packet.ts)

        # Direction detection relative to target
        if packet.dst_ip == self.target_ip and packet.dst_port == self.target_port:
            self.fwd_packets += 1
            self.sources.add(packet.src_ip)
        else:
            self.bwd_packets += 1

        if packet.is_syn:
            self.syn_count += 1
        if packet.is_ack:
            self.ack_count += 1
        if packet.is_psh:
            self.psh_count += 1
        if packet.is_rst:
            self.rst_count += 1
        if packet.is_fin:
            self.fin_count += 1

        self.payload_bytes += packet.payload_len

    def to_window(self) -> Window:
        return Window(
            target_ip=self.target_ip,
            target_port=self.target_port,
            start_time=self.window_start,
            end_time=self.window_end,
            packet_count=self.packet_count,
            fwd_packets=self.fwd_packets,
            bwd_packets=self.bwd_packets,
            syn_count=self.syn_count,
            ack_count=self.ack_count,
            psh_count=self.psh_count,
            rst_count=self.rst_count,
            fin_count=self.fin_count,
            payload_bytes=self.payload_bytes,
            unique_sources=len(self.sources),
        )


class WindowEngine:
    """Tumbling window aggregator operating over streaming TCP packets.

    Windows are keyed by (target_ip, target_port) and slice time into fixed
    intervals (default: 1.0 second).
    """

    def __init__(
        self,
        window_duration: float = 1.0,
        min_pkts: int = 1,
    ):
        if window_duration <= 0:
            raise ValueError("window_duration must be positive")
        self.window_duration = window_duration
        self.min_pkts = min_pkts
        self._active_windows: Dict[Tuple[str, int], _TargetWindowState] = {}
        self._current_watermark: float = 0.0
        self._last_sweep_ts: float = 0.0

    def add_packet(self, packet: Packet) -> List[Window]:
        """Ingest a packet and return any windows closed by time progression."""
        completed: List[Window] = []

        # Target is (dst_ip, dst_port)
        target_key = (packet.dst_ip, packet.dst_port)

        # Check existing window for this target
        state = self._active_windows.get(target_key)
        if state is None:
            # Start new window aligned to packet.ts or fixed grid
            window_start = packet.ts
            state = _TargetWindowState(packet.dst_ip, packet.dst_port, window_start, self.window_duration)
            self._active_windows[target_key] = state
        elif packet.ts >= state.window_end:
            # Current window closed! Flush it
            if state.packet_count >= self.min_pkts:
                completed.append(state.to_window())
            # Start next window covering packet.ts
            steps = int((packet.ts - state.window_start) // self.window_duration)
            next_start = state.window_start + steps * self.window_duration
            state = _TargetWindowState(packet.dst_ip, packet.dst_port, next_start, self.window_duration)
            self._active_windows[target_key] = state

        state.add(packet)

        # Periodically flush inactive windows when time advances past window_duration
        if packet.ts - self._last_sweep_ts >= self.window_duration:
            self._last_sweep_ts = packet.ts
            expired_keys = [
                k for k, s in self._active_windows.items()
                if packet.ts >= s.window_end
            ]
            for k in expired_keys:
                expired_state = self._active_windows.pop(k)
                if expired_state.packet_count >= self.min_pkts:
                    completed.append(expired_state.to_window())

        return completed

    def flush(self) -> List[Window]:
        """Flush all remaining active windows."""
        completed = [
            s.to_window() for s in self._active_windows.values()
            if s.packet_count >= self.min_pkts
        ]
        self._active_windows.clear()
        return completed

    def process_packets(self, packets: Iterable[Packet]) -> Iterator[Window]:
        """Convenience generator for streaming packets through the engine."""
        for packet in packets:
            for window in self.add_packet(packet):
                yield window
        for window in self.flush():
            yield window
