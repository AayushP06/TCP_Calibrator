#!/usr/bin/env python3
"""Capture a controlled Grade-B lab run and emit UTC labels.csv metadata.

Requires Scapy plus local packet-capture privileges. Only IPv4 loopback/RFC1918
targets are accepted. Non-loopback runs require an explicit ownership
acknowledgement. SYN generation is capped at 20,000 packets/s and 30 seconds;
source spoofing is not supported. Captured TCP payload is stripped before the
PCAP is written. This program is not started by the application or installer.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import math
import shutil
import subprocess
import sys
import time
import uuid
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
CAPTURE_DIR = DATA_DIR / "captures"
LABELS_PATH = DATA_DIR / "labels.csv"
MAX_PPS = 20_000
MAX_DURATION = 30
MAX_PACKETS = MAX_PPS * MAX_DURATION
LABEL_FIELDS = [
    "capture_id", "grade", "capture_file", "capture_point", "target_id",
    "event_type", "label_source", "start_utc", "end_utc", "generator",
    "generator_id", "rate_pps", "victim_id", "notes",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_target(value: str) -> ipaddress.IPv4Address:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("target must be an IPv4 literal") from exc
    if not isinstance(address, ipaddress.IPv4Address):
        raise argparse.ArgumentTypeError("only IPv4 testbed targets are supported")
    if not (address.is_loopback or address in ipaddress.ip_network("10.0.0.0/8")
            or address in ipaddress.ip_network("172.16.0.0/12")
            or address in ipaddress.ip_network("192.168.0.0/16")):
        raise argparse.ArgumentTypeError("target must be loopback or RFC1918 private space")
    return address


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, type=parse_target, help="IPv4 loopback/RFC1918 target")
    parser.add_argument("--iface", required=True, help="Explicit capture interface name")
    parser.add_argument("--capture-point", required=True, help="For example victim_host")
    parser.add_argument("--target-id", required=True, help="Pseudonymous local target ID")
    parser.add_argument("--grade", choices=("B", "simulated"), default="B")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--event", choices=("benign", "syn_flood", "low_rate_syn"), required=True)
    parser.add_argument("--duration", type=float, default=10.0, help=f"Seconds, maximum {MAX_DURATION}")
    parser.add_argument("--generator", choices=("scapy", "hping3", "nping"),
                        help="Required for SYN events; held-out generator becomes generator_id")
    parser.add_argument("--rate-pps", type=int, default=200, help=f"SYN rate, 1..{MAX_PPS} packets/s")
    parser.add_argument("--benign-url", help="Controlled local HTTP(S) endpoint for benign event runs")
    parser.add_argument("--benign-rps", type=int, default=5, help="Benign HTTP request rate, maximum 50/s")
    parser.add_argument("--i-control-target", action="store_true",
                        help="Required for non-loopback targets; confirms operator ownership/control")
    parser.add_argument("--real-network-path", action="store_true",
                        help="Confirms a real path between controlled hosts, not loopback/Docker")
    parser.add_argument("--notes", default="")
    return parser


def validate(args: argparse.Namespace) -> None:
    if not 1 <= args.port <= 65535:
        raise ValueError("--port must be between 1 and 65535")
    if not math.isfinite(args.duration) or not 1 <= args.duration <= MAX_DURATION:
        raise ValueError(f"--duration must be between 1 and {MAX_DURATION} seconds")
    if args.event != "benign" and args.generator is None:
        raise ValueError("--generator is required for SYN events")
    if args.event == "benign" and args.generator is not None:
        raise ValueError("benign HTTP runs do not accept a SYN generator")
    if args.generator and not 1 <= args.rate_pps <= MAX_PPS:
        raise ValueError(f"--rate-pps must be between 1 and {MAX_PPS}")
    if args.event == "low_rate_syn" and args.rate_pps > 50:
        raise ValueError("low_rate_syn is limited to 50 packets/s")
    if args.event == "syn_flood" and args.rate_pps < 200:
        raise ValueError("syn_flood runs must use at least 200 packets/s")
    if args.event == "benign":
        if not args.benign_url:
            raise ValueError("benign runs require --benign-url to generate real local HTTP requests")
        if not 1 <= args.benign_rps <= 50:
            raise ValueError("--benign-rps must be between 1 and 50")
        validate_benign_url(args.benign_url, args.target)
    if not args.target.is_loopback and not args.i_control_target:
        raise ValueError("Non-loopback target requires --i-control-target")
    if args.target.is_loopback:
        if args.grade != "simulated" or args.capture_point != "loopback_fixture":
            raise ValueError("loopback captures require --grade simulated and --capture-point loopback_fixture")
    elif args.grade == "B" and not args.real_network_path:
        raise ValueError("Grade B requires --real-network-path; isolated Docker runs are not Grade B")
    elif args.grade == "simulated" and args.capture_point != "isolated_network_fixture":
        raise ValueError("non-loopback simulated runs must use --capture-point isolated_network_fixture")
    if args.generator and math.ceil(args.rate_pps * args.duration) > MAX_PACKETS:
        raise ValueError(f"run exceeds the packet cap ({MAX_PACKETS})")
    if not args.iface.strip() or not args.target_id.strip() or not args.capture_point.strip():
        raise ValueError("interface, target ID, and capture point must be non-empty")


def validate_benign_url(url: str, target: ipaddress.IPv4Address) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("benign URL must be an absolute http(s) URL")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError as exc:
        raise ValueError("benign URL hostname must be an IP literal matching --target") from exc
    if address != target:
        raise ValueError("benign URL must point to the exact controlled --target address")
    if parsed.username or parsed.password:
        raise ValueError("benign URL must not include credentials")


def build_sender(args: argparse.Namespace, packet_count: int) -> tuple[list[str] | None, str]:
    target = str(args.target)
    if args.generator == "hping3":
        if not shutil.which("hping3"):
            raise RuntimeError("hping3 is not installed; install only after owner approval")
        interval_us = max(1, round(1_000_000 / args.rate_pps))
        return ["hping3", "-n", "-q", "-S", "-p", str(args.port), "-i", f"u{interval_us}",
                "-c", str(packet_count), target], "hping3"
    if args.generator == "nping":
        if not shutil.which("nping"):
            raise RuntimeError("nping is not installed; install only after owner approval")
        return ["nping", "--tcp", "--flags", "syn", "--rate", str(args.rate_pps), "--count",
                str(packet_count), "-p", str(args.port), target], "nping"
    return None, "scapy"


def strip_payload_and_write(writer, packet) -> None:
    """Write only link/network/TCP headers, with lengths/checksums recalculated."""
    from scapy.layers.inet import IP, TCP

    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return
    clean = packet.copy()
    clean[TCP].remove_payload()
    del clean[IP].len
    del clean[IP].chksum
    del clean[TCP].chksum
    writer.write(clean)


def generate_scapy(args: argparse.Namespace, packet_count: int) -> None:
    from scapy.all import IP, TCP, send

    packet = IP(dst=str(args.target)) / TCP(dport=args.port, flags="S")
    send(packet, count=packet_count, inter=1.0 / args.rate_pps, verbose=False)


def generate_benign_http(url: str, rate: int, duration: float) -> None:
    """Issue bounded GET requests without following external redirects or saving bodies."""

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(NoRedirect)
    end_time = time.monotonic() + duration
    next_request = time.monotonic()
    interval = 1.0 / rate
    while time.monotonic() < end_time:
        try:
            with opener.open(url, timeout=2) as response:
                response.read(1)
        except urllib.error.HTTPError as exc:
            # Redirects are intentionally not followed; ordinary HTTP responses
            # (including errors) still represent benign request/response traffic.
            if exc.code not in {301, 302, 303, 307, 308}:
                exc.read(1)
        except OSError as exc:
            raise RuntimeError(f"benign HTTP request failed: {exc}") from exc
        next_request += interval
        time.sleep(max(0.0, next_request - time.monotonic()))


def append_label(row: dict[str, str]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    exists = LABELS_PATH.exists()
    if exists and LABELS_PATH.stat().st_size:
        with LABELS_PATH.open("r", newline="", encoding="utf-8") as stream:
            existing_fields = next(csv.reader(stream), [])
        if existing_fields != LABEL_FIELDS:
            raise ValueError("existing data/labels.csv has a different schema; refusing to append")
    with LABELS_PATH.open("a", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=LABEL_FIELDS, extrasaction="ignore")
        if not exists or LABELS_PATH.stat().st_size == 0:
            writer.writeheader()
        writer.writerow(row)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        validate(args)
        from scapy.all import AsyncSniffer, PcapWriter

        CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
        capture_id = f"gradeb-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
        pcap_path = CAPTURE_DIR / f"{capture_id}.pcap"
        relative_capture = pcap_path.relative_to(ROOT).as_posix()
        packet_count = math.ceil(args.rate_pps * args.duration) if args.generator else 0
        sender_command, generator_id = build_sender(args, packet_count)
        writer = PcapWriter(str(pcap_path), append=False, sync=True)
        captured_count = [0]

        def capture_header_only(packet) -> None:
            captured_count[0] += 1
            strip_payload_and_write(writer, packet)

        sniffer = AsyncSniffer(
            iface=args.iface,
            filter=f"host {args.target} and tcp",
            prn=capture_header_only,
            store=False,
        )
        capture_started_utc = utc_now()
        sniffer.start()
        time.sleep(0.5)  # Let the capture filter attach before the event starts.
        if not sniffer.running:
            writer.close()
            raise RuntimeError("packet capture did not start; no traffic was generated")

        start_utc = utc_now()
        try:
            if args.generator == "scapy":
                generate_scapy(args, packet_count)
            elif sender_command:
                subprocess.run(sender_command, check=True, timeout=args.duration + 10)
            else:
                generate_benign_http(args.benign_url, args.benign_rps, args.duration)
            end_utc = utc_now()
        finally:
            time.sleep(0.2)  # Drain packets already queued by the interface.
            try:
                sniffer.stop()
            finally:
                writer.close()
        capture_stopped_utc = utc_now()
        append_label({
            "capture_id": capture_id,
            "grade": args.grade,
            "capture_file": relative_capture,
            "capture_point": args.capture_point,
            "target_id": args.target_id,
            "event_type": args.event,
            "label_source": "generator_log",
            "start_utc": start_utc,
            "end_utc": end_utc,
            "capture_started_utc": capture_started_utc,
            "capture_stopped_utc": capture_stopped_utc,
            "generator": (
                f"{args.generator} ({args.rate_pps} pps configured)"
                if args.generator else f"stdlib HTTP GET ({args.benign_rps} requests/s configured)"
            ),
            "generator_id": generator_id if args.generator else "python-http",
            "rate_pps": str(args.rate_pps) if args.generator else "",
            "victim_id": args.target_id,
            "notes": args.notes,
        })
        manifest = {
            "capture_id": capture_id,
            "grade": args.grade,
            "target": str(args.target),
            "capture_point": args.capture_point,
            "interface": args.iface,
            "event": args.event,
            "generator": args.generator,
            "configured_rate_pps": args.rate_pps if args.generator else None,
            "configured_benign_rps": args.benign_rps if not args.generator else None,
            "configured_packet_count": packet_count,
            "captured_packet_count": captured_count[0],
            "capture_drop_count": None,
            "capture_drop_count_note": "Scapy does not expose the OS capture-drop counter here",
            "payload_bytes_written": False,
            "start_utc": start_utc,
            "end_utc": end_utc,
        }
        (CAPTURE_DIR / f"{capture_id}.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        print(f"Capture written: {pcap_path}")
        print(f"Event labels appended: {LABELS_PATH}")
        return 0
    except Exception as exc:
        print(f"capture_grade_b: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
