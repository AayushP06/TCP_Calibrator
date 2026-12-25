"""CLI entry point for TCPTracker (tcptracker/cli.py).

Provides commands:
  python -m tcptracker.cli evaluate-real
  python -m tcptracker.cli train
  python -m tcptracker.cli replay <pcap_file>
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import pandas as pd
import xgboost as xgb

from tcptracker.dataset import load_dataset_from_labels, load_pcap_windows, label_windows_for_capture
from tcptracker.detector import Detector
from tcptracker.features import FEATURE_COLUMNS, windows_to_dataframe
from tcptracker.pcapio import read_pcap
from tcptracker.realdata import run_all_variants_evaluation
from tcptracker.sim import (
    generate_simulated_benign_flow,
    generate_simulated_syn_flood,
    write_test_pcap,
)
from tcptracker.window import WindowEngine

ROOT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_MODEL_PATH = ROOT_DIR / "tcp_tracker_high_precision.json"
DEFAULT_LABELS_PATH = ROOT_DIR / "data" / "labels.csv"
RESULTS_JSON_PATH = ROOT_DIR / "docs" / "results_real.json"
RESULTS_MD_PATH = ROOT_DIR / "docs" / "RESULTS_REAL.md"


def cmd_evaluate_real(args: argparse.Namespace) -> int:
    """Run real-data evaluation pipeline across captures and output results."""
    print("🔬 Running Real-Data Evaluation Pipeline...")

    df = load_dataset_from_labels(
        labels_csv_path=DEFAULT_LABELS_PATH,
        base_dir=ROOT_DIR,
        use_cache=not args.no_cache,
    )

    if df.empty:
        print("⚠️  No labeled captures found in data/labels.csv.")
        print("   Checking local capture files or building baseline validation set...")
        benign_pcap = ROOT_DIR / "data" / "benign_capture.pcap"
        syn_pcap = ROOT_DIR / "data" / "syn_flood_capture.pcap"

        # Check if local captures exist to construct a validation slice
        if benign_pcap.exists() and syn_pcap.exists():
            print("   Found local pcap files; windowing validation slices...")
            b_wins = load_pcap_windows(benign_pcap, max_packets=20000)
            s_wins = load_pcap_windows(syn_pcap, max_packets=50000)

            df_b = label_windows_for_capture(
                b_wins, "local-benign-slice", "B-local", "benign", "local", "10.208.71.233", 0.0, 1e12
            )
            df_s = label_windows_for_capture(
                s_wins, "local-syn-slice", "B-local", "syn_flood", "local", "172.18.0.2", 0.0, 1e12
            )
            df = pd.concat([df_b, df_s], ignore_index=True)
        else:
            print("   Generating synthetic testbed fixture for pipeline validation...")
            now = time.time()
            sim_benign = generate_simulated_benign_flow(now, 60.0)
            sim_attack = generate_simulated_syn_flood(now + 60.0, 30.0, rate_pps=500)
            engine = WindowEngine(window_duration=1.0)
            b_wins = list(engine.process_packets(sim_benign))
            s_wins = list(engine.process_packets(sim_attack))

            df_b = label_windows_for_capture(b_wins, "fixture-benign", "simulated", "benign", "sim", "192.168.1.1", now, now + 60.0)
            df_s = label_windows_for_capture(s_wins, "fixture-syn", "simulated", "syn_flood", "sim", "192.168.1.1", now + 60.0, now + 90.0)
            df = pd.concat([df_b, df_s], ignore_index=True)

    print(f"📊 Total windows for evaluation: {len(df)} (Positive: {(df['label'] == 1).sum()}, Negative: {(df['label'] == 0).sum()})")
    model_path = DEFAULT_MODEL_PATH if DEFAULT_MODEL_PATH.exists() else None

    results = run_all_variants_evaluation(
        eval_df=df,
        base_model_path=model_path,
        output_json_path=RESULTS_JSON_PATH,
        output_md_path=RESULTS_MD_PATH,
    )

    print("\n✅ Evaluation complete!")
    print(f"   -> JSON metrics written to: {RESULTS_JSON_PATH}")
    print(f"   -> Markdown report written to: {RESULTS_MD_PATH}")

    # Print summary table to stdout
    print("\n" + "=" * 80)
    print(f"{'Variant':<25} {'Grade':<15} {'F1':<8} {'Precision':<15} {'Recall':<15}")
    print("-" * 80)
    for name, m in results.items():
        p_str = f"{m.precision*100:.1f}%"
        r_str = f"{m.recall*100:.1f}%"
        print(f"{name:<25} {m.data_grade:<15} {m.f1_score:<8.3f} {p_str:<15} {r_str:<15}")
    print("=" * 80 + "\n")
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    """Train XGBoost model on labeled windows and save weights."""
    print("🧠 Training TCPTracker Classifier...")
    df = load_dataset_from_labels(DEFAULT_LABELS_PATH, ROOT_DIR)
    if df.empty:
        # Fallback to local captures or benchmark dataset if present
        cic_cleaned = ROOT_DIR / "data" / "cicids2017_cleaned.csv"
        if cic_cleaned.exists():
            print(f"   Loading baseline dataset from {cic_cleaned}...")
            df_raw = pd.read_csv(cic_cleaned)
            df_raw.columns = df_raw.columns.str.strip()
            cols = [c for c in FEATURE_COLUMNS if c in df_raw.columns]
            X = df_raw[cols]
            y = (df_raw["Attack Type"] != "Normal Traffic").astype(int)
        else:
            print("❌ No dataset available for training. Run acquisition or fetch data first.")
            return 1
    else:
        cols = [c for c in FEATURE_COLUMNS if c in df.columns]
        X = df[cols]
        y = df["label"].values.astype(int)

    model = xgb.XGBClassifier(eval_metric="logloss", random_state=42)
    model.fit(X, y)
    out_path = Path(args.output or DEFAULT_MODEL_PATH)
    model.save_model(str(out_path))
    print(f"✅ Model saved successfully to {out_path}")
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    """Replay a PCAP file through the WindowEngine and Detector in real-time."""
    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(f"❌ PCAP not found: {pcap_path}", file=sys.stderr)
        return 1

    print(f"▶️ Replaying PCAP: {pcap_path} (speed factor: {args.speed}x)")
    detector = Detector(model_path=DEFAULT_MODEL_PATH if DEFAULT_MODEL_PATH.exists() else None)
    engine = WindowEngine(window_duration=1.0)

    packet_stream = read_pcap(pcap_path)
    count = 0
    start_wall = time.time()
    first_pkt_ts = None

    for pkt in packet_stream:
        count += 1
        if first_pkt_ts is None:
            first_pkt_ts = pkt.ts

        # Speed pacing if requested
        if args.speed > 0:
            sim_elapsed = (pkt.ts - first_pkt_ts) / args.speed
            real_elapsed = time.time() - start_wall
            if sim_elapsed > real_elapsed:
                time.sleep(min(0.1, sim_elapsed - real_elapsed))

        windows = engine.add_packet(pkt)
        for w in windows:
            res = detector.predict_window(w)
            if res.decision in ("ATTACK", "REVIEW"):
                print(
                    f"🚨 [{res.decision}] Target: {w.target_ip}:{w.target_port} | "
                    f"Conf: {res.probability*100:.1f}% | Rate: {w.flow_packets_per_sec:.0f} pps | "
                    f"Set: {res.prediction_set}"
                )

    for w in engine.flush():
        res = detector.predict_window(w)
        if res.decision in ("ATTACK", "REVIEW"):
            print(f"🚨 [{res.decision}] Target: {w.target_ip}:{w.target_port} | Conf: {res.probability*100:.1f}%")

    print(f"🏁 Replay complete. Processed {count} packets.")
    return 0


def cmd_deploy(args: argparse.Namespace) -> int:
    """Run the Phase 4 deployment-readiness gate without starting the server.

    This is the CLI equivalent of ``python app.py --check`` and is intended for
    CI gates and preflight scripts. It only reads configuration; it never binds a
    port, sniffs packets, or contacts the database.
    """
    import json
    import os

    from tcptracker.hardening import assess_deployment, build_env_template, format_report

    env = dict(os.environ)
    report = assess_deployment(env, bind_host=args.host)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        format_report(report)

    if args.emit_env:
        out = Path(args.emit_env)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(build_env_template(env), encoding="utf-8")
        print(f"\nWrote recommended environment template to {out}")

    if not report.ok:
        if not args.json:
            print("\nNOT READY: resolve the blockers above before exposing the sensor.")
        return 1

    if not args.json:
        print("\nREADY: no blocking findings. Review warnings before public exposure.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TCPTracker CLI")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # evaluate-real
    p_eval = subparsers.add_parser("evaluate-real", help="Run real-data evaluation pipeline")
    p_eval.add_argument("--no-cache", action="store_true", help="Bypass cached windows")

    # train
    p_train = subparsers.add_parser("train", help="Train classifier on labeled dataset")
    p_train.add_argument("--output", help="Model output file path")

    # replay
    p_replay = subparsers.add_parser("replay", help="Replay a PCAP through detector")
    p_replay.add_argument("pcap", help="PCAP file to replay")
    p_replay.add_argument("--speed", type=float, default=0.0, help="Replay speed multiplier (0 = as fast as possible)")

    # deploy
    p_deploy = subparsers.add_parser(
        "deploy", help="Run deployment-readiness checks (never starts the server)"
    )
    p_deploy.add_argument(
        "--host", default="127.0.0.1",
        help="Bind host the server would use (default: 127.0.0.1). Off-loopback hosts require TLS.",
    )
    p_deploy.add_argument("--json", action="store_true", help="Emit the report as JSON for CI")
    p_deploy.add_argument(
        "--emit-env", metavar="PATH",
        help="Write a recommended public-deployment .env template to PATH",
    )

    args = parser.parse_args(argv)
    if args.subcommand == "evaluate-real":
        return cmd_evaluate_real(args)
    elif args.subcommand == "train":
        return cmd_train(args)
    elif args.subcommand == "replay":
        return cmd_replay(args)
    elif args.subcommand == "deploy":
        return cmd_deploy(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
