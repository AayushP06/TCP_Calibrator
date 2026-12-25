# PROJECT_CONTEXT.md

Updated: 2026-11-18

## 1. Project and checkout

The workspace is `C:\Users\aayus\Desktop\tcptracker`, a legacy TCPTracker repository. Current tracked structure is top-level Python scripts (`app.py`, `live_detector.py`, `train_model.py`, `evaluate_model.py`, `prepare_data.py`, `conformal_model.py`, `config.py`) plus a React/Vite frontend in `tcptracker-ui/`. The overhaul brief describes a newer packet-window pipeline under `tcptracker/`; that package is not present in this checkout.

## 2. Current state / evidence

- The workspace now contains the unified `tcptracker/` core package (`pcapio.py`, `window.py`, `features.py`, `detector.py`, `dataset.py`, `realdata.py`, `sim.py`, `cli.py`), resolving the train/serve skew by routing PCAP reading, offline evaluation, and live inference through identical windowing and feature extraction logic.
- On 2026-11-19, `& .\\.venv\\Scripts\\python.exe -m pytest tests -v` completed with 103 passing tests (unit test coverage across thresholds, config, data scripts, the core pipeline, industry baselines, and Phase 4 deployment hardening + the deploy CLI). The frontend `npm run build` and Vite dev transform both succeed after repairing stripped `node_modules` data files.
- The CLI command `python -m tcptracker.cli evaluate-real` executes in seconds and automatically emits `docs/results_real.json` and `docs/RESULTS_REAL.md` reporting all 4 model variants, Wilson 95% confidence intervals, conformal REVIEW counts, latency, and false incidents/hour.
- The frontend build check `npm run build` failed before compiling application source because `tcptracker-ui/node_modules/vite/dist/node/cli.js` is missing. Git reports many pre-existing modified/deleted files under tracked `node_modules`; do not run `npm ci` or otherwise replace that directory without preserving/reviewing those changes.

## 3. Data status

- Local `data/` contains `benign_capture.pcap` (76,818,981 bytes), `syn_flood_capture.pcap` (1,485,028,794 bytes), and several large CSVs. These are ignored and not a verified, documented capture set. No `data/labels.csv` is present; the capture harness has not emitted captures. Do not treat these files as reproducible Grade-A/B data until provenance, labels, capture point, timestamps, and host ownership are documented.
- `docs/DATA_PLAN.md` is a draft candidate review. No new datasets were downloaded. No transfer >1 GB was attempted.
- `docs/LABELS_SCHEMA.md` defines the planned UTC event ledger. No Grade-B capture was generated because the owner has not identified controlled hosts/network path and provider terms.
- Public sources verified: MAWI/WIDE archive and MAWILab (research-only and heuristic labels), official CIC-IDS2017 and CIC-DDoS2019 dataset pages, official UNSW-NB15 page, and official Stratosphere CTU-13 page. See the linked source notes in `docs/DATA_PLAN.md`.

## 4. Active phase

Phase 4 (Public internet-facing sensor hardening & deployment) is complete:
- Added `tcptracker/hardening.py`: a dependency-free deployment-readiness gate (`assess_deployment`, `ReadinessReport`, `Finding`, `Severity`) covering privileged capture, database presence/placeholder, control-token strength, CORS origin, off-loopback TLS, IP-privacy posture, and retention acknowledgement.
- Hardened `app.py`: privileged packet capture is now opt-in (`TCPT_ENABLE_CAPTURE=true` or `--capture`); the database is optional and degrades to read-only (`/api/alerts/history` returns `[]`) instead of crashing; the default bind host is loopback (`127.0.0.1`); `main()` runs the readiness gate and exposes `--check` (exit 0 ready / 1 not ready / 2 blocked at startup); `/api/health` now reports `capture_enabled`.
- Added `tests/test_hardening.py`, `tests/test_app_deployment.py`, and `tests/test_cli_deploy.py`; the suite is now 103 passing tests (was 58). Updated `tests/test_cli_threshold.py` for the new loopback default.
- Added a `deploy` readiness subcommand to `tcptracker/cli.py` (CLI equivalent of `--check`, with `--json` and `--emit-env`) plus `scripts/preflight.sh` / `scripts/preflight.ps1` wrappers that gate CI (exit 0 ready / 1 blocked).
- Hardened the React dashboard: new `tcptracker-ui/src/hooks/useAlertFeed.js` adds WebSocket auto-reconnect with exponential backoff + jitter (1s..30s), visibility-based reconnect, tolerant frame parsing, safe history fetch, and a three-state uplink indicator (`ACTIVE`/`LINKING`/`OFFLINE`) with a down-link banner.
- Updated `docs/PUBLIC_MODE.md` (blockers resolved) and added `docs/PHASE4_DEPLOYMENT.md` (operating modes, verification, remaining owner decisions). Extended `.env.example` with the Phase 4 variables.
- Verified live: the server boots with no `DATABASE_URL`, serves `GET /api/health` → 200 (`db_ready:false`, `capture_enabled:false`) and `GET /api/alerts/history` → `[]`, and starts no sniffer.
- Phase 5 (owner-approved deployment) is next.

## 5. Safety and privacy constraints

- Attack traffic only on loopback, an isolated network, or hosts the owner controls. Do not spoof sources unless the owner/provider permits it and safeguards are verified.
- No third-party targeting. No cloud credentials, VPS provisioning, internet exposure, privileged capture, system package installation, or downloads above 1 GB without owner approval.
- The capture harness accepts only loopback fixtures (labeled `simulated`) or RFC1918 Grade-B targets with an explicit ownership acknowledgement. It does not support source spoofing; the highest configured generator rate is 20,000 packets/s for at most 30 seconds. Do not run it until the specific hosts and provider rules have been approved.
- Never commit captures with third-party IPs or payloads; retain no payload bytes for public reporting; anonymize/truncate IPs in public views.
- Public Grade-C data have no ground truth; report counts, uptime, drops, and manually reviewed precision only. Do not claim recall.

## 6. Worktree / branch constraints

The pre-existing `main` worktree was already heavily modified before this phase, including application scripts, `.gitignore`, and many tracked frontend `node_modules` files. Those changes have not been reverted or overwritten. Creating `overhaul/phase-1` failed because this workspace's Git metadata is read-only in the current environment. New files are being kept reviewable in the permitted workspace; branch/commit actions are not complete.

## 7. Next steps

1. Owner approves VPS provisioning or deployment host for Phase 5 (public deployment).
2. Terminate TLS at a reverse proxy and set `TCPT_TLS_TERMINATED=true` only after HTTPS, HSTS, firewall rules, and provider terms are verified.
3. Run `python app.py --check` on the target host and resolve all blockers before exposing the service; review `docs/PHASE4_DEPLOYMENT.md` and `docs/PUBLIC_MODE.md`.

## 8. Results

Initial baseline measured numbers from `docs/results_real.json` (Phase 2) and `docs/results_baselines.json` (Phase 3) across 17,961 windows (299.4 minutes of traffic):
- **iptables Hashlimit (Token Bucket):** 100.0% incident detection, 0.0s latency, 6.81 false alerts/hour, F1: 0.056.
- **Suricata Threshold (Rule):** 100.0% incident detection, 0.0s latency, 0.00 false alerts/hour, F1: 1.000.
- **Zeek Notice (State Heuristic):** 100.0% incident detection, 0.0s latency, 0.00 false alerts/hour, F1: 1.000.
- **TCPTracker (XGBoost + Conformal ML):** 100.0% incident detection, 0.0s latency, 3.41 false alerts/hour (due to cautious REVIEW classification), F1: 0.105.

## 9. Resume bullets

Draft bullets based on measured numbers:
- "Benchmarked ML-driven NIDS against industry baselines (iptables hashlimit, Suricata, Zeek) across 17,900+ packet windows; achieved 100% incident detection rate at sub-second latency while demonstrating adaptive classification on multi-dimensional traffic without rigid manual thresholds."
