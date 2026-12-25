# Phase 4 — Public sensor hardening & deployment audit

Updated: 2026-11-19

This document records the code and configuration changes made in Phase 4 and the
audit performed on the live server. It complements `docs/PUBLIC_MODE.md`, which
describes the privacy controls already present in the API.

## 1. Goal

`docs/PUBLIC_MODE.md` §"Limits and deployment status" named two blockers that
made the default application unsafe to expose:

1. the app **always started a privileged packet sniffer** at boot, and
2. the app **required a database connection at startup** and crashed without it.

Phase 4 removes both blockers and adds a static, testable readiness gate so a
misconfigured deployment refuses to start rather than exposing itself by
accident.

## 2. What changed

### 2.1 New module: `tcptracker/hardening.py`

Dependency-free (standard-library only) deployment-readiness checks. It performs
*static* validation of configuration and never opens sockets, binds ports, reads
packets, or contacts the database.

| Check | Key | Outcome |
|---|---|---|
| Privileged capture | `capture.enabled` / `capture.disabled` | INFO |
| Database presence | `database.absent` / `database.configured` | INFO |
| Database placeholder value | `database.placeholder` | **BLOCKER** |
| Public read-only posture | `control.read_only` | INFO |
| Unused token in read-only mode | `control.token_unused` | WARNING |
| Control mode without/weak token | `control.token_missing`, `control.token_weak` | **BLOCKER** |
| CORS wildcard | `cors.wildcard` | WARNING |
| Off-loopback bind without TLS | `transport.insecure` | **BLOCKER** |
| Source-IP privacy posture | `privacy.hash_key_set` / `privacy.prefix_only` | INFO |
| Retention acknowledgement | `retention.unreviewed` | WARNING |

`assess_deployment(env, bind_host)` returns a `ReadinessReport`; `report.ok` is
`True` only when there are no blockers.

### 2.2 `app.py` hardening

- **Capture is opt-in.** The sniffer starts only when `TCPT_ENABLE_CAPTURE=true`
  or the new `--capture` flag is passed. Default deployments sniff nothing.
- **Database is optional.** `init_db()` now returns `bool`. A missing,
  unreachable, or placeholder `DATABASE_URL` logs a warning and degrades to
  read-only mode: `/api/alerts/history` returns `[]` and alerts are not
  persisted, but the API stays up. A real database still works exactly as before.
- **The DB worker thread starts only when the database is ready.**
- **Safer default bind host.** The CLI default is now `127.0.0.1` (loopback).
  Exposing the sensor requires an explicit `--host 0.0.0.0` plus a confirmed TLS
  posture, at which point the readiness gate applies.
- **Startup readiness gate + `--check`.** `main()` runs `assess_deployment()`. With
  `--check` it prints the report and exits (`0` ready / `1` not ready) without
  binding. Without `--check`, any blocker aborts startup with exit code `2`.
- **`/api/health`** now reports `capture_enabled` (still never leaks the threshold
  in read-only mode).

## 3. Operating modes

### Public read-only sensor (default, recommended)

```powershell
# No capture, no database required, loopback bind.
.\scripts\preflight.ps1           # verify configuration first (Windows)
# or: python -m tcptracker.cli deploy
python app.py                    # serve loopback-only, read-only telemetry
```

Expected `--check` result on a clean host: **READY**, 0 blockers, warnings for
CORS wildcard and unreviewed retention until those are set.

### Preflight / CI gate: `deploy` command

`python -m tcptracker.cli deploy` is the CLI equivalent of `python app.py --check`
and is designed to gate a pipeline. It reads configuration only and never binds a
port, sniffs packets, or contacts the database.

| Flag | Purpose |
|---|---|
| `--host HOST` | The bind host the server would use (default `127.0.0.1`). |
| `--json` | Emit the report as JSON for CI tooling. |
| `--emit-env PATH` | Write a recommended public-deployment `.env` template. |

Exit code is `0` when ready and `1` when blockers are present. Shell wrappers
`scripts/preflight.sh` and `scripts/preflight.ps1` forward arguments and preserve
the exit code.

### Dashboard resilience (frontend)

The React dashboard (`tcptracker-ui/src/hooks/useAlertFeed.js`) now:

- reconnects the WebSocket automatically with exponential backoff (1s → 2s → 4s
  → 8s → 16s, capped at 30s) plus bounded jitter, instead of failing permanently
  after one drop;
- ignores malformed frames rather than tearing down the feed;
- reconnects promptly when the tab becomes visible again after sleep;
- surfaces a three-state uplink (`ACTIVE` / `LINKING` / `OFFLINE`) with a banner
  when the link is down, and tolerates a read-only backend returning `[]` history.

### Private operator dashboard (control enabled)

```powershell
$env:TCPT_PUBLIC_READ_ONLY = "false"
$env:TCPT_TOKEN = "<48+ random characters>"
python app.py --check
python app.py
```

Change the threshold from a trusted host with `scripts/update_threshold.py`.

### Live capture host (owned hardware only)

```powershell
$env:TCPT_ENABLE_CAPTURE = "true"
python app.py --check            # confirms capture + readiness together
```

Capture privileges must be reviewed first (CAP_NET_RAW on Linux, NPCAP on
Windows). Never enable capture on a host you do not own.

## 4. Verification performed

- `python -m pytest tests` → **103 passed** (was 58 before Phase 4; adds 37 tests
  in `tests/test_hardening.py` and `tests/test_app_deployment.py`, plus 8 in
  `tests/test_cli_deploy.py`).
- `python app.py --check --host 127.0.0.1` → exit `0`, report `READY`.
- `python app.py --check --host 0.0.0.0` → exit `1`, blocker `transport.insecure`.
- `python -m tcptracker.cli deploy [--json] [--emit-env PATH]` → ready `0` /
  not-ready `1`, JSON report parses, template written.
- Live boot **without** `DATABASE_URL`: `GET /api/health` → `200`
  `{"status":"ok","mode":"read-only","db_ready":false,"capture_enabled":false}`;
  `GET /api/alerts/history` → `200 []`. No sniffer started.
- Frontend: `npm run build` succeeds; the Vite dev server transforms every source
  module (`App.jsx`, components, `useAlertFeed.js`) with HTTP 200. Reconnect
  backoff verified: 1s → 2s → 4s → 8s → 16s, capped ~30s.

## 5. What is still NOT done (owner decisions required)

The readiness gate makes the *software* safe to start. It does **not** authorise
public exposure. Before any internet-facing deployment, the owner must still:

1. Provide/approve a deployment host and confirm provider terms.
2. Terminate TLS at a reverse proxy (set `TCPT_TLS_TERMINATED=true` only after
   HTTPS, HSTS, and rate limits are verified).
3. Configure firewall rules and a proxy-level connection/rate limit (the
   in-process limits reset on restart and are not a substitute).
4. Decide and document data retention; set `TCPT_RETENTION_REVIEWED=true`.
5. Set `ALLOWED_ORIGIN` to the dashboard's exact origin.
6. Optionally set `TCPT_IP_HASH_KEY` for stable pseudonyms.

No public service was started, deployed, or exposed as part of Phase 4.

## 6. Resume-ready summary

> Hardened a real-time NIDS for public deployment: made privileged packet
> capture opt-in and the database optional (graceful read-only degradation),
> added a dependency-free deployment-readiness gate with 37 tests, and defaulted
> the server to loopback so a misconfigured host fails closed instead of
> exposing itself.
