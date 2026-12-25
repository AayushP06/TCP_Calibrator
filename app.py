import asyncio
import argparse
import json
import os
import queue
import threading
import time
from contextlib import asynccontextmanager
from typing import Dict, Optional

import pandas as pd
import psycopg2
import psycopg2.pool
import xgboost as xgb
from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from scapy.all import sniff, IP, TCP

import config
import api_security
from tcptracker.hardening import assess_deployment, format_report

# ==========================================
# ⚙️  CONFIGURATION
# ==========================================
load_dotenv()

# Detection threshold lives in the shared `config` module so both entry points
# agree. This is the *initial* value; the WebSocket UPDATE_THRESHOLD message can
# can change it at runtime only when public read-only mode is disabled and the
# client presents TCPT_TOKEN.
STRICT_THRESHOLD: float = config.STRICT_THRESHOLD
ALERT_DEDUP_SECONDS: int = 10        # Suppress repeated alerts from the same attacker IP

ALLOWED_ORIGIN: str = os.getenv("ALLOWED_ORIGIN", "*")

# Privileged packet capture is OFF unless explicitly requested, so a public
# deployment never sniffs traffic by accident. Enable with TCPT_ENABLE_CAPTURE=true
# (or the --capture CLI flag). Readiness is validated at startup.
CAPTURE_ENABLED: bool = os.getenv("TCPT_ENABLE_CAPTURE", "").strip().lower() in {
    "1", "true", "yes", "on",
}

# ==========================================
# 🧠  IN-MEMORY STATE
# ==========================================
active_flows: dict    = {}            # Live TCP flow tracking
connected_clients: set = set()        # Active WebSocket dashboard connections
_ws_pending_connections = 0
async_loop: Optional[asyncio.AbstractEventLoop] = None
alert_queue: Optional[asyncio.Queue] = None

# Deduplication cache: attacker_ip -> last alert timestamp
_last_alert_time: Dict[str, float] = {}

# Thread-safe queue: sniffer thread enqueues, DB worker thread dequeues
_db_write_queue: queue.Queue = queue.Queue()

# Connection attempts and inbound control messages are limited per peer IP.
_ws_connection_limiter = api_security.SlidingWindowLimiter(
    api_security.WS_CONNECTIONS_PER_MINUTE
)
_ws_message_limiter = api_security.SlidingWindowLimiter(
    api_security.WS_MESSAGES_PER_MINUTE
)
_ws_alert_limiter = api_security.SlidingWindowLimiter(
    api_security.WS_ALERTS_PER_MINUTE
)

# ==========================================
# 🤖  ML MODEL LOAD
# ==========================================
print("🧠 Loading High-Precision XGBoost Classifier...")
model = xgb.XGBClassifier()
model.load_model("tcp_tracker_high_precision.json")
print("✅ Model loaded successfully.")


# ==========================================
# 🗄️  POSTGRESQL / SUPABASE  DATABASE LAYER
# ==========================================
def _get_pg_dsn() -> str:
    """
    Build the PostgreSQL DSN from the DATABASE_URL environment variable.
    Just paste the connection string Supabase gives you into your .env file:
        DATABASE_URL=postgresql://postgres:[password]@db.xxxx.supabase.co:5432/postgres
    """
    url = os.getenv("DATABASE_URL")
    if not url:
        raise RuntimeError(
            "DATABASE_URL is not set. "
            "Copy your Supabase connection string into the .env file."
        )
    # Force SSL — required by Supabase, good practice everywhere
    if "sslmode" in url:
        return url   # Already has sslmode, don't add twice
    separator = "&" if "?" in url else "?"
    return f"{url}{separator}sslmode=require"


_pg_pool: Optional[psycopg2.pool.ThreadedConnectionPool] = None


def init_db() -> bool:
    """Create the connection pool and ensure the alerts table exists.

    Returns ``True`` when the database is ready. When ``DATABASE_URL`` is unset
    the API degrades to read-only in-memory operation instead of failing to
    start: alert history simply stays empty and writes are skipped. This keeps
    the public sensor deployable without a database, per the Phase 4 hardening
    goals in ``docs/PUBLIC_MODE.md``.
    """
    global _pg_pool
    try:
        dsn = _get_pg_dsn()
    except RuntimeError as exc:
        print(f"⚠️  {exc}")
        print("   Continuing in read-only mode: alert history will be empty and "
              "no alerts will be persisted.")
        return False

    try:
        _pg_pool = psycopg2.pool.ThreadedConnectionPool(minconn=1, maxconn=5, dsn=dsn)

        conn = _pg_pool.getconn()
        try:
            with conn.cursor() as c:
                c.execute("""
                    CREATE TABLE IF NOT EXISTS alerts (
                        id              SERIAL PRIMARY KEY,
                        timestamp       TEXT    NOT NULL,
                        attacker_ip     TEXT    NOT NULL,
                        target_port     INTEGER NOT NULL,
                        confidence      REAL    NOT NULL,
                        packets_per_sec REAL    NOT NULL,
                        status          TEXT    NOT NULL
                    )
                """)
            conn.commit()
            print("🗄️  Supabase PostgreSQL — alerts table ready.")
            return True
        except Exception as e:
            conn.rollback()
            raise RuntimeError(f"Failed to initialize database: {e}") from e
        finally:
            _pg_pool.putconn(conn)
    except Exception as exc:
        # A misconfigured or unreachable database must not prevent a read-only
        # public sensor from serving health/telemetry. Log and continue.
        print(f"⚠️  Database unavailable ({exc}).")
        print("   Continuing in read-only mode: alert history will be empty and "
              "no alerts will be persisted.")
        if _pg_pool is not None:
            try:
                _pg_pool.closeall()
            except Exception:
                pass
            _pg_pool = None
        return False


def _db_worker() -> None:
    """
    Dedicated background thread that drains _db_write_queue and writes to
    PostgreSQL. Serialising all writes here means the sniffer thread never
    blocks on I/O, and SQLite's single-writer limitation is no longer a concern.
    """
    while True:
        alert = _db_write_queue.get()   # Blocks until work arrives

        if alert is None:               # Shutdown sentinel — exit cleanly
            _db_write_queue.task_done()
            break

        if _pg_pool is None:
            # Pool not ready yet — requeue and wait briefly
            _db_write_queue.task_done()
            continue

        conn = _pg_pool.getconn()
        try:
            with conn.cursor() as c:
                c.execute(
                    """INSERT INTO alerts
                       (timestamp, attacker_ip, target_port, confidence, packets_per_sec, status)
                       VALUES (%s, %s, %s, %s, %s, %s)""",
                    (
                        alert["timestamp"],
                        alert["attacker_ip"],
                        alert["target_port"],
                        alert["confidence"],
                        alert["packets_per_sec"],
                        alert["status"],
                    ),
                )
            conn.commit()
        except Exception as e:
            print(f"⚠️  DB write error: {e}")
            conn.rollback()
        finally:
            _pg_pool.putconn(conn)      # Always return connection to pool
            _db_write_queue.task_done()  # Fixed: was missing when pool was None


def save_alert(alert: dict) -> None:
    """
    Queue an alert for async DB persistence.
    Non-blocking — the sniffer thread never waits for the database.
    """
    _db_write_queue.put_nowait(alert)


# ==========================================
# 🚀  SERVER LIFECYCLE
# ==========================================
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Boot sequence: DB → threads → async tasks. Shutdown in reverse."""
    global async_loop, alert_queue

    async_loop  = asyncio.get_event_loop()
    alert_queue = asyncio.Queue()

    # 1. Connect to Supabase (optional — degrades to read-only when absent)
    db_ready = init_db()

    # 2. Start dedicated DB-writer thread (only useful when the DB is present)
    db_thread = None
    if db_ready:
        db_thread = threading.Thread(target=_db_worker, daemon=True, name="db-writer")
        db_thread.start()

    # 3. Start packet sniffer thread ONLY when capture is explicitly enabled.
    #    This keeps the public sensor non-privileged by default.
    sniffer_thread = None
    if CAPTURE_ENABLED:
        sniffer_thread = threading.Thread(
            target=packet_sniffer_loop, args=(async_loop,), daemon=True, name="sniffer"
        )
        sniffer_thread.start()
        print("📡 Live capture ENABLED (TCPT_ENABLE_CAPTURE is set).")
    else:
        print("🔒 Live capture disabled. Serving read-only telemetry; "
              "set TCPT_ENABLE_CAPTURE=true to sniff on a host you own.")

    # 4. Start async background tasks
    broadcast_task = asyncio.create_task(broadcast_alert_manager())
    gc_task        = asyncio.create_task(flow_garbage_collector())

    yield  # ← Server is live

    # Graceful shutdown
    broadcast_task.cancel()
    gc_task.cancel()
    if db_thread is not None:
        _db_write_queue.put(None)   # Signal DB worker to exit


# ==========================================
# 🌐  FASTAPI APP  (must be defined BEFORE any @app decorators)
# ==========================================
app = FastAPI(title="TCPTracker Real-Time NIDS API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[ALLOWED_ORIGIN],
    allow_credentials=ALLOWED_ORIGIN != "*",
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# ==========================================
# 📋  REST API ROUTES
# ==========================================
@app.get("/api/alerts/history")
def get_alert_history():
    """
    Fetch the 100 most recent BLOCKED alerts from Supabase.
    Called by the React dashboard on load to restore history after a restart.
    """
    if _pg_pool is None:
        return []
    conn = _pg_pool.getconn()
    try:
        with conn.cursor() as c:
            c.execute(
                """SELECT timestamp, attacker_ip, target_port, confidence,
                          packets_per_sec, status
                   FROM alerts ORDER BY id DESC LIMIT 100"""
            )
            rows = c.fetchall()
    except Exception as e:
        print(f"⚠️  History query error: {e}")
        return []
    finally:
        _pg_pool.putconn(conn)   # Always return — even if execute raised

    alerts = [
        {
            "timestamp":       r[0],
            "attacker_ip":     r[1],
            "target_port":     r[2],
            "confidence":      r[3],
            "packets_per_sec": r[4],
            "status":          r[5],
        }
        for r in rows
    ]
    return [api_security.public_alert(alert) for alert in alerts]


@app.get("/api/health")
def health_check():
    """Health endpoint; public mode intentionally hides the active threshold."""
    response = {
        "status":    "ok",
        "mode": "read-only" if api_security.READ_ONLY_MODE else "control-enabled",
        "db_ready":  _pg_pool is not None,
        "capture_enabled": CAPTURE_ENABLED,
    }
    if api_security.CONTROL_MODE_ENABLED:
        response["threshold"] = STRICT_THRESHOLD
    return response

# ==========================================
# 🧹  RAM GARBAGE COLLECTOR
# ==========================================
async def flow_garbage_collector() -> None:
    """
    Periodically removes stale TCP flows and old dedup cache entries
    to prevent unbounded memory growth.
    """
    while True:
        await asyncio.sleep(60)
        current_time = time.time()

        # Remove flows older than 5 minutes
        stale_flows = [
            conn_id
            for conn_id, flow in list(active_flows.items())
            if current_time - flow["start_time"] > 300
        ]
        for conn_id in stale_flows:
            del active_flows[conn_id]

        # Remove dedup entries older than 10x the dedup window
        stale_ips = [
            ip for ip, t in list(_last_alert_time.items())
            if current_time - t > ALERT_DEDUP_SECONDS * 10
        ]
        for ip in stale_ips:
            del _last_alert_time[ip]

        if stale_flows:
            print(f"\n🧹 GC: Cleaned {len(stale_flows)} stale flows from RAM.")


# ==========================================
# 📡  CORE PACKET SNIFFER
# ==========================================
def packet_sniffer_loop(loop: asyncio.AbstractEventLoop) -> None:  # noqa: C901
    """Runs in a dedicated background thread to sniff TCP traffic continuously."""

    def process_packet(packet) -> None:
        # Only process TCP/IP packets
        if not (packet.haslayer(IP) and packet.haslayer(TCP)):
            return

        # Guard: alert_queue must be ready before we process anything
        if alert_queue is None:
            return

        src_ip   = packet[IP].src
        dst_ip   = packet[IP].dst   # noqa: F841
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        flags    = int(packet[TCP].flags)

        # Bidirectional flow ID — same key regardless of packet direction
        connection_id = tuple(sorted([f"{src_ip}:{src_port}", f"{dst_ip}:{dst_port}"]))
        current_time  = time.time()

        # Initialise new flow state
        if connection_id not in active_flows:
            active_flows[connection_id] = {
                "start_time":  current_time,
                "fwd_packets": 0,
                "bwd_packets": 0,
                "ack_count":   0,
                "psh_count":   0,
                "initiator":   src_ip,
            }

        flow = active_flows[connection_id]

        # Track direction
        if src_ip == flow["initiator"]:
            flow["fwd_packets"] += 1
        else:
            flow["bwd_packets"] += 1

        # Bitwise TCP flag checks: ACK=0x10, PSH=0x08
        if flags & 0x10:
            flow["ack_count"] += 1
        if flags & 0x08:
            flow["psh_count"] += 1

        duration      = max(current_time - flow["start_time"], 0.0001)
        total_packets = flow["fwd_packets"] + flow["bwd_packets"]

        # Assemble exactly the 7 features the model was trained on
        live_features = pd.DataFrame([{
            "Destination Port": dst_port,
            "Flow Duration":    duration,
            "ACK Flag Count":   flow["ack_count"],
            "PSH Flag Count":   flow["psh_count"],
            "Fwd Packets/s":    flow["fwd_packets"] / duration,
            "Bwd Packets/s":    flow["bwd_packets"] / duration,
            "Flow Packets/s":   total_packets       / duration,
        }])

        risk_score = float(model.predict_proba(live_features)[0][1])

        if risk_score >= STRICT_THRESHOLD:            # Deduplication: skip if this IP was already alerted recently
            last_seen = _last_alert_time.get(src_ip, 0)
            if current_time - last_seen < ALERT_DEDUP_SECONDS:
                return
            _last_alert_time[src_ip] = current_time

            alert_payload = {
                "timestamp":       time.strftime("%Y-%m-%d %H:%M:%S"),
                "attacker_ip":     src_ip,
                "target_port":     dst_port,
                "confidence":      round(risk_score * 100, 2),
                "packets_per_sec": round(total_packets / duration, 2),
                "status":          "BLOCKED",
            }

            save_alert(alert_payload)                                        # → DB queue
            loop.call_soon_threadsafe(alert_queue.put_nowait, alert_payload) # → WebSocket

    print("📡 Sniffer bound and listening for TCP packets on ALL interfaces...")
    try:
        sniff(filter="tcp", prn=process_packet, store=False)
    except Exception as e:
        print(f"\n❌ CRITICAL SNIFFER ERROR: {e}")
        print("⚠️  On Linux/EC2 run as root. On Windows install Npcap: https://npcap.com/")


# ==========================================
# 📡  WEBSOCKET — Real-time broadcast
# ==========================================
async def broadcast_alert_manager() -> None:
    """Drains the alert queue and pushes each BLOCKED alert to all connected dashboards."""
    while True:
        alert = await alert_queue.get()
        if connected_clients:
            disconnected = set()
            for websocket in connected_clients:
                try:
                    # Bound per-connection fan-out when the detector is under
                    # sustained alert pressure. The REST history remains available.
                    if not _ws_alert_limiter.allow(str(id(websocket))):
                        continue
                    await websocket.send_json(api_security.public_alert(alert))
                except Exception:
                    disconnected.add(websocket)
            connected_clients.difference_update(disconnected)
        alert_queue.task_done()


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    """Manages real-time connections from the React dashboard."""
    global STRICT_THRESHOLD
    global _ws_pending_connections
    peer = websocket.client.host if websocket.client else "unknown"
    if len(connected_clients) + _ws_pending_connections >= api_security.MAX_WS_CLIENTS:
        await websocket.close(code=1013, reason="connection limit reached")
        return
    if not _ws_connection_limiter.allow(peer):
        await websocket.close(code=1013, reason="connection rate limit reached")
        return
    _ws_pending_connections += 1
    try:
        await websocket.accept()
    except Exception:
        _ws_pending_connections -= 1
        return
    _ws_pending_connections -= 1
    connected_clients.add(websocket)

    try:
        print(f"🔌 UI Client Connected. Active Monitors: {len(connected_clients)}")
        while True:
            data    = await websocket.receive_text()
            if not _ws_message_limiter.allow(peer):
                await websocket.close(code=1008, reason="message rate limit reached")
                break
            try:
                payload = json.loads(data)
            except (json.JSONDecodeError, TypeError):
                continue

            if not isinstance(payload, dict):
                continue

            if payload.get("type") == "UPDATE_THRESHOLD":
                if api_security.READ_ONLY_MODE:
                    await websocket.close(code=1008, reason="public dashboard is read-only")
                    break
                if not api_security.valid_control_token(payload.get("token")):
                    await websocket.close(code=1008, reason="valid control token required")
                    break
                try:
                    new_val = config.validate_threshold(str(payload.get("value", STRICT_THRESHOLD)))
                except argparse.ArgumentTypeError:
                    await websocket.close(code=1008, reason="invalid threshold")
                    break
                STRICT_THRESHOLD = config.set_threshold(new_val)
                print(f"[*] Threshold adjusted to {STRICT_THRESHOLD:.2f}")
                await websocket.send_json({
                    "type": "THRESHOLD_UPDATED",
                    "value": round(STRICT_THRESHOLD, 2),
                })

    except WebSocketDisconnect:
        pass
    finally:
        # Use discard() — broadcast_alert_manager may have already removed this ws
        connected_clients.discard(websocket)
        print(f"❌ UI Client Disconnected. Active Monitors: {len(connected_clients)}")


# ==========================================
# 🖥️  CLI ENTRYPOINT
# ==========================================
def build_arg_parser() -> argparse.ArgumentParser:
    """CLI parser for the server (shared --threshold flag + uvicorn options)."""
    parser = argparse.ArgumentParser(description="TCPTracker Real-Time NIDS API")
    config.add_threshold_argument(parser)
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1, loopback only)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument("--reload", action="store_true", help="Enable uvicorn auto-reload")
    parser.add_argument(
        "--capture",
        action="store_true",
        help="Enable privileged live packet capture. Sniffing is OFF by default so a "
             "public deployment never captures traffic unless explicitly requested.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run deployment-readiness checks, print the report, and exit without "
             "starting the server. Never binds a port or captures packets.",
    )
    return parser


def main(argv=None) -> None:
    global CAPTURE_ENABLED

    args = build_arg_parser().parse_args(argv)

    # Apply the CLI threshold to the shared config and the module global so both
    # the detection hot path and /api/health report the same starting value.
    global STRICT_THRESHOLD
    STRICT_THRESHOLD = config.set_threshold(args.threshold)

    # The CLI flag complements the environment variable; either one opts in.
    # Export it so uvicorn's worker process (which re-imports "app:app", and
    # re-imports again under --reload) observes the same setting.
    if args.capture and not CAPTURE_ENABLED:
        os.environ["TCPT_ENABLE_CAPTURE"] = "true"
    CAPTURE_ENABLED = bool(CAPTURE_ENABLED or args.capture)

    # Static readiness assessment against the resolved configuration.
    env = dict(os.environ)
    env["TCPT_ENABLE_CAPTURE"] = "true" if CAPTURE_ENABLED else "false"
    report = assess_deployment(env, bind_host=args.host)

    if args.check:
        format_report(report)
        raise SystemExit(0 if report.ok else 1)

    if not report.ok:
        print("❌ Deployment readiness check failed. Refusing to start.")
        format_report(report)
        print("   Re-run with --check for details, or fix the blockers above.")
        raise SystemExit(2)

    print(f"🛡️  Starting TCPTracker NIDS. Detection threshold: {STRICT_THRESHOLD:.2f}")
    if report.warnings:
        print(f"⚠️  {len(report.warnings)} deployment warning(s); run with --check for details.")

    import uvicorn

    uvicorn.run(
        "app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )


if __name__ == "__main__":
    main()
