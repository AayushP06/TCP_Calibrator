# Public read-only mode

The API now defaults to a read-only dashboard. It does not accept threshold changes unless public mode is explicitly disabled and a control token is configured. Public health and alert endpoints do not reveal the active threshold or full source IP addresses.

## Environment settings

| Variable | Default | Purpose |
|---|---:|---|
| `TCPT_PUBLIC_READ_ONLY` | `true` | Keep the public dashboard read-only. |
| `TCPT_TOKEN` | empty | Required for any `UPDATE_THRESHOLD` WebSocket message when control mode is enabled. Keep it secret. |
| `TCPT_IP_HASH_KEY` | empty | Optional secret HMAC key for stable source pseudonyms. Without it, public responses reveal only IPv4 `/24` or IPv6 `/64` prefixes. |
| `TCPT_WS_MAX_CLIENTS` | `100` | Maximum concurrent WebSocket clients. |
| `TCPT_WS_CONNECTIONS_PER_MINUTE` | `10` | Per-peer connection attempt limit. |
| `TCPT_WS_MESSAGES_PER_MINUTE` | `30` | Per-peer inbound message limit. |
| `TCPT_WS_ALERTS_PER_MINUTE` | `120` | Maximum alert events sent to each connected client per minute. Excess events are not pushed over the socket; the REST history endpoint can be refreshed. |

To enable authenticated controls for a private operator dashboard, set `TCPT_PUBLIC_READ_ONLY=false` and configure a high-entropy `TCPT_TOKEN` in the server environment. Each control JSON message must include the token. Do not put the token in frontend source, query strings, or public browser storage. Restart the API after changing these settings.

The included React dashboard is intentionally read-only and no longer sends threshold-control messages. For an authenticated operator change, use `scripts/update_threshold.py` from a trusted host with `TCPT_TOKEN` set in that operator process environment. The utility requires `wss://` for remote connections and waits for the API confirmation.

Example syntax only:

```powershell
# Configure TCPT_TOKEN through a secure operator environment manager first.
python scripts/update_threshold.py wss://sensor.example/ws 0.90
```

## Privacy behavior

- Alert IPs remain available to the local database worker for internal investigation. REST history and WebSocket alerts are always masked or HMAC-pseudonymized at response time, including when operator controls are enabled.
- The public health endpoint omits the threshold.
- WebSocket peers are limited on connection attempts, incoming messages, concurrent connections, and outbound alert fan-out.
- These in-process limits reset when the process restarts and do not replace a reverse-proxy limit. Deploy behind TLS and a proxy that also limits connections and request rates.

## Limits and deployment status

This protects the existing legacy FastAPI surface. Phase 4 (`docs/PHASE4_DEPLOYMENT.md`) removed the two earlier blockers: the app no longer starts a privileged packet sniffer by default (`TCPT_ENABLE_CAPTURE=true` or `--capture` is required) and no longer requires a database at startup (it degrades to read-only when `DATABASE_URL` is absent). A static readiness gate (`python app.py --check`) fails closed on unsafe configuration and the default bind host is loopback.

Exposing the service publicly is still a deliberate owner decision. Do not expose it until deployment privileges, database access, retention, TLS, firewall rules, and provider terms have been reviewed. No public service was started or deployed as part of this change.
