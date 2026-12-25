# Capture label file schema

`data/labels.csv` is the event ledger written by the capture/generator harness. It contains metadata only; it must not contain packet payloads, credentials, or third-party personal data. Times are RFC 3339 UTC timestamps with an explicit `Z` suffix. Store the file under ignored `data/` and do not commit it with captures.

## Columns

| Column | Required | Meaning |
|---|---|---|
| `capture_id` | yes | Stable unique run identifier, shared by the pcap, generator log, and manifest. |
| `grade` | yes | `A`, `B`, `C`, or `simulated`. Never infer grade from filename. |
| `capture_file` | yes | Relative path under `data/` to the packet capture; no absolute paths. |
| `capture_point` | yes | E.g. `victim_host`, `attacker_host`, `backbone_samplepoint_F`, or `loopback_fixture`. |
| `target_id` | yes | Stable pseudonymous target identifier. For Grade B, map to a controlled host in a private local manifest, not this public ledger. |
| `event_type` | yes | `benign`, `syn_flood`, `low_rate_syn`, `retry_storm`, `scan`, or `unknown`. Keep event taxonomy explicit. |
| `label_source` | yes | `generator_log`, `dataset_metadata`, `manual_review`, `unlabeled`, or `fixture`. |
| `start_utc` | yes | Event interval start in UTC, inclusive. For benign capture use the captured interval start. |
| `end_utc` | yes | Event interval end in UTC, exclusive; must be later than start. |
| `generator` | no | Tool and version (e.g. tool name; no command secrets). Leave blank for public datasets if unknown. |
| `generator_id` | no | Tool family identifier used for leave-one-tool-out grouping. |
| `rate_pps` | no | Configured packet rate for a controlled generator; blank if not applicable. This is configuration, not measured throughput. |
| `victim_id` | no | Pseudonymous victim/target ID when ground truth identifies one. Blank for backbone or unlabelled traffic. |
| `notes` | no | Short capture notes; do not place raw addresses, secrets, or payload-derived content here. |

## Example

```csv
capture_id,grade,capture_file,capture_point,target_id,event_type,label_source,start_utc,end_utc,generator,generator_id,rate_pps,victim_id,notes
example-run-001,B,data/example-run-001.pcap,victim_host,target-01,syn_flood,generator_log,2026-11-18T12:00:00Z,2026-11-18T12:02:00Z,tool-name 1.0,tool-family,200,target-01,example schema only; not observed data
```

For window labels, a window is positive only when its interval overlaps a labeled attack interval and its target matches `victim_id`. Do not label an entire capture positive merely because an attack occurred somewhere inside it. Unlabeled (`C`) traffic remains unlabeled and is excluded from recall calculations.
