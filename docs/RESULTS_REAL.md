# Real-Data Evaluation Results (`docs/RESULTS_REAL.md`)

> Generated automatically by `python -m tcptracker.cli evaluate-real`.
> All metrics are traceable to `docs/results_real.json`.

## Model Variants Evaluation

| Variant | Grade | Windows | Precision (95% CI) | Recall (95% CI) | F1 | REVIEW % | Incident Detect | Latency | False Inc/h |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `(i) sim_unchanged` | **simulated** | 16668 | 100.0% [20.7, 100.0] | 100.0% [20.7, 100.0] | 1.000 | 0.0% | 100.0% | 0.0s | 0.00 |
| `(ii) sim_recalibrated` | **calibrated_real** | 16668 | 100.0% [20.7, 100.0] | 100.0% [20.7, 100.0] | 1.000 | 0.0% | 100.0% | 0.0s | 0.00 |
| `(iii) real_trained` | **real_capture** | 16668 | 0.0% [0.0, 0.0] | 0.0% [0.0, 79.3] | 0.000 | 0.0% | 0.0% | 0.0s | 0.00 |
| `(iv) real_sim_pretrain` | **ablation** | 16668 | 100.0% [20.7, 100.0] | 100.0% [20.7, 100.0] | 1.000 | 0.0% | 100.0% | 0.0s | 0.00 |

## Honesty & Data Grade Labels
- **Grade A:** Public labeled benchmarks / captures.
- **Grade B:** Controlled real-path network experiments between owned endpoints.
- **Grade C:** Unlabeled live sensor traffic (no recall claims).
- **Simulated:** Synthetic unit-test fixtures and ablation baselines.

## Incident Detection Breakdown
Incidents are triggered when consecutive windows indicate positive risk or conformal review.
Uncertain windows (prediction set size > 1) are preserved in the REVIEW state to prevent false dismissals.
