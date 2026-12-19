# ChronoTrust Backend Audit & Verification Report (V1 -> V2)

## 1. Executive Summary
An independent code, generalizability, and integration audit was conducted on ChronoTrust Core **V1** (`ChronoTrust_Core.zip`), combining static leakage checks, adversarial isolated datasets (Scenarios A–F), and Astra's integration benchmark findings.

- **Ground-Truth Isolation**: Verified zero references to `ground_truth.json` and zero fixture-specific hardcoding inside `ingest/`, `trust/`, and `run_pipeline.py`.
- **Schema & Contract Integrity**: `CONTRACT.md` and `schema.sql` remain 100% unchanged and compatible across V1 and V2.
- **V2 Improvements**: All identified backend defects (clock correction uncertainty propagation, backward unlogged jumps, 3+ unlogged segments, multi-candidate reference clocks, consecutive missing-timestamp bounding, small-sample `N=2` anchor disagreement, multiline CSV parsing, conflicting event `best_utc` / edge consistency, and anchor provenance distinction) were fixed in `ChronoTrust_Core_V2` with full regression coverage.

---

## 2. V1 vs V2 Comparative Results

### 2.1 Original Benchmark Dataset (`seed=42`, 68 events, 17 sources)
| Metric | V1 (Original) | V2 (Improved) | Notes |
|---|---:|---:|---|
| Pipeline runtime (`elapsed_s`) | ~0.26–0.54s | ~0.21s | Real measured `time.perf_counter()` in `run_metrics` |
| Eligible event pairs (same-case, non-tie) | 599 | 599 | Unchanged |
| Asserted ordered pairs | 447 (74.62%)* | **437 (72.95%)** | V2 DB removes unsupported `interval_precedence` from cycle node `ev_con_proxy_002` |
| Ordering precision | 100.00% (0 wrong) | **100.00% (0 wrong)** | Zero false ordering assertions |
| True-timestamp containment (`with_final=62`) | 54 / 62 (87.1%) | **60 / 62 (96.8%; 100% of non-conflicting)** | `ev_off_win_009..014` now strictly contained; only 2 deliberately falsified conflicting events (`ev_con_mail_001`, `ev_con_app_002`) lie outside their disputed raw intervals |
| Final interval widths (min / median / max) | 1.00s / 1.00s / 61.00s | **1.00s / 1.00s / 66.00s** | Corrected `ev_off_win_009..014` width = 4.00s (no interval bloat) |
| Conflicting events with non-null `best_utc` | 6 | **0** | Disputed timestamps never presented as authoritative `best_utc` |
| `interval_precedence` edges touching conflicting events | 1 (`ev_con_proxy_002 -> ev_con_win_001`) | **0** | Unsupported disputed interval edge removed; `ev_con_app_002 -> ev_con_app_003` (`trusted_sequence`) preserved |
| Planted anomaly detection | 5 / 5 (0 clean false flags) | **5 / 5 (0 clean false flags)** | All 5 flag types exact |
| Anchor provenance (`candidates` / `validated` / `inliers` / `outliers`) | 22 / 20 / 19 / 1 (implicit) | **22 / 20 / 19 / 1 (explicit)** | Rejection reason & residual logged in `clock_segments.evidence_text` |

*\*Note: Astra's V1 benchmark already filtered conflicting pairs during evaluation (`437/599 = 72.95%`); V2 now enforces that abstention inside the persisted SQLite `edges` table itself.*

### 2.2 Independent Adversarial Scenarios (Isolated Working Copy, No Original DB / No Ground Truth)
| Scenario | V1 Result | V2 Result |
|---|---|---|
| **A. Shuffled clean randomized case** (`Asia/Tokyo`, `Australia/Sydney`) | PASS (`0` flags, `0` wrong pairs) | **PASS** (`0` flags, `0` wrong pairs) |
| **B. Multi-TCE + unseen offsets** (`-7321s`, `+511s`, `-120s`) | PASS (3 segments) | **PASS** (3 segments) |
| **C1. Backward unlogged clock jump** (`0s -> +7200s`, no `4616`) | PARTIAL FAIL (emitted false `sequence_inversion`) | **PASS** (2 `anchor_change` segments, `0` false flags) |
| **C2. Three unlogged segments** (`0s`, `-3600s`, `-7200s`) | FAIL (`0` segments, all `conflicting`) | **PASS** (3 `anchor_change` segments, 9/9 `anchor_verified`) |
| **D1. Linear clock drift** (`0` to `-150s`, untrusted seq) | ABSTAINED (`conflicting`) | **ABSTAINED** (`unknown_clock_state` / `conflicting`, as documented) |
| **D2. Two consecutive missing timestamps** (`seq 2, 3`) | FAIL (both stayed `unknown`) | **PASS** (both `bounded` `[08:10:30, 08:12:01)`, `best_utc=NULL`) |
| **E. DST fall-back on `reference_clock`** (`2026-11-01 01:30:00`) | FAIL (`events.time_basis='unknown'` vs 2 `final` intervals) | **PASS** (`time_basis='explicit'`, `best_utc=NULL`, both candidates preserved & ordered) |
| **F. Multiline CSV + `N=2` spread `[0, 28s]`** | FAIL (CSV split; `IQR=14.0 <= 15.0`) | **PASS** (physical `line_no` & quoted newline preserved; `N=2` `28s > 15s` rejected) |

---

## 3. Clock Correction Uncertainty Semantics
In V2 (`trust/anchors.py` and `trust/segments.py`), each anchor `i` yields a defensible offset interval $[\delta_{\min, i}, \delta_{\max, i}]$ derived from:
1. Local normalized interval $[L_{\min, i}, L_{\max, i})$ (`granularity_s` and `rounding`),
2. Reference precision interval $[T_{\text{ref}, \min, i}, T_{\text{ref}, \max, i})$ (inferred from correspondence source granularity or fractional-second ISO precision), and
3. Declared delay bounds $[\text{delay\_min\_s}, \text{delay\_max\_s}]$ from `anchor_policy`.

Two explicitly labeled uncertainty modes are used:
- **`deterministic_intersection`**: When $\max_i \delta_{\min, i} \le \min_i \delta_{\max, i}$ across all segment inliers, the offset bounds $[\delta_{\text{lo}}, \delta_{\text{hi}}]$ are **deterministic bounds** under the declared granularity, precision, and delay assumptions.
- **`empirical_residual_envelope`**: When unmodeled jitter causes an empty intersection ($\delta_{\text{int\_lo}} > \delta_{\text{int\_hi}}$), bounds fall back to $\text{median} \pm \max(\text{inlier\_residual\_max}, \text{median\_anchor\_halfwidth})$, recorded in `clock_segments.evidence_text`.

---

## 4. Known Scope Boundaries & Unresolved Limitations
1. **Piecewise-Constant Clock Model Only**: Continuous linear clock drift (`s_drift`) is intentionally unsupported in V2 and causes anchor disagreement / abstention (`unknown_clock_state` / `conflicting`).
2. **Naive-Timestamp Timezone Mismatch**: If a source writes naive local timestamps (without an explicit `%z` offset) in a timezone different from its declared `source.tz`, ingestion cannot distinguish a timezone configuration error from a device clock offset.
3. **Uncertain Segment Boundary Matching in Evaluation**: `src_con_win` retains `boundary_uncertain = 1` across `seq [1..5]` and `[4..9]` because `seq 4, 5` have no anchors or explicit time-change event. Evaluators should report exact-matched vs uncertain-boundary segments separately rather than forcing artificial exact boundaries.
4. **Global-Skew Baseline Variants (`eval/`)**: As Astra owns `eval/`, baseline definitions remain hers to adjust. Both the strict anchor-only global-skew baseline (where reference clocks without anchors stay uncorrected/unverified, ~12.85%) and the reference-clock-preserving variant (`offset=0` for `reference_clock=True`, ~65.28%) should be retained side-by-side for transparent comparison.
