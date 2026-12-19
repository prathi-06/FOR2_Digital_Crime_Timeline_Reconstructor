# ChronoTrust Core Changelog

## V2 (`ChronoTrust_Core_V2`) — Post-Audit & Astra Integration Fixes
*Frozen `schema.sql` and `CONTRACT.md` remain 100% unchanged and backward-compatible.*

### Modified Core Files (relative to V1)
- [ingest/profiles.py](ingest/profiles.py)
  - Removed hardcoded `VALID_SOURCE_TYPES` allow-list; now accepts any non-empty `source_type` string while retaining format, rounding, granularity, and timezone validation.
- [ingest/parser.py](ingest/parser.py)
  - Rewrote CSV ingestion using `csv.reader` with `reader.line_num` tracking to properly support multiline quoted CSV fields while preserving physical start `line_no` and exact multiline `raw_text`.
- [ingest/pipeline.py](ingest/pipeline.py)
  - Fixed `reference_clock` handling when multiple candidate intervals exist (e.g., DST fall-back or ambiguous date format): `events.time_basis` is set to `'explicit'`, `earliest_utc`/`latest_utc` summarize the candidate envelope, and `best_utc` remains `NULL`, keeping `events` consistent with `event_intervals(stage='final')`.
- [trust/anchors.py](trust/anchors.py)
  - Added anchor timestamp precision inference (`_infer_iso_precision_s` for fractional-second vs integer-second timestamps) and exact per-anchor offset bounds `[skew_min_s, skew_max_s]` combining local interval, reference interval, and declared delay bounds.
  - Added `summarize_anchor_provenance(conn)` helper distinguishing candidate anchors, policy-validated anchors, segment-estimation inliers, rejected outliers, and unassigned validated anchors without modifying `schema.sql`.
- [trust/segments.py](trust/segments.py)
  - Implemented deterministic anchor-interval intersection (`deterministic_intersection`) with empirical residual fallback (`empirical_residual_envelope`), propagating `[offset_min_s, offset_max_s]` into `event_intervals(stage='final')` and `events.earliest_utc`/`latest_utc`.
  - Replaced 2-way `_try_anchor_shift_split` with sequence-aware dynamic programming (`_partition_anchors_dp`) supporting 2, 3, or more unlogged clock segments with boundary-inlier enforcement and outlier penalty.
  - Added strict majority inlier check (`len(inliers) * 2 > len(valid)`) and explicit `N=2` full-disagreement validation (`|s1 - s0| <= max_anchor_iqr_s`).
  - Moved sequence-inversion detection (`_detect_sequence_inversions_corrected`) *after* anchor-based segmentation so backward unlogged clock jumps do not emit false `sequence_inversion` flags, while genuine inversions within segments are still flagged with `best_utc = NULL`.
  - Explicit handling for records missing `sequence_value` in `sequence_trusted=True` sources (`clock_status = 'unknown_clock_period'`, `time_basis = 'unknown'`, final bounds cleared).
  - Structured provenance details (`uncertainty=...`, `inliers=[...]`, `rejected_outliers=[...]`) persisted in `clock_segments.evidence_text`.
- [trust/ordering.py](trust/ordering.py)
  - Upgraded unknown-timestamp bounding from 1-hop neighbors to transitive `nx.ancestors` / `nx.descendants` constraints; removed artificial midpoint `best_utc` on `bounded` events (`best_utc = NULL`).
  - Enforced `best_utc = NULL` on all `conflicting` events (`impossible_order`, `order_cycle`, incompatible bounds).
  - Rebuilt clean `interval_precedence` edges after `order_cycle` detection so `conflicting` events never emit unsupported `interval_precedence` edges, while independently supported `trusted_sequence` edges remain intact.

### Added Files
- [tests/core/test_v2_audit_and_generalizability.py](tests/core/test_v2_audit_and_generalizability.py) — 13 regression, fractional-uncertainty, multi-seed, and generalizability tests.
- [AUDIT_REPORT.md](AUDIT_REPORT.md) — Independent audit findings, V1 vs V2 comparison, and uncertainty model documentation.
- [CHANGELOG.md](CHANGELOG.md) — This changelog.

### Notes for Astra Integration
1. **No schema or contract breaking changes**: All 8 SQLite tables, enums, and JSON columns match `schema.sql` and `CONTRACT.md` exactly.
2. **Bounded events `best_utc` is now `NULL`**: Events with `time_basis = 'bounded'` (e.g., `ev_con_win_008`) no longer receive an artificial midpoint `best_utc`, so Timesketch export will rightly omit them while interval views show their `[earliest_utc, latest_utc)` bounds.
3. **Conflicting events `best_utc` is now `NULL`**: All 9 `conflicting` events have `best_utc = NULL` while retaining `earliest_utc`/`latest_utc` and `event_intervals`.
4. **Anchor Provenance**: Use `trust.anchors.summarize_anchor_provenance(conn)` (or inspect `anchors.validated`, `events.clock_status == 'anchor_verified'`, and `clock_segments.evidence_text` `rejected_outliers=[...]`) to display candidate vs. policy-validated vs. inlier vs. rejected-outlier counts in the UI.
5. **Global-Skew Baseline (`eval/`)**: Retain both the strict anchor-only baseline (~12.85%) and the reference-clock-preserving variant (~65.28%) in `eval/` for transparent comparison.
