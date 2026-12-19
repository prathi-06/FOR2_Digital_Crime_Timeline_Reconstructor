# FROZEN SHARED CONTRACT — CHRONOTRUST v1

This contract is frozen for ChronoTrust v1. Do not modify without explicit approval.

## TECH STACK
Python 3.11+, pandas, numpy, PyYAML, networkx, SQLite, datetime, zoneinfo, tzdata, hashlib, Streamlit, Plotly, pytest.

## OWNERSHIP BOUNDARIES
Core backend & forensic reasoning owns ONLY:
- `CONTRACT.md` and `schema.sql` (created once, then frozen)
- `gen/`
- `ingest/`
- `trust/`
- `data/`
- `tests/core/`
- `run_pipeline.py`
- `requirements-core.txt`

Frontend, evaluation, export, fixtures, UI tests, README, and combined requirements (owned by Astra; do NOT create or modify):
- `app.py`
- `eval/`
- `export/`
- `fixtures/`
- `tests/ui/`
- `README.md`
- `requirements.txt`

## GENERAL RULES
- Synthetic data only.
- No AI/LLM in the forensic decision path.
- Never invent evidence, timestamps or evaluation results.
- Preserve original evidence and record references.
- No numeric confidence scores.
- Association edges never imply temporal order or causation.
- Avoid silently guessing ambiguous date formats or time zones.
- Never interpret contradictions as proof of deliberate tampering.
- Do not implement PELT or complex automatic change-point detection in P0.
- All database UTC timestamps use ISO 8601 strings with `+00:00`.
- Intervals are half-open: `[earliest_utc, latest_utc)`.
- All identifiers are strings and globally unique.
- No cross-case ordering or association edges.

## SQLITE OUTPUT
`data/chronotrust.db` (schema defined in `schema.sql`).

### Tables
- `sources(source_id, case_id, file_name, sha256, tz, granularity_s, sequence_trusted, clock_state)`
- `events(event_id, source_id, file_name, line_no, raw_text, raw_timestamp, sequence_value, local_time_naive, normalized_utc, earliest_utc, latest_utc, best_utc, time_basis, segment_id, clock_status, message, entities_json)`
- `event_intervals(event_id, candidate_id, stage, earliest_utc, latest_utc, segment_id)`
- `anchors(anchor_id, event_id, local_time_naive, trusted_utc, skew_s, validated, field_used)`
- `clock_segments(segment_id, source_id, start_seq, end_seq, offset_s, method, boundary_uncertain, evidence_text)`
- `flags(flag_id, flag_type, explanation, event_ids_json)`
- `edges(src_event, dst_event, edge_type, reason)`
- `run_metrics(run_id, event_count, elapsed_s)`

## ENUMS AND SEMANTICS

### `sources.clock_state`
- `segmented`
- `unknown_clock_state`
- `single_offset`
- `reference_clock`

### `events.time_basis`
- `explicit`
- `corrected`
- `bounded`
- `unknown`

### `events.clock_status`
- `anchor_verified`
- `corroborated`
- `single_source`
- `conflicting`
- `unknown_clock_period`

### `event_intervals.stage`
- `normalized` (before clock correction)
- `final` (after temporal reasoning and correction)

### `clock_segments.method`
- `time_change_event`
- `anchor_change`
- `seq_ts_disagreement`
- `reference_clock`
- `global_offset`

### `flags.flag_type`
- `time_change_event`
- `sequence_inversion`
- `order_cycle`
- `impossible_order`
- `timezone_mismatch`

### `edges.edge_type`
- `order`
- `association`

### Column Types & JSON Shapes
- Boolean `INTEGER` columns (`sequence_trusted`, `validated`, `boundary_uncertain`) contain only `0` or `1`.
- `entities_json` is a JSON object containing available `user`, `ip`, `session`, `host`, and `request_id` fields.
- `event_ids_json` is a JSON array of event IDs supporting a flag.

## IMPORTANT TIMESTAMP SEMANTICS
- `raw_timestamp` retains the original timestamp string.
- `local_time_naive` is the parsed local timestamp without timezone, when parsing is unambiguous.
- `normalized_utc` is the conventional UTC-normalized representative timestamp BEFORE clock correction. It is `NULL` if the conversion is ambiguous or unsupported.
- `earliest_utc` and `latest_utc` summarize the envelope of defensible FINAL candidate intervals. They are `NULL` when no defensible absolute bounds are available.
- `event_intervals` is authoritative for multiple candidates.
- Never treat the envelope of disjoint intervals as if every intermediate time were possible.
- `best_utc` is only a representative estimate, not ground truth. Leave it `NULL` when a single defensible estimate cannot be chosen.
- An unverified clock can have normalized data but no defensible final absolute interval.
- `anchor_verified` applies to a validated anchor event, not automatically to every event in the same segment.
- Clock corrections use `trusted_utc` minus timezone-normalized local timestamp, not raw naive timestamp subtraction.

## GROUND TRUTH FILE: `data/ground_truth.json`
```json
{
  "events": [
    {
      "event_id": "...",
      "true_utc": "...",
      "true_rank": 1
    }
  ],
  "planted_flags": [
    {
      "flag_type": "...",
      "event_ids": ["..."]
    }
  ],
  "segments": [
    {
      "source_id": "...",
      "start_seq": 1,
      "end_seq": 20,
      "true_offset_s": 120
    }
  ],
  "clean_case_event_ids": ["..."]
}
```
Ground truth is exclusively for evaluation. The reconstruction engine must never read `data/ground_truth.json`.

## EVALUATION METHODS & METRICS (FOR EVALUATION MODULE)
Methods: `naive_raw_sort`, `utc_flat_sort`, `global_skew`, `chronotrust`.
Metrics: `skew_error_s`, `pairwise_order_accuracy`, `ordering_precision`, `ordering_coverage`, `anomaly_precision`, `anomaly_recall`, `clean_case_false_flags`, `events_per_second`.

Rules:
- Compare event pairs only within the same case.
- Exclude true simultaneous/tied pairs where direction is undefined.
- `pairwise_order_accuracy = correct ordered pairs / eligible pairs`.
- `ordering_precision = correct asserted pairs / asserted pairs`.
- `ordering_coverage = asserted pairs / eligible pairs`.
- Never count abstention as a correct asserted order.
- A global-skew baseline uses one median offset PER SOURCE, calculated from validated anchors only.
- For ChronoTrust, do NOT sort by `best_utc` to infer certainty. Use defensible candidate intervals and supported order edges.
- Abstain on affected contradictory relationships.
- Match anomaly flags by type and affected event IDs, using consistent, documented matching.
- Measure actual processing time; never fabricate throughput.

## TIMESKETCH EXPORT
Columns: `message`, `datetime`, `timestamp_desc`, `earliest_utc`, `latest_utc`, `clock_status`, `time_basis`, `source_id`, `event_id`.
- `datetime` uses a defensible `best_utc`.
- Exported `time_basis` is `"estimated"` where a representative estimate is used. Preserve clock and interval metadata.
- Omit events with no defensible representative absolute time.
