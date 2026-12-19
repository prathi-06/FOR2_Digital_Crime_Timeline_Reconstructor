# Verified release · 19 December 2026

Separate offset alternatives are retained in storage and exports. The clock chart omits the unsupported midpoint and labels alternatives. Four case 10 snapshots were refreshed. See [the verification record](docs/VERIFIED.md).

## Previous patch: clock jumps without a trusted sequence

- `trust/segments.py`: two or more substantial, incompatible anchor groups in a source with no trusted sequence now keep every candidate correction (union interval, no point estimate) instead of applying one majority offset. See `docs/CLOCK_JUMP_FIX.md`.
- Added `tests/core/test_unsequenced_clock_jumps.py` (6 tests). Rewrote `test_untrusted_sequence_conflicting_anchors_never_segments` for the new policy.

# ChronoTrust Expanded Changelog

## Expanded Edition (Built on ChronoTrust_Final)
*Frozen `schema.sql`, `CONTRACT.md`, and the original 68-event `data/` benchmark are preserved.*

### Phase 1 — Expanded Multi-Scale Synthetic Datasets
- Added `gen/expanded_generator.py` supporting reproducible generation at `100`, `500`, `1,000`, `5,000`, and `10,000` events across 12 scenarios and 8 log categories (CSV, JSON, JSONL).
- Generated `datasets/synthetic/scale_{100,500,1000,5000,10000}/` with independent `ground_truth.json` and reconstructed `chronotrust.db` databases.

### Phase 2 — Public Log Dataset Support
- Added `ingest/adapters.py` (`adapt_apache_error_log`, `adapt_windows_cbs_log`, `adapt_syslog`, `adapt_bgl_log`, `adapt_otrf_jsonl`) and `ingest/public_acquire.py`.
- Acquired 8,238 real/lab public records into `datasets/public/` with verbatim upstream licenses (`LICENSE_LOGHUB.txt`, `LICENSE_OTRF.txt`), SHA-256 hashes, citations (`datasets/public/PROVENANCE.md`), and reconstructed `datasets/public/chronotrust_public.db`.
- Added `missing_year` guard in `ingest/parser.py` so formats omitting `%Y`/`%y` never silently default to year `1900`.

### Phase 3 — Live Evidence Import Workflow
- Added `ingest/live_import.py` with path-traversal/extension sanitization, UTF-8 & structural validation, non-executable preview, and isolated per-investigation execution under `datasets/uploads/`.
- Extended `app.py` with **New Investigation** mode, quick dataset shortcuts, and ground-truth-optional descriptive statistics in the **Validation** tab.

### Phase 4 — Scalability, Profiling & Robustness
- Replaced $O(M^2)$ + $O(M^3)$ `G_interval` construction in `trust/ordering.py` with an $O(M \log M + |E_{\text{Hasse}}|)$ sweep-line Hasse builder and $O(V + E)$ topological bounding.
- Added candidate cut pruning for `n_groups > 60` in `trust/segments.py` (`_partition_anchors_dp`).
- Fixed untrusted-sequence outlier anchor handling in `trust/segments.py` (Case 2): rejected outlier anchor events on `sequence_trusted=False` sources are quarantined as `conflicting` (`best_utc=NULL`, bounds cleared) rather than forcing the segment offset onto a disagreeing anchor event (updated `test_two_anchor_disagreement_and_three_anchor_outlier` assertion to `conflicting`).
- Added reverse-topological reachability in `eval/baselines.py` and disclosed stratified seeded pair sampling (`max_exact_pairs=250,000`) + `max_case_events` in `eval/evaluate.py` and `app.py`.
- Added chart capping (`max_chart_events=250`) and table/inspector pagination in `app.py` for large investigations.
- Added `eval/scale_profile.py`, `benchmarks/scale_profile.json`, and `benchmarks/SCALE_PROFILE.md`.

### Phase 5 — Verification & Documentation
- Added `tests/core/test_expanded_and_live.py` covering unseen seeds, ground-truth isolation, public adapters, missing-year guard, live upload sanitization/execution, sampled evaluation disclosure, and Streamlit UI without ground truth.
- Added `datasets/DATASET_CATALOGUE.md` and updated `README.md`.
