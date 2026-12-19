> Historical notes for the previous patch. See [VERIFIED.md](VERIFIED.md) for the current implementation and measured results.

# Clock jumps without a trusted sequence: analysis and fix

Scope: `trust/segments.py`, the branch for sources with `sequence_trusted = false`. The original archive was left untouched; all changes are in a separate copy.

## Why it failed
For a source with no trusted sequence, the old code fitted ONE majority offset to all validated anchors and discarded the rest as outliers. It blanked only the events that carried a rejected anchor and applied the majority offset to every other event. When a clock really jumped, events from the minority period were shifted by the wrong amount, which produced confident but reversed orders. Without a sequence there is no way to know which period an unanchored event belongs to, so no single offset is defensible for it.

## The change (one helper plus one branch)
`_incompatible_anchor_groups` sorts anchor skews and splits wherever adjacent values differ by more than `max_anchor_iqr_s`. A group counts only if it independently passes the existing cluster checks (at least `min_anchors_per_segment` agreeing anchors). When two or more groups qualify:
- Events carrying their own anchor keep that anchor's offset (`anchor_verified`, point estimate).
- Every other event gets the union of all candidate offset intervals, no point estimate, `clock_status = unknown_clock_period`.
- The source stays `unknown_clock_state`. One `clock_segments` row per group plus one union row are written with `boundary_uncertain = 1` and no sequence boundaries.
- A lone bad anchor is a group of one, so it is still rejected as before. Continuous drift has no gap, forms one inconsistent cluster, and still fails safe. Stable single-offset sources are unchanged in the sweep.

No scoring labels are read by the engine.

## Measured impact
Own harness (`exp/repro.py`, `exp/sweep.py`): 4 hosts x 100 events, 4 seeds per condition, cross-host pairs only, no sequence, about 240,000 eligible pairs per condition, anchors from an approved reference field. The clock-test package was not available, so these numbers are NOT comparable with the handoff tables.

| Condition | Wrong (orig → patched) | Right (orig → patched) | Unresolved (orig → patched) | Precision | Close pairs wrong | Close coverage | Time sort / median sort, all pairs | Time sort / median sort, close pairs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Jump at 50%, 5% anchored | 4,194 → 1,784 | 120,467 → 149,629 | 115,298 → 88,546 | 96.64% → 98.82% | 668 → 343 | 51.1% → 39.3% | 97.3% / 96.8% | 56.7% / 61.8% |
| Jump at 50%, 15% anchored | 5,363 → 0 | 153,166 → 222,713 | 81,430 → 17,246 | 96.62% → 100.00% | 826 → 0 | 65.1% → 36.2% | 97.3% / 96.4% | 56.7% / 63.3% |
| Jump at 65%, 15% anchored | 2,579 → 0 | 159,070 → 222,559 | 78,310 → 17,400 | 98.40% → 100.00% | 362 → 0 | 65.7% → 36.6% | 97.2% / 97.9% | 56.4% / 76.6% |
| Jump at 80%, 10% anchored | 2,154 → 885 | 228,775 → 225,314 | 9,030 → 13,760 | 99.07% → 99.61% | 330 → 172 | 94.1% → 49.2% | 97.2% / 98.9% | 56.1% / 90.0% |
| Fixed offsets (control) | 0 → 0 | 239,843 → 239,843 | 116 → 116 | 100.00% → 100.00% | 0 → 0 | 97.0% → 97.0% | 97.1% / 100.0% | 54.2% / 100.0% |
| One bad anchor per host | 0 → 0 | 235,068 → 235,068 | 4,891 → 4,891 | 100.00% → 100.00% | 0 → 0 | 95.6% → 95.6% | 97.1% / 99.9% | 54.0% / 99.3% |

## Trade-offs
- Wrong orders fall to zero when each clock period has at least two agreeing anchors. They do not reach zero when a real period is backed by a single anchor: that anchor looks like a bad one and is still rejected (`test_single_anchor_second_period_is_still_treated_as_outlier` documents this).
- ChronoTrust abstains instead of guessing. On close pairs its coverage can be lower than ordinary sorting, which is right only about half the time. When one period dominates, a single median correction can score more correct orders than ChronoTrust, with some wrong ones. The claim here is precision, not raw accuracy.
- One earlier test asserted that incompatible anchor groups make every event conflicting. It was rewritten for the new behavior (`tests/core/test_trust_reasoning.py`). This is a policy change you should approve.
- Timesketch export still omits events without a point estimate. The manifest labels them "No defensible estimate"; "Interval only" would be a better label (not changed).
- Not addressed: gradual drift below the tolerance, a hidden shift after the last calibration reading, and whether uploaded row order is a trustworthy sequence.
