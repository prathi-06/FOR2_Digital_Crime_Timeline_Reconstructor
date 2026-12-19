"""CLI and Streamlit entry point. Only evaluation reads the answer key."""

import argparse
import json
import random
import sqlite3
from collections import defaultdict
from pathlib import Path
from time import perf_counter

from .baselines import METHODS, directions, offsets, sampled_directions
from .metrics import (
    anomalies,
    audit_intervals,
    order_counts,
    ordering,
    ratio,
    segment_details,
    skew_error,
    validate,
)
from .provenance import summary
from .records import read_db


def _sample_eligible_pairs(cases, times, sample_size, seed):
    """Equal inclusion probability over eligible pairs, even with unequal tie rates.

    Systematic randomized rounding assigns exactly n slots proportional to
    eligible case sizes. Sample distinct eligible ranks in each case. Prefix
    sums count later partners excluding time OR rank ties by inclusion-exclusion.
    """
    from bisect import bisect_right
    from collections import Counter

    if sample_size < 1:
        raise ValueError("Sample size must be positive")
    rng = random.Random(seed)
    strata = []
    total = 0
    for case in sorted(cases):
        ids = sorted(cases[case])
        ts, ranks, joint = Counter(), Counter(), Counter()
        counts = []
        for j, i in enumerate(reversed(ids)):
            t, r = times[i]
            counts.append(j - ts[t] - ranks[r] + joint[t, r])
            ts[t] += 1
            ranks[r] += 1
            joint[t, r] += 1
        prefix = [0]
        for v in reversed(counts):
            prefix.append(prefix[-1] + v)
        strata.append((ids, prefix))
        total += prefix[-1]
    target = min(total, sample_size)
    carry = rng.randrange(total) if total else 0
    out = []
    for ids, prefix in strata:
        quota, carry = divmod(carry + target * prefix[-1], total or 1)
        pairs = []
        prev = None
        for rank in sorted(rng.sample(range(prefix[-1]), quota)):
            row = bisect_right(prefix, rank) - 1
            if prev != row:
                prev = row
                a = ids[row]
                ta, ra = times[a]
                partners = None
                if prefix[row + 1] - prefix[row] != len(ids) - row - 1:
                    partners = [
                        b
                        for b in ids[row + 1 :]
                        if times[b][0] != ta and times[b][1] != ra
                    ]
            j = rank - prefix[row]
            pairs.append((a, partners[j] if partners is not None else ids[row + 1 + j]))
        out.append((ids, pairs))
    return out, total, target


def _participating(cases, times):
    from collections import Counter

    for ids in cases.values():
        ts = Counter(times[i][0] for i in ids)
        ranks = Counter(times[i][1] for i in ids)
        both = Counter(times[i] for i in ids)
        yield [
            i
            for i in ids
            if len(ids) > ts[times[i][0]] + ranks[times[i][1]] - both[times[i]]
        ]


def evaluate(db, truth, *, max_exact_pairs=250_000, sample_size=50_000, sample_seed=42):
    if db.missing or db.bad or db.skipped:
        raise ValueError(
            "Incomplete or inconsistent database. Inspect the data before scoring."
        )
    times = validate(db, truth)
    cases = defaultdict(list)
    for i, c in db.cases.items():
        cases[c].append(i)
    total_possible_pairs = sum(len(v) * (len(v) - 1) // 2 for v in cases.values())
    max_case_events = max((len(v) for v in cases.values()), default=0)
    use_sampling = (
        max_exact_pairs is not None and total_possible_pairs > max_exact_pairs
    )
    sampled_by_case = None
    actual_sampled = total_possible_pairs
    if use_sampling:
        sampled_by_case, population, actual_sampled = _sample_eligible_pairs(
            cases, times, sample_size, sample_seed
        )
    rows = []
    breakdown = []
    for method in METHODS:
        start = perf_counter()
        corrections = offsets(db) if method == "global_skew" else {}
        row = {"method": method}
        counts = {c: [0, 0, 0] for c in cases}
        pred_iter = (
            sampled_directions(db, method, sampled_by_case, corrections)
            if use_sampling
            else directions(db, method, cases.values(), corrections)
        )
        row.update(
            ordering(
                pred_iter,
                times,
                cases=db.cases,
                by_case=counts,
            )
        )
        breakdown.extend(
            dict(method=method, case_id=c, **order_counts(*v))
            for c, v in counts.items()
        )
        row.update(skew_error(db, truth, method, corrections))
        if method == "chronotrust":
            row.update(anomalies(db, truth))
        else:
            row.update(
                {
                    k: None
                    for k in (
                        "anomaly_precision",
                        "anomaly_recall",
                        "clean_case_false_flags",
                        "matched_flags",
                        "detected_flags",
                        "planted_flags",
                    )
                }
            )
        elapsed = perf_counter() - start
        row.update(evaluation_s=elapsed, events_per_second=ratio(len(times), elapsed))
        rows.append(row)
    strict = offsets(db)
    details = segment_details(db, truth, strict)
    shared = [
        r
        for r in details
        if r["global_skew_error_s"] is not None and r["chronotrust_error_s"] is not None
    ]
    common = dict(segment_count=len(shared))
    for name in ("global_skew", "chronotrust"):
        k = name + "_error_s"
        common[k] = ratio(sum(r[k] for r in shared), len(shared))
    # Keep four contract rows and report the reference-preserving variant separately.
    start = perf_counter()
    ref_offsets = offsets(db)
    ref_offsets.update(
        {
            s: 0.0
            for s, r in db.sources.items()
            if r.get("clock_state") == "reference_clock"
        }
    )
    sens_iter = (
        sampled_directions(db, "global_skew", sampled_by_case, ref_offsets)
        if use_sampling
        else directions(db, "global_skew", cases.values(), ref_offsets)
    )
    sensitivity = ordering(sens_iter, times)
    sensitivity.update(skew_error(db, truth, "global_skew", ref_offsets))
    elapsed = perf_counter() - start
    sensitivity.update(
        evaluation_s=elapsed, events_per_second=ratio(len(times), elapsed)
    )
    return dict(
        by_case=breakdown,
        anchors=summary(db, db.sources),
        segment_errors=details,
        shared_skew=common,
        interval_audit=audit_intervals(db, times),
        reference_clock_sensitivity=sensitivity,
        event_count=len(times),
        case_count=len(cases),
        max_case_events=max_case_events,
        evaluation_mode="sampled" if use_sampling else "exact",
        sample_size=actual_sampled if use_sampling else None,
        sample_seed=sample_seed if use_sampling else None,
        total_possible_pairs=total_possible_pairs,
        population_eligible_pairs=population
        if use_sampling
        else rows[0]["eligible_pairs"],
        pairs_scored=rows[0]["eligible_pairs"],
        events_in_scored_pairs=(
            len({i for _, pairs in sampled_by_case for pair in pairs for i in pair})
            if use_sampling
            else sum(len(paired) for paired in _participating(cases, times))
        ),
        truth_segments=len(truth.get("segments", [])),
        methods=rows,
        pipeline_runs=[
            {
                **r,
                "events_per_second": ratio(r.get("event_count"), r.get("elapsed_s"))
                if (r.get("elapsed_s") or 0) > 0 and r.get("event_count") is not None
                else None,
            }
            for r in db.runs
        ],
    )


def run(db, truth_path):
    return evaluate(db, json.loads(Path(truth_path).read_text(encoding="utf-8-sig")))


def main():
    p = argparse.ArgumentParser(
        description="Evaluate a complete synthetic ChronoTrust v1 snapshot. JSON null means N/A."
    )
    p.add_argument("--db", default="data/chronotrust.db")
    p.add_argument("--truth", default="data/ground_truth.json")
    p.add_argument(
        "--exact", action="store_true", help="Score every eligible within-case pair"
    )
    args = p.parse_args()
    try:
        result = evaluate(
            read_db(args.db),
            json.loads(Path(args.truth).read_bytes()),
            max_exact_pairs=None if args.exact else 250_000,
        )
    except (
        OSError,
        sqlite3.Error,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OverflowError,
    ) as err:
        p.error(str(err))
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
