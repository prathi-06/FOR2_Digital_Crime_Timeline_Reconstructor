"""Explicit denominators. None is an undefined or inapplicable result."""

from statistics import mean, median

from .baselines import number
from .records import flag_ids, utc


def ratio(num, den):
    return num / den if den else None


def order_counts(eligible, asserted, correct):
    return dict(
        eligible_pairs=eligible,
        asserted_pairs=asserted,
        correct_pairs=correct,
        incorrect_pairs=asserted - correct,
        abstained_pairs=eligible - asserted,
        pairwise_order_accuracy=ratio(correct, eligible),
        ordering_precision=ratio(correct, asserted),
        ordering_coverage=ratio(asserted, eligible),
    )


def ordering(predictions, truth, *, cases=None, by_case=None):
    eligible = asserted = correct = 0
    for a, b, decision in predictions:
        ta, ra = truth[a]
        tb, rb = truth[b]
        if ta == tb or ra == rb:
            continue
        hit = int(decision == (-1 if ta < tb else 1))
        eligible += 1
        asserted += bool(decision)
        correct += hit
        if by_case is not None:
            counts = by_case[cases[a]]
            counts[0] += 1
            counts[1] += bool(decision)
            counts[2] += hit
    return order_counts(eligible, asserted, correct)


def anomalies(db, truth):
    planted = {
        (f["flag_type"], frozenset(f["event_ids"]))
        for f in truth.get("planted_flags", [])
    }
    found = {(f.get("flag_type"), frozenset(flag_ids(f))) for f in db.flags}
    clean = set(truth.get("clean_case_event_ids", []))
    hits = len(planted & found)
    return dict(
        anomaly_precision=ratio(hits, len(found)) if "planted_flags" in truth else None,
        anomaly_recall=ratio(hits, len(planted)),
        matched_flags=hits if "planted_flags" in truth else None,
        detected_flags=len(found),
        planted_flags=len(planted) if "planted_flags" in truth else None,
        clean_case_false_flags=sum(bool(ids & clean) for _, ids in found)
        if clean
        else None,
    )


def segment_details(db, truth, corrections):
    details = []
    for t in truth.get("segments", []):
        source = t["source_id"]
        matches = [
            s
            for s in db.segments
            if s["source_id"] == source
            and all(s.get(k) == t.get(k) for k in ("start_seq", "end_seq"))
        ]
        estimated = matches[0].get("offset_s") if len(matches) == 1 else None
        expected = t.get("true_offset_s")
        row = {
            k: t.get(k) for k in ("source_id", "start_seq", "end_seq", "true_offset_s")
        }
        for method, prediction in (
            ("global_skew", corrections.get(source)),
            ("chronotrust", estimated),
        ):
            row[method + "_error_s"] = (
                abs(prediction - expected)
                if number(prediction) and number(expected)
                else None
            )
        details.append(row)
    return details


def skew_error(db, truth, method, corrections):
    if method not in ("global_skew", "chronotrust"):
        return dict(skew_error_s=None, comparable_segments=None)
    errors = [
        r[method + "_error_s"]
        for r in segment_details(db, truth, corrections)
        if r[method + "_error_s"] is not None
    ]
    return dict(
        skew_error_s=mean(errors) if errors else None, comparable_segments=len(errors)
    )


def audit_intervals(db, times):
    # Diagnostic only. No scoring decision is fed back to the snapshot or predictors.
    missing = []
    misses = []
    for i, (stamp, _) in times.items():
        spans = db.spans(i)
        if not spans:
            missing.append(i)
        elif not any(lo <= stamp < hi for lo, hi, _, _ in spans):
            misses.append(i)
    nonconflict = {
        i for i in times if db.events[i].get("clock_status") != "conflicting"
    }
    usable = nonconflict - set(missing)
    widths = [
        (end - start).total_seconds() for i in times for start, end, _, _ in db.spans(i)
    ]
    return dict(
        candidate_width_s={
            "n": len(widths),
            **{
                fn.__name__: fn(widths) if widths else None
                for fn in (min, median, mean, max)
            },
        },
        non_conflicting=dict(
            total=len(nonconflict),
            events_with_intervals=len(usable),
            contained=len(usable - set(misses)),
            without_intervals=len(nonconflict) - len(usable),
        ),
        events_with_intervals=len(times) - len(missing),
        contained=len(times) - len(missing) - len(misses),
        outside=sorted(misses),
        without_intervals=sorted(missing),
    )


def validate(db, truth):
    if not isinstance(truth, dict) or not isinstance(truth.get("events"), list):
        raise ValueError("Expected an events array in the evaluation file.")
    times = {}
    for entry in truth["events"]:
        i = entry["event_id"]
        t = utc(entry.get("true_utc"))
        rank = entry.get("true_rank")
        if not t or not number(rank) or i in times:
            raise ValueError(f"Invalid truth time, rank or duplicate ID for {i}.")
        times[i] = (t, rank)
    if not times or times.keys() != db.events.keys():
        raise ValueError("Event IDs in truth and database must match exactly.")
    for f in truth.get("planted_flags", []):
        ids = f["event_ids"]
        if (
            not isinstance(ids, list)
            or not ids
            or not set(ids) <= times.keys()
            or len({db.cases[i] for i in ids}) != 1
        ):
            raise ValueError("Invalid or cross-case planted flag.")
    if not set(truth.get("clean_case_event_ids", [])) <= times.keys():
        raise ValueError("Unknown event in clean case.")
    if any(s["source_id"] not in db.sources for s in truth.get("segments", [])):
        raise ValueError("Unknown segment source.")
    return times
