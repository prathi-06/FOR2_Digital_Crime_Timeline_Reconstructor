"""Use recorded per-anchor IDs, never infer fit membership from event-wide status."""

import re
from collections import Counter


def memberships(db, sources):
    selected = set(sources)
    included = set()
    outliers = set()
    for s in db.segments:
        if s["source_id"] not in selected:
            continue
        reason = s.get("evidence_text") or ""
        match = re.search(r"inliers=\[([^\]]*)\]", reason)
        rejected = re.search(r"rejected_outliers=\[([^\]]*)\]", reason)
        if match:
            included.update(k.strip() for k in match[1].split(",") if k.strip())
        if rejected:
            outliers.update(
                k.split("(", 1)[0].strip() for k in rejected[1].split(";") if k.strip()
            )
    result = []
    for a in db.anchors:
        if db.events[a["event_id"]]["source_id"] not in selected:
            continue
        k = a.get("anchor_id")
        state = (
            "policy_rejected"
            if a.get("validated") != 1
            else "inlier"
            if k in included and k not in outliers
            else "fit_rejected"
            if k in outliers and k not in included
            else "unassigned"
        )
        result.append({**a, "fit": state})
    return result


def summary(db, sources):
    records = memberships(db, sources)
    counts = Counter(r["fit"] for r in records)
    n = len(records)
    known = counts["inlier"] + counts["fit_rejected"] > 0
    return {
        "candidates": n,
        "validated": n - counts["policy_rejected"],
        "policy_rejected": counts["policy_rejected"],
        "inliers": counts["inlier"] if known or not counts["unassigned"] else None,
        "fit_rejected": counts["fit_rejected"]
        if known or not counts["unassigned"]
        else None,
        "unassigned": counts["unassigned"],
    }


def input_identity(db):
    # Compare actual source metadata and raw event fields. Segment assignments may change.
    return (
        sorted(
            (
                s["case_id"],
                k,
                s.get("file_name"),
                s.get("sha256"),
                s.get("tz"),
                s.get("granularity_s"),
                s.get("sequence_trusted"),
            )
            for k, s in db.sources.items()
        ),
        sorted(
            (k, e["source_id"], e.get("raw_text"), e.get("line_no"))
            for k, e in db.events.items()
        ),
    )


def compare(left, right):
    result = []
    for label, metrics in [("V1", left), ("V2", right)]:
        ct = next(r for r in metrics["methods"] if r["method"] == "chronotrust")
        spans = metrics["interval_audit"]
        ok = spans["non_conflicting"]
        w = spans["candidate_width_s"]
        result.append(
            {
                "Version": label,
                "Correct": ct["correct_pairs"],
                "Wrong": ct["incorrect_pairs"],
                "Abstained": ct["abstained_pairs"],
                "Contained": f"{spans['contained']} / {spans['events_with_intervals']}",
                "Non-conflicting": f"{ok['contained']} / {ok['events_with_intervals']}",
                "Median (s)": w["median"],
                "Mean (s)": round(w["mean"], 3) if w["mean"] is not None else None,
                "Maximum (s)": w["max"],
            }
        )
    return result


def reference_row(result):
    extra = result["reference_clock_sensitivity"]
    return {**dict.fromkeys(result["methods"][0]), **extra, "method": "global_skew_ref"}


def comparison_for(db, truth_path, root, result):
    from .evaluate import run
    from .records import read_db

    left = read_db(root / "baseline/v1/data/chronotrust.db")
    right = read_db(root / "baseline/v2/data/chronotrust.db")
    if not input_identity(left) == input_identity(right) == input_identity(db):
        return []
    left_run = run(left, truth_path)
    right_run = run(right, truth_path)
    current = compare(left_run, result)[1]
    current["Version"] = "Selected"
    return compare(left_run, right_run) + [current]
