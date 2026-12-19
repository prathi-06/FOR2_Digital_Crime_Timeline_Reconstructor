"""Independent reconstruction of the shipped V2 interval widths from original records."""

import csv
import json
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from .records import read_db


def verify(folder):
    folder = Path(folder)
    db = read_db(folder / "chronotrust.db")
    cfg = yaml.safe_load((folder / "source_profiles.yaml").read_text(encoding="utf-8"))
    policy = cfg["anchor_policy"]
    raw = {}
    for source in db.sources.values():
        path = folder / "cases" / source["file_name"]
        with path.open(encoding="utf-8", newline="") as stream:
            data = (
                list(csv.DictReader(stream))
                if path.suffix == ".csv"
                else json.load(stream)
            )
        raw.update({r["event_id"]: r for r in data})
    checked = []
    links = {
        (c["source_event_id"], c["ref_event_id"]): c
        for c in policy["approved_correspondences"]
    }
    for segment in db.segments:
        if segment["method"] == "reference_clock":
            continue
        anchor_ranges = []
        sid = segment["segment_id"]
        for a in db.anchors:
            i = a["event_id"]
            if not a["validated"] or db.events[i]["segment_id"] != sid:
                continue
            lo, hi, _, _ = db.spans(i, "normalized")[0]
            key = a["field_used"]
            if key.startswith("correspondence:"):
                target = key.split(":", 1)[1]
                bounds = links[i, target]
                start, end, _, _ = db.spans(target, "normalized")[0]
            else:
                bounds = policy["approved_fields"][key]
                source_value = raw[i][key]
                start = datetime.fromisoformat(source_value)
                fraction = source_value.split("+")[0].partition(".")[2]
                end = start + timedelta(seconds=10 ** (-len(fraction)))
            anchor_ranges.append(
                (
                    a["anchor_id"],
                    (start - hi).total_seconds() - bounds["delay_max_s"],
                    (end - lo).total_seconds() - bounds["delay_min_s"],
                    a["skew_s"],
                )
            )
        from statistics import median

        center = median(r[3] for r in anchor_ranges)
        kept = [
            r
            for r in anchor_ranges
            if abs(r[3] - center) <= policy["outlier_threshold_s"]
        ]
        assert len(kept) >= policy["min_anchors_per_segment"]
        lower = max(r[1] for r in kept)
        upper = min(r[2] for r in kept)
        assert lower < upper and lower <= segment["offset_s"] <= upper
        checked_intervals = 0
        for i in db.events:
            for first, last, _, candidate_segment in db.spans(i):
                if (
                    sid != candidate_segment
                    or db.events[i]["time_basis"] != "corrected"
                ):
                    continue
                normalized = db.spans(i, "normalized")
                assert any(
                    (first - x).total_seconds() == lower
                    and (last - y).total_seconds() == upper
                    for x, y, _, _ in normalized
                )
                checked_intervals += 1
        checked.append(
            dict(
                segment=sid,
                inliers=len(kept),
                min_offset_s=lower,
                max_offset_s=upper,
                checked_candidates=checked_intervals,
            )
        )
    # Validate references and derive bounded windows solely from the nearest constraints.
    import networkx as nx

    g = nx.DiGraph(
        (e["src_event"], e["dst_event"])
        for e in db.edges
        if e["edge_type"] == "order"
        and all(
            db.events[e[k]]["clock_status"] != "conflicting"
            for k in ("src_event", "dst_event")
        )
    )
    explicit = bounded = 0
    for i, e in db.events.items():
        if e["time_basis"] == "explicit":
            assert [(a, b) for a, b, _, _ in db.spans(i)] == [
                (a, b) for a, b, _, _ in db.spans(i, "normalized")
            ]
            explicit += len(db.spans(i))
        if e["time_basis"] == "bounded":
            left = max(
                min(s[0] for s in db.spans(j))
                for j in nx.ancestors(g, i)
                if db.spans(j)
            )
            right = min(
                max(s[1] for s in db.spans(j))
                for j in nx.descendants(g, i)
                if db.spans(j)
            )
            assert db.spans(i)[0][:2] == (left, right) and e["best_utc"] is None
            bounded += 1
    count = explicit + bounded + sum(r["checked_candidates"] for r in checked)
    assert count == sum(len(db.spans(i)) for i in db.events)
    return dict(
        segments=checked,
        reference_candidates=explicit,
        bounded=bounded,
        total_verified=count,
    )
