"""One CSV row per defensible representative, with exact alternatives in its description."""

import csv
import io

from eval.records import utc

COLUMNS = (
    "message",
    "datetime",
    "timestamp_desc",
    "earliest_utc",
    "latest_utc",
    "clock_status",
    "time_basis",
    "source_id",
    "event_id",
)


def rows(db, ids):
    for i in ids:
        e = db.events[i]
        best = utc(e.get("best_utc"))
        candidates = db.spans(i)
        if not best or not any(lo <= best < hi for lo, hi, _, _ in candidates):
            continue
        if e.get("clock_status") in (
            "conflicting",
            "unknown_clock_period",
            None,
        ) or e.get("time_basis") not in ("explicit", "corrected", "bounded"):
            continue
        if utc(e.get("earliest_utc")) != min(s[0] for s in candidates) or utc(
            e.get("latest_utc")
        ) != max(s[1] for s in candidates):
            continue
        desc = (
            "ChronoTrust estimate ("
            + e["time_basis"]
            + ") · "
            + " OR ".join(
                f"[{lo.isoformat()}, {hi.isoformat()})" for lo, hi, _, _ in candidates
            )
        )
        yield {
            **{k: e.get(k) for k in COLUMNS},
            "datetime": e["best_utc"],
            "timestamp_desc": desc,
            "time_basis": "estimated",
        }


def csv_text(db, ids):
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=COLUMNS)
    writer.writeheader()
    writer.writerows(rows(db, ids))
    return out.getvalue()


def disposition(db, i, eligible):
    e = db.events[i]
    if i in eligible:
        return "Estimated time exported"
    if e.get("clock_status") == "conflicting":
        return "Conflicting · withheld"
    if not db.spans(i):
        return "Unresolved · no final bounds"
    if len(db.spans(i)) > 1:
        return "Ambiguous · multiple candidates"
    if e.get("time_basis") == "bounded":
        return "Bounded · no point estimate"
    return "No defensible estimate"


def manifest(db, ids):
    ids = list(ids)
    eligible = {r["event_id"] for r in rows(db, ids)}
    for i in ids:
        e = db.events[i]
        spans = db.spans(i)
        yield dict(
            event_id=i,
            source_id=e.get("source_id"),
            clock_status=e.get("clock_status"),
            time_basis=e.get("time_basis"),
            disposition=disposition(db, i, eligible),
            candidate_count=len(spans),
            final_candidates=" OR ".join(
                f"[{a.isoformat()}, {b.isoformat()})" for a, b, _, _ in spans
            ),
        )


def manifest_csv(db, ids):
    out = io.StringIO(newline="")
    cols = [
        "event_id",
        "source_id",
        "clock_status",
        "time_basis",
        "disposition",
        "candidate_count",
        "final_candidates",
    ]
    writer = csv.DictWriter(out, fieldnames=cols)
    writer.writeheader()
    writer.writerows(manifest(db, ids))
    return out.getvalue()
