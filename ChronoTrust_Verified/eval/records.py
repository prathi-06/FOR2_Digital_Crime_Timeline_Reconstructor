"""Read-only v1 snapshots shared by the viewer, scorers and exports."""

import json
import re
import sqlite3
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

TABLES = (
    "sources",
    "events",
    "event_intervals",
    "anchors",
    "clock_segments",
    "flags",
    "edges",
    "run_metrics",
)


def excess_precision(value):
    # fromisoformat otherwise truncates without warning, which can alter ordering.
    return any(part[6:].strip("0") for part in re.findall(r"[.,](\d{7,})", value))


def utc(value):
    if (
        not isinstance(value, str)
        or not value.endswith(("+00:00", "Z"))
        or excess_precision(value)
    ):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.utcoffset() == timedelta(0) else None
    except (ValueError, OverflowError):
        return None


def wall(value):
    try:
        if (
            not isinstance(value, str)
            or len(value) < 16
            or value[10] not in ("T", " ")
            or excess_precision(value)
        ):
            return None
        return datetime.fromisoformat(value).replace(tzinfo=None)
    except (ValueError, OverflowError):
        return None


def flag_ids(row):
    try:
        ids = json.loads(row.get("event_ids_json") or "[]")
    except (ValueError, TypeError):
        return []
    return (
        ids
        if isinstance(ids, list) and all(isinstance(i, str) and i for i in ids)
        else []
    )


def read_db(path):
    path = Path(path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(path)
    with closing(
        sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)
    ) as con:
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("BEGIN")
        tables = {
            r[0]
            for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        contents = {
            t: [dict(r) for r in con.execute(f"SELECT * FROM {t}")]
            for t in TABLES
            if t in tables
        }
    return Snapshot(contents)


class Snapshot:
    def __init__(self, tables):
        self.missing = set(TABLES) - tables.keys()
        self.sources = {
            r["source_id"]: r
            for r in tables.get("sources", [])
            if r.get("source_id") and r.get("case_id")
        }
        self.events = {
            r["event_id"]: r
            for r in tables.get("events", [])
            if r.get("event_id") and r.get("source_id") in self.sources
        }
        self.cases = {
            i: self.sources[e["source_id"]]["case_id"] for i, e in self.events.items()
        }
        self.anchors = [
            r for r in tables.get("anchors", []) if r.get("event_id") in self.events
        ]
        self.segments = [
            r
            for r in tables.get("clock_segments", [])
            if r.get("source_id") in self.sources
        ]
        self.runs = tables.get("run_metrics", [])
        self.edges = [
            e
            for e in tables.get("edges", [])
            if e.get("src_event") in self.events
            and self.cases[e["src_event"]] == self.cases.get(e.get("dst_event"))
            and e.get("edge_type") in ("order", "association")
        ]
        self.flags = []
        for f in tables.get("flags", []):
            ids = flag_ids(f)
            if (
                ids
                and all(i in self.events for i in ids)
                and len({self.cases[i] for i in ids}) == 1
            ):
                self.flags.append(f)
        self.intervals = defaultdict(list)
        self.bad = set()
        for r in tables.get("event_intervals", []):
            key = (r.get("event_id"), r.get("stage"))
            lo, hi = utc(r.get("earliest_utc")), utc(r.get("latest_utc"))
            if (
                key[0] in self.events
                and key[1] in ("normalized", "final")
                and lo
                and hi
                and lo < hi
            ):
                self.intervals[key].append(
                    (lo, hi, r.get("candidate_id"), r.get("segment_id"))
                )
            else:
                self.bad.add(key)
        self.skipped = {
            k: len(tables.get(k, [])) - len(getattr(self, k))
            for k in ("events", "sources", "edges", "flags", "anchors")
        }
        self.skipped = {k: v for k, v in self.skipped.items() if v}

    def spans(self, i, stage="final"):
        key = i, stage
        if key in self.bad:
            return []
        return sorted(self.intervals.get(key, []), key=lambda x: x[0])

    def evidence(self, i):
        event = self.events[i]
        segments = {event.get("segment_id")} | {s[3] for s in self.spans(i)}
        return dict(
            event=event,
            source=self.sources[event["source_id"]],
            candidates=self.spans(i),
            anchors=[a for a in self.anchors if a["event_id"] == i],
            segments=[
                s
                for s in self.segments
                if s.get("segment_id")
                and s["segment_id"] in segments
                and s["source_id"] == event["source_id"]
            ],
            edges=[r for r in self.edges if i in (r["src_event"], r["dst_event"])],
            flags=[f for f in self.flags if i in flag_ids(f)],
        )
