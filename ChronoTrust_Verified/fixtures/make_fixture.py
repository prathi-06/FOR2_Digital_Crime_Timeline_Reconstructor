"""Deterministic hand-authored UI scenarios. No pipeline or evaluation code."""

import csv
import hashlib
import io
import json
import sqlite3
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
MESSAGES = {
    "G": (
        "Session opened",
        "Sign-in request",
        "Token forwarded",
        "Index requested",
        "Download request",
        "Connection closed",
    ),
    "I": (
        "Device registered",
        "Sign-in accepted",
        "Token issued",
        "Policy checked",
        "Token refreshed",
        "Session revoked",
    ),
    "E": (
        "Browser started",
        "Credential prompt",
        "Cache updated",
        "System clock moved back",
        "File opened",
        "Window closed",
    ),
    "A": (
        "Worker ready",
        "Index loaded",
        "Access granted",
        "Index returned",
        "Download response",
        "Audit flushed",
    ),
}
NAMES = {"G": "gateway", "I": "identity", "E": "endpoint", "A": "archive"}


def build(root=HERE):
    root = Path(root)
    raw = root / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(":memory:")
    db.executescript((HERE / "schema.sql").read_text())
    truth = dict(events=[], planted_flags=[], segments=[], clean_case_event_ids=[])

    def put(table, *row):
        db.execute(f"INSERT INTO {table} VALUES ({','.join('?' for _ in row)})", row)

    for prefix, case, day in [
        ("R", "01 · Archive access", 12),
        ("C", "02 · Routine sync", 13),
    ]:
        review = prefix == "R"
        base = datetime(2026, 10, day, 9, 15, tzinfo=UTC)

        def eid(kind, n, prefix=prefix):
            return f"{prefix}-{kind}{n:02}"

        def flag(kind, reason, *ids):
            put("flags", "F-" + kind, kind, reason, json.dumps(ids))
            truth["planted_flags"].append(dict(flag_type=kind, event_ids=ids))

        for k, messages in MESSAGES.items():
            src = prefix + "-" + NAMES[k]
            is_csv = k in "GA"
            filename = src + (".csv" if is_csv else ".jsonl")
            local = k in "IE"
            zone = timezone(timedelta(hours=5, minutes=30)) if local else UTC
            lines = (
                ["sequence,time,message,request_id,session,server_time"]
                if is_csv
                else []
            )
            segments = [
                (1, 6, 0, "reference_clock", 0, "Synthetic reference clock, UTC.")
            ]
            state = "reference_clock"
            if k == "E" and review:
                state = "segmented"
                segments = [
                    (
                        1,
                        3,
                        0,
                        "anchor_change",
                        1,
                        "Initial sync at R-E01. R-E03 may fall on either side of the adjustment.",
                    ),
                    (
                        4,
                        6,
                        120,
                        "time_change_event",
                        1,
                        "R-E04 records a rollback. R-E05 and R-E06 support +120 s.",
                    ),
                ]
            elif k == "I" and review:
                state = "unknown_clock_state"
                segments = [
                    (
                        1,
                        3,
                        -30,
                        "global_offset",
                        0,
                        "R-I01 and R-I03 agree. No validated sync after sequence 3.",
                    )
                ]
            elif local:
                state = "single_offset"
                segments = [
                    (
                        1,
                        6,
                        30,
                        "global_offset",
                        0,
                        "Server sync records at sequences 1 and 6 support +30 s.",
                    )
                ]
            for lo, hi, shift, method, unsure, note in segments:
                put(
                    "clock_segments",
                    f"{src}-{lo}",
                    src,
                    lo,
                    hi,
                    shift,
                    method,
                    unsure,
                    note,
                )
                truth["segments"].append(
                    dict(source_id=src, start_seq=lo, end_seq=hi, true_offset_s=shift)
                )
            for n, msg in enumerate(messages, 1):
                event = eid(k, n)
                if not review and k == "E" and n == 4:
                    msg = "System clock checked"
                seconds = 60 * (n - 1) + {"G": 0, "I": 12, "E": 24, "A": 36}[k]
                if k == "G" and n == 3:
                    seconds += 18
                if event == "R-E05":
                    seconds += 15  # distinct from the later alternative for R-E03
                instant = base + timedelta(seconds=seconds)
                truth["events"].append(
                    dict(
                        event_id=event,
                        true_utc=instant.isoformat(),
                        true_rank=seconds + 1,
                    )
                )
                if not review:
                    truth["clean_case_event_ids"].append(event)
                seg = next((s for s in segments if s[0] <= n <= s[1]), None)
                sid = f"{src}-{seg[0]}" if seg else None
                delta = seg[2] if seg else -30
                conflict = event in ("R-A05", "R-G05")
                if event == "R-A05":
                    delta = 48  # planted bad field in one record
                normalized = instant - timedelta(seconds=delta)
                wall = normalized.astimezone(zone)
                raw_ts = wall.isoformat() if event != "R-I06" else None
                naive = wall.replace(tzinfo=None).isoformat() if raw_ts else None
                norm = normalized.isoformat() if raw_ts else None
                sync = n in (
                    {1, 5, 6}
                    if src == "R-endpoint"
                    else {1, 3}
                    if src == "R-identity"
                    else {1, 6}
                )
                server = instant.isoformat() if sync else None
                if event == "R-I04":
                    server = (instant + timedelta(minutes=10)).isoformat()
                if server:
                    put(
                        "anchors",
                        "sync-" + event,
                        event,
                        naive,
                        server,
                        delta if sync else 570,
                        int(sync),
                        "server_time",
                    )
                entities = dict(
                    request_id=f"{prefix}-req-{n}", session=prefix + "-session"
                )
                record = dict(
                    sequence=n, time=raw_ts, message=msg, **entities, server_time=server
                )
                if is_csv:
                    buf = io.StringIO()
                    csv.writer(buf, lineterminator="\n").writerow(record.values())
                    line = buf.getvalue().rstrip("\n")
                else:
                    line = json.dumps(record)
                lines.append(line)

                def interval(stage, stamp, tag, segment, event=event):
                    start = stamp.isoformat()
                    end = (stamp + timedelta(seconds=1)).isoformat()
                    put(
                        "event_intervals",
                        event,
                        event + "-" + tag,
                        stage,
                        start,
                        end,
                        segment,
                    )
                    return start, end

                if norm:
                    interval("normalized", normalized, "n", None)
                lo = hi = best = None
                status, basis = "unknown_clock_period", "unknown"
                if seg:
                    best = (normalized + timedelta(seconds=seg[2])).isoformat()
                    lo, hi = interval("final", datetime.fromisoformat(best), "a", sid)
                    basis = "corrected" if seg[2] else "explicit"
                    status = (
                        "anchor_verified"
                        if sync
                        else "conflicting"
                        if conflict
                        else "single_source"
                    )
                    if conflict:
                        best = None
                    if event == "R-E03":
                        _, hi = interval(
                            "final", instant + timedelta(seconds=120), "b", src + "-4"
                        )
                        best = sid = None
                        basis = "bounded"
                put(
                    "events",
                    event,
                    src,
                    filename,
                    len(lines),
                    line,
                    raw_ts,
                    n,
                    naive,
                    norm,
                    lo,
                    hi,
                    best,
                    basis,
                    sid,
                    status,
                    msg,
                    json.dumps(entities),
                )
                if n > 1:
                    put(
                        "edges",
                        eid(k, n - 1),
                        event,
                        "order",
                        "Trusted source sequence increments by one.",
                    )
            payload = ("\n".join(lines) + "\n").encode()
            (raw / filename).write_bytes(payload)
            put(
                "sources",
                src,
                case,
                filename,
                hashlib.sha256(payload).hexdigest(),
                "Asia/Kolkata" if local else "UTC",
                1,
                1,
                state,
            )
        for a, b, n in [("G", "I", 2), ("I", "G", 3), ("G", "A", 4), ("G", "A", 5)]:
            put(
                "edges",
                eid(a, n),
                eid(b, n),
                "order",
                f"Matched request and processing sequence for {prefix}-req-{n}.",
            )
        put(
            "edges",
            eid("E", 5),
            eid("G", 5),
            "association",
            "Shared session and request ID.",
        )
        if review:
            flag(
                "time_change_event",
                "Endpoint reports a backward clock adjustment at sequence 4.",
                "R-E04",
            )
            flag(
                "sequence_inversion",
                "Recorded time decreases between endpoint sequences 3 and 4.",
                "R-E03",
                "R-E04",
            )
            flag(
                "impossible_order",
                "Archive response precedes its gateway request by 12 s on the recorded UTC clocks.",
                "R-G05",
                "R-A05",
            )
    for i, row in enumerate(sorted(truth["events"], key=lambda x: x["true_utc"]), 1):
        row["true_rank"] = i
    db.commit()
    with sqlite3.connect(root / "sample.db") as dest:
        db.backup(dest)
    dest.close()
    db.close()
    (root / "sample_ground_truth.json").write_bytes(
        (json.dumps(truth, indent=2) + "\n").encode("utf-8")
    )


if __name__ == "__main__":
    build()
