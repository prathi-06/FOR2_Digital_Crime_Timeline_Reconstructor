"""Independent SQL, all-alternatives and Warshall oracle. No engine or scoring imports."""

import json
import sqlite3
import time
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta
from itertools import combinations
from pathlib import Path
from statistics import mean, median


def ratio(a, b):
    return a / b if b else None


def check(path, truth, selected=None):
    parse = datetime.fromisoformat
    truth_by_id = {
        e["event_id"]: (parse(e["true_utc"]), e["true_rank"]) for e in truth["events"]
    }
    spans = defaultdict(list)
    offsets = defaultdict(list)
    cases = defaultdict(list)
    with closing(sqlite3.connect(path)) as c:
        c.row_factory = sqlite3.Row
        events = {
            r["event_id"]: r
            for r in c.execute("select * from events join sources using(source_id)")
        }
        assert events.keys() == truth_by_id.keys()
        for i, e in events.items():
            cases[e["case_id"]].append(i)
        for i, l, h in c.execute(
            "select event_id, earliest_utc,latest_utc from event_intervals where stage='final'"
        ):
            assert parse(l) < parse(h)
            spans[i].append((parse(l), parse(h)))
        edges = defaultdict(list)
        for a, b in c.execute(
            "select src_event,dst_event from edges where edge_type='order'"
        ):
            assert events[a]["case_id"] == events[b]["case_id"]
            edges[events[a]["case_id"]].append((a, b))
        for i, stamp, skew in c.execute(
            "select event_id,trusted_utc,skew_s from anchors where validated=1"
        ):
            x = events[i]
            value = (
                (parse(stamp) - parse(x["normalized_utc"])).total_seconds()
                if x["normalized_utc"]
                else skew
            )
            if value is not None:
                offsets[x["source_id"]].append(value)
        found = {
            (t, tuple(sorted(json.loads(ids))))
            for t, ids in c.execute("select flag_type,event_ids_json from flags")
        }
        fits = defaultdict(list)
        for s, l, h, v in c.execute(
            "select source_id,start_seq,end_seq,offset_s from clock_segments"
        ):
            fits[s, l, h].append(v)
    planted = {
        (f["flag_type"], tuple(sorted(f["event_ids"]))) for f in truth["planted_flags"]
    }
    clean = set(truth["clean_case_event_ids"])
    matched = len(found & planted)
    bad = {i for i, r in events.items() if r["clock_status"] == "conflicting"}
    blocked = set()
    for kind, ids in found:
        if kind in {"impossible_order", "order_cycle"}:
            bad.update(ids)
        if kind in {"sequence_inversion", "timezone_mismatch"}:
            blocked.update(combinations(ids, 2))
    g = {i: median(v) for i, v in offsets.items()}
    ref = g | {
        e["source_id"]: 0
        for e in events.values()
        if e["clock_state"] == "reference_clock"
    }
    values = [{}, {}, {}, {}]
    for i, r in events.items():
        raw = r["raw_timestamp"]
        if raw:
            try:
                parse(raw)
                supported = True
            except ValueError:
                supported = False
            if supported or r["local_time_naive"]:
                values[0][i] = raw
        if r["normalized_utc"]:
            t = parse(r["normalized_utc"])
            values[1][i] = t
            for idx, adj in [(2, g), (3, ref)]:
                if r["source_id"] in adj:
                    values[idx][i] = t + timedelta(seconds=adj[r["source_id"]])
    names = [
        "naive_raw_sort",
        "utc_flat_sort",
        "global_skew",
        "global_skew_ref",
        "chronotrust",
    ]
    counts = [[0, 0] for _ in names]
    participants = set()
    eligible = 0
    for cid, ids in cases.items():
        # Sorted by labels only here, so forward is the correct answer.
        ids.sort(key=truth_by_id.get)
        index = {i: k for k, i in enumerate(ids)}
        n = len(ids)
        mask = [1 << k for k in range(n)]
        rows = [0] * n
        for a, b in edges[cid]:
            if a not in bad and b not in bad and tuple(sorted([a, b])) not in blocked:
                rows[index[a]] |= mask[index[b]]
        for i, a in enumerate(ids):
            if a in bad or not spans[a]:
                continue
            for j, b in enumerate(ids):
                if (
                    a != b
                    and b not in bad
                    and spans[b]
                    and all(x[1] <= y[0] for x in spans[a] for y in spans[b])
                ):
                    rows[i] |= mask[j]
        for k in range(n):
            for i in range(n):
                if rows[i] & mask[k]:
                    rows[i] |= rows[k]
        assert not any(v & mask[k] for k, v in enumerate(rows)), (
            "undisclosed cyclic evidence"
        )
        for i, a in enumerate(ids):
            for j in range(i + 1, n):
                b = ids[j]
                if selected is not None and (min(a, b), max(a, b)) not in selected:
                    continue
                if (
                    truth_by_id[a][0] == truth_by_id[b][0]
                    or truth_by_id[a][1] == truth_by_id[b][1]
                ):
                    continue
                eligible += 1
                participants.add(a)
                participants.add(b)
                for col, key in enumerate(values):
                    if a in key and b in key and key[a] != key[b]:
                        counts[col][int(key[b] < key[a])] += 1
                if (a, b) in blocked or (b, a) in blocked:
                    continue
                if rows[i] & mask[j]:
                    counts[4][0] += 1
                if rows[j] & mask[i]:
                    counts[4][1] += 1
    methods = {}
    for method, (ok, err) in zip(names, counts):
        methods[method] = dict(
            eligible_pairs=eligible,
            correct_pairs=ok,
            incorrect_pairs=err,
            abstained_pairs=eligible - ok - err,
            ordering_precision=ratio(ok, ok + err),
            ordering_coverage=ratio(ok + err, eligible),
            pairwise_order_accuracy=ratio(ok, eligible),
        )
    for name, pred in [
        ("global_skew", g),
        ("global_skew_ref", ref),
        ("chronotrust", None),
    ]:
        errors = []
        for row in truth["segments"]:
            sid = row["source_id"]
            cand = fits[sid, row["start_seq"], row["end_seq"]]
            v = (
                pred.get(sid)
                if pred is not None
                else (cand[0] if len(cand) == 1 else None)
            )
            if v is not None:
                errors.append(abs(v - row["true_offset_s"]))
        methods[name].update(
            skew_error_s=mean(errors) if errors else None,
            comparable_segments=len(errors),
        )
    methods["chronotrust"].update(
        anomaly_precision=ratio(matched, len(found)),
        anomaly_recall=ratio(matched, len(planted)),
        matched_flags=matched,
        detected_flags=len(found),
        planted_flags=len(planted),
        clean_case_false_flags=sum(bool(clean.intersection(ids)) for _, ids in found)
        if clean
        else None,
    )
    nc = {i for i, e in events.items() if e["clock_status"] != "conflicting"}
    bounded = {i for i in events if spans[i]}
    hit = {i for i in bounded if any(l <= truth_by_id[i][0] < h for l, h in spans[i])}
    widths = [(h - l).total_seconds() for i in bounded for l, h in spans[i]]
    audit = dict(
        events_with_intervals=len(bounded),
        contained=len(hit),
        without_intervals=sorted(events.keys() - bounded),
        outside=sorted(bounded - hit),
        non_conflicting=dict(
            total=len(nc),
            contained=len(hit & nc),
            events_with_intervals=len(nc & bounded),
            without_intervals=len(nc - bounded),
        ),
        candidate_width_s=dict(
            n=len(widths),
            min=min(widths),
            median=median(widths),
            mean=mean(widths),
            max=max(widths),
        ),
    )
    return dict(
        methods=methods,
        interval_audit=audit,
        events_in_scored_pairs=len(participants),
        total_events=len(events),
    )


def compare(independent, res):
    assert independent["interval_audit"] == res["interval_audit"]
    if "events_in_scored_pairs" in res:
        assert independent["events_in_scored_pairs"] == res["events_in_scored_pairs"]
    for r in res["methods"] + [
        dict(method="global_skew_ref", **res["reference_clock_sensitivity"])
    ]:
        for k, v in independent["methods"][r["method"]].items():
            assert v == r[k], (r["method"], k, v, r[k])


if __name__ == "__main__":
    out = {}
    for size in ["100", "500", "1000", "5000", "10000"]:
        base = Path("datasets/synthetic/scale_" + size)
        t = time.perf_counter()
        x = check(
            base / "chronotrust.db",
            json.loads((base / "ground_truth.json").read_bytes()),
        )
        x["oracle_seconds"] = time.perf_counter() - t
        # The previous archives contain older snapshots with different case 10 outputs.
        expected = json.loads(Path("benchmarks/verified_exact.json").read_bytes())[size]
        compare(x, expected)
        out[size] = x
        print(size, x["oracle_seconds"], flush=True)
        Path("benchmarks/verified_oracle.json").write_text(
            json.dumps(out, indent=2), encoding="utf8"
        )
