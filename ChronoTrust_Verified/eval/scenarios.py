"""Fresh independent probes, isolated in temporary directories. Run python -m eval.scenarios."""

import csv
import json
import random
import sqlite3
import tempfile
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
START = datetime(2027, 3, 21, 10, 0, 0, tzinfo=UTC)


def exercise(
    name,
    corrections,
    *,
    trusted=True,
    reference=False,
    missing=(),
    zone="UTC",
    wall_times=None,
    precision=1,
    shuffle=True,
    delay=0,
    salt=739,
):
    from ingest.pipeline import ingest_dataset
    from trust.engine import run_forensic_reasoning

    rng = random.Random(salt)
    stamp = "%Y-%m-%d %H:%M:%S" + (".%f" if precision < 1 else "")
    profile = dict(
        source_id="unit_73",
        source_type="web_proxy",
        file_name="records.csv",
        format="csv",
        timestamp_field="stamp",
        timestamp_formats=[stamp],
        tz=zone,
        granularity_s=precision,
        rounding="floor",
        clock_domain="new_zone",
        reference_clock=reference,
        sequence_trusted=trusted,
        sequence_field="seq" if trusted else None,
        eligible_anchor_fields=["ack"],
        message_field="msg",
    )
    policy = dict(approved_fields=dict(ack=dict(delay_min_s=delay, delay_max_s=delay)))
    config = dict(cases=dict(probe=dict(sources=[profile])), anchor_policy=policy)
    records = []
    expected = {}
    for n, offset in enumerate(corrections, 1):
        eid = f"p{rng.getrandbits(64):016x}"
        instant = START + timedelta(seconds=n * 43)
        expected[eid] = (n, instant)
        raw = (instant - timedelta(seconds=offset)).strftime(stamp)
        if wall_times:
            raw = wall_times[n - 1]
        ack = (instant + timedelta(seconds=delay)).isoformat(
            timespec="milliseconds" if precision < 1 else "seconds"
        )
        records.append(
            [
                eid,
                n,
                "" if n in missing else raw,
                "" if reference or n in missing else ack,
                'first, "quoted"\nsecond line'
                if name == "multiline" and n == 1
                else "read",
            ]
        )
    if shuffle:
        rng.shuffle(records)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        cfg = folder / "profiles.yaml"
        cfg.write_text(yaml.safe_dump(config), encoding="utf8")
        with (folder / "records.csv").open("w", newline="", encoding="utf8") as f:
            writer = csv.writer(f)
            writer.writerow(["event_id", "seq", "stamp", "ack", "msg"])
            writer.writerows(records)
        path = folder / "result.db"
        profiles, items = ingest_dataset(cfg, folder, path, ROOT / "schema.sql")
        run_forensic_reasoning(path, profiles, items)
        with closing(sqlite3.connect(path)) as d:
            d.row_factory = sqlite3.Row
            events = sorted(
                [dict(r) for r in d.execute("select * from events")],
                key=lambda e: expected[e["event_id"]][0],
            )
            segments = [
                r[0]
                for r in d.execute(
                    "select offset_s from clock_segments order by start_seq"
                )
            ]
            flags = [r[0] for r in d.execute("select flag_type from flags")]
            spans = [
                [
                    (datetime.fromisoformat(a), datetime.fromisoformat(b))
                    for a, b in d.execute(
                        "select earliest_utc,latest_utc from event_intervals where stage='final' and event_id=? order by earliest_utc",
                        (e["event_id"],),
                    )
                ]
                for e in events
            ]
            order = sorted(
                (expected[a][0], expected[b][0])
                for a, b in d.execute(
                    "select src_event,dst_event from edges where edge_type='order'"
                )
            )
    contains = (
        None
        if wall_times
        else sum(
            any(lo <= expected[e["event_id"]][1] < hi for lo, hi in candidates)
            for e, candidates in zip(events, spans, strict=True)
        )
    )
    return dict(
        name=name,
        events=len(events),
        segment_offsets_s=segments,
        flags=flags,
        contained=contains,
        final_candidates=[len(s) for s in spans],
        basis=[e["time_basis"] for e in events],
        estimates=sum(e["best_utc"] is not None for e in events),
        intervals=[[(a.isoformat(), b.isoformat()) for a, b in row] for row in spans],
        width_s=[(b - a).total_seconds() for row in spans for a, b in row],
        order=order,
        multiline_ok=(
            events[0]["raw_text"].count("\n") == 1
            and events[0]["message"] == 'first, "quoted"\nsecond line'
            and events[1]["line_no"] == 4
        )
        if name == "multiline"
        else None,
    )


def run_scenarios():
    cases = []

    def add(x, ok):
        x["observed"] = "pass" if ok else "limitation"
        cases.append(x)

    for name, sequence in [
        ("backward", [23] * 4 + [4133] * 4),
        ("four_steps", [-93] * 3 + [1234] * 3 + [181] * 3 + [-1289] * 3),
        ("uneven_backward", [23] * 6 + [4133] * 3),
    ]:
        x = exercise(name, sequence)
        add(
            x,
            x["segment_offsets_s"] == list(dict.fromkeys(sequence))
            and not x["flags"]
            and x["contained"] == len(sequence),
        )
    x = exercise("fractional", [5.125] * 5, precision=0.001, delay=0.017)
    add(
        x,
        x["segment_offsets_s"] == [5.125]
        and x["width_s"] == [0.003] * 5
        and x["contained"] == 5,
    )
    x = exercise(
        "dst_fold",
        [0, 0],
        reference=True,
        zone="Europe/Berlin",
        wall_times=["2027-10-31 02:13:11", "2027-10-31 02:29:37"],
    )
    add(
        x,
        x["final_candidates"] == [2, 2]
        and x["estimates"] == 0
        and all([a[11:13] for a, b in pair] == ["00", "01"] for pair in x["intervals"]),
    )
    x = exercise("missing_run", [0] * 6, missing=(2, 3, 4), reference=True)
    add(
        x,
        x["basis"][1:4] == ["bounded"] * 3
        and x["estimates"] == 3
        and x["contained"] == 6
        and x["width_s"][1:4] == [173] * 3,
    )
    x = exercise("multiline", [0] * 3, reference=True, shuffle=False)
    add(x, x["multiline_ok"] and x["events"] == 3)
    x = exercise("id_shuffle", [137] * 4 + [-249] * 4, shuffle=False)
    repeats = [
        exercise("id_shuffle", [137] * 4 + [-249] * 4, salt=n)
        for n in [10213, 5551, 123779, 8815, 98631]
    ]
    ok = all(r == x for r in repeats) and x["contained"] == 8 and not x["flags"]
    x["permutations"] = len(repeats)
    add(x, ok)
    x = exercise("strong_continuous_drift", [-37 * i for i in range(8)], trusted=False)
    x["observed"] = (
        "unsupported · abstained"
        if not any(x["final_candidates"])
        else "unsupported · fitted"
    )
    cases.append(x)
    x = exercise("slow_continuous_drift", [-i for i in range(8)], trusted=False)
    x["observed"] = (
        "unsupported · abstained"
        if not any(x["final_candidates"])
        else "unsupported · fitted"
    )
    cases.append(x)
    return cases


if __name__ == "__main__":
    print(json.dumps(run_scenarios(), indent=2, ensure_ascii=True))
