"""Independently synthesized evidence. No Expanded generator imports."""

import csv
import json
import random
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from eval.benchmark import fingerprints
from eval.evaluate import evaluate
from eval.records import read_db
from ingest.pipeline import ingest_dataset
from trust.engine import run_forensic_reasoning

try:
    from .oracle import check, compare
except ImportError:
    from oracle import check, compare


def create(folder, seed, scenario, shuffled):
    r = random.Random(seed)
    token = lambda: "r" + format(r.getrandbits(64), "016x")
    case = token()
    profiles = []
    events = []
    flags = []
    segments = []
    lengths = [r.randint(30, 40), r.randint(2, 4), r.randint(34, 43)]
    offsets = [r.randint(-391, -25)]
    offsets.extend([offsets[0] + r.randint(18, 28), r.randint(34, 279)])
    base = datetime(2031, 6, r.randint(2, 26), 3, tzinfo=UTC)
    for fmt in ["jsonl", "csv", "json"]:
        source = token()
        ref = fmt != "jsonl"
        stamp = "t" + token()[:5]
        profiles.append(
            dict(
                source_id=source,
                source_type="monitor",
                file_name=source + "." + fmt,
                format=fmt,
                clock_domain=source,
                timestamp_field=stamp,
                timestamp_formats=["%Y-%m-%dT%H:%M:%S.%f%z"],
                tz=None,
                granularity_s=0.001,
                message_field="statement",
                event_id_field="uid",
                sequence_trusted=fmt != "json",
                sequence_field="position" if fmt != "json" else None,
                reference_clock=ref,
                eligible_anchor_fields=[] if ref else ["receipt"],
            )
        )
        n = r.randint(20, 36) if ref else sum(lengths)
        times = sorted(r.sample(range(1, 280000), n))
        samples = []
        period = 0
        if not ref:
            start = 1
            for count, off in zip(lengths, offsets):
                segments.append(
                    dict(
                        source_id=source,
                        start_seq=start,
                        end_seq=start + count - 1,
                        true_offset_s=off,
                    )
                )
                start += count
        for j, ms in enumerate(times):
            if not ref and j in [lengths[0], sum(lengths[:2])]:
                period += 1
            i = token()
            actual = base + timedelta(milliseconds=ms)
            events.append(dict(event_id=i, true_utc=actual.isoformat()))
            offset = offsets[period] if not ref else 0
            if scenario == "hidden_step" and not ref and j >= n - 8:
                offset -= 53
            raw = actual - timedelta(seconds=offset)
            if fmt == "csv" and j == 6:
                raw = base + timedelta(milliseconds=times[5] - 5)
                flags.append(
                    dict(
                        flag_type="sequence_inversion",
                        event_ids=[samples[-1]["uid"], i],
                    )
                )
            ts = raw.isoformat(timespec="milliseconds")
            row = dict(
                uid=i,
                position=j + 1,
                statement="Two lines,\nnext" if j == 0 else token(),
            )
            row[stamp] = None if fmt == "csv" and 10 <= j < 13 else ts
            if not ref and (j < n - 8 or scenario != "hidden_step"):
                row["receipt"] = (actual + timedelta(milliseconds=250)).isoformat(
                    timespec="milliseconds"
                )
            samples.append(row)
        if shuffled:
            random.Random(seed + len(profiles)).shuffle(samples)
        file = folder / profiles[-1]["file_name"]
        if fmt == "csv":
            with file.open("w", encoding="utf8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(samples[0]))
                w.writeheader()
                w.writerows(samples)
        else:
            file.write_bytes(
                (
                    json.dumps(samples)
                    if fmt == "json"
                    else "\n".join(map(json.dumps, samples))
                ).encode()
            )
    profile = dict(
        anchor_policy=dict(
            approved_fields=dict(receipt=dict(delay_min_s=0.25, delay_max_s=0.25))
        ),
        cases={case: dict(sources=profiles)},
    )
    (folder / "profiles.yaml").write_bytes(yaml.safe_dump(profile).encode())
    for e in events:
        e["true_rank"] = 1 + sum(x["true_utc"] < e["true_utc"] for x in events)
    # Last eight unanchored measurements have a fourth, unobservable clock period.
    if scenario == "hidden_step":
        last = segments[-1]
        segments.append(
            dict(
                last,
                start_seq=last["end_seq"] - 7,
                true_offset_s=last["true_offset_s"] - 53,
            )
        )
        last["end_seq"] -= 8
    return dict(
        events=events, planted_flags=flags, segments=segments, clean_case_event_ids=[]
    )


def trial(folder, seed, scenario, shuffled):
    truth = create(folder, seed, scenario, shuffled)
    db = folder / "run.db"
    for n in range(2):
        if n:
            (folder / "ground_truth.json").write_bytes(
                b"deliberately invalid, access forbidden"
            )
        else:
            (folder / "ground_truth.json").unlink(missing_ok=True)
        cfg, items = ingest_dataset(folder / "profiles.yaml", folder, db, "schema.sql")
        run_forensic_reasoning(db, cfg, items)
        if n:
            assert sig == fingerprints(db)
        sig = fingerprints(db)
    out = check(db, truth)
    score = evaluate(read_db(db), truth, max_exact_pairs=None)
    compare(out, score)
    return dict(
        seed=seed,
        scenario=scenario,
        segments=len(truth["segments"]),
        events=len(items),
        **out["methods"]["chronotrust"],
        intervals=out["interval_audit"],
    )


def main():
    def guard(event, args):
        if event == "open" and "ground_truth" in str(args[0]) and "r" in str(args[1]):
            raise AssertionError("answer-key read")

    sys.addaudithook(guard)
    all_runs = []
    with tempfile.TemporaryDirectory() as tmp:
        for seed in [35573, 419887, 68891, 209377, 81019, 970687]:
            for scenario in ("supported", "hidden_step"):
                row = trial(Path(tmp), seed, scenario, True)
                assert row == trial(Path(tmp), seed, scenario, False)
                all_runs.append(row)
    print(json.dumps(all_runs, indent=2))


if __name__ == "__main__":
    main()
