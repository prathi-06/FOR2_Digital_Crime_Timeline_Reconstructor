"""Regressions covering the original snapshots, the integration fix and exports."""

import csv
import json
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from statistics import mean, median

import pytest

from eval.benchmark import fingerprints
from eval.evaluate import run
from eval.provenance import input_identity, summary
from eval.records import read_db
from eval.replay import replay
from eval.samples import write_samples
from eval.scenarios import exercise, run_scenarios
from eval.uncertainty import verify

ROOT = Path(__file__).resolve().parents[2]
FINAL = ROOT / "data/chronotrust.db"
TRUTH = ROOT / "data/ground_truth.json"


@pytest.fixture(scope="module")
def probes():
    return {p["name"]: p for p in run_scenarios()}


@pytest.mark.parametrize(
    "name",
    [
        "backward",
        "four_steps",
        "fractional",
        "dst_fold",
        "missing_run",
        "multiline",
        "id_shuffle",
        "uneven_backward",
    ],
)
def test_new_scenarios(probes, name):
    assert probes[name]["observed"] == "pass"


@pytest.mark.parametrize(
    "sequence,segments",
    [
        ([1] * 8 + [412] * 2, [1, 412]),
        ([-250] * 2 + [2000] * 7, [-250, 2000]),
        ([300] * 5 + [-800] * 3 + [300] * 6, [300, -800, 300]),
    ],
)
def test_shift_in_minority(sequence, segments):
    actual = exercise("new", sequence, salt=476021)
    assert actual["segment_offsets_s"] == segments
    assert actual["contained"] == len(sequence)
    assert actual["flags"] == []


def test_one_outlier_does_not_create_new_period():
    r = exercise("isolated", [0] * 4 + [200] + [0] * 5)
    assert r["segment_offsets_s"] == [0]


def test_no_claim_of_drift_support(probes):
    assert probes["strong_continuous_drift"]["estimates"] == 0
    assert probes["slow_continuous_drift"]["segment_offsets_s"] == [-3.5]
    assert "unsupported" in probes["slow_continuous_drift"]["observed"]


@pytest.mark.parametrize("version", ["v1", "v2", "final"])
def test_evidence_and_replay(tmp_path, version):
    base = ROOT if version == "final" else ROOT / "baseline" / version
    for name in ["CONTRACT.md", "schema.sql"]:
        assert (base / name).read_bytes() == (ROOT / name).read_bytes()
    path = base / "data/chronotrust.db"
    assert input_identity(read_db(path)) == input_identity(read_db(FINAL))
    new = tmp_path / "from_raw.db"
    replay(version, new, poison=True)
    assert fingerprints(path) == fingerprints(new)


@pytest.mark.parametrize("version", ["v1", "v2", "final"])
def test_direct_sql_widths_and_containment(version):
    path = (
        FINAL
        if version == "final"
        else ROOT / "baseline" / version / "data/chronotrust.db"
    )
    obs = run(read_db(path), TRUTH)["interval_audit"]
    truth = {
        i["event_id"]: datetime.fromisoformat(i["true_utc"])
        for i in json.loads(TRUTH.read_bytes())["events"]
    }
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as c:
        spans = list(
            c.execute(
                "select event_id,earliest_utc,latest_utc from event_intervals where stage='final'"
            )
        )
        safe = {
            r[0]
            for r in c.execute(
                "select event_id from events where clock_status!='conflicting'"
            )
        }
    widths = [
        (datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds()
        for _, a, b in spans
    ]
    hits = {
        i
        for i, a, b in spans
        if datetime.fromisoformat(a) <= truth[i] < datetime.fromisoformat(b)
    }
    bounded = {i for i, _, _ in spans}
    assert obs["candidate_width_s"] == dict(
        n=len(widths),
        min=min(widths),
        mean=mean(widths),
        median=median(widths),
        max=max(widths),
    )
    assert (
        len(hits) == obs["contained"] and len(bounded) == obs["events_with_intervals"]
    )
    assert obs["non_conflicting"] == dict(
        total=len(safe),
        contained=len(safe & hits),
        events_with_intervals=len(safe & bounded),
        without_intervals=len(safe - bounded),
    )


def test_candidate_justification():
    counts = verify(ROOT / "data")
    assert counts["total_verified"] == 64
    assert len(counts["segments"]) == 5


def test_conflicts_and_fit():
    db = read_db(FINAL)
    assert summary(db, db.sources) == dict(
        candidates=22,
        validated=20,
        inliers=19,
        fit_rejected=1,
        policy_rejected=2,
        unassigned=0,
    )
    for i, e in db.events.items():
        if (
            e["clock_status"] == "conflicting"
            or e["time_basis"] == "bounded"
            or len(db.spans(i)) > 1
        ):
            assert e["best_utc"] is None


def test_export_integrity(tmp_path):
    write_samples(tmp_path)
    db = read_db(FINAL)

    def read(name):
        with (tmp_path / name).open(encoding="utf8", newline="") as f:
            return {r["event_id"]: r for r in csv.DictReader(f)}

    times = read("timesketch.csv")
    manifest = read("manifest.csv")
    assert len(times) == 53 and set(manifest) == set(db.events)
    for i, e in db.events.items():
        if i in times:
            assert times[i]["time_basis"] == "estimated"
            assert times[i]["datetime"] == e["best_utc"]
            assert any(
                a <= datetime.fromisoformat(times[i]["datetime"]) < b
                for a, b, _, _ in db.spans(i)
            )
        else:
            assert e["best_utc"] is None
            assert "exported" not in manifest[i]["disposition"]
    report = (tmp_path / "investigation.html").read_text(encoding="utf8")
    assert "ev_con_win_008" in report and "Bounded · no point estimate" in report
    assert " OR " in report and "Unresolved" in report and "Conflicting" in report
    assert "60 of 62" in report and "global_skew_ref" in report
