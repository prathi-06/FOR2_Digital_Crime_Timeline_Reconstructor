import csv
import io
import sqlite3
from datetime import date
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from eval.records import Snapshot, read_db
from export.report import report
from export.timeline import MODES, chart, timeline_rows
from export.timesketch import csv_text, rows

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "fixtures/sample.db"


@pytest.fixture
def db():
    return read_db(SAMPLE)


def test_draw_separate_candidates(db):
    plotted, missing = timeline_rows(db, ["R-E03", "R-I04", "R-I06"], MODES[0])
    assert missing == ["R-I04", "R-I06"] and len(plotted) == 2
    assert plotted[0]["end"] < plotted[1]["start"]
    bars = [trace for trace in chart(plotted, MODES[0]).data if trace.type == "bar"]
    assert (
        len(bars) == 1 and list(bars[0].x) == [1, 1] and list(bars[0].base) == [0, 120]
    )


def test_modes_and_dates(db):
    ids = ["R-I04", "R-I06"]
    for mode in MODES[1:]:
        data, missing = timeline_rows(db, ids, mode)
        assert len(data) == 1 and missing == ids
    d = date(2025, 1, 1)
    data, missing = timeline_rows(db, ["R-G01", "R-I06"], MODES[0], (d, d))
    assert not data and missing == ["R-I06"]


def test_no_envelope_fallback(db):
    db.intervals.pop(("R-E03", "final"))
    assert timeline_rows(db, ["R-E03"], MODES[0]) == ([], ["R-E03"])


def test_bad_optional_fields():
    snapshot = Snapshot(
        dict(
            sources=[dict(source_id="x", case_id="case")],
            events=[dict(event_id="a", source_id="x")],
            event_intervals=[dict(event_id="a", stage="final", earliest_utc="?")],
        )
    )
    assert snapshot.bad
    for mode in MODES:
        assert timeline_rows(snapshot, ["a"], mode) == ([], ["a"])
    assert not list(rows(snapshot, ["a"]))
    assert "Unresolved" in report(snapshot, "case", ["x"])


def test_timesketch_and_metadata(db):
    data = csv.DictReader(io.StringIO(csv_text(db, db.events)))
    assert (
        data.fieldnames
        == "message datetime timestamp_desc earliest_utc latest_utc clock_status time_basis source_id event_id".split()
    )
    output = {r["event_id"]: r for r in data}
    assert len(output) == 42
    assert not set(output).intersection(
        ["R-E03", "R-G05", "R-A05", "R-I04", "R-I05", "R-I06"]
    )
    for i, r in output.items():
        e = db.events[i]
        assert r["datetime"] == e["best_utc"] and r["time_basis"] == "estimated"
        assert e["time_basis"] in r["timestamp_desc"]
        for k in ["earliest_utc", "latest_utc", "clock_status", "source_id", "message"]:
            assert r[k] == e[k]


def test_gap_and_half_open_export(db):
    e = db.events["R-E03"]
    for stamp in ("2026-10-12T09:18:00+00:00", e["latest_utc"]):
        e["best_utc"] = stamp
        assert not list(rows(db, ["R-E03"]))
    e["best_utc"] = e["earliest_utc"]
    assert " OR " in next(rows(db, ["R-E03"]))["timestamp_desc"]


def test_report_scope_and_escaping(db):
    db.events["R-G01"]["raw_text"] = "<script>alert(1)</script>"
    html = report(db, db.cases["R-G01"], ["R-gateway"], fixture=True)
    assert "Fixture demo" in html and "R-A05" in html and "R-A01" not in html
    assert "C-G01" not in html and "&lt;script&gt;" in html and "<script>" not in html


def app(monkeypatch, path):
    monkeypatch.setenv("CHRONOTRUST_DB", str(path))
    a = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15).run()
    assert not a.exception
    return a


def test_fixture_and_select(monkeypatch):
    a = app(monkeypatch, SAMPLE)
    assert len(a.tabs) == 6
    assert a.tabs[0].label == "Overview"
    event = next(w for w in a.selectbox if w.label == "Event ID")
    event.select("R-E03").run()
    assert not a.exception and any("Cache updated" in w.value for w in a.code)
    next(w for w in a.button if w.label == "Run evaluation").click().run()
    assert not a.exception and any("eligible pairs" in w.value for w in a.text)


def test_missing_db_demo_button(tmp_path, monkeypatch):
    path = tmp_path / "missing.db"
    a = app(monkeypatch, path)
    assert a.error and not path.exists()
    next(w for w in a.button if w.label == "Use fixture demo").click().run()
    assert not a.exception and len(a.tabs) == 6


def test_empty_and_partial_app(tmp_path, monkeypatch):
    path = tmp_path / "partial.db"
    path.touch()
    assert app(monkeypatch, path).info
    with sqlite3.connect(path) as con:
        con.executescript("""CREATE TABLE sources(source_id TEXT, case_id TEXT);
        INSERT INTO sources VALUES ('s','c');
        CREATE TABLE events(event_id TEXT, source_id TEXT);
        INSERT INTO events VALUES ('e','s');""")
    a = app(monkeypatch, path)
    assert a.warning and len(a.tabs) == 6


def test_source_only(tmp_path, monkeypatch):
    path = tmp_path / "blank.db"
    with sqlite3.connect(path) as con:
        con.executescript((ROOT / "fixtures/schema.sql").read_text())
        con.execute(
            "INSERT INTO sources VALUES('s','c','f','h',NULL,NULL,0,'unknown_clock_state')"
        )
    a = app(monkeypatch, path)
    assert len(a.tabs) == 6


def test_coincident_markers_keep_time_and_remain_visible(db):
    data, _ = timeline_rows(db, ["R-G01"], MODES[0])
    figure = chart([data[0], {**data[0], "event_id": "other"}], MODES[0])
    trace = next(t for t in figure.data if t.type == "scatter")
    assert trace.x[0] == trace.x[1] and trace.y[0] != trace.y[1]
