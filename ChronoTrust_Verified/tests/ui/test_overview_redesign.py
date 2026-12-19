"""Regression tests for the read-only redesigned overview."""
from pathlib import Path

from eval.records import read_db
from ui.overview import overview_data, overview_html

ROOT = Path(__file__).resolve().parents[2]


def test_overview_counts_and_selection():
    db = read_db(ROOT / "fixtures/sample.db")
    case = sorted({v["case_id"] for v in db.sources.values()})[-1]
    sources = [s for s, v in db.sources.items() if v["case_id"] == case]
    ids = [i for i, event in db.events.items() if event["source_id"] in sources]
    data = overview_data(db, ids, sources, [], [])
    assert data["total"] == len(ids)
    assert data["sources"] == len(sources)
    assert data["review"] == sum(not db.spans(i) or db.events[i].get("clock_status") == "conflicting" for i in ids)
    assert all(i in ids for i in data["preview"])
    assert all(len(db.spans(i)) == 1 and db.events[i].get("clock_status") != "conflicting" for i in data["preview"])
    assert data["preview"] == sorted(data["preview"], key=lambda i: (db.spans(i)[0][0], i))
    assert sum(count for _, count in data["source_counts"]) == len(ids)


def test_html_is_escaped_and_not_a_total_order():
    db = read_db(ROOT / "fixtures/sample.db")
    sources = list(db.sources)
    ids = list(db.events)
    selected = overview_data(db, ids, sources, [], [])["preview"][0]
    db.events[selected]["message"] = "<script>alert('evidence')</script>"
    html = overview_html(db, ids, sources, [], [])
    assert "&lt;script&gt;" in html and "<script>" not in html
    assert "not a guaranteed total order" in html
    assert "exclusive" in html
    assert "Suspicious activity" not in html


def test_empty_overview():
    db = read_db(ROOT / "fixtures/sample.db")
    html = overview_html(db, [], [], [], [])
    assert "No qualifying records" in html
    assert "No evidence sources" in html
