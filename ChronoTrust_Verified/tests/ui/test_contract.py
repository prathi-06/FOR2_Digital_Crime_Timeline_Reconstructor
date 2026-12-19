import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from eval.records import flag_ids, read_db, utc
from fixtures.make_fixture import build

HOME = Path(__file__).resolve().parents[2] / "fixtures"


def test_frozen_schema():
    with sqlite3.connect(HOME / "sample.db") as con:
        info = {
            t: [list(r)[1:] for r in con.execute(f"pragma table_info({t})")]
            for (t,) in con.execute(
                "select name from sqlite_master where type='table' order by name"
            )
        }
        # v1 fingerprint includes column order, declared types, nullability, defaults and key ordinals.
        assert (
            hashlib.sha256(json.dumps(info).encode()).hexdigest()
            == "41762bde292421ff82e6a3db2c2466cbb86e600f2a860eea66a2c037030fefc8"
        )
        assert con.execute("pragma integrity_check").fetchone() == ("ok",)
        assert con.execute("select count(*) from run_metrics").fetchone() == (0,)
        assert con.execute("select count(*) from events").fetchone() == (48,)
        expected = sqlite3.connect(":memory:")
        expected.executescript((HOME / "schema.sql").read_text())
        sql = "SELECT sql FROM sqlite_master ORDER BY name"
        assert list(con.execute(sql)) == list(expected.execute(sql))
        expected.close()


def test_reproducible(tmp_path):
    build(tmp_path)
    for f in (HOME / "raw").iterdir():
        assert f.read_bytes() == (tmp_path / "raw" / f.name).read_bytes()
    assert (HOME / "sample_ground_truth.json").read_bytes() == (
        tmp_path / "sample_ground_truth.json"
    ).read_bytes()
    with (
        sqlite3.connect(HOME / "sample.db") as a,
        sqlite3.connect(tmp_path / "sample.db") as b,
    ):
        assert list(a.iterdump()) == list(b.iterdump())


def test_all_references():
    db = read_db(HOME / "sample.db")
    assert not db.skipped and not db.bad and not db.missing
    assert len(db.sources) == 8 and len(db.segments) == 9
    for i, e in db.events.items():
        source = db.sources[e["source_id"]]
        payload = (HOME / "raw" / e["file_name"]).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == source["sha256"]
        assert payload.decode().splitlines()[e["line_no"] - 1] == e["raw_text"]
        assert isinstance(json.loads(e["entities_json"]), dict)
        for key in ("earliest_utc", "latest_utc", "normalized_utc", "best_utc"):
            assert e[key] is None or (e[key].endswith("+00:00") and utc(e[key]))
        if db.spans(i):
            assert min(s[0] for s in db.spans(i)) == utc(e["earliest_utc"])
            assert max(s[1] for s in db.spans(i)) == utc(e["latest_utc"])
        if e["clock_status"] == "anchor_verified":
            assert any(a["validated"] == 1 for a in db.evidence(i)["anchors"])
    assert all(db.cases[e["src_event"]] == db.cases[e["dst_event"]] for e in db.edges)


def test_evidence_and_nulls():
    db = read_db(HOME / "sample.db")
    ev = db.evidence("R-E03")
    assert len(ev["segments"]) == 2 and len(ev["candidates"]) == 2
    assert ev["event"]["best_utc"] is None
    assert ev["flags"][0]["flag_type"] == "sequence_inversion"
    assert any(e["dst_event"] == "R-E04" for e in ev["edges"])
    assert db.events["R-I06"]["raw_timestamp"] is None
    assert db.events["R-I04"]["normalized_utc"] and not db.spans("R-I04")
    assert not flag_ids({"event_ids_json": "{}"}) and not flag_ids(
        {"event_ids_json": "bad"}
    )


def test_no_creation_and_empty(tmp_path):
    path = tmp_path / "no file.db"
    with pytest.raises(FileNotFoundError):
        read_db(path)
    assert not path.exists()
    path.touch()
    assert not read_db(path).events and len(read_db(path).missing) == 8


def test_cross_case_data_filtered(tmp_path):
    build(tmp_path)
    path = tmp_path / "sample.db"
    with sqlite3.connect(path) as con:
        con.execute("insert into edges values('R-G01','C-G01','order','invalid')")
        con.execute("insert into edges values('C-E01','R-G01','association','invalid')")
        con.execute(
            "insert into flags values('invalid','order_cycle','invalid',?)",
            (json.dumps(["R-G01", "C-G01"]),),
        )
    assert read_db(path).skipped == {"flags": 1, "edges": 2}


def test_no_precision_loss():
    assert utc("2026-10-12T10:02:00.0000001+00:00") is None
    assert utc("2026-10-12T10:02:00.123456000+00:00").microsecond == 123456
